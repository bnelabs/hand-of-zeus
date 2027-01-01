use std::collections::BTreeMap;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use zeus_analysis::analysis::Analysis;
use zeus_dynamic::unpack::{UnpackConfig, unpack_binary_via_emu};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(std::path::PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(prefix: &str) -> TempDirGuard {
    let p = std::env::temp_dir().join(format!(
        "{prefix}_{}_{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&p).expect("mkdir temp");
    TempDirGuard(p)
}

fn write_u16_le(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn write_u32_le(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn write_u64_le(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

#[test]
fn linux_elf64_chained_antidebug_and_crc32_shadow_clean_read() {
    let dir = temp_dir("hoz_antidebug_elf");
    let src_path = dir.0.join("guard.c");
    let bin_path = dir.0.join("guard_elf");

    // Chained 4-check anti-debug + self-CRC32 integrity function.
    // Returns 0x5EC7_CAFE only if:
    //  1) ptrace(PTRACE_TRACEME) == 0 && second ptrace(PTRACE_TRACEME) == -1
    //  2) /proc/self/status reports TracerPid:\t0
    //  3) rdtsc delta < 100000
    //  4) IEEE CRC32 over target_fn's first 64 bytes matches the unpatched bytes
    //
    // We patch a single byte inside target_fn (replacing a conditional jump/marker in a dead branch
    // or replacing the returned fallback constant) with `shadow_clean_read: true` so:
    //  - instruction fetch executes the patched byte (`0x5EC7_CAFE` vs `0xBAD0_0001`),
    //  - CRC32 data reads over target_fn see pristine original bytes and pass!
    let c_src = r#"
#include <stdint.h>
#include <sys/syscall.h>

static inline long raw_sys1(long n, long a1) {
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a1) : "rcx", "r11", "memory");
    return ret;
}
static inline long raw_sys3(long n, long a1, long a2, long a3) {
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a1), "S"(a2), "d"(a3) : "rcx", "r11", "memory");
    return ret;
}
static inline long raw_sys4(long n, long a1, long a2, long a3, long a4) {
    long ret;
    register long r10 __asm__("r10") = a4;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10) : "rcx", "r11", "memory");
    return ret;
}
static inline uint64_t read_tsc(void) {
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

__attribute__((noinline))
static uint32_t crc32_bytes(const uint8_t *p, uint64_t n) {
    uint32_t crc = 0xFFFFFFFFu;
    for (uint64_t i = 0; i < n; i++) {
        crc ^= p[i];
        for (int b = 0; b < 8; b++) {
            crc = (crc >> 1) ^ (0xEDB88320u & -(crc & 1u));
        }
    }
    return ~crc;
}

__attribute__((noinline))
uint64_t guarded_payload(uint32_t expected_crc) {
    volatile uint32_t marker = 0x11223344u;
    // 1) /proc/self/status TracerPid == 0 (checked before PTRACE_TRACEME attaches PPid as tracer)
    long fd = raw_sys4(SYS_openat, -100, (long)"/proc/self/status", 0, 0);
    if (fd < 0) return 0xBAD2;
    char buf[256];
    long n = raw_sys3(SYS_read, fd, (long)buf, 255);
    raw_sys1(SYS_close, fd);
    if (n <= 0) return 0xBAD3;
    buf[n] = 0;
    int tracer_ok = 0;
    for (long i = 0; i + 11 < n; i++) {
        if (buf[i]=='T' && buf[i+1]=='r' && buf[i+2]=='a' && buf[i+3]=='c' &&
            buf[i+4]=='e' && buf[i+5]=='r' && buf[i+6]=='P' && buf[i+7]=='i' &&
            buf[i+8]=='d' && buf[i+9]==':') {
            long j = i + 10;
            while (j < n && (buf[j] == ' ' || buf[j] == '\t')) j++;
            if (j < n && buf[j] == '0') tracer_ok = 1;
            break;
        }
    }
    if (!tracer_ok) return 0xBAD4;

    // 2) Dual ptrace(PTRACE_TRACEME)
    long p1 = raw_sys4(SYS_ptrace, 0, 0, 0, 0);
    long p2 = raw_sys4(SYS_ptrace, 0, 0, 0, 0);
    if (p1 != 0 || p2 != -1) return 0xBAD1;

    // 3) rdtsc timing delta
    uint64_t t0 = read_tsc();
    uint64_t t1 = read_tsc();
    if (t1 - t0 > 100000) return 0xBAD5;

    // 4) Self CRC32 over first 64 bytes of guarded_payload
    const uint8_t *self_ptr = (const uint8_t *)(uintptr_t)&guarded_payload;
    uint32_t c = crc32_bytes(self_ptr, 64);
    if (c != expected_crc) return 0xBAD6;

    return (marker == 0x55667788u) ? 0x5EC7CAFEull : 0xDEAD0001ull;
}

int main(void) {
    const uint8_t *self_ptr = (const uint8_t *)(uintptr_t)&guarded_payload;
    uint32_t c = crc32_bytes(self_ptr, 64);
    return guarded_payload(c) == 0xDEAD0001ull ? 0 : 1;
}
"#;
    std::fs::write(&src_path, c_src).expect("write C");
    let st = Command::new("gcc")
        .args(["-O2", "-s", "-o"])
        .arg(&bin_path)
        .arg(&src_path)
        .status()
        .expect("run gcc");
    assert!(st.success(), "gcc compile failed");

    // Verify native runs cleanly with unpatched marker.
    assert!(
        Command::new(&bin_path)
            .status()
            .expect("run native")
            .success()
    );

    let bytes = Arc::<[u8]>::from(std::fs::read(&bin_path).expect("read elf").as_slice());
    let src = zeus_core::ByteSource::from(bytes.clone());
    let layout = zeus_formats::binary::parse(&src, None, None).expect("parse elf");
    let analysis = Analysis::with_layout(bytes.clone(), layout, &mut |_| {});

    // Locate the marker immediate `0x11223344` inside executable bytes and the function containing it.
    let needle = 0x1122_3344u32.to_le_bytes();
    let mut patch_va = None;
    let mut fn_start = None;
    for f in &analysis.functions {
        let len = usize::try_from(f.end.saturating_sub(f.start)).unwrap_or(0);
        let code = analysis.bytes_at(f.start, len);
        if let Some(off) = code.windows(4).position(|w| w == needle)
            && off < 64
        {
            patch_va = Some(f.start + off as u64);
            fn_start = Some(f.start);
            break;
        }
    }
    let patch_va = patch_va.expect("found 0x11223344 marker inside guarded_payload");
    let fn_start = fn_start.expect("found guarded_payload start");

    // Compute pristine IEEE CRC32 over first 64 bytes of guarded_payload.
    let self_bytes = analysis.bytes_at(fn_start, 64);
    assert_eq!(self_bytes.len(), 64);
    let mut crc = 0xFFFF_FFFFu32;
    for &b in self_bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & 0u32.wrapping_sub(crc & 1));
        }
    }
    let expected_crc = !crc;

    // Patch marker from 0x11223344 to 0x55667788 with shadow_clean_read enabled.
    let mut regs = BTreeMap::new();
    regs.insert("rdi".into(), u64::from(expected_crc));
    let cfg = UnpackConfig {
        start_address: Some(fn_start),
        max_steps: 50_000,
        registers: regs,
        shadow_clean_read: true,
        code_patches: vec![(patch_va, 0x5566_7788u32.to_le_bytes().to_vec())],
        ..Default::default()
    };
    let res = unpack_binary_via_emu(&analysis, &cfg).expect("run antidebug holdout");
    assert_eq!(res.unlifted_steps, 0, "stop={:?}", res.stop_reason);
    assert_eq!(
        res.return_value,
        0x5EC7_CAFE,
        "expected patched+unblocked secret 0x5EC7CAFE, got {:#x} (stop={:?}, anti_dbg={}, shadow={})",
        res.return_value,
        res.stop_reason,
        res.anti_debug_virtualized_reads,
        res.shadow_clean_reads_served
    );
    assert!(
        res.anti_debug_virtualized_reads >= 3,
        "expected >= 3 virtualized anti-debug reads, got {}",
        res.anti_debug_virtualized_reads
    );
    assert!(
        res.shadow_clean_reads_served > 0,
        "expected shadow_clean_reads_served > 0"
    );
    assert!(
        !res.anti_tamper_detections.is_empty(),
        "expected anti_tamper_detections >= 1"
    );
}

#[test]
fn win64_antidebug_api_virtualization_passes_all_checks() {
    let mut pe = vec![0u8; 0x800];
    pe[0..2].copy_from_slice(b"MZ");
    write_u32_le(&mut pe, 0x3C, 0x80);
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    write_u16_le(&mut pe, 0x84, 0x8664);
    write_u16_le(&mut pe, 0x86, 2);
    write_u16_le(&mut pe, 0x94, 0xF0);
    write_u16_le(&mut pe, 0x96, 0x22);
    let opt = 0x98;
    write_u16_le(&mut pe, opt, 0x20B);
    write_u32_le(&mut pe, opt + 16, 0x1000);
    write_u64_le(&mut pe, opt + 24, 0x1_4000_0000);
    write_u32_le(&mut pe, opt + 32, 0x1000);
    write_u32_le(&mut pe, opt + 36, 0x200);
    write_u32_le(&mut pe, opt + 56, 0x3000);
    write_u32_le(&mut pe, opt + 60, 0x400);
    write_u32_le(&mut pe, opt + 108, 16);
    let sh0 = opt + 0xF0;
    pe[sh0..sh0 + 5].copy_from_slice(b".text");
    write_u32_le(&mut pe, sh0 + 8, 0x1000);
    write_u32_le(&mut pe, sh0 + 12, 0x1000);
    write_u32_le(&mut pe, sh0 + 16, 0x200);
    write_u32_le(&mut pe, sh0 + 20, 0x400);
    write_u32_le(&mut pe, sh0 + 36, 0x6000_0020);
    let sh1 = sh0 + 40;
    pe[sh1..sh1 + 5].copy_from_slice(b".data");
    write_u32_le(&mut pe, sh1 + 8, 0x1000);
    write_u32_le(&mut pe, sh1 + 12, 0x2000);
    write_u32_le(&mut pe, sh1 + 16, 0x200);
    write_u32_le(&mut pe, sh1 + 20, 0x600);
    write_u32_le(&mut pe, sh1 + 36, 0xC000_0040);

    let put_cstr = |buf: &mut [u8], off: usize, s: &str| {
        buf[off..off + s.len()].copy_from_slice(s.as_bytes());
        buf[off + s.len()] = 0;
    };
    put_cstr(&mut pe, 0x600, "kernel32.dll");
    put_cstr(&mut pe, 0x620, "ntdll.dll");
    put_cstr(&mut pe, 0x640, "IsDebuggerPresent");
    put_cstr(&mut pe, 0x660, "CheckRemoteDebuggerPresent");
    put_cstr(&mut pe, 0x680, "NtQueryInformationProcess");
    put_cstr(&mut pe, 0x6B0, "NtSetInformationThread");

    // Pre-seed pbDebuggerPresent=1, debug_port=0xDEAD, debug_obj=0xBEEF, debug_flags=0
    // so the test proves the API stubs actively overwrite them.
    write_u32_le(&mut pe, 0x700, 1);
    write_u64_le(&mut pe, 0x708, 0xDEAD);
    write_u64_le(&mut pe, 0x710, 0xBEEF);
    write_u32_le(&mut pe, 0x718, 0);

    let mut code = Vec::<u8>::new();
    code.extend_from_slice(&[0x48, 0x83, 0xEC, 0x38]); // sub rsp, 0x38
    // r12 = GetModuleHandleA (0x7FF800100810), r13 = GetProcAddress (0x7FF800100830)
    code.extend_from_slice(&[0x49, 0xBC]);
    code.extend_from_slice(&0x7FF8_0010_0810u64.to_le_bytes());
    code.extend_from_slice(&[0x49, 0xBD]);
    code.extend_from_slice(&0x7FF8_0010_0830u64.to_le_bytes());
    // r14 = GetModuleHandleA("kernel32.dll")
    code.extend_from_slice(&[0x48, 0xB9]);
    code.extend_from_slice(&0x1_4000_2000u64.to_le_bytes());
    code.extend_from_slice(&[0x41, 0xFF, 0xD4]);
    code.extend_from_slice(&[0x49, 0x89, 0xC6]);
    // r15 = GetModuleHandleA("ntdll.dll")
    code.extend_from_slice(&[0x48, 0xB9]);
    code.extend_from_slice(&0x1_4000_2020u64.to_le_bytes());
    code.extend_from_slice(&[0x41, 0xFF, 0xD4]);
    code.extend_from_slice(&[0x49, 0x89, 0xC7]);

    let resolve = |c: &mut Vec<u8>, mod_is_ntdll: bool, sym_va: u64| {
        if mod_is_ntdll {
            c.extend_from_slice(&[0x4C, 0x89, 0xF9]); // mov rcx, r15
        } else {
            c.extend_from_slice(&[0x4C, 0x89, 0xF1]); // mov rcx, r14
        }
        c.extend_from_slice(&[0x48, 0xBA]);
        c.extend_from_slice(&sym_va.to_le_bytes());
        c.extend_from_slice(&[0x41, 0xFF, 0xD5]); // call r13
    };
    let fail_if_nonzero = |c: &mut Vec<u8>, fail_code: u32| {
        c.extend_from_slice(&[0x85, 0xC0]); // test eax, eax
        c.extend_from_slice(&[0x74, 0x0A]); // jz +10
        c.extend_from_slice(&[0xB8]);
        c.extend_from_slice(&fail_code.to_le_bytes());
        c.extend_from_slice(&[0x48, 0x83, 0xC4, 0x38, 0xC3]);
    };

    // 1) IsDebuggerPresent() == 0
    resolve(&mut code, false, 0x1_4000_2040);
    code.extend_from_slice(&[0xFF, 0xD0]);
    fail_if_nonzero(&mut code, 0xE1);

    // 2) CheckRemoteDebuggerPresent(-1, 0x140002100) -> 1, *ptr == 0
    resolve(&mut code, false, 0x1_4000_2060);
    code.extend_from_slice(&[0x48, 0xC7, 0xC1, 0xFF, 0xFF, 0xFF, 0xFF]); // mov rcx, -1
    code.extend_from_slice(&[0x48, 0xBA]);
    code.extend_from_slice(&0x1_4000_2100u64.to_le_bytes());
    code.extend_from_slice(&[0xFF, 0xD0]);
    // check [0x140002100] == 0
    code.extend_from_slice(&[0x48, 0xB9]);
    code.extend_from_slice(&0x1_4000_2100u64.to_le_bytes());
    code.extend_from_slice(&[0x8B, 0x01]);
    fail_if_nonzero(&mut code, 0xE2);

    // 3) NtQueryInformationProcess(-1, 7, 0x140002108, 8, 0) -> 0, port == 0
    resolve(&mut code, true, 0x1_4000_2080);
    code.extend_from_slice(&[0x48, 0xC7, 0xC1, 0xFF, 0xFF, 0xFF, 0xFF]);
    code.extend_from_slice(&[0xBA, 0x07, 0x00, 0x00, 0x00]);
    code.extend_from_slice(&[0x49, 0xB8]);
    code.extend_from_slice(&0x1_4000_2108u64.to_le_bytes());
    code.extend_from_slice(&[0x41, 0xB9, 0x08, 0x00, 0x00, 0x00]);
    code.extend_from_slice(&[0x48, 0xC7, 0x44, 0x24, 0x20, 0x00, 0x00, 0x00, 0x00]);
    code.extend_from_slice(&[0xFF, 0xD0]);
    fail_if_nonzero(&mut code, 0xE3);
    code.extend_from_slice(&[0x48, 0xB9]);
    code.extend_from_slice(&0x1_4000_2108u64.to_le_bytes());
    code.extend_from_slice(&[0x8B, 0x01]);
    fail_if_nonzero(&mut code, 0xE4);

    // 4) NtQueryInformationProcess(-1, 0x1E, 0x140002110, 8, 0) -> 0xC0000353
    resolve(&mut code, true, 0x1_4000_2080);
    code.extend_from_slice(&[0x48, 0xC7, 0xC1, 0xFF, 0xFF, 0xFF, 0xFF]);
    code.extend_from_slice(&[0xBA, 0x1E, 0x00, 0x00, 0x00]);
    code.extend_from_slice(&[0x49, 0xB8]);
    code.extend_from_slice(&0x1_4000_2110u64.to_le_bytes());
    code.extend_from_slice(&[0x41, 0xB9, 0x08, 0x00, 0x00, 0x00]);
    code.extend_from_slice(&[0xFF, 0xD0]);
    code.extend_from_slice(&[0x2D, 0x53, 0x03, 0x00, 0xC0]); // sub eax, 0xC0000353
    fail_if_nonzero(&mut code, 0xE5);

    // 5) NtQueryInformationProcess(-1, 0x1F, 0x140002118, 4, 0) -> 0, flags == 1
    resolve(&mut code, true, 0x1_4000_2080);
    code.extend_from_slice(&[0x48, 0xC7, 0xC1, 0xFF, 0xFF, 0xFF, 0xFF]);
    code.extend_from_slice(&[0xBA, 0x1F, 0x00, 0x00, 0x00]);
    code.extend_from_slice(&[0x49, 0xB8]);
    code.extend_from_slice(&0x1_4000_2118u64.to_le_bytes());
    code.extend_from_slice(&[0x41, 0xB9, 0x04, 0x00, 0x00, 0x00]);
    code.extend_from_slice(&[0xFF, 0xD0]);
    fail_if_nonzero(&mut code, 0xE6);
    code.extend_from_slice(&[0x48, 0xB9]);
    code.extend_from_slice(&0x1_4000_2118u64.to_le_bytes());
    code.extend_from_slice(&[0x8B, 0x01, 0x83, 0xE8, 0x01]); // mov eax, [rcx]; sub eax, 1
    fail_if_nonzero(&mut code, 0xE7);

    // 6) NtSetInformationThread(-2, 0x11, 0, 0) -> 0
    resolve(&mut code, true, 0x1_4000_20B0);
    code.extend_from_slice(&[0x48, 0xC7, 0xC1, 0xFE, 0xFF, 0xFF, 0xFF]);
    code.extend_from_slice(&[0xBA, 0x11, 0x00, 0x00, 0x00]);
    code.extend_from_slice(&[0x45, 0x31, 0xC0, 0x45, 0x31, 0xC9]);
    code.extend_from_slice(&[0xFF, 0xD0]);
    fail_if_nonzero(&mut code, 0xE8);

    // Success!
    code.extend_from_slice(&[0xB8, 0x77, 0x77, 0x00, 0x00]); // mov eax, 0x7777
    code.extend_from_slice(&[0x48, 0x83, 0xC4, 0x38, 0xC3]); // add rsp, 0x38; ret

    pe[0x400..0x400 + code.len()].copy_from_slice(&code);
    let src = zeus_core::ByteSource::from(Arc::<[u8]>::from(pe.as_slice()));
    let layout = zeus_formats::binary::parse(&src, None, None).expect("parse PE64");
    let analysis = Analysis::with_layout(Arc::<[u8]>::from(pe.as_slice()), layout, &mut |_| {});
    let cfg = UnpackConfig {
        max_steps: 50_000,
        ..Default::default()
    };
    let res = unpack_binary_via_emu(&analysis, &cfg).expect("win64 antidebug");
    assert_eq!(res.unlifted_steps, 0, "stop={:?}", res.stop_reason);
    assert_eq!(
        res.return_value, 0x7777,
        "expected 0x7777, got {:#x} (stop={:?})",
        res.return_value, res.stop_reason
    );
    assert!(
        res.anti_debug_virtualized_reads >= 6,
        "expected >= 6 anti-debug virtualized reads, got {}",
        res.anti_debug_virtualized_reads
    );
}

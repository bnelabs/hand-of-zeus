#![forbid(unsafe_code)]
//! Pure-Rust, zero-`unsafe` Windows Minidump (`MDMP`) and Kernel Crash Dump (`PAGEDU64`) reader.
//!
//! Supports offline inspection, virtual/physical memory reads, 4-level x86-64 page-table
//! translation, multi-thread `CONTEXT` decoding, PEB/TEB recovery, and `Layout` projection
//! for mounting crash dumps directly into `zeus-analysis` and `zeus-dynamic`.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeus_core::arch::{Architecture, Endian, Layout, Section, Symbol, SymbolKind};

const MDMP_MAGIC: u32 = 0x504D_444D; // "MDMP"
const PAGE_MAGIC: u32 = 0x4547_4150; // "PAGE"
const DU64_MAGIC: u32 = 0x3436_5544; // "DU64"
const FDMP_MAGIC: u32 = 0x504D_4446; // "FDMP"
const RDMP_MAGIC: u32 = 0x504D_4452; // "RDMP"
const SDMP_MAGIC: u32 = 0x504D_4453; // "SDMP"
const DUMP_MAGIC: u32 = 0x504D_5544; // "DUMP"
pub const KDBG_OWNER_TAG: u32 = 0x4742_444B; // "KDBG"

const STREAM_THREAD_LIST: u32 = 3;
const STREAM_MODULE_LIST: u32 = 4;
const STREAM_MEMORY_LIST: u32 = 5;
const STREAM_EXCEPTION: u32 = 6;
const STREAM_SYSTEM_INFO: u32 = 7;
const STREAM_MEMORY64_LIST: u32 = 9;
const STREAM_MISC_INFO: u32 = 15;
const STREAM_MEMORY_INFO_LIST: u32 = 16;

const KERNEL_HEADER_SIZE: usize = 0x2000;
const BITMAP_HEADER_MIN_SIZE: usize = 0x38;
const BITMAP_CHUNK_BYTES: usize = 64;
const PAGE_SIZE: u64 = 4096;
const MAX_STREAMS: usize = 4096;
const MAX_READ_BYTES: usize = 16 * 1024 * 1024;
const MAX_BITMAP_BITS: u64 = 256 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrashDumpKind {
    Minidump,
    KernelDumpFull,
    KernelDumpSummary,
    KernelDumpTriage,
    KernelDumpBitmap,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DumpSystemInfo {
    pub architecture: String,
    pub processor_count: u32,
    pub os_major: u32,
    pub os_minor: u32,
    pub build_number: u32,
    pub process_id: Option<u32>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DumpModule {
    pub name: String,
    pub base_address: u64,
    pub size_of_image: u32,
    pub checksum: u32,
    pub timestamp: u32,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DumpThread {
    pub thread_id: u32,
    pub suspend_count: u32,
    pub teb_address: u64,
    pub stack_start: u64,
    pub stack_size: u32,
    pub pc: u64,
    pub sp: u64,
    pub registers: BTreeMap<String, u64>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DumpException {
    pub thread_id: u32,
    pub code: u32,
    pub flags: u32,
    pub address: u64,
    pub parameters: Vec<u64>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DumpMemoryRange {
    pub virtual_address: u64,
    pub size: u64,
    pub file_offset: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DumpMemoryInfo {
    pub base_address: u64,
    pub region_size: u64,
    pub state: u32,
    pub protect: u32,
    pub mem_type: u32,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DumpPebTebInfo {
    pub thread_id: u32,
    pub teb_address: u64,
    pub peb_address: u64,
    pub being_debugged: Option<u8>,
    pub image_base_address: Option<u64>,
    pub ldr_address: Option<u64>,
    pub ldr_modules: Vec<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct PhysicalMemoryRun {
    pub base_page: u64,
    pub page_count: u64,
    pub file_offset: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct KernelBugCheck {
    pub code: u32,
    pub parameters: [u64; 4],
    pub directory_table_base: u64,
    pub pfn_database: u64,
    pub ps_loaded_module_list: u64,
    pub ps_active_process_head: u64,
    pub kd_debugger_data_block: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct BitmapKernelHeader {
    pub signature: String,
    pub first_page_offset: u64,
    pub total_present_pages: u64,
    pub bitmap_bits: u64,
    pub bitmap_file_offset: usize,
    #[serde(default, skip_serializing)]
    pub chunk_prefix_counts: Vec<u64>,
}

impl BitmapKernelHeader {
    fn pfn_file_offset(&self, data: &[u8], pfn: u64) -> Result<u64, String> {
        if pfn >= self.bitmap_bits {
            return Err(format!(
                "PFN 0x{pfn:X} outside bitmap bounds (0..0x{:X})",
                self.bitmap_bits
            ));
        }
        let byte_idx = (pfn / 8) as usize;
        let bit_idx = (pfn % 8) as u8;
        let bmp_abs = self
            .bitmap_file_offset
            .checked_add(byte_idx)
            .ok_or("Bitmap offset overflow")?;
        let byte = *data
            .get(bmp_abs)
            .ok_or("Bitmap byte truncated in kernel dump")?;
        if (byte & (1u8 << bit_idx)) == 0 {
            return Err(format!("Physical page PFN 0x{pfn:X} not present in bitmap"));
        }
        let chunk_idx = byte_idx / BITMAP_CHUNK_BYTES;
        let chunk_start = chunk_idx * BITMAP_CHUNK_BYTES;
        let mut set_before = *self.chunk_prefix_counts.get(chunk_idx).unwrap_or(&0);
        for off in chunk_start..byte_idx {
            let b = data
                .get(self.bitmap_file_offset + off)
                .copied()
                .unwrap_or(0);
            set_before += u64::from(b.count_ones());
        }
        let low_mask = (1u8 << bit_idx).wrapping_sub(1);
        set_before += u64::from((byte & low_mask).count_ones());
        self.first_page_offset
            .checked_add(set_before.saturating_mul(PAGE_SIZE))
            .ok_or_else(|| "Bitmap page file offset overflow".into())
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct KdbgInfo {
    pub owner_tag: u32,
    pub size: u32,
    pub kern_base: u64,
    pub ps_loaded_module_list: u64,
    pub ps_active_process_head: u64,
    pub psp_cid_table: u64,
    pub mm_pfn_database: u64,
    pub was_obfuscated: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CrashDump {
    pub kind: CrashDumpKind,
    pub architecture: Architecture,
    pub system_info: DumpSystemInfo,
    pub modules: Vec<DumpModule>,
    pub threads: Vec<DumpThread>,
    pub exception: Option<DumpException>,
    pub memory_ranges: Vec<DumpMemoryRange>,
    pub memory_info: Vec<DumpMemoryInfo>,
    pub peb_teb: Vec<DumpPebTebInfo>,
    pub kernel: Option<KernelBugCheck>,
    pub physical_runs: Vec<PhysicalMemoryRun>,
    #[serde(default)]
    pub bitmap: Option<BitmapKernelHeader>,
    #[serde(default)]
    pub kdbg: Option<KdbgInfo>,
}

fn le_u16(data: &[u8], off: usize) -> Option<u16> {
    let b: [u8; 2] = data.get(off..off.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_le_bytes(b))
}

fn le_u32(data: &[u8], off: usize) -> Option<u32> {
    let b: [u8; 4] = data.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(b))
}

fn le_u64(data: &[u8], off: usize) -> Option<u64> {
    let b: [u8; 8] = data.get(off..off.checked_add(8)?)?.try_into().ok()?;
    Some(u64::from_le_bytes(b))
}

fn read_utf16le_minidump_string(data: &[u8], rva: usize) -> Option<String> {
    let byte_len = le_u32(data, rva)? as usize;
    let start = rva.checked_add(4)?;
    let end = start.checked_add(byte_len.min(4096))?;
    let slice = data.get(start..end)?;
    let mut units = Vec::with_capacity(slice.len() / 2);
    for &pair in slice.as_chunks::<2>().0 {
        let ch = u16::from_le_bytes(pair);
        if ch == 0 {
            break;
        }
        units.push(ch);
    }
    Some(String::from_utf16_lossy(&units))
}

fn read_unicode_string_from_va(
    dump: &CrashDump,
    data: &[u8],
    unicode_str_va: u64,
    is_64: bool,
) -> Option<String> {
    let hdr_len = if is_64 { 16 } else { 8 };
    let hdr = dump.read_virtual(data, unicode_str_va, hdr_len).ok()?;
    let byte_len = le_u16(&hdr, 0)? as usize;
    if byte_len == 0 || byte_len > 512 {
        return None;
    }
    let buf_va = if is_64 {
        le_u64(&hdr, 8)?
    } else {
        u64::from(le_u32(&hdr, 4)?)
    };
    if buf_va == 0 {
        return None;
    }
    let raw = dump.read_virtual(data, buf_va, byte_len).ok()?;
    let units: Vec<u16> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .take_while(|&u| u != 0)
        .collect();
    if units.is_empty() {
        None
    } else {
        Some(String::from_utf16_lossy(&units))
    }
}

fn decode_windows_context(ctx: &[u8], arch: Architecture) -> (u64, u64, BTreeMap<String, u64>) {
    let mut regs = BTreeMap::new();
    match arch {
        Architecture::X86_64 => {
            if ctx.len() < 0x100 {
                return (0, 0, regs);
            }
            if let Some(eflags) = le_u32(ctx, 0x44) {
                regs.insert("eflags".into(), u64::from(eflags));
            }
            for (idx, name) in ["dr0", "dr1", "dr2", "dr3", "dr6", "dr7"]
                .iter()
                .enumerate()
            {
                let off = 0x48 + idx * 8;
                if let Some(val) = le_u64(ctx, off) {
                    regs.insert((*name).into(), val);
                }
            }
            let gpr_names = [
                "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11",
                "r12", "r13", "r14", "r15",
            ];
            for (idx, name) in gpr_names.iter().enumerate() {
                if let Some(val) = le_u64(ctx, 0x78 + idx * 8) {
                    regs.insert((*name).into(), val);
                }
            }
            let rip = le_u64(ctx, 0xF8).unwrap_or(0);
            let rsp = regs.get("rsp").copied().unwrap_or(0);
            regs.insert("rip".into(), rip);
            (rip, rsp, regs)
        }
        Architecture::X86 => {
            if ctx.len() < 0xCC {
                return (0, 0, regs);
            }
            for (off, name) in [
                (0x04, "dr0"),
                (0x08, "dr1"),
                (0x0C, "dr2"),
                (0x10, "dr3"),
                (0x14, "dr6"),
                (0x18, "dr7"),
                (0x9C, "edi"),
                (0xA0, "esi"),
                (0xA4, "ebx"),
                (0xA8, "edx"),
                (0xAC, "ecx"),
                (0xB0, "eax"),
                (0xB4, "ebp"),
                (0xB8, "eip"),
                (0xC0, "eflags"),
                (0xC4, "esp"),
            ] {
                if let Some(val) = le_u32(ctx, off) {
                    regs.insert(name.into(), u64::from(val));
                }
            }
            let eip = regs.get("eip").copied().unwrap_or(0);
            let esp = regs.get("esp").copied().unwrap_or(0);
            (eip, esp, regs)
        }
        Architecture::Arm64 => {
            if ctx.len() < 0x110 {
                return (0, 0, regs);
            }
            if let Some(cpsr) = le_u32(ctx, 0x04) {
                regs.insert("cpsr".into(), u64::from(cpsr));
            }
            for idx in 0..29 {
                if let Some(val) = le_u64(ctx, 0x08 + idx * 8) {
                    regs.insert(format!("x{idx}"), val);
                }
            }
            let fp = le_u64(ctx, 0xF0).unwrap_or(0);
            let lr = le_u64(ctx, 0xF8).unwrap_or(0);
            let sp = le_u64(ctx, 0x100).unwrap_or(0);
            let pc = le_u64(ctx, 0x108).unwrap_or(0);
            regs.insert("fp".into(), fp);
            regs.insert("lr".into(), lr);
            regs.insert("sp".into(), sp);
            regs.insert("pc".into(), pc);
            (pc, sp, regs)
        }
        _ => (0, 0, regs),
    }
}

/// Parse either a Windows Minidump (`MDMP`) or a Windows Kernel Crash Dump (`PAGEDU64`).
pub fn parse_crash_dump(data: &[u8]) -> Result<CrashDump, String> {
    if data.len() < 32 {
        return Err("Crash dump shorter than 32-byte header.".into());
    }
    let magic = le_u32(data, 0).unwrap_or(0);
    if magic == MDMP_MAGIC {
        parse_minidump(data)
    } else if magic == PAGE_MAGIC && le_u32(data, 4) == Some(DU64_MAGIC) {
        parse_kernel_dump(data)
    } else {
        Err(format!(
            "Unrecognized crash dump signature 0x{magic:08X} (expected MDMP or PAGEDU64)."
        ))
    }
}

/// Parse a Windows user/triage/full Minidump (`MDMP`).
pub fn parse_minidump(data: &[u8]) -> Result<CrashDump, String> {
    if data.len() < 32 {
        return Err("Minidump header truncated.".into());
    }
    if le_u32(data, 0) != Some(MDMP_MAGIC) {
        return Err("Invalid MDMP magic.".into());
    }
    let num_streams = le_u32(data, 8).ok_or("Missing NumberOfStreams")? as usize;
    let dir_rva = le_u32(data, 12).ok_or("Missing StreamDirectoryRva")? as usize;
    if num_streams > MAX_STREAMS {
        return Err(format!("Minidump stream count {num_streams} exceeds cap."));
    }
    let dir_bytes = num_streams
        .checked_mul(12)
        .ok_or("Minidump directory size overflow")?;
    if dir_rva
        .checked_add(dir_bytes)
        .is_none_or(|end| end > data.len())
    {
        return Err("Minidump stream directory extends beyond EOF.".into());
    }

    let mut stream_spans: BTreeMap<u32, (usize, usize)> = BTreeMap::new();
    for i in 0..num_streams {
        let base = dir_rva + i * 12;
        let stream_type = le_u32(data, base).ok_or("Corrupt stream type")?;
        let size = le_u32(data, base + 4).ok_or("Corrupt stream size")? as usize;
        let rva = le_u32(data, base + 8).ok_or("Corrupt stream rva")? as usize;
        if rva.checked_add(size).is_none_or(|end| end > data.len()) {
            return Err(format!(
                "Minidump stream {stream_type} ({rva}..+{size}) out of bounds."
            ));
        }
        stream_spans.insert(stream_type, (rva, size));
    }

    let mut arch = Architecture::X86_64;
    let mut sys_info = DumpSystemInfo::default();
    if let Some(&(rva, size)) = stream_spans.get(&STREAM_SYSTEM_INFO)
        && size >= 24
    {
        let proc_arch = le_u16(data, rva).unwrap_or(9);
        arch = match proc_arch {
            0 => Architecture::X86,
            5 => Architecture::Arm,
            9 => Architecture::X86_64,
            12 => Architecture::Arm64,
            other => Architecture::Other(u32::from(other)),
        };
        sys_info.architecture = arch.label().to_owned();
        sys_info.processor_count = u32::from(*data.get(rva + 6).unwrap_or(&1));
        sys_info.os_major = le_u32(data, rva + 8).unwrap_or(0);
        sys_info.os_minor = le_u32(data, rva + 12).unwrap_or(0);
        sys_info.build_number = le_u32(data, rva + 16).unwrap_or(0);
    }
    if let Some(&(rva, size)) = stream_spans.get(&STREAM_MISC_INFO)
        && size >= 12
    {
        sys_info.process_id = le_u32(data, rva + 8);
    }

    let mut modules = Vec::new();
    if let Some(&(rva, size)) = stream_spans.get(&STREAM_MODULE_LIST)
        && size >= 4
    {
        let count = le_u32(data, rva).unwrap_or(0) as usize;
        let entry_size = 108usize;
        if count <= 8192
            && rva
                .checked_add(4)
                .and_then(|s| count.checked_mul(entry_size).and_then(|n| s.checked_add(n)))
                .is_some_and(|end| end <= rva + size)
        {
            for idx in 0..count {
                let off = rva + 4 + idx * entry_size;
                let base_address = le_u64(data, off).unwrap_or(0);
                let size_of_image = le_u32(data, off + 8).unwrap_or(0);
                let checksum = le_u32(data, off + 12).unwrap_or(0);
                let timestamp = le_u32(data, off + 16).unwrap_or(0);
                let name_rva = le_u32(data, off + 20).unwrap_or(0) as usize;
                let name = read_utf16le_minidump_string(data, name_rva)
                    .unwrap_or_else(|| format!("module_{base_address:x}"));
                modules.push(DumpModule {
                    name,
                    base_address,
                    size_of_image,
                    checksum,
                    timestamp,
                });
            }
        }
    }

    let mut threads = Vec::new();
    if let Some(&(rva, size)) = stream_spans.get(&STREAM_THREAD_LIST)
        && size >= 4
    {
        let count = le_u32(data, rva).unwrap_or(0) as usize;
        let entry_size = 48usize;
        if count <= 4096
            && rva
                .checked_add(4)
                .and_then(|s| count.checked_mul(entry_size).and_then(|n| s.checked_add(n)))
                .is_some_and(|end| end <= rva + size)
        {
            for idx in 0..count {
                let off = rva + 4 + idx * entry_size;
                let thread_id = le_u32(data, off).unwrap_or(0);
                let suspend_count = le_u32(data, off + 4).unwrap_or(0);
                let teb_address = le_u64(data, off + 16).unwrap_or(0);
                let stack_start = le_u64(data, off + 24).unwrap_or(0);
                let stack_size = le_u32(data, off + 32).unwrap_or(0);
                let ctx_size = le_u32(data, off + 40).unwrap_or(0) as usize;
                let ctx_rva = le_u32(data, off + 44).unwrap_or(0) as usize;
                let (pc, sp, registers) =
                    if let Some(ctx) = data.get(ctx_rva..ctx_rva.saturating_add(ctx_size)) {
                        decode_windows_context(ctx, arch)
                    } else {
                        (0, 0, BTreeMap::new())
                    };
                threads.push(DumpThread {
                    thread_id,
                    suspend_count,
                    teb_address,
                    stack_start,
                    stack_size,
                    pc,
                    sp,
                    registers,
                });
            }
        }
    }

    let mut exception = None;
    if let Some(&(rva, size)) = stream_spans.get(&STREAM_EXCEPTION)
        && size >= 160
    {
        let thread_id = le_u32(data, rva).unwrap_or(0);
        let code = le_u32(data, rva + 8).unwrap_or(0);
        let flags = le_u32(data, rva + 12).unwrap_or(0);
        let address = le_u64(data, rva + 24).unwrap_or(0);
        let num_params = (le_u32(data, rva + 32).unwrap_or(0) as usize).min(15);
        let mut parameters = Vec::with_capacity(num_params);
        for p in 0..num_params {
            parameters.push(le_u64(data, rva + 40 + p * 8).unwrap_or(0));
        }
        exception = Some(DumpException {
            thread_id,
            code,
            flags,
            address,
            parameters,
        });
    }

    let mut memory_ranges = Vec::new();
    if let Some(&(rva, size)) = stream_spans.get(&STREAM_MEMORY_LIST)
        && size >= 4
    {
        let count = le_u32(data, rva).unwrap_or(0) as usize;
        if count <= 65536
            && rva
                .checked_add(4)
                .and_then(|s| count.checked_mul(16).and_then(|n| s.checked_add(n)))
                .is_some_and(|end| end <= rva + size)
        {
            for idx in 0..count {
                let off = rva + 4 + idx * 16;
                let va = le_u64(data, off).unwrap_or(0);
                let sz = u64::from(le_u32(data, off + 8).unwrap_or(0));
                let file_off = u64::from(le_u32(data, off + 12).unwrap_or(0));
                if sz > 0
                    && file_off
                        .checked_add(sz)
                        .is_some_and(|end| end <= data.len() as u64)
                {
                    memory_ranges.push(DumpMemoryRange {
                        virtual_address: va,
                        size: sz,
                        file_offset: file_off,
                    });
                }
            }
        }
    }
    if let Some(&(rva, size)) = stream_spans.get(&STREAM_MEMORY64_LIST)
        && size >= 16
    {
        let count = le_u64(data, rva).unwrap_or(0) as usize;
        let mut cur_rva = le_u64(data, rva + 8).unwrap_or(0);
        if count <= 262_144
            && rva
                .checked_add(16)
                .and_then(|s| count.checked_mul(16).and_then(|n| s.checked_add(n)))
                .is_some_and(|end| end <= rva + size)
        {
            for idx in 0..count {
                let off = rva + 16 + idx * 16;
                let va = le_u64(data, off).unwrap_or(0);
                let sz = le_u64(data, off + 8).unwrap_or(0);
                if sz > 0
                    && cur_rva
                        .checked_add(sz)
                        .is_some_and(|end| end <= data.len() as u64)
                {
                    memory_ranges.push(DumpMemoryRange {
                        virtual_address: va,
                        size: sz,
                        file_offset: cur_rva,
                    });
                }
                cur_rva = cur_rva.saturating_add(sz);
            }
        }
    }

    let mut memory_info = Vec::new();
    if let Some(&(rva, size)) = stream_spans.get(&STREAM_MEMORY_INFO_LIST)
        && size >= 16
    {
        let hdr_sz = le_u32(data, rva).unwrap_or(16) as usize;
        let entry_sz = le_u32(data, rva + 4).unwrap_or(48) as usize;
        let count = le_u64(data, rva + 8).unwrap_or(0) as usize;
        if entry_sz >= 48
            && count <= 65536
            && rva
                .checked_add(hdr_sz)
                .and_then(|s| count.checked_mul(entry_sz).and_then(|n| s.checked_add(n)))
                .is_some_and(|end| end <= rva + size)
        {
            for idx in 0..count {
                let off = rva + hdr_sz + idx * entry_sz;
                memory_info.push(DumpMemoryInfo {
                    base_address: le_u64(data, off).unwrap_or(0),
                    region_size: le_u64(data, off + 16).unwrap_or(0),
                    state: le_u32(data, off + 24).unwrap_or(0),
                    protect: le_u32(data, off + 28).unwrap_or(0),
                    mem_type: le_u32(data, off + 32).unwrap_or(0),
                });
            }
        }
    }

    let mut dump = CrashDump {
        kind: CrashDumpKind::Minidump,
        architecture: arch,
        system_info: sys_info,
        modules,
        threads,
        exception,
        memory_ranges,
        memory_info,
        peb_teb: Vec::new(),
        kernel: None,
        physical_runs: Vec::new(),
        bitmap: None,
        kdbg: None,
    };
    dump.populate_peb_teb(data);
    Ok(dump)
}

/// Parse a 64-bit Windows Kernel Crash Dump (`PAGEDU64`).
pub fn parse_kernel_dump(data: &[u8]) -> Result<CrashDump, String> {
    if data.len() < KERNEL_HEADER_SIZE {
        return Err("Kernel dump shorter than 8192-byte DUMP_HEADER64.".into());
    }
    if le_u32(data, 0) != Some(PAGE_MAGIC) || le_u32(data, 4) != Some(DU64_MAGIC) {
        return Err("Invalid PAGEDU64 kernel dump signature.".into());
    }
    let major = le_u32(data, 0x08).unwrap_or(0);
    let minor = le_u32(data, 0x0C).unwrap_or(0);
    let cr3 = le_u64(data, 0x10).unwrap_or(0);
    let pfn_db = le_u64(data, 0x18).unwrap_or(0);
    let ps_loaded_module_list = le_u64(data, 0x20).unwrap_or(0);
    let ps_active_process_head = le_u64(data, 0x28).unwrap_or(0);
    let machine = le_u32(data, 0x30).unwrap_or(0x8664);
    let cpu_count = le_u32(data, 0x34).unwrap_or(1);
    let bugcheck_code = le_u32(data, 0x38).unwrap_or(0);
    let bugcheck_params = [
        le_u64(data, 0x40).unwrap_or(0),
        le_u64(data, 0x48).unwrap_or(0),
        le_u64(data, 0x50).unwrap_or(0),
        le_u64(data, 0x58).unwrap_or(0),
    ];
    let dump_type = le_u32(data, 0xF98).unwrap_or(1);
    let kd_data_block = le_u64(data, 0x1058).unwrap_or(0);

    let arch = match machine {
        0x8664 => Architecture::X86_64,
        0xAA64 => Architecture::Arm64,
        0x014C => Architecture::X86,
        other => Architecture::Other(other),
    };
    let mut kind = match dump_type {
        2 => CrashDumpKind::KernelDumpSummary,
        4 => CrashDumpKind::KernelDumpTriage,
        5 | 6 => CrashDumpKind::KernelDumpBitmap,
        _ => CrashDumpKind::KernelDumpFull,
    };

    let bitmap = parse_bitmap_kernel_header(data);
    if bitmap.is_some() {
        kind = CrashDumpKind::KernelDumpBitmap;
    }

    let num_runs = (le_u32(data, 0x88).unwrap_or(0) as usize).min(256);
    let mut physical_runs = Vec::with_capacity(num_runs);
    let mut cur_file_off = KERNEL_HEADER_SIZE as u64;
    for idx in 0..num_runs {
        let off = 0x98 + idx * 16;
        if off + 16 > KERNEL_HEADER_SIZE {
            break;
        }
        let base_page = le_u64(data, off).unwrap_or(0);
        let page_count = le_u64(data, off + 8).unwrap_or(0);
        let run_bytes = page_count.saturating_mul(PAGE_SIZE);
        if page_count > 0
            && cur_file_off
                .checked_add(run_bytes)
                .is_some_and(|end| end <= data.len() as u64)
        {
            physical_runs.push(PhysicalMemoryRun {
                base_page,
                page_count,
                file_offset: cur_file_off,
            });
        }
        cur_file_off = cur_file_off.saturating_add(run_bytes);
    }

    let mut threads = Vec::new();
    if let Some(ctx) = data.get(0x320..0x320 + 0x4D0) {
        let (pc, sp, registers) = decode_windows_context(ctx, arch);
        if !registers.is_empty() {
            threads.push(DumpThread {
                thread_id: 0,
                suspend_count: 0,
                teb_address: 0,
                stack_start: sp,
                stack_size: 0,
                pc,
                sp,
                registers,
            });
        }
    }

    let exception = data.get(0xF00..0xF00 + 152).and_then(|exc| {
        let code = le_u32(exc, 0)?;
        let flags = le_u32(exc, 4)?;
        let address = le_u64(exc, 16)?;
        let count = (le_u32(exc, 24).unwrap_or(0) as usize).min(15);
        let mut parameters = Vec::with_capacity(count);
        for i in 0..count {
            parameters.push(le_u64(exc, 32 + i * 8).unwrap_or(0));
        }
        if code == 0 && address == 0 {
            None
        } else {
            Some(DumpException {
                thread_id: 0,
                code,
                flags,
                address,
                parameters,
            })
        }
    });

    let mut dump = CrashDump {
        kind,
        architecture: arch,
        system_info: DumpSystemInfo {
            architecture: arch.label().to_owned(),
            processor_count: cpu_count,
            os_major: major,
            os_minor: minor,
            build_number: 0,
            process_id: None,
        },
        modules: Vec::new(),
        threads,
        exception,
        memory_ranges: Vec::new(),
        memory_info: Vec::new(),
        peb_teb: Vec::new(),
        kernel: Some(KernelBugCheck {
            code: bugcheck_code,
            parameters: bugcheck_params,
            directory_table_base: cr3,
            pfn_database: pfn_db,
            ps_loaded_module_list,
            ps_active_process_head,
            kd_debugger_data_block: kd_data_block,
        }),
        physical_runs,
        bitmap,
        kdbg: None,
    };
    if kd_data_block != 0
        && let Ok(raw_kdbg) = dump.read_virtual(data, kd_data_block, 0x100)
        && let Ok((_, info)) = deobfuscate_kdbg(&raw_kdbg, kd_data_block, 0, 0)
        && !info.was_obfuscated
    {
        dump.kdbg = Some(info);
    }
    Ok(dump)
}

fn parse_bitmap_kernel_header(data: &[u8]) -> Option<BitmapKernelHeader> {
    let base = KERNEL_HEADER_SIZE;
    if data.len() < base + BITMAP_HEADER_MIN_SIZE {
        return None;
    }
    let sig = le_u32(data, base)?;
    let valid = le_u32(data, base + 4)?;
    let sig_str = match sig {
        FDMP_MAGIC => "FDMP",
        RDMP_MAGIC => "RDMP",
        SDMP_MAGIC => "SDMP",
        _ => return None,
    };
    if valid != DUMP_MAGIC {
        return None;
    }
    let first_page_offset = le_u64(data, base + 0x20)?;
    let total_present_pages = le_u64(data, base + 0x28)?;
    let bitmap_bits = le_u64(data, base + 0x30)?;
    if bitmap_bits == 0 || bitmap_bits > MAX_BITMAP_BITS {
        return None;
    }
    let bitmap_file_offset = base + BITMAP_HEADER_MIN_SIZE;
    let bitmap_bytes = usize::try_from(bitmap_bits.div_ceil(8)).ok()?;
    let bitmap_end = bitmap_file_offset.checked_add(bitmap_bytes)?;
    if (bitmap_end as u64) > first_page_offset || first_page_offset > data.len() as u64 {
        return None;
    }
    let bmp_slice = data.get(bitmap_file_offset..bitmap_end)?;
    let num_chunks = bitmap_bytes.div_ceil(BITMAP_CHUNK_BYTES);
    let mut chunk_prefix_counts = Vec::with_capacity(num_chunks);
    let mut acc = 0u64;
    for chunk in bmp_slice.chunks(BITMAP_CHUNK_BYTES) {
        chunk_prefix_counts.push(acc);
        for &b in chunk {
            acc += u64::from(b.count_ones());
        }
    }
    Some(BitmapKernelHeader {
        signature: format!("{sig_str}DUMP"),
        first_page_offset,
        total_present_pages,
        bitmap_bits,
        bitmap_file_offset,
        chunk_prefix_counts,
    })
}

/// Parse an unobfuscated `KDDEBUGGER_DATA64` header or deobfuscate a Windows 8.1+/10/11
/// KDBG block encrypted with `(KiWaitNever, KdDebuggerDataBlock, KiWaitAlways)`.
pub fn deobfuscate_kdbg(
    raw: &[u8],
    kdbg_va: u64,
    ki_wait_never: u64,
    ki_wait_always: u64,
) -> Result<(Vec<u8>, KdbgInfo), String> {
    if raw.len() < 0xD0 {
        return Err("KDDEBUGGER_DATA64 buffer shorter than minimum 0xD0 bytes".into());
    }
    let direct_tag = le_u32(raw, 0x10).unwrap_or(0);
    let (plain, was_obfuscated) = if direct_tag == KDBG_OWNER_TAG {
        (raw.to_vec(), false)
    } else {
        if !raw.len().is_multiple_of(8) {
            return Err("Encoded KDBG buffer length must be a multiple of 8 bytes".into());
        }
        let shift = (ki_wait_never & 0x3F) as u32;
        let mut decoded = Vec::with_capacity(raw.len());
        for &chunk in raw.as_chunks::<8>().0 {
            let mut v = u64::from_le_bytes(chunk) ^ ki_wait_never;
            v = v.rotate_left(shift);
            v ^= kdbg_va;
            v = v.swap_bytes();
            v ^= ki_wait_always;
            decoded.extend_from_slice(&v.to_le_bytes());
        }
        let decoded_tag = le_u32(&decoded, 0x10).unwrap_or(0);
        if decoded_tag != KDBG_OWNER_TAG {
            return Err(format!(
                "KDBG OwnerTag mismatch after deobfuscation: expected 0x{KDBG_OWNER_TAG:08X}, got 0x{decoded_tag:08X}"
            ));
        }
        (decoded, true)
    };
    let info = KdbgInfo {
        owner_tag: le_u32(&plain, 0x10).unwrap_or(0),
        size: le_u32(&plain, 0x14).unwrap_or(0),
        kern_base: le_u64(&plain, 0x18).unwrap_or(0),
        ps_loaded_module_list: le_u64(&plain, 0x48).unwrap_or(0),
        ps_active_process_head: le_u64(&plain, 0x50).unwrap_or(0),
        psp_cid_table: le_u64(&plain, 0x58).unwrap_or(0),
        mm_pfn_database: le_u64(&plain, 0xC0).unwrap_or(0),
        was_obfuscated,
    };
    Ok((plain, info))
}

/// Encode a plaintext `KDDEBUGGER_DATA64` block using Windows' `(KiWaitNever, KDBG VA, KiWaitAlways)` transform.
pub fn encode_kdbg(
    plain: &[u8],
    kdbg_va: u64,
    ki_wait_never: u64,
    ki_wait_always: u64,
) -> Result<Vec<u8>, String> {
    if !plain.len().is_multiple_of(8) || plain.len() < 0xD0 {
        return Err("Plaintext KDBG length must be >= 0xD0 and a multiple of 8 bytes".into());
    }
    let shift = (ki_wait_never & 0x3F) as u32;
    let mut out = Vec::with_capacity(plain.len());
    for &chunk in plain.as_chunks::<8>().0 {
        let mut v = u64::from_le_bytes(chunk) ^ ki_wait_always;
        v = v.swap_bytes();
        v ^= kdbg_va;
        v = v.rotate_right(shift);
        v ^= ki_wait_never;
        out.extend_from_slice(&v.to_le_bytes());
    }
    Ok(out)
}

/// Kernel driver/module entry recovered from `PsLoadedModuleList` (`_KLDR_DATA_TABLE_ENTRY`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct KernelModuleEntry {
    pub entry_va: u64,
    pub dll_base: u64,
    pub entry_point: u64,
    pub size_of_image: u32,
    pub base_name: String,
    pub full_name: String,
}

/// Active kernel process recovered from `PsActiveProcessHead` (`_EPROCESS`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct KernelProcessEntry {
    pub eprocess_va: u64,
    pub pid: u64,
    pub directory_table_base: u64,
    pub image_file_name: String,
}

/// Active kernel thread recovered from `_EPROCESS.ThreadListHead` (`_ETHREAD`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct KernelThreadEntry {
    pub ethread_va: u64,
    pub pid: u64,
    pub tid: u64,
    pub start_address: u64,
}

fn default_thread_list_head() -> u64 {
    0x5E0
}
fn default_ethread_list_entry() -> u64 {
    0x4E8
}
fn default_ethread_cid() -> u64 {
    0x478
}
fn default_ethread_start() -> u64 {
    0x448
}

/// Configurable `_KPROCESS`/`_EPROCESS`/`_ETHREAD` field offsets across Windows x64 kernel builds.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct KernelProcessOffsets {
    pub directory_table_base: u64,
    pub unique_process_id: u64,
    pub active_process_links: u64,
    pub image_file_name: u64,
    #[serde(default = "default_thread_list_head")]
    pub thread_list_head: u64,
    #[serde(default = "default_ethread_list_entry")]
    pub ethread_list_entry: u64,
    #[serde(default = "default_ethread_cid")]
    pub ethread_cid: u64,
    #[serde(default = "default_ethread_start")]
    pub ethread_start_address: u64,
}

impl Default for KernelProcessOffsets {
    fn default() -> Self {
        Self {
            directory_table_base: 0x28,
            unique_process_id: 0x440,
            active_process_links: 0x448,
            image_file_name: 0x5A8,
            thread_list_head: 0x5E0,
            ethread_list_entry: 0x4E8,
            ethread_cid: 0x478,
            ethread_start_address: 0x448,
        }
    }
}

impl KernelProcessOffsets {
    /// Known Windows x64 `_EPROCESS`/`_ETHREAD` offset table keyed by NT build number.
    pub fn for_build(build_number: u32) -> Self {
        match build_number {
            1..=7601 => Self {
                directory_table_base: 0x28,
                unique_process_id: 0x180,
                active_process_links: 0x188,
                image_file_name: 0x2E0,
                thread_list_head: 0x308,
                ethread_list_entry: 0x420,
                ethread_cid: 0x3B0,
                ethread_start_address: 0x388,
            },
            7602..=9600 => Self {
                directory_table_base: 0x28,
                unique_process_id: 0x2E0,
                active_process_links: 0x2E8,
                image_file_name: 0x438,
                thread_list_head: 0x478,
                ethread_list_entry: 0x668,
                ethread_cid: 0x5F0,
                ethread_start_address: 0x5B0,
            },
            9601..=17763 => Self {
                directory_table_base: 0x28,
                unique_process_id: 0x2E0,
                active_process_links: 0x2E8,
                image_file_name: 0x450,
                thread_list_head: 0x488,
                ethread_list_entry: 0x6B8,
                ethread_cid: 0x638,
                ethread_start_address: 0x600,
            },
            17764..=19045 => Self::default(),
            19046..=25999 => Self {
                directory_table_base: 0x28,
                unique_process_id: 0x440,
                active_process_links: 0x448,
                image_file_name: 0x5A8,
                thread_list_head: 0x5E0,
                ethread_list_entry: 0x538,
                ethread_cid: 0x4C8,
                ethread_start_address: 0x498,
            },
            26000..=u32::MAX => Self {
                directory_table_base: 0x28,
                unique_process_id: 0x1D0,
                active_process_links: 0x1D8,
                image_file_name: 0x338,
                thread_list_head: 0x370,
                ethread_list_entry: 0x578,
                ethread_cid: 0x508,
                ethread_start_address: 0x4D8,
            },
            0 => Self::default(),
        }
    }

    /// Derive `_KPROCESS`/`_EPROCESS`/`_ETHREAD` offsets dynamically from parsed PDB/DWARF types.
    pub fn from_debug_info(info: &crate::debuginfo::DebugInfo) -> Result<Self, String> {
        let mut out = Self::default();
        let mut matched = 0usize;
        let find_field = |ty_name: &str, field_name: &str| -> Option<u64> {
            info.types
                .iter()
                .find(|t| t.name == ty_name)
                .and_then(|t| t.fields.iter().find(|f| f.name == field_name))
                .and_then(|f| f.offset)
        };
        if let Some(o) = find_field("_KPROCESS", "DirectoryTableBase") {
            out.directory_table_base = o;
            matched += 1;
        }
        if let Some(o) = find_field("_EPROCESS", "UniqueProcessId") {
            out.unique_process_id = o;
            matched += 1;
        }
        if let Some(o) = find_field("_EPROCESS", "ActiveProcessLinks") {
            out.active_process_links = o;
            matched += 1;
        }
        if let Some(o) = find_field("_EPROCESS", "ImageFileName") {
            out.image_file_name = o;
            matched += 1;
        }
        if let Some(o) = find_field("_EPROCESS", "ThreadListHead") {
            out.thread_list_head = o;
            matched += 1;
        }
        if let Some(o) = find_field("_ETHREAD", "ThreadListEntry") {
            out.ethread_list_entry = o;
            matched += 1;
        }
        if let Some(o) = find_field("_ETHREAD", "Cid") {
            out.ethread_cid = o;
            matched += 1;
        }
        if let Some(o) = find_field("_ETHREAD", "Win32StartAddress")
            .or_else(|| find_field("_ETHREAD", "StartAddress"))
        {
            out.ethread_start_address = o;
            matched += 1;
        }
        if matched == 0 {
            return Err("DebugInfo contains no _EPROCESS/_KPROCESS/_ETHREAD field offsets.".into());
        }
        Ok(out)
    }

    /// Derive kernel offsets directly from raw `ntkrnlmp.pdb` bytes.
    pub fn from_pdb_bytes(bytes: &[u8]) -> Result<Self, String> {
        let info = crate::debuginfo::parse_pdb(bytes)?;
        Self::from_debug_info(&info)
    }
}

impl CrashDump {
    fn populate_peb_teb(&mut self, data: &[u8]) {
        let is_64 = self.architecture.bits() == 64;
        let teb_peb_off = if is_64 { 0x60 } else { 0x30 };
        let mut seen_pebs = Vec::new();
        for thr in &self.threads {
            if thr.teb_address == 0 {
                continue;
            }
            let Ok(ptr_bytes) = self.read_virtual(data, thr.teb_address + teb_peb_off, 8) else {
                continue;
            };
            let peb_address = if is_64 {
                le_u64(&ptr_bytes, 0).unwrap_or(0)
            } else {
                u64::from(le_u32(&ptr_bytes, 0).unwrap_or(0))
            };
            if peb_address == 0 || seen_pebs.contains(&peb_address) {
                continue;
            }
            seen_pebs.push(peb_address);
            let peb_buf = self
                .read_virtual(data, peb_address, if is_64 { 0x20 } else { 0x10 })
                .unwrap_or_default();
            let being_debugged = peb_buf.get(2).copied();
            let image_base_address = if is_64 {
                le_u64(&peb_buf, 0x10)
            } else {
                le_u32(&peb_buf, 0x08).map(u64::from)
            };
            let ldr_address = if is_64 {
                le_u64(&peb_buf, 0x18)
            } else {
                le_u32(&peb_buf, 0x0C).map(u64::from)
            };
            let mut ldr_modules = Vec::new();
            if let Some(ldr_va) = ldr_address.filter(|&v| v != 0)
                && let Ok(ldr_hdr) =
                    self.read_virtual(data, ldr_va + if is_64 { 0x20 } else { 0x14 }, 8)
            {
                let head = ldr_va + if is_64 { 0x20 } else { 0x14 };
                let mut cur = if is_64 {
                    le_u64(&ldr_hdr, 0).unwrap_or(0)
                } else {
                    u64::from(le_u32(&ldr_hdr, 0).unwrap_or(0))
                };
                for _ in 0..32 {
                    if cur == 0 || cur == head {
                        break;
                    }
                    let entry_base = cur.saturating_sub(if is_64 { 0x10 } else { 0x08 });
                    let name_field = entry_base + if is_64 { 0x58 } else { 0x2C };
                    if let Some(name) = read_unicode_string_from_va(self, data, name_field, is_64) {
                        ldr_modules.push(name);
                    }
                    let Ok(next_bytes) = self.read_virtual(data, cur, 8) else {
                        break;
                    };
                    let next = if is_64 {
                        le_u64(&next_bytes, 0).unwrap_or(0)
                    } else {
                        u64::from(le_u32(&next_bytes, 0).unwrap_or(0))
                    };
                    if next == cur {
                        break;
                    }
                    cur = next;
                }
            }
            self.peb_teb.push(DumpPebTebInfo {
                thread_id: thr.thread_id,
                teb_address: thr.teb_address,
                peb_address,
                being_debugged,
                image_base_address,
                ldr_address,
                ldr_modules,
            });
        }
    }

    /// Read raw physical memory from a kernel dump using `physical_runs`.
    pub fn read_physical(
        &self,
        data: &[u8],
        phys_addr: u64,
        len: usize,
    ) -> Result<Vec<u8>, String> {
        if len == 0 {
            return Ok(Vec::new());
        }
        if len > MAX_READ_BYTES {
            return Err("Physical read exceeds 16 MiB cap.".into());
        }
        let mut out = Vec::with_capacity(len);
        let mut cur = phys_addr;
        while out.len() < len {
            let page = cur / PAGE_SIZE;
            let page_off = (cur % PAGE_SIZE) as usize;
            let file_off =
                if let Some(run) = self.physical_runs.iter().find(|r| {
                    page >= r.base_page && page < r.base_page.saturating_add(r.page_count)
                }) {
                    let run_offset = (page - run.base_page) * PAGE_SIZE + page_off as u64;
                    run.file_offset.saturating_add(run_offset) as usize
                } else if let Some(bmp) = &self.bitmap {
                    let page_file_off = bmp.pfn_file_offset(data, page)?;
                    usize::try_from(page_file_off.saturating_add(page_off as u64))
                        .map_err(|_| "Bitmap physical offset overflow")?
                } else {
                    return Err(format!(
                        "Physical address 0x{cur:X} not present in kernel dump"
                    ));
                };
            let avail_in_page = (PAGE_SIZE as usize - page_off).min(len - out.len());
            let slice = data
                .get(file_off..file_off.saturating_add(avail_in_page))
                .ok_or("Physical read exceeded dump EOF")?;
            out.extend_from_slice(slice);
            cur = cur.saturating_add(avail_in_page as u64);
        }
        Ok(out)
    }

    /// Deobfuscate the kernel dump's `KdDebuggerDataBlock` (`KDBG`) and apply recovered kernel pointers.
    pub fn deobfuscate_kdbg(
        &mut self,
        data: &[u8],
        ki_wait_never: u64,
        ki_wait_always: u64,
    ) -> Result<KdbgInfo, String> {
        let kdbg_va = self
            .kernel
            .as_ref()
            .map(|k| k.kd_debugger_data_block)
            .filter(|&v| v != 0)
            .ok_or("Kernel dump has no KdDebuggerDataBlock VA")?;
        let raw = self.read_virtual(data, kdbg_va, 0x290)?;
        let (_, info) = deobfuscate_kdbg(&raw, kdbg_va, ki_wait_never, ki_wait_always)?;
        if let Some(k) = &mut self.kernel {
            if k.ps_loaded_module_list == 0 {
                k.ps_loaded_module_list = info.ps_loaded_module_list;
            }
            if k.ps_active_process_head == 0 {
                k.ps_active_process_head = info.ps_active_process_head;
            }
            if k.pfn_database == 0 {
                k.pfn_database = info.mm_pfn_database;
            }
        }
        self.kdbg = Some(info.clone());
        Ok(info)
    }

    fn read_phys_u64(&self, data: &[u8], phys_addr: u64) -> Option<u64> {
        let bytes = self.read_physical(data, phys_addr, 8).ok()?;
        le_u64(&bytes, 0)
    }

    /// 4-level x86-64 virtual-to-physical page table translation (4 KiB, 2 MiB, and 1 GiB pages).
    pub fn translate_va_x64(&self, data: &[u8], cr3: u64, va: u64) -> Option<u64> {
        let pml4_base = cr3 & 0x000F_FFFF_FFFF_F000;
        let pml4_idx = (va >> 39) & 0x1FF;
        let pml4e = self.read_phys_u64(data, pml4_base + pml4_idx * 8)?;
        if pml4e & 1 == 0 {
            return None;
        }
        let pdpt_base = pml4e & 0x000F_FFFF_FFFF_F000;
        let pdpt_idx = (va >> 30) & 0x1FF;
        let pdpte = self.read_phys_u64(data, pdpt_base + pdpt_idx * 8)?;
        if pdpte & 1 == 0 {
            return None;
        }
        if pdpte & 0x80 != 0 {
            // 1 GiB page
            let phys_page = pdpte & 0x000F_FFFF_C000_0000;
            return Some(phys_page | (va & 0x3FFF_FFFF));
        }
        let pd_base = pdpte & 0x000F_FFFF_FFFF_F000;
        let pd_idx = (va >> 21) & 0x1FF;
        let pde = self.read_phys_u64(data, pd_base + pd_idx * 8)?;
        if pde & 1 == 0 {
            return None;
        }
        if pde & 0x80 != 0 {
            // 2 MiB large page
            let phys_page = pde & 0x000F_FFFF_FFE0_0000;
            return Some(phys_page | (va & 0x1F_FFFF));
        }
        let pt_base = pde & 0x000F_FFFF_FFFF_F000;
        let pt_idx = (va >> 12) & 0x1FF;
        let pte = self.read_phys_u64(data, pt_base + pt_idx * 8)?;
        if pte & 1 == 0 {
            return None;
        }
        let phys_page = pte & 0x000F_FFFF_FFFF_F000;
        Some(phys_page | (va & 0xFFF))
    }

    /// Read virtual memory using an explicit x86-64 `CR3` / `DirectoryTableBase` (enables per-process VM reads).
    pub fn read_virtual_with_cr3(
        &self,
        data: &[u8],
        cr3: u64,
        va: u64,
        len: usize,
    ) -> Result<Vec<u8>, String> {
        if len == 0 {
            return Ok(Vec::new());
        }
        if len > MAX_READ_BYTES {
            return Err("Virtual memory read exceeds 16 MiB bound.".into());
        }
        if self.physical_runs.is_empty() && self.bitmap.is_none() {
            return Err("CR3 virtual translation requires a physical/kernel crash dump.".into());
        }
        let mut out = Vec::with_capacity(len);
        let mut cur = va;
        while out.len() < len {
            let phys = self
                .translate_va_x64(data, cr3, cur)
                .ok_or_else(|| format!("Unmapped address 0x{cur:X} under CR3 0x{cr3:X}"))?;
            let page_rem = (PAGE_SIZE - (cur % PAGE_SIZE)) as usize;
            let take = page_rem.min(len - out.len());
            let chunk = self.read_physical(data, phys, take)?;
            out.extend_from_slice(&chunk);
            cur = cur.saturating_add(take as u64);
        }
        Ok(out)
    }

    /// Walk `PsLoadedModuleList` (`_KLDR_DATA_TABLE_ENTRY` circular list) inside a kernel dump.
    pub fn walk_kernel_modules(&self, data: &[u8]) -> Result<Vec<KernelModuleEntry>, String> {
        let head = self
            .kdbg
            .as_ref()
            .map(|k| k.ps_loaded_module_list)
            .filter(|&v| v != 0)
            .or_else(|| {
                self.kernel
                    .as_ref()
                    .map(|k| k.ps_loaded_module_list)
                    .filter(|&v| v != 0)
            })
            .ok_or("Kernel dump has no PsLoadedModuleList pointer")?;
        let head_buf = self.read_virtual(data, head, 8)?;
        let mut cur = le_u64(&head_buf, 0).unwrap_or(0);
        let mut seen = Vec::new();
        let mut modules = Vec::new();
        for _ in 0..512 {
            if cur == 0 || cur == head || seen.contains(&cur) {
                break;
            }
            seen.push(cur);
            let Ok(entry) = self.read_virtual(data, cur, 0x68) else {
                break;
            };
            let next = le_u64(&entry, 0x00).unwrap_or(0);
            let dll_base = le_u64(&entry, 0x30).unwrap_or(0);
            let entry_point = le_u64(&entry, 0x38).unwrap_or(0);
            let size_of_image = le_u32(&entry, 0x40).unwrap_or(0);
            let full_name =
                read_unicode_string_from_va(self, data, cur + 0x48, true).unwrap_or_default();
            let base_name =
                read_unicode_string_from_va(self, data, cur + 0x58, true).unwrap_or_default();
            modules.push(KernelModuleEntry {
                entry_va: cur,
                dll_base,
                entry_point,
                size_of_image,
                base_name,
                full_name,
            });
            cur = next;
        }
        Ok(modules)
    }

    fn walk_kernel_processes_inner(
        &self,
        data: &[u8],
        head: u64,
        off: KernelProcessOffsets,
    ) -> Result<Vec<KernelProcessEntry>, String> {
        let head_buf = self.read_virtual(data, head, 8)?;
        let mut cur = le_u64(&head_buf, 0).unwrap_or(0);
        let mut seen = Vec::new();
        let mut processes = Vec::new();
        for _ in 0..512 {
            if cur == 0 || cur == head || seen.contains(&cur) {
                break;
            }
            seen.push(cur);
            let eprocess_va = cur.saturating_sub(off.active_process_links);
            let cr3 = self
                .read_virtual(data, eprocess_va + off.directory_table_base, 8)
                .ok()
                .and_then(|b| le_u64(&b, 0))
                .unwrap_or(0);
            let pid = self
                .read_virtual(data, eprocess_va + off.unique_process_id, 8)
                .ok()
                .and_then(|b| le_u64(&b, 0))
                .unwrap_or(0);
            let name_bytes = self
                .read_virtual(data, eprocess_va + off.image_file_name, 15)
                .unwrap_or_default();
            let end = name_bytes
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(name_bytes.len());
            let image_file_name = String::from_utf8_lossy(&name_bytes[..end]).into_owned();
            processes.push(KernelProcessEntry {
                eprocess_va,
                pid,
                directory_table_base: cr3,
                image_file_name,
            });
            let Ok(link_buf) = self.read_virtual(data, cur, 8) else {
                break;
            };
            cur = le_u64(&link_buf, 0).unwrap_or(0);
        }
        Ok(processes)
    }

    /// Resolve effective kernel offsets (explicit, or auto-selected for dump NT build / fallback).
    pub fn effective_kernel_offsets(&self, data: &[u8]) -> KernelProcessOffsets {
        let build_off = KernelProcessOffsets::for_build(self.system_info.os_minor);
        if build_off == KernelProcessOffsets::default() {
            return build_off;
        }
        let head = self
            .kdbg
            .as_ref()
            .map(|k| k.ps_active_process_head)
            .filter(|&v| v != 0)
            .or_else(|| {
                self.kernel
                    .as_ref()
                    .map(|k| k.ps_active_process_head)
                    .filter(|&v| v != 0)
            });
        if let Some(h) = head
            && let Ok(procs) = self.walk_kernel_processes_inner(data, h, build_off)
            && procs.iter().any(|p| {
                p.directory_table_base != 0
                    && (p.directory_table_base & 0xFFF) == 0
                    && !p.image_file_name.is_empty()
                    && p.image_file_name
                        .bytes()
                        .all(|b| b.is_ascii_graphic() || b == b' ')
            })
        {
            return build_off;
        }
        KernelProcessOffsets::default()
    }

    /// Walk `PsActiveProcessHead` (`_EPROCESS.ActiveProcessLinks`) inside a kernel dump.
    pub fn walk_kernel_processes(
        &self,
        data: &[u8],
        offsets: Option<KernelProcessOffsets>,
    ) -> Result<Vec<KernelProcessEntry>, String> {
        let head = self
            .kdbg
            .as_ref()
            .map(|k| k.ps_active_process_head)
            .filter(|&v| v != 0)
            .or_else(|| {
                self.kernel
                    .as_ref()
                    .map(|k| k.ps_active_process_head)
                    .filter(|&v| v != 0)
            })
            .ok_or("Kernel dump has no PsActiveProcessHead pointer")?;
        let off = offsets.unwrap_or_else(|| self.effective_kernel_offsets(data));
        self.walk_kernel_processes_inner(data, head, off)
    }

    /// Walk `_EPROCESS.ThreadListHead` (`_ETHREAD.ThreadListEntry`) for a kernel process.
    pub fn walk_kernel_threads(
        &self,
        data: &[u8],
        eprocess_va: u64,
        offsets: Option<KernelProcessOffsets>,
    ) -> Result<Vec<KernelThreadEntry>, String> {
        let off = offsets.unwrap_or_else(|| self.effective_kernel_offsets(data));
        let head = eprocess_va.saturating_add(off.thread_list_head);
        let head_buf = self.read_virtual(data, head, 8)?;
        let mut cur = le_u64(&head_buf, 0).unwrap_or(0);
        let mut seen = Vec::new();
        let mut threads = Vec::new();
        for _ in 0..256 {
            if cur == 0 || cur == head || seen.contains(&cur) {
                break;
            }
            seen.push(cur);
            let ethread_va = cur.saturating_sub(off.ethread_list_entry);
            let cid = self
                .read_virtual(data, ethread_va + off.ethread_cid, 16)
                .unwrap_or_default();
            let pid = le_u64(&cid, 0).unwrap_or(0);
            let tid = le_u64(&cid, 8).unwrap_or(0);
            let start_address = self
                .read_virtual(data, ethread_va + off.ethread_start_address, 8)
                .ok()
                .and_then(|b| le_u64(&b, 0))
                .unwrap_or(0);
            threads.push(KernelThreadEntry {
                ethread_va,
                pid,
                tid,
                start_address,
            });
            let Ok(next_buf) = self.read_virtual(data, cur, 8) else {
                break;
            };
            cur = le_u64(&next_buf, 0).unwrap_or(0);
        }
        Ok(threads)
    }

    /// Read virtual memory from either a Minidump (`memory_ranges`) or a Kernel Dump (`CR3` translation).
    pub fn read_virtual(&self, data: &[u8], va: u64, len: usize) -> Result<Vec<u8>, String> {
        if len == 0 {
            return Ok(Vec::new());
        }
        if len > MAX_READ_BYTES {
            return Err("Virtual memory read exceeds 16 MiB bound.".into());
        }
        if let Some(kernel) = &self.kernel {
            return self.read_virtual_with_cr3(data, kernel.directory_table_base, va, len);
        }

        let mut out = Vec::with_capacity(len);
        let mut cur = va;
        while out.len() < len {
            let range = self
                .memory_ranges
                .iter()
                .find(|r| {
                    cur >= r.virtual_address && cur < r.virtual_address.saturating_add(r.size)
                })
                .ok_or_else(|| format!("Virtual address 0x{cur:X} not mapped in minidump"))?;
            let delta = cur - range.virtual_address;
            let avail = (range.size - delta) as usize;
            let take = avail.min(len - out.len());
            let file_off = range.file_offset.saturating_add(delta) as usize;
            let slice = data
                .get(file_off..file_off.saturating_add(take))
                .ok_or("Minidump memory slice truncated")?;
            out.extend_from_slice(slice);
            cur = cur.saturating_add(take as u64);
        }
        Ok(out)
    }

    /// Materialize mapped virtual segments into a flat image buffer and [`Layout`] for `Analysis` / `Workspace`.
    pub fn to_layout(&self, data: &[u8]) -> (Vec<u8>, Layout) {
        let mut image = Vec::new();
        let mut layout = Layout::new(
            match self.kind {
                CrashDumpKind::Minidump => "Windows Minidump",
                _ => "Windows Kernel Crash Dump",
            },
            self.architecture,
            Endian::Little,
            self.architecture.bits(),
        );

        let mut primary_base = self.modules.first().map(|m| m.base_address);
        let mut entry_pc = self
            .exception
            .as_ref()
            .map(|e| e.address)
            .filter(|&a| a != 0)
            .or_else(|| self.threads.first().map(|t| t.pc).filter(|&a| a != 0));

        if self.kernel.is_some() {
            // Map contiguous virtual pages visible around thread/exception PCs and module bases.
            let mut candidate_vas = Vec::new();
            if let Some(pc) = entry_pc {
                candidate_vas.push(pc & !0xFFF);
            }
            for t in &self.threads {
                if t.pc != 0 {
                    candidate_vas.push(t.pc & !0xFFF);
                }
            }
            for m in &self.modules {
                candidate_vas.push(m.base_address & !0xFFF);
            }
            candidate_vas.sort_unstable();
            candidate_vas.dedup();
            for page_va in candidate_vas {
                if let Ok(page_bytes) = self.read_virtual(data, page_va, PAGE_SIZE as usize) {
                    let offset = image.len();
                    image.extend_from_slice(&page_bytes);
                    layout.sections.push(Section {
                        group: "Dump".into(),
                        name: format!("kpage_{page_va:x}"),
                        address: page_va,
                        size: PAGE_SIZE,
                        offset,
                        file_size: PAGE_SIZE as usize,
                        executable: true,
                        writable: true,
                        data: None,
                    });
                    if primary_base.is_none() {
                        primary_base = Some(page_va);
                    }
                }
            }
        } else {
            for (idx, r) in self.memory_ranges.iter().enumerate() {
                if r.size == 0 || r.size > MAX_READ_BYTES as u64 {
                    continue;
                }
                let start = r.file_offset as usize;
                let end = start.saturating_add(r.size as usize);
                let Some(slice) = data.get(start..end) else {
                    continue;
                };
                let offset = image.len();
                image.extend_from_slice(slice);
                let is_exec = self
                    .memory_info
                    .iter()
                    .find(|mi| {
                        r.virtual_address >= mi.base_address
                            && r.virtual_address < mi.base_address.saturating_add(mi.region_size)
                    })
                    .map(|mi| matches!(mi.protect, 0x10 | 0x20 | 0x40 | 0x80))
                    .unwrap_or_else(|| {
                        self.modules.iter().any(|m| {
                            r.virtual_address >= m.base_address
                                && r.virtual_address
                                    < m.base_address.saturating_add(u64::from(m.size_of_image))
                        })
                    });
                let sec_name = self
                    .modules
                    .iter()
                    .find(|m| {
                        r.virtual_address >= m.base_address
                            && r.virtual_address
                                < m.base_address.saturating_add(u64::from(m.size_of_image))
                    })
                    .map(|m| format!("{}_{idx}", short_module_name(&m.name)))
                    .unwrap_or_else(|| format!("mem_{idx}"));
                layout.sections.push(Section {
                    group: "Dump".into(),
                    name: sec_name,
                    address: r.virtual_address,
                    size: r.size,
                    offset,
                    file_size: slice.len(),
                    executable: is_exec,
                    writable: true,
                    data: None,
                });
                if primary_base.is_none() {
                    primary_base = Some(r.virtual_address);
                }
            }
        }

        layout.image_base = primary_base;
        layout.entry = entry_pc.take();
        layout.slice = 0..image.len();

        for m in &self.modules {
            let short = short_module_name(&m.name);
            layout.symbols.push(Symbol {
                name: format!("mod!{short}"),
                address: Some(m.base_address),
                size: u64::from(m.size_of_image),
                kind: SymbolKind::Data,
            });
        }
        if let Some(exc) = &self.exception
            && exc.address != 0
        {
            layout.function_starts.push(exc.address);
            layout.symbols.push(Symbol {
                name: format!("crash_site_{:08x}", exc.code),
                address: Some(exc.address),
                size: 0,
                kind: SymbolKind::Function,
            });
        }
        for t in &self.threads {
            if t.pc != 0 {
                layout.function_starts.push(t.pc);
                layout.symbols.push(Symbol {
                    name: format!("thread_{}_pc", t.thread_id),
                    address: Some(t.pc),
                    size: 0,
                    kind: SymbolKind::Function,
                });
            }
        }
        layout.function_starts.sort_unstable();
        layout.function_starts.dedup();
        (image, layout)
    }
}

fn short_module_name(full: &str) -> &str {
    full.rsplit(['\\', '/']).next().unwrap_or(full)
}

/// Deterministic builder for an x86-64 Windows Minidump (`.dmp`) fixture with modules, threads, TEB/PEB, and exception.
pub fn build_synthetic_minidump(
    arch: Architecture,
    modules: &[(&str, u64, u32)],
    threads: &[(u32, u64, u64, u64)],       // (tid, teb_va, pc, sp)
    exception: Option<(u32, u32, u64)>,     // (tid, code, address)
    memory_regions: &[(u64, Vec<u8>, u32)], // (va, bytes, protect)
) -> Vec<u8> {
    let mut out = Vec::new();
    let has_exc = exception.is_some();
    let num_streams = if has_exc { 7u32 } else { 6u32 };
    let dir_rva = 32usize;
    let dir_size = num_streams as usize * 12;
    out.resize(dir_rva + dir_size, 0);
    // Header
    out[0..4].copy_from_slice(&MDMP_MAGIC.to_le_bytes());
    out[4..8].copy_from_slice(&0x0000_A793u32.to_le_bytes());
    out[8..12].copy_from_slice(&num_streams.to_le_bytes());
    out[12..16].copy_from_slice(&(dir_rva as u32).to_le_bytes());

    let mut dir_entries: Vec<(u32, u32, u32)> = Vec::new();
    let push_bytes = |buf: &mut Vec<u8>, chunk: &[u8]| -> u32 {
        let rva = buf.len() as u32;
        buf.extend_from_slice(chunk);
        rva
    };

    // 1. SystemInfoStream (56 bytes)
    let mut sys = vec![0u8; 56];
    let proc_arch: u16 = match arch {
        Architecture::X86 => 0,
        Architecture::Arm => 5,
        Architecture::Arm64 => 12,
        _ => 9,
    };
    sys[0..2].copy_from_slice(&proc_arch.to_le_bytes());
    sys[6] = 4;
    sys[8..12].copy_from_slice(&10u32.to_le_bytes());
    sys[12..16].copy_from_slice(&0u32.to_le_bytes());
    sys[16..20].copy_from_slice(&22631u32.to_le_bytes());
    let sys_rva = push_bytes(&mut out, &sys);
    dir_entries.push((STREAM_SYSTEM_INFO, sys.len() as u32, sys_rva));

    // 2. MiscInfoStream (24 bytes)
    let mut misc = vec![0u8; 24];
    misc[0..4].copy_from_slice(&24u32.to_le_bytes());
    misc[4..8].copy_from_slice(&1u32.to_le_bytes());
    misc[8..12].copy_from_slice(&4242u32.to_le_bytes());
    let misc_rva = push_bytes(&mut out, &misc);
    dir_entries.push((STREAM_MISC_INFO, misc.len() as u32, misc_rva));

    // 3. ModuleListStream
    let mut name_rvas = Vec::with_capacity(modules.len());
    for (name, _, _) in modules {
        let utf16: Vec<u16> = name.encode_utf16().collect();
        let byte_len = (utf16.len() * 2) as u32;
        let mut s = Vec::with_capacity(4 + byte_len as usize + 2);
        s.extend_from_slice(&byte_len.to_le_bytes());
        for u in utf16 {
            s.extend_from_slice(&u.to_le_bytes());
        }
        s.extend_from_slice(&0u16.to_le_bytes());
        name_rvas.push(push_bytes(&mut out, &s));
    }
    let mut mod_stream = Vec::new();
    mod_stream.extend_from_slice(&(modules.len() as u32).to_le_bytes());
    for ((_, base, sz), name_rva) in modules.iter().zip(name_rvas) {
        let mut entry = vec![0u8; 108];
        entry[0..8].copy_from_slice(&base.to_le_bytes());
        entry[8..12].copy_from_slice(&sz.to_le_bytes());
        entry[20..24].copy_from_slice(&name_rva.to_le_bytes());
        mod_stream.extend_from_slice(&entry);
    }
    let mod_rva = push_bytes(&mut out, &mod_stream);
    dir_entries.push((STREAM_MODULE_LIST, mod_stream.len() as u32, mod_rva));

    // 4. ThreadListStream
    let mut ctx_spans = Vec::with_capacity(threads.len());
    for (_, _, pc, sp) in threads {
        let ctx_bytes = encode_synthetic_context(arch, *pc, *sp);
        let ctx_rva = push_bytes(&mut out, &ctx_bytes);
        ctx_spans.push((ctx_bytes.len() as u32, ctx_rva));
    }
    let mut thr_stream = Vec::new();
    thr_stream.extend_from_slice(&(threads.len() as u32).to_le_bytes());
    for ((tid, teb, _, sp), (ctx_sz, ctx_rva)) in threads.iter().zip(ctx_spans) {
        let mut entry = vec![0u8; 48];
        entry[0..4].copy_from_slice(&tid.to_le_bytes());
        entry[16..24].copy_from_slice(&teb.to_le_bytes());
        entry[24..32].copy_from_slice(&sp.to_le_bytes());
        entry[40..44].copy_from_slice(&ctx_sz.to_le_bytes());
        entry[44..48].copy_from_slice(&ctx_rva.to_le_bytes());
        thr_stream.extend_from_slice(&entry);
    }
    let thr_rva = push_bytes(&mut out, &thr_stream);
    dir_entries.push((STREAM_THREAD_LIST, thr_stream.len() as u32, thr_rva));

    // 5. MemoryListStream + MemoryInfoListStream
    let mut mem_spans = Vec::with_capacity(memory_regions.len());
    for (_, bytes, _) in memory_regions {
        let rva = push_bytes(&mut out, bytes);
        mem_spans.push((bytes.len() as u32, rva));
    }
    let mut mem_stream = Vec::new();
    mem_stream.extend_from_slice(&(memory_regions.len() as u32).to_le_bytes());
    for ((va, _, _), (sz, rva)) in memory_regions.iter().zip(&mem_spans) {
        mem_stream.extend_from_slice(&va.to_le_bytes());
        mem_stream.extend_from_slice(&sz.to_le_bytes());
        mem_stream.extend_from_slice(&rva.to_le_bytes());
    }
    let mem_rva = push_bytes(&mut out, &mem_stream);
    dir_entries.push((STREAM_MEMORY_LIST, mem_stream.len() as u32, mem_rva));

    let mut minfo_stream = Vec::new();
    minfo_stream.extend_from_slice(&16u32.to_le_bytes());
    minfo_stream.extend_from_slice(&48u32.to_le_bytes());
    minfo_stream.extend_from_slice(&(memory_regions.len() as u64).to_le_bytes());
    for (va, bytes, protect) in memory_regions {
        let mut e = vec![0u8; 48];
        e[0..8].copy_from_slice(&va.to_le_bytes());
        e[8..16].copy_from_slice(&va.to_le_bytes());
        e[16..24].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
        e[24..28].copy_from_slice(&0x1000u32.to_le_bytes()); // MEM_COMMIT
        e[28..32].copy_from_slice(&protect.to_le_bytes());
        e[32..36].copy_from_slice(&0x20000u32.to_le_bytes());
        minfo_stream.extend_from_slice(&e);
    }
    let minfo_rva = push_bytes(&mut out, &minfo_stream);
    dir_entries.push((
        STREAM_MEMORY_INFO_LIST,
        minfo_stream.len() as u32,
        minfo_rva,
    ));

    if let Some((exc_tid, code, addr)) = exception {
        let mut exc = vec![0u8; 168];
        exc[0..4].copy_from_slice(&exc_tid.to_le_bytes());
        exc[8..12].copy_from_slice(&code.to_le_bytes());
        exc[24..32].copy_from_slice(&addr.to_le_bytes());
        let exc_rva = push_bytes(&mut out, &exc);
        dir_entries.push((STREAM_EXCEPTION, exc.len() as u32, exc_rva));
    }

    for (idx, (stype, size, rva)) in dir_entries.into_iter().enumerate() {
        let off = dir_rva + idx * 12;
        out[off..off + 4].copy_from_slice(&stype.to_le_bytes());
        out[off + 4..off + 8].copy_from_slice(&size.to_le_bytes());
        out[off + 8..off + 12].copy_from_slice(&rva.to_le_bytes());
    }
    out
}

fn encode_synthetic_context(arch: Architecture, pc: u64, sp: u64) -> Vec<u8> {
    match arch {
        Architecture::X86_64 => {
            let mut ctx = vec![0u8; 1232];
            ctx[0x30..0x34].copy_from_slice(&0x0010_000Fu32.to_le_bytes());
            ctx[0x98..0xA0].copy_from_slice(&sp.to_le_bytes());
            ctx[0xF8..0x100].copy_from_slice(&pc.to_le_bytes());
            ctx
        }
        Architecture::Arm64 => {
            let mut ctx = vec![0u8; 400];
            ctx[0x100..0x108].copy_from_slice(&sp.to_le_bytes());
            ctx[0x108..0x110].copy_from_slice(&pc.to_le_bytes());
            ctx
        }
        _ => {
            let mut ctx = vec![0u8; 716];
            ctx[0xB8..0xBC].copy_from_slice(&(pc as u32).to_le_bytes());
            ctx[0xC4..0xC8].copy_from_slice(&(sp as u32).to_le_bytes());
            ctx
        }
    }
}

/// Deterministic builder for a 64-bit Windows Kernel Crash Dump (`PAGEDU64`) with real 4-level x64 page tables.
pub fn build_synthetic_kernel_dump_x64(
    bugcheck_code: u32,
    crash_pc: u64,
    crash_sp: u64,
    mapped_4k: (u64, &[u8]),
    mapped_2m_va: Option<(u64, &[u8])>,
) -> Vec<u8> {
    // Physical pages:
    // page 1 (0x1000): PML4
    // page 2 (0x2000): PDPT
    // page 3 (0x3000): PD
    // page 4 (0x4000): PT
    // page 5 (0x5000): 4 KiB target code page
    // pages 0x200..0x400 (base_page = 0x200, 512 pages = 2 MiB): optional 2 MiB large page
    let mut phys_pages: Vec<[u8; 4096]> = vec![[0u8; 4096]; 6];
    let cr3 = 0x1000u64;

    let set_pte = |page: &mut [u8; 4096], idx: u64, val: u64| {
        let off = (idx as usize & 0x1FF) * 8;
        page[off..off + 8].copy_from_slice(&val.to_le_bytes());
    };

    let (va4k, bytes4k) = mapped_4k;
    set_pte(&mut phys_pages[1], va4k >> 39, 0x2000 | 0x3);
    set_pte(&mut phys_pages[2], va4k >> 30, 0x3000 | 0x3);
    set_pte(&mut phys_pages[3], va4k >> 21, 0x4000 | 0x3);
    set_pte(&mut phys_pages[4], va4k >> 12, 0x5000 | 0x3);
    let copy_4k = bytes4k.len().min(4096);
    phys_pages[5][..copy_4k].copy_from_slice(&bytes4k[..copy_4k]);

    let mut runs = vec![(0u64, 6u64)];
    if let Some((va2m, bytes2m)) = mapped_2m_va {
        let large_base_page = 0x200u64;
        let large_phys = large_base_page * PAGE_SIZE; // 0x20_0000 (2 MiB aligned)
        set_pte(&mut phys_pages[1], va2m >> 39, 0x2000 | 0x3);
        set_pte(&mut phys_pages[2], va2m >> 30, 0x3000 | 0x3);
        set_pte(&mut phys_pages[3], va2m >> 21, large_phys | 0x83);
        let needed_pages = bytes2m.len().div_ceil(4096).clamp(1, 512);
        for p in 0..needed_pages {
            let mut page = [0u8; 4096];
            let start = p * 4096;
            let take = (bytes2m.len() - start).min(4096);
            page[..take].copy_from_slice(&bytes2m[start..start + take]);
            phys_pages.push(page);
        }
        runs.push((large_base_page, needed_pages as u64));
    }

    let mut out = vec![0u8; KERNEL_HEADER_SIZE];
    out[0..4].copy_from_slice(&PAGE_MAGIC.to_le_bytes());
    out[4..8].copy_from_slice(&DU64_MAGIC.to_le_bytes());
    out[0x08..0x0C].copy_from_slice(&15u32.to_le_bytes());
    out[0x0C..0x10].copy_from_slice(&22631u32.to_le_bytes());
    out[0x10..0x18].copy_from_slice(&cr3.to_le_bytes());
    out[0x30..0x34].copy_from_slice(&0x8664u32.to_le_bytes());
    out[0x34..0x38].copy_from_slice(&4u32.to_le_bytes());
    out[0x38..0x3C].copy_from_slice(&bugcheck_code.to_le_bytes());
    out[0x40..0x48].copy_from_slice(&crash_pc.to_le_bytes());
    out[0x88..0x8C].copy_from_slice(&(runs.len() as u32).to_le_bytes());
    let total_pages: u64 = runs.iter().map(|r| r.1).sum();
    out[0x90..0x98].copy_from_slice(&total_pages.to_le_bytes());
    for (idx, (base_page, count)) in runs.iter().enumerate() {
        let off = 0x98 + idx * 16;
        out[off..off + 8].copy_from_slice(&base_page.to_le_bytes());
        out[off + 8..off + 16].copy_from_slice(&count.to_le_bytes());
    }
    let ctx = encode_synthetic_context(Architecture::X86_64, crash_pc, crash_sp);
    out[0x320..0x320 + ctx.len()].copy_from_slice(&ctx);
    out[0xF00..0xF04].copy_from_slice(&0xC000_0005u32.to_le_bytes());
    out[0xF10..0xF18].copy_from_slice(&crash_pc.to_le_bytes());
    out[0xF98..0xF9C].copy_from_slice(&1u32.to_le_bytes()); // Full dump

    for page in &phys_pages {
        out.extend_from_slice(page);
    }
    out
}

/// Parameters for building a synthetic `FDMPDUMP` bitmap kernel crash dump with an obfuscated `KDBG`.
#[derive(Clone, Copy, Debug)]
pub struct SyntheticKdbgSpec {
    pub kdbg_va: u64,
    pub ki_wait_never: u64,
    pub ki_wait_always: u64,
    pub kern_base: u64,
    pub ps_loaded_module_list: u64,
}

/// Deterministic builder for a sparse Windows Bitmap Kernel Dump (`FDMPDUMP`) with 4-level x64
/// page tables and an obfuscated `KDBG` block.
pub fn build_synthetic_bitmap_kernel_dump_x64(
    bugcheck_code: u32,
    crash_pc: u64,
    crash_sp: u64,
    kdbg: SyntheticKdbgSpec,
    mapped_code: (u64, &[u8]),
) -> Vec<u8> {
    let SyntheticKdbgSpec {
        kdbg_va,
        ki_wait_never,
        ki_wait_always,
        kern_base,
        ps_loaded_module_list,
    } = kdbg;
    // Allocate sparse PFNs:
    // PFN 2 (0x2000): PML4
    // PFN 5 (0x5000): PDPT
    // PFN 9 (0x9000): PD
    // PFN 14 (0xE000): PT
    // PFN 33 (0x21000): code page
    // PFN 65 (0x41000): obfuscated KDBG page
    let sparse_pfns: [u64; 6] = [2, 5, 9, 14, 33, 65];
    let mut pages = vec![[0u8; 4096]; sparse_pfns.len()];
    let set_pte = |page: &mut [u8; 4096], idx: u64, val: u64| {
        let off = (idx as usize & 0x1FF) * 8;
        page[off..off + 8].copy_from_slice(&val.to_le_bytes());
    };

    let cr3 = sparse_pfns[0] * PAGE_SIZE;
    let (code_va, code_bytes) = mapped_code;
    set_pte(
        &mut pages[0],
        code_va >> 39,
        (sparse_pfns[1] * PAGE_SIZE) | 0x3,
    );
    set_pte(
        &mut pages[1],
        code_va >> 30,
        (sparse_pfns[2] * PAGE_SIZE) | 0x3,
    );
    set_pte(
        &mut pages[2],
        code_va >> 21,
        (sparse_pfns[3] * PAGE_SIZE) | 0x3,
    );
    set_pte(
        &mut pages[3],
        code_va >> 12,
        (sparse_pfns[4] * PAGE_SIZE) | 0x3,
    );
    let copy_code = code_bytes.len().min(4096);
    pages[4][..copy_code].copy_from_slice(&code_bytes[..copy_code]);

    // Map KDBG virtual address through the same hierarchy into PFN 65.
    set_pte(
        &mut pages[0],
        kdbg_va >> 39,
        (sparse_pfns[1] * PAGE_SIZE) | 0x3,
    );
    set_pte(
        &mut pages[1],
        kdbg_va >> 30,
        (sparse_pfns[2] * PAGE_SIZE) | 0x3,
    );
    set_pte(
        &mut pages[2],
        kdbg_va >> 21,
        (sparse_pfns[3] * PAGE_SIZE) | 0x3,
    );
    set_pte(
        &mut pages[3],
        kdbg_va >> 12,
        (sparse_pfns[5] * PAGE_SIZE) | 0x3,
    );

    let mut plain_kdbg = vec![0u8; 0x290];
    let kdbg_len = plain_kdbg.len() as u32;
    plain_kdbg[0x10..0x14].copy_from_slice(&KDBG_OWNER_TAG.to_le_bytes());
    plain_kdbg[0x14..0x18].copy_from_slice(&kdbg_len.to_le_bytes());
    plain_kdbg[0x18..0x20].copy_from_slice(&kern_base.to_le_bytes());
    plain_kdbg[0x48..0x50].copy_from_slice(&ps_loaded_module_list.to_le_bytes());
    let enc_kdbg = encode_kdbg(&plain_kdbg, kdbg_va, ki_wait_never, ki_wait_always)
        .expect("valid synthetic KDBG");
    pages[5][..enc_kdbg.len()].copy_from_slice(&enc_kdbg);

    let bitmap_bits = 128u64;
    let bitmap_bytes = (bitmap_bits / 8) as usize;
    let first_page_offset = (KERNEL_HEADER_SIZE + BITMAP_HEADER_MIN_SIZE + bitmap_bytes)
        .div_ceil(PAGE_SIZE as usize)
        * (PAGE_SIZE as usize);

    let mut out = vec![0u8; first_page_offset];
    out[0..4].copy_from_slice(&PAGE_MAGIC.to_le_bytes());
    out[4..8].copy_from_slice(&DU64_MAGIC.to_le_bytes());
    out[0x08..0x0C].copy_from_slice(&15u32.to_le_bytes());
    out[0x0C..0x10].copy_from_slice(&26100u32.to_le_bytes());
    out[0x10..0x18].copy_from_slice(&cr3.to_le_bytes());
    out[0x30..0x34].copy_from_slice(&0x8664u32.to_le_bytes());
    out[0x34..0x38].copy_from_slice(&4u32.to_le_bytes());
    out[0x38..0x3C].copy_from_slice(&bugcheck_code.to_le_bytes());
    out[0x40..0x48].copy_from_slice(&crash_pc.to_le_bytes());
    out[0xF98..0xF9C].copy_from_slice(&5u32.to_le_bytes()); // Bitmap kernel dump
    out[0x1058..0x1060].copy_from_slice(&kdbg_va.to_le_bytes());
    let ctx = encode_synthetic_context(Architecture::X86_64, crash_pc, crash_sp);
    out[0x320..0x320 + ctx.len()].copy_from_slice(&ctx);
    out[0xF00..0xF04].copy_from_slice(&0xC000_0005u32.to_le_bytes());
    out[0xF10..0xF18].copy_from_slice(&crash_pc.to_le_bytes());

    out[KERNEL_HEADER_SIZE..KERNEL_HEADER_SIZE + 4].copy_from_slice(&FDMP_MAGIC.to_le_bytes());
    out[KERNEL_HEADER_SIZE + 4..KERNEL_HEADER_SIZE + 8].copy_from_slice(&DUMP_MAGIC.to_le_bytes());
    out[KERNEL_HEADER_SIZE + 0x20..KERNEL_HEADER_SIZE + 0x28]
        .copy_from_slice(&(first_page_offset as u64).to_le_bytes());
    out[KERNEL_HEADER_SIZE + 0x28..KERNEL_HEADER_SIZE + 0x30]
        .copy_from_slice(&(sparse_pfns.len() as u64).to_le_bytes());
    out[KERNEL_HEADER_SIZE + 0x30..KERNEL_HEADER_SIZE + 0x38]
        .copy_from_slice(&bitmap_bits.to_le_bytes());

    let bmp_off = KERNEL_HEADER_SIZE + BITMAP_HEADER_MIN_SIZE;
    for pfn in sparse_pfns {
        let byte_idx = (pfn / 8) as usize;
        let bit_idx = (pfn % 8) as u8;
        out[bmp_off + byte_idx] |= 1u8 << bit_idx;
    }
    for page in &pages {
        out.extend_from_slice(page);
    }
    out
}

/// Build a full x86-64 `PAGEDU64` kernel dump with `PsLoadedModuleList`, `PsActiveProcessHead`
/// (System PID=4 + target user process with its own CR3 `0x6000`), and a user-mode secret page.
pub fn build_synthetic_kernel_dump_with_objects_x64(
    user_pid: u64,
    user_proc_name: &str,
    user_secret_va: u64,
    user_secret_bytes: &[u8],
) -> (Vec<u8>, u64) {
    let kbase = 0xFFFF_F800_1000_0000u64;
    let code_va = 0xFFFF_F800_1000_1000u64;
    let obj_va = 0xFFFF_F800_1000_2000u64; // mapped onto PFN 5 (kernel data page)
    let kernel_cr3 = 0x1000u64; // PFN 1
    let user_cr3 = 0x6000u64; // PFN 6

    // 12 physical pages: PFN 0 zero, 1..4 kernel PT (covers kbase + code_va + obj_va), 5 obj_va,
    // 6..9 user PT (mapped only under user_cr3 for user_secret_va), 10 user_secret_va, 11 spare.
    let mut pages = vec![vec![0u8; PAGE_SIZE as usize]; 12];
    let set_pte = |page: &mut [u8], idx: u64, val: u64| {
        let off = ((idx & 0x1FF) * 8) as usize;
        page[off..off + 8].copy_from_slice(&val.to_le_bytes());
    };
    // Kernel page tables (PFN 1->2->3->4 -> code PFN 11, obj PFN 5)
    set_pte(&mut pages[1], code_va >> 39, 0x2003);
    set_pte(&mut pages[2], code_va >> 30, 0x3003);
    set_pte(&mut pages[3], code_va >> 21, 0x4003);
    set_pte(&mut pages[4], code_va >> 12, (11 * PAGE_SIZE) | 0x3);
    set_pte(&mut pages[4], obj_va >> 12, (5 * PAGE_SIZE) | 0x3);
    pages[11][0..4].copy_from_slice(&[0x48, 0x89, 0xC8, 0xC3]);

    // User process page tables (PFN 6->7->8->9 -> PFN 10)
    set_pte(&mut pages[6], user_secret_va >> 39, 0x7003);
    set_pte(&mut pages[7], user_secret_va >> 30, 0x8003);
    set_pte(&mut pages[8], user_secret_va >> 21, 0x9003);
    set_pte(&mut pages[9], user_secret_va >> 12, (10 * PAGE_SIZE) | 0x3);
    let take = user_secret_bytes.len().min(PAGE_SIZE as usize);
    pages[10][..take].copy_from_slice(&user_secret_bytes[..take]);

    // Populate kernel objects inside PFN 5 (`obj_va` = 0xFFFF_F800_1000_2000):
    // +0x000: PsLoadedModuleList sentinel LIST_ENTRY (16B)
    // +0x010: PsActiveProcessHead sentinel LIST_ENTRY (16B)
    // +0x100: KLDR_DATA_TABLE_ENTRY #1 ("ntoskrnl.exe"), +0x180 strings
    // +0x200: KLDR_DATA_TABLE_ENTRY #2 ("hvix64.sys"), +0x280 strings
    // +0x400: _EPROCESS #1 (System, PID 4, CR3=0x1000), ActiveProcessLinks @ +0x448 => obj_va+0x848
    // Actually keep within 4KB: use offsets relative to obj_va:
    // _EPROCESS #1 base = obj_va + 0x300 (spans 0x300..0x8C0); _EPROCESS #2 base = obj_va + 0x900 (spans 0x900..0xEC0)
    let ps_mod_head = obj_va;
    let ps_proc_head = obj_va + 0x10;
    let mod1 = obj_va + 0x100;
    let mod2 = obj_va + 0x200;
    let proc1 = obj_va + 0x300;
    let proc2 = obj_va + 0x900;
    let off = KernelProcessOffsets::default();

    let w_u64 = |pg: &mut [u8], rel: u64, v: u64| {
        pg[rel as usize..(rel + 8) as usize].copy_from_slice(&v.to_le_bytes());
    };
    let w_u32 = |pg: &mut [u8], rel: u64, v: u32| {
        pg[rel as usize..(rel + 4) as usize].copy_from_slice(&v.to_le_bytes());
    };
    let w_unicode = |pg: &mut [u8], struct_rel: u64, str_rel: u64, text: &str| {
        let u16s: Vec<u16> = text.encode_utf16().collect();
        let blen = (u16s.len() * 2) as u16;
        pg[struct_rel as usize..struct_rel as usize + 2].copy_from_slice(&blen.to_le_bytes());
        pg[struct_rel as usize + 2..struct_rel as usize + 4].copy_from_slice(&blen.to_le_bytes());
        let va = obj_va + str_rel;
        pg[struct_rel as usize + 8..struct_rel as usize + 16].copy_from_slice(&va.to_le_bytes());
        for (idx, u) in u16s.into_iter().enumerate() {
            let p = str_rel as usize + idx * 2;
            pg[p..p + 2].copy_from_slice(&u.to_le_bytes());
        }
    };

    // Module list: head <-> mod1 <-> mod2 <-> head
    w_u64(&mut pages[5], 0x00, mod1);
    w_u64(&mut pages[5], 0x08, mod2);
    w_u64(&mut pages[5], 0x100, mod2);
    w_u64(&mut pages[5], 0x108, ps_mod_head);
    w_u64(&mut pages[5], 0x130, kbase);
    w_u64(&mut pages[5], 0x138, kbase + 0x1000);
    w_u32(&mut pages[5], 0x140, 0x10_0000);
    w_unicode(
        &mut pages[5],
        0x148,
        0x170,
        "\\SystemRoot\\system32\\ntoskrnl.exe",
    );
    w_unicode(&mut pages[5], 0x158, 0x1C0, "ntoskrnl.exe");

    w_u64(&mut pages[5], 0x200, ps_mod_head);
    w_u64(&mut pages[5], 0x208, mod1);
    w_u64(&mut pages[5], 0x230, kbase + 0x20_0000);
    w_u64(&mut pages[5], 0x238, kbase + 0x20_1000);
    w_u32(&mut pages[5], 0x240, 0x4_0000);
    w_unicode(
        &mut pages[5],
        0x248,
        0x270,
        "\\SystemRoot\\system32\\ci.dll",
    );
    w_unicode(&mut pages[5], 0x258, 0x2C0, "ci.dll");

    // Process list: head <-> proc1.ActiveProcessLinks <-> proc2.ActiveProcessLinks <-> head
    let link1 = proc1 + off.active_process_links;
    let link2 = proc2 + off.active_process_links;
    w_u64(&mut pages[5], 0x10, link1);
    w_u64(&mut pages[5], 0x18, link2);

    w_u64(&mut pages[5], 0x300 + off.directory_table_base, kernel_cr3);
    w_u64(&mut pages[5], 0x300 + off.unique_process_id, 4);
    w_u64(&mut pages[5], 0x300 + off.active_process_links, link2);
    let sys_name = b"System";
    pages[5][(0x300 + off.image_file_name) as usize
        ..(0x300 + off.image_file_name) as usize + sys_name.len()]
        .copy_from_slice(sys_name);

    w_u64(&mut pages[5], 0x900 + off.directory_table_base, user_cr3);
    w_u64(&mut pages[5], 0x900 + off.unique_process_id, user_pid);
    w_u64(
        &mut pages[5],
        0x900 + off.active_process_links,
        ps_proc_head,
    );
    let nb = user_proc_name.as_bytes();
    let nlen = nb.len().min(14);
    pages[5][(0x900 + off.image_file_name) as usize..(0x900 + off.image_file_name) as usize + nlen]
        .copy_from_slice(&nb[..nlen]);

    let mut out = vec![0u8; KERNEL_HEADER_SIZE];
    out[0..4].copy_from_slice(&PAGE_MAGIC.to_le_bytes());
    out[4..8].copy_from_slice(&DU64_MAGIC.to_le_bytes());
    out[0x08..0x0C].copy_from_slice(&15u32.to_le_bytes());
    out[0x0C..0x10].copy_from_slice(&26100u32.to_le_bytes());
    out[0x10..0x18].copy_from_slice(&kernel_cr3.to_le_bytes());
    out[0x18..0x20].copy_from_slice(&0u64.to_le_bytes()); // MmPfnDatabase
    out[0x20..0x28].copy_from_slice(&ps_mod_head.to_le_bytes());
    out[0x28..0x30].copy_from_slice(&ps_proc_head.to_le_bytes());
    out[0x30..0x34].copy_from_slice(&0x8664u32.to_le_bytes());
    out[0x34..0x38].copy_from_slice(&4u32.to_le_bytes());
    out[0x38..0x3C].copy_from_slice(&0xDEADu32.to_le_bytes());
    out[0x40..0x48].copy_from_slice(&code_va.to_le_bytes());
    out[0x60..0x64].copy_from_slice(&0u32.to_le_bytes());
    out[0x88..0x8C].copy_from_slice(&1u32.to_le_bytes()); // PhysicalMemoryBlock.NumberOfRuns
    out[0x90..0x98].copy_from_slice(&12u64.to_le_bytes()); // PhysicalMemoryBlock.NumberOfPages
    out[0x98..0xA0].copy_from_slice(&0u64.to_le_bytes()); // run[0].BasePage
    out[0xA0..0xA8].copy_from_slice(&12u64.to_le_bytes()); // run[0].PageCount
    out[0xF98..0xF9C].copy_from_slice(&1u32.to_le_bytes()); // Full kernel dump
    let ctx = encode_synthetic_context(Architecture::X86_64, code_va, 0xFFFF_F800_1000_F000);
    out[0x320..0x320 + ctx.len()].copy_from_slice(&ctx);
    for page in &pages {
        out.extend_from_slice(page);
    }
    (out, user_cr3)
}

/// Build a full x64 `PAGEDU64` kernel dump using Windows build-specific `_EPROCESS`/`_ETHREAD` offsets.
pub fn build_synthetic_kernel_dump_for_build_x64(
    build_number: u32,
    user_pid: u64,
    user_tid: u64,
    user_proc_name: &str,
) -> Vec<u8> {
    let kbase = 0xFFFF_F800_1000_0000u64;
    let code_va = 0xFFFF_F800_1000_1000u64;
    let obj_va = 0xFFFF_F800_1000_2000u64;
    let thr_va = 0xFFFF_F800_1000_3000u64;
    let kernel_cr3 = 0x1000u64;
    let mut pages = vec![vec![0u8; PAGE_SIZE as usize]; 12];
    let set_pte = |page: &mut [u8], idx: u64, val: u64| {
        let off = ((idx & 0x1FF) * 8) as usize;
        page[off..off + 8].copy_from_slice(&val.to_le_bytes());
    };
    set_pte(&mut pages[1], code_va >> 39, 0x2003);
    set_pte(&mut pages[2], code_va >> 30, 0x3003);
    set_pte(&mut pages[3], code_va >> 21, 0x4003);
    set_pte(&mut pages[4], code_va >> 12, (6 * PAGE_SIZE) | 0x3);
    set_pte(&mut pages[4], obj_va >> 12, (5 * PAGE_SIZE) | 0x3);
    set_pte(&mut pages[4], thr_va >> 12, (7 * PAGE_SIZE) | 0x3);
    pages[6][0..4].copy_from_slice(&[0x48, 0x89, 0xC8, 0xC3]);

    let off = KernelProcessOffsets::for_build(build_number);
    let ps_mod_head = obj_va;
    let ps_proc_head = obj_va + 0x10;
    let mod1 = obj_va + 0x100;
    let proc1 = obj_va + 0x300;
    let proc_link = proc1 + off.active_process_links;
    let thr_head = proc1 + off.thread_list_head;
    let thr_link = thr_va + off.ethread_list_entry;

    let w_u64 = |pg: &mut [u8], rel: u64, v: u64| {
        pg[rel as usize..(rel + 8) as usize].copy_from_slice(&v.to_le_bytes());
    };
    let w_u32 = |pg: &mut [u8], rel: u64, v: u32| {
        pg[rel as usize..(rel + 4) as usize].copy_from_slice(&v.to_le_bytes());
    };
    w_u64(&mut pages[5], 0x00, mod1);
    w_u64(&mut pages[5], 0x08, mod1);
    w_u64(&mut pages[5], 0x100, ps_mod_head);
    w_u64(&mut pages[5], 0x108, ps_mod_head);
    w_u64(&mut pages[5], 0x130, kbase);
    w_u64(&mut pages[5], 0x138, code_va);
    w_u32(&mut pages[5], 0x140, 0x10_0000);
    let bname: Vec<u16> = "ntoskrnl.exe".encode_utf16().collect();
    let blen = (bname.len() * 2) as u16;
    pages[5][0x158..0x15A].copy_from_slice(&blen.to_le_bytes());
    pages[5][0x15A..0x15C].copy_from_slice(&blen.to_le_bytes());
    w_u64(&mut pages[5], 0x160, obj_va + 0x1C0);
    for (idx, u) in bname.into_iter().enumerate() {
        pages[5][0x1C0 + idx * 2..0x1C0 + idx * 2 + 2].copy_from_slice(&u.to_le_bytes());
    }

    w_u64(&mut pages[5], 0x10, proc_link);
    w_u64(&mut pages[5], 0x18, proc_link);
    w_u64(&mut pages[5], 0x300 + off.directory_table_base, kernel_cr3);
    w_u64(&mut pages[5], 0x300 + off.unique_process_id, user_pid);
    w_u64(
        &mut pages[5],
        0x300 + off.active_process_links,
        ps_proc_head,
    );
    w_u64(&mut pages[5], 0x300 + off.thread_list_head, thr_link);
    let nb = user_proc_name.as_bytes();
    let nlen = nb.len().min(14);
    pages[5][(0x300 + off.image_file_name) as usize..(0x300 + off.image_file_name) as usize + nlen]
        .copy_from_slice(&nb[..nlen]);

    w_u64(&mut pages[7], off.ethread_list_entry, thr_head);
    w_u64(&mut pages[7], off.ethread_list_entry + 8, thr_head);
    w_u64(&mut pages[7], off.ethread_cid, user_pid);
    w_u64(&mut pages[7], off.ethread_cid + 8, user_tid);
    w_u64(&mut pages[7], off.ethread_start_address, code_va);

    let mut out = vec![0u8; KERNEL_HEADER_SIZE];
    out[0..4].copy_from_slice(&PAGE_MAGIC.to_le_bytes());
    out[4..8].copy_from_slice(&DU64_MAGIC.to_le_bytes());
    out[0x08..0x0C].copy_from_slice(&15u32.to_le_bytes());
    out[0x0C..0x10].copy_from_slice(&build_number.to_le_bytes());
    out[0x10..0x18].copy_from_slice(&kernel_cr3.to_le_bytes());
    out[0x20..0x28].copy_from_slice(&ps_mod_head.to_le_bytes());
    out[0x28..0x30].copy_from_slice(&ps_proc_head.to_le_bytes());
    out[0x30..0x34].copy_from_slice(&0x8664u32.to_le_bytes());
    out[0x34..0x38].copy_from_slice(&4u32.to_le_bytes());
    out[0x40..0x48].copy_from_slice(&code_va.to_le_bytes());
    out[0x88..0x8C].copy_from_slice(&1u32.to_le_bytes());
    out[0x90..0x98].copy_from_slice(&12u64.to_le_bytes());
    out[0x98..0xA0].copy_from_slice(&0u64.to_le_bytes());
    out[0xA0..0xA8].copy_from_slice(&12u64.to_le_bytes());
    out[0xF98..0xF9C].copy_from_slice(&1u32.to_le_bytes());
    let ctx = encode_synthetic_context(Architecture::X86_64, code_va, 0xFFFF_F800_1000_F000);
    out[0x320..0x320 + ctx.len()].copy_from_slice(&ctx);
    for page in &pages {
        out.extend_from_slice(page);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minidump_parses_threads_peb_teb_exception_and_layout() {
        let teb_va = 0x0000_007F_0001_0000u64;
        let peb_va = 0x0000_007F_0002_0000u64;
        let code_va = 0x0000_7FF6_1000_1000u64;
        // mov eax, 42; ret
        let code = vec![0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3];

        let mut teb = vec![0u8; 0x80];
        teb[0x60..0x68].copy_from_slice(&peb_va.to_le_bytes());

        let mut peb = vec![0u8; 0x30];
        peb[2] = 1; // BeingDebugged
        peb[0x10..0x18].copy_from_slice(&0x0000_7FF6_1000_0000u64.to_le_bytes());

        let dmp = build_synthetic_minidump(
            Architecture::X86_64,
            &[("C:\\Target\\app.exe", 0x0000_7FF6_1000_0000, 0x4000)],
            &[
                (101, teb_va, code_va, 0x0000_007F_0008_1000),
                (102, 0, code_va + 5, 0x0000_007F_0009_1000),
            ],
            Some((101, 0xC000_0005, code_va)),
            &[
                (code_va, code.clone(), 0x20),
                (teb_va, teb, 0x04),
                (peb_va, peb, 0x04),
            ],
        );

        let parsed = parse_crash_dump(&dmp).expect("valid synthetic minidump");
        assert_eq!(parsed.kind, CrashDumpKind::Minidump);
        assert_eq!(parsed.threads.len(), 2);
        assert_eq!(parsed.threads[0].pc, code_va);
        assert_eq!(parsed.exception.as_ref().unwrap().code, 0xC000_0005);
        assert_eq!(parsed.peb_teb.len(), 1);
        assert_eq!(parsed.peb_teb[0].being_debugged, Some(1));
        assert_eq!(
            parsed.read_virtual(&dmp, code_va, code.len()).unwrap(),
            code
        );

        let (img, layout) = parsed.to_layout(&dmp);
        assert!(!img.is_empty());
        assert_eq!(layout.entry, Some(code_va));
        assert!(layout.sections.iter().any(|s| s.executable));
    }

    #[test]
    fn kernel_dump_translates_4k_and_2m_pages_and_rejects_corrupt_header() {
        let va4k = 0xFFFF_F800_0100_0000u64;
        let va2m = 0xFFFF_F800_0220_0000u64;
        let code4k = [0x48u8, 0x89, 0xC8, 0xC3];
        let mut data2m = vec![0u8; 8192];
        data2m[0x1020..0x1024].copy_from_slice(b"KR2M");

        let kdump = build_synthetic_kernel_dump_x64(
            0x0000_00EF,
            va4k,
            0xFFFF_F800_0100_0800,
            (va4k, &code4k),
            Some((va2m, &data2m)),
        );
        let parsed = parse_crash_dump(&kdump).expect("valid kernel dump");
        assert_eq!(parsed.kind, CrashDumpKind::KernelDumpFull);
        assert_eq!(parsed.kernel.as_ref().unwrap().code, 0x0000_00EF);
        assert_eq!(parsed.read_virtual(&kdump, va4k, 4).unwrap(), code4k);
        assert_eq!(
            parsed.read_virtual(&kdump, va2m + 0x1020, 4).unwrap(),
            b"KR2M"
        );

        assert!(parse_crash_dump(b"BAD!").is_err());
        let mut bad_mdmp = vec![0u8; 32];
        bad_mdmp[0..4].copy_from_slice(&MDMP_MAGIC.to_le_bytes());
        bad_mdmp[8..12].copy_from_slice(&99_999u32.to_le_bytes());
        assert!(parse_crash_dump(&bad_mdmp).is_err());
    }

    #[test]
    fn bitmap_kernel_dump_and_kdbg_deobfuscation_roundtrip() {
        let code_va = 0xFFFF_F800_1000_2000u64;
        let kdbg_va = 0xFFFF_F800_1000_5000u64;
        let kern_base = 0xFFFF_F800_1000_0000u64;
        let ps_mods = 0xFFFF_F800_1023_4560u64;
        let never = 0x9E37_79B9_7F4A_7C15u64;
        let always = 0xD6E8_FEB8_6659_FD93u64;
        let code = [0x48u8, 0x31, 0xC0, 0xC3];

        let raw = build_synthetic_bitmap_kernel_dump_x64(
            0x0000_0050,
            code_va,
            0xFFFF_F800_1000_F000,
            SyntheticKdbgSpec {
                kdbg_va,
                ki_wait_never: never,
                ki_wait_always: always,
                kern_base,
                ps_loaded_module_list: ps_mods,
            },
            (code_va, &code),
        );
        let mut dump = parse_crash_dump(&raw).expect("bitmap kernel dump parses");
        assert_eq!(dump.kind, CrashDumpKind::KernelDumpBitmap);
        assert_eq!(dump.bitmap.as_ref().unwrap().signature, "FDMPDUMP");
        assert_eq!(dump.read_virtual(&raw, code_va, 4).unwrap(), code);
        assert!(dump.read_physical(&raw, 0x3000, 8).is_err());

        let kdbg = dump
            .deobfuscate_kdbg(&raw, never, always)
            .expect("KDBG deobfuscates");
        assert!(kdbg.was_obfuscated);
        assert_eq!(kdbg.owner_tag, KDBG_OWNER_TAG);
        assert_eq!(kdbg.kern_base, kern_base);
        assert_eq!(kdbg.ps_loaded_module_list, ps_mods);
    }

    #[test]
    fn kernel_dump_walks_modules_processes_and_reads_user_cr3() {
        let user_va = 0x0000_0200_0040_1000u64;
        let secret = b"CROSS_CR3_VAULT_KEY_99";
        let (kdump, user_cr3) =
            build_synthetic_kernel_dump_with_objects_x64(1337, "vault.exe", user_va, secret);
        let parsed = parse_crash_dump(&kdump).expect("valid object kernel dump");

        let kmods = parsed.walk_kernel_modules(&kdump).unwrap();
        assert_eq!(kmods.len(), 2);
        assert_eq!(kmods[0].base_name, "ntoskrnl.exe");
        assert_eq!(kmods[1].base_name, "ci.dll");

        let kprocs = parsed.walk_kernel_processes(&kdump, None).unwrap();
        assert_eq!(kprocs.len(), 2);
        assert_eq!(kprocs[0].pid, 4);
        assert_eq!(kprocs[0].image_file_name, "System");
        assert_eq!(kprocs[1].pid, 1337);
        assert_eq!(kprocs[1].image_file_name, "vault.exe");
        assert_eq!(kprocs[1].directory_table_base, user_cr3);

        // User VA is unmapped under kernel CR3, but translates cleanly under user process CR3.
        assert!(parsed.read_virtual(&kdump, user_va, secret.len()).is_err());
        assert_eq!(
            parsed
                .read_virtual_with_cr3(
                    &kdump,
                    kprocs[1].directory_table_base,
                    user_va,
                    secret.len()
                )
                .unwrap(),
            secret
        );
    }

    #[test]
    fn kernel_dump_multi_build_profiles_ethread_and_pdb_offsets() {
        for (build, pid, tid, name) in [
            (7601u32, 444u64, 448u64, "win7_app.exe"),
            (19045u32, 888u64, 892u64, "win10_app.exe"),
            (26100u32, 1337u64, 1340u64, "win11_app.exe"),
        ] {
            let raw = build_synthetic_kernel_dump_for_build_x64(build, pid, tid, name);
            let dump = parse_crash_dump(&raw).unwrap();
            let procs = dump.walk_kernel_processes(&raw, None).unwrap();
            assert_eq!(procs.len(), 1);
            assert_eq!(procs[0].pid, pid);
            assert_eq!(procs[0].image_file_name, name);
            let thrs = dump
                .walk_kernel_threads(&raw, procs[0].eprocess_va, None)
                .unwrap();
            assert_eq!(thrs.len(), 1);
            assert_eq!((thrs[0].pid, thrs[0].tid), (pid, tid));
        }

        let dbg = crate::debuginfo::DebugInfo {
            format: "pdb".into(),
            functions: Vec::new(),
            globals: Vec::new(),
            types: vec![
                crate::debuginfo::DebugType {
                    name: "_KPROCESS".into(),
                    kind: "struct".into(),
                    byte_size: Some(0x200),
                    fields: vec![crate::debuginfo::DebugField {
                        name: "DirectoryTableBase".into(),
                        type_name: "u64".into(),
                        offset: Some(0x28),
                        byte_size: Some(8),
                        array_lengths: Vec::new(),
                        bit_size: None,
                    }],
                    variants: Vec::new(),
                    underlying_type: None,
                },
                crate::debuginfo::DebugType {
                    name: "_EPROCESS".into(),
                    kind: "struct".into(),
                    byte_size: Some(0x600),
                    fields: vec![
                        crate::debuginfo::DebugField {
                            name: "UniqueProcessId".into(),
                            type_name: "ptr".into(),
                            offset: Some(0x1D0),
                            byte_size: Some(8),
                            array_lengths: Vec::new(),
                            bit_size: None,
                        },
                        crate::debuginfo::DebugField {
                            name: "ActiveProcessLinks".into(),
                            type_name: "_LIST_ENTRY".into(),
                            offset: Some(0x1D8),
                            byte_size: Some(16),
                            array_lengths: Vec::new(),
                            bit_size: None,
                        },
                        crate::debuginfo::DebugField {
                            name: "ImageFileName".into(),
                            type_name: "str".into(),
                            offset: Some(0x338),
                            byte_size: Some(15),
                            array_lengths: Vec::new(),
                            bit_size: None,
                        },
                    ],
                    variants: Vec::new(),
                    underlying_type: None,
                },
            ],
            source_files: Vec::new(),
            line_rows: Vec::new(),
        };
        let derived = KernelProcessOffsets::from_debug_info(&dbg).unwrap();
        assert_eq!(derived.unique_process_id, 0x1D0);
        assert_eq!(derived.active_process_links, 0x1D8);
        assert_eq!(derived.image_file_name, 0x338);
    }
}

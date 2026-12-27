#![forbid(unsafe_code)]

use super::*;

/// Native-executable fuzz engine main: iterates the rehosted entry with
/// generated inputs, survives faults via the runtime's sigsetjmp recovery,
/// and emits the FAST_FUZZ_SUMMARY/CRASH protocol the Rust side parses.
/// Desktop ELF/Mach-O targets have no bare-metal state machine, so without
/// this the "fuzz engine" was a single-shot program (issue #33).
pub(super) fn generate_native_fuzz_main(
    analysis: &Analysis,
    func_metas: &BTreeMap<u64, ExportedFuncMeta>,
    fr: &FastRehostExportOptions,
) -> (Option<String>, String) {
    let entry_meta = analysis
        .layout
        .entry
        .and_then(|e| func_metas.get(&e))
        .or_else(|| {
            func_metas
                .values()
                .find(|m| matches!(m.original_name.as_str(), "main" | "_main"))
        })
        .or_else(|| func_metas.values().next());
    let Some(meta) = entry_meta else {
        return (
            None,
            "int main(void) { hoz_install_fault_handler(); hoz_init_globals(); return 0; }\n"
                .to_owned(),
        );
    };
    let total = (meta.gp_arity + meta.fp_arity).max(1);

    let mut c = String::new();
    writeln!(c, "#include \"hoz_runtime.h\"").ok();
    writeln!(c, "#include \"hoz_globals.h\"").ok();
    writeln!(c, "#include <stdio.h>").ok();
    writeln!(c, "#include <stdlib.h>").ok();
    writeln!(c, "#include <string.h>").ok();
    writeln!(c, "#include <time.h>\n").ok();
    for m in func_metas.values() {
        writeln!(c, "extern {};", format_c_prototype(m)).ok();
    }
    // Seed corpus + PRNG input generator.
    let seeds: Vec<&Vec<u8>> = fr
        .seed_inputs
        .iter()
        .filter(|s| !s.is_empty())
        .take(24)
        .collect();
    if !seeds.is_empty() {
        let width = seeds.iter().map(|s| s.len()).max().unwrap_or(1);
        c.push_str("static const uint8_t hoz_seed_corpus[][");
        writeln!(c, "{width}] = {{").ok();
        for seed in &seeds {
            c.push_str("  {");
            for (i, b) in seed.iter().enumerate() {
                if i > 0 {
                    c.push(',');
                }
                write!(c, " 0x{b:02X}").ok();
            }
            for _ in seed.len()..width {
                c.push_str(", 0x00");
            }
            writeln!(c, "}},").ok();
        }
        writeln!(c, "}};").ok();
        c.push_str("static const unsigned hoz_seed_lens[] = {");
        for seed in &seeds {
            write!(c, " {},", seed.len()).ok();
        }
        writeln!(c, "}};\n").ok();
    }
    writeln!(
        c,
        r##"
static uint8_t hoz_fuzz_buf[1024];
static char *hoz_argv[2];

static uint64_t hoz_splitmix(uint64_t *s) {{
    *s += 0x9E3779B97F4A7C15ULL;
    uint64_t z = *s;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}}

static unsigned hoz_fuzz_input(unsigned iter) {{
    if (iter < {nseeds}u) {{
        unsigned len = hoz_seed_lens[iter];
        memcpy(hoz_fuzz_buf, hoz_seed_corpus[iter], len);
        return len;
    }}
    uint64_t st = {seed}ULL ^ ((uint64_t)iter * 0xD1B54A32D1835B32ULL);
    (void)hoz_splitmix(&st);
    unsigned len = 1u + (unsigned)(hoz_splitmix(&st) % 512u);
    for (unsigned i = 0u; i < len; ++i) hoz_fuzz_buf[i] = (uint8_t)hoz_splitmix(&st);
    return len;
}}

int main(void) {{
    hoz_install_fault_handler();
    hoz_init_globals();
    hoz_argv[0] = (char *)(void *)hoz_fuzz_buf;
    hoz_argv[1] = NULL;
    struct timespec t0, t1;
    timespec_get(&t0, TIME_UTC);
    uint64_t crashes = 0, iters_done = 0;
    uint64_t seen_addr[32];
    unsigned seen_n = 0;
    for (unsigned iter = 0u; iter < {iters}u; ++iter) {{
        if ({max_seconds}u > 0u && (iter & 255u) == 255u) {{
            struct timespec tnow;
            timespec_get(&tnow, TIME_UTC);
            if ((double)(tnow.tv_sec - t0.tv_sec) + (double)(tnow.tv_nsec - t0.tv_nsec) / 1e9
                > (double){max_seconds}u)
                break;
        }}
        unsigned len = hoz_fuzz_input(iter);
        if (sigsetjmp(hoz_fault_jmp, 1) == 0) {{
            hoz_fault_armed = 1;
            {call}
            hoz_fault_armed = 0;
        }} else {{
            hoz_fault_armed = 0;
            ++crashes;
            int dup = 0;
            for (unsigned i = 0u; i < seen_n; ++i)
                if (seen_addr[i] == hoz_fault_addr64) {{ dup = 1; break; }}
            if (!dup && seen_n < 32u) {{
                seen_addr[seen_n++] = hoz_fault_addr64;
                printf("CRASH 5 %llx %llx %u ",
                    (unsigned long long)hoz_fault_pc,
                    (unsigned long long)hoz_fault_addr64, iter);
                for (unsigned i = 0u; i < len; ++i) printf("%02x", hoz_fuzz_buf[i]);
                printf("\n");
            }}
        }}
        ++iters_done;
        if ((iter & 0xFFFFu) == 0xFFFFu)
            printf("# progress %u crashes=%llu\n", iter + 1u, (unsigned long long)crashes);
    }}
    timespec_get(&t1, TIME_UTC);
    double secs = (double)(t1.tv_sec - t0.tv_sec) + (double)(t1.tv_nsec - t0.tv_nsec) / 1e9;
    if (secs <= 1e-9) secs = 1e-9;
    printf("FAST_FUZZ_SUMMARY %llu %.0f %.1f {corpus} 0 0 0 %llu %u\n",
        (unsigned long long)iters_done, secs * 1000.0, (double)iters_done / secs,
        (unsigned long long)crashes, seen_n);
    return 0;
}}
"##,
        nseeds = seeds.len(),
        seed = fr.seed,
        iters = fr.iterations.max(1) as u32,
        max_seconds = fr.max_seconds,
        corpus = seeds.len(),
        call = if total < 2 {
            // Entry takes no arguments (e.g. bare main(void)).
            format!("(void){}();", meta.c_name)
        } else if fr.arg_buf_va.is_some() {
            // Hybrid/MemoryBuffer harness: (ptr, len, ...)
            let mut args = vec![
                "(uint64_t)(uintptr_t)hoz_fuzz_buf".to_owned(),
                "len".to_owned(),
            ];
            args.resize(total, "0ULL".to_owned());
            format!("(void){}({});", meta.c_name, args.join(", "))
        } else {
            // Whole-image harness: desktop argc/argv convention.
            let mut args = vec![
                "1ULL".to_owned(),
                "(uint64_t)(uintptr_t)hoz_argv".to_owned(),
            ];
            args.resize(total, "0ULL".to_owned());
            format!("(void){}({});", meta.c_name, args.join(", "))
        },
    )
    .ok();
    (Some(meta.c_name.clone()), c)
}

pub(super) fn generate_main_c(
    analysis: &Analysis,
    func_metas: &BTreeMap<u64, ExportedFuncMeta>,
    is_wasm: bool,
    filter_roots: Option<&[u64]>,
) -> (Option<String>, String) {
    let mut c = String::new();
    writeln!(c, "#include \"hoz_runtime.h\"").ok();
    writeln!(c, "#include \"hoz_globals.h\"").ok();
    writeln!(c, "#include <stdio.h>").ok();
    writeln!(c, "#include <stdlib.h>").ok();
    writeln!(c, "#include <string.h>\n").ok();

    for meta in func_metas.values() {
        writeln!(c, "extern {};", format_c_prototype(meta)).ok();
    }
    c.push('\n');

    if is_wasm && let Some(wasm) = analysis.layout.wasm.as_deref() {
        // Exported C wrappers for every Wasm function export
        let mut exported_entries = Vec::new();
        for exp in &wasm.exports {
            if exp.kind == 0
                && let Some(va) = wasm.func_va(exp.index)
                && let Some(meta) = func_metas.get(&va)
            {
                let arity = meta.gp_arity + meta.fp_arity;
                let ft = wasm
                    .func_by_va(va)
                    .and_then(|wf| wasm.func_type(wf.type_idx));
                let is_void = ft.is_some_and(|t| t.results.is_empty());
                let is_i32_ret = ft.is_some_and(|t| t.results.first() == Some(&WasmValType::I32));
                exported_entries.push((exp.name.clone(), meta.clone(), arity, is_void, is_i32_ret));
            }
        }
        if let Some(start_idx) = wasm.start_func
            && let Some(va) = wasm.func_va(start_idx)
            && let Some(meta) = func_metas.get(&va)
        {
            writeln!(
                c,
                "int main(void) {{\n    hoz_install_fault_handler();\n    hoz_init_globals();\n    return (int)(int32_t)(uint32_t){}();\n}}",
                meta.c_name
            )
            .ok();
            return (Some(meta.c_name.clone()), c);
        }

        for (ename, meta, arity, _, _) in &exported_entries {
            let wrap = format!("wasm_export_{}", sanitize_c_ident(ename));
            if *arity == 0 {
                writeln!(c, "uint64_t {wrap}(void) {{ return {}(); }}", meta.c_name).ok();
            } else {
                let ps: Vec<String> = (0..*arity).map(|i| format!("uint64_t a{i}")).collect();
                let args: Vec<String> = (0..*arity).map(|i| format!("a{i}")).collect();
                writeln!(
                    c,
                    "uint64_t {wrap}({}) {{ return {}({}); }}",
                    ps.join(", "),
                    meta.c_name,
                    args.join(", ")
                )
                .ok();
            }
        }
        writeln!(c, "\nint main(int argc, char **argv) {{").ok();
        writeln!(c, "    hoz_init_globals();").ok();
        writeln!(
            c,
            "    if (argc >= 3 && strcmp(argv[1], \"--call\") == 0) {{"
        )
        .ok();
        writeln!(c, "        const char *fn = argv[2];").ok();
        for (ename, meta, arity, is_void, is_i32_ret) in &exported_entries {
            writeln!(c, "        if (strcmp(fn, \"{ename}\") == 0) {{").ok();
            let mut call_args = Vec::new();
            for i in 0..*arity {
                call_args.push(format!(
                    "(argc > {} ? (uint64_t)(int64_t)strtoll(argv[{}], NULL, 0) : 0ULL)",
                    3 + i,
                    3 + i
                ));
            }
            if *is_void {
                writeln!(c, "            {}({});", meta.c_name, call_args.join(", ")).ok();
                writeln!(c, "            printf(\"void\\n\");").ok();
            } else if *is_i32_ret {
                writeln!(
                    c,
                    "            uint64_t res = {}({});",
                    meta.c_name,
                    call_args.join(", ")
                )
                .ok();
                writeln!(
                    c,
                    "            printf(\"%d\\n\", (int)(int32_t)(uint32_t)res);"
                )
                .ok();
            } else {
                writeln!(
                    c,
                    "            uint64_t res = {}({});",
                    meta.c_name,
                    call_args.join(", ")
                )
                .ok();
                writeln!(
                    c,
                    "            printf(\"%lld\\n\", (long long)(int64_t)res);"
                )
                .ok();
            }
            writeln!(c, "            return 0;\n        }}").ok();
        }
        writeln!(c, "        return 2;\n    }}\n    return 0;\n}}").ok();
        return (exported_entries.first().map(|e| e.1.c_name.clone()), c);
    }

    // Native executable entry resolution
    let entry_meta = filter_roots
        .and_then(|roots| roots.iter().find_map(|va| func_metas.get(va)))
        .or_else(|| analysis.layout.entry.and_then(|e| func_metas.get(&e)))
        .or_else(|| {
            func_metas
                .values()
                .find(|m| matches!(m.original_name.as_str(), "main" | "_main"))
        })
        .or_else(|| func_metas.values().next());

    if let Some(meta) = entry_meta {
        let total = meta.gp_arity + meta.fp_arity;
        let mut call_args = Vec::with_capacity(total);
        for i in 0..total {
            match i {
                0 => call_args.push("(uint64_t)(int64_t)argc".to_owned()),
                1 => call_args.push("(uint64_t)(uintptr_t)argv".to_owned()),
                _ => call_args.push("0ULL".to_owned()),
            }
        }
        writeln!(c, "int main(int argc, char **argv) {{").ok();
        if total == 0 {
            writeln!(c, "    (void)argc; (void)argv;").ok();
        } else if total == 1 {
            writeln!(c, "    (void)argv;").ok();
        }
        writeln!(c, "    hoz_install_fault_handler();").ok();
        writeln!(c, "    hoz_init_globals();").ok();
        if meta.returns_void {
            writeln!(c, "    {}({});", meta.c_name, call_args.join(", ")).ok();
            writeln!(c, "    return 0;").ok();
        } else {
            writeln!(
                c,
                "    return (int)(int32_t)(uint32_t){}({});",
                meta.c_name,
                call_args.join(", ")
            )
            .ok();
        }
        writeln!(c, "}}").ok();
        (Some(meta.c_name.clone()), c)
    } else {
        writeln!(
            c,
            "int main(void) {{\n    hoz_install_fault_handler();\n    hoz_init_globals();\n    return 0;\n}}"
        )
        .ok();
        (None, c)
    }
}

pub(super) fn generate_makefile(target_name: &str) -> String {
    format!(
        "CC ?= cc\nCFLAGS ?= -std=c11 -O2 -Wall -Wno-unused-variable -Wno-unused-label -Wno-unused-function -Wno-unused-but-set-variable -Wno-format-security\nLDFLAGS ?= -lm\nTARGET = {target_name}\nSRCS = main.c funcs.c hoz_globals.c\n\nall: $(TARGET)\n\n$(TARGET): $(SRCS) hoz_runtime.h hoz_globals.h hoz_imports.h\n\t$(CC) $(CFLAGS) $(SRCS) -o $(TARGET) $(LDFLAGS)\n\nclean:\n\trm -f $(TARGET)\n"
    )
}

pub(super) fn generate_runtime_h(little_endian: bool) -> String {
    let bswap_branch = if little_endian { "0" } else { "1" };
    format!(
        r#"#ifndef HOZ_RUNTIME_H
#define HOZ_RUNTIME_H

#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif
#if !defined(_POSIX_C_SOURCE) && !defined(__APPLE__)
#define _POSIX_C_SOURCE 200809L
#endif
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE 1
#endif

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <signal.h>
#include <setjmp.h>
#ifdef __linux__
#include <ucontext.h>
#endif
#include <math.h>

#define HOZ_BIG_ENDIAN {bswap_branch}

#if defined(__GNUC__) || defined(__clang__)
#define HOZ_RT_UNUSED __attribute__((unused))
#else
#define HOZ_RT_UNUSED
#endif

/* Synthetic TLS block: %fs/%gs-relative accesses seed their base register
 * with HOZ_TLS_BASE instead of 0 (issue #21). */
static HOZ_RT_UNUSED uint64_t hoz_tls_block[1024];
#define HOZ_TLS_BASE ((uint64_t)(uintptr_t)(hoz_tls_block))

/* Fault recovery: fuzz engines arm this so one bad input cannot kill the
 * whole run; the handler records the fault and longjmps back (issue #33). */
static sigjmp_buf hoz_fault_jmp;
static volatile int hoz_fault_armed = 0;
static uint64_t hoz_fault_pc = 0;
static uint64_t hoz_fault_addr64 = 0;

/* Fault diagnostics: report the offending address instead of dying with a
 * bare host SIGSEGV when rehosted code touches an unmaterialised region. */
static HOZ_RT_UNUSED void hoz_fault_handler(int sig, siginfo_t *info, void *uctx) {{
    (void)sig;
#ifdef __linux__
    ucontext_t *uc = (ucontext_t *)uctx;
#else
    (void)uctx;
#endif
    if (hoz_fault_armed) {{
        hoz_fault_addr64 = (uint64_t)(uintptr_t)info->si_addr;
#ifdef __linux__
        hoz_fault_pc = (uint64_t)uc->uc_mcontext.gregs[REG_RIP];
#endif
        siglongjmp(hoz_fault_jmp, 1);
    }}
    fprintf(stderr,
        "hoz: rehosted code faulted at %p - unmaterialised frame/TLS/heap access\n",
        (void *)info->si_addr);
    exit(70);
}}
static inline void hoz_install_fault_handler(void) {{
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = hoz_fault_handler;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);
}}

typedef struct {{
    uint64_t lo;
    uint64_t hi;
}} hoz_u128;

static inline hoz_u128 hoz_u128_zero(void) {{ hoz_u128 r = {{0ULL, 0ULL}}; return r; }}
static inline hoz_u128 hoz_u128_from_u64(uint64_t v) {{ hoz_u128 r = {{v, 0ULL}}; return r; }}
static inline uint64_t hoz_u128_to_u64(hoz_u128 v) {{ return v.lo; }}

static inline uint16_t hoz_bswap16_raw(uint16_t v) {{ return (uint16_t)((v >> 8) | (v << 8)); }}
static inline uint32_t hoz_bswap32_raw(uint32_t v) {{
    return ((v & 0x000000FFu) << 24) | ((v & 0x0000FF00u) << 8) |
           ((v & 0x00FF0000u) >> 8) | ((v & 0xFF000000u) >> 24);
}}
static inline uint64_t hoz_bswap64_raw(uint64_t v) {{
    return ((uint64_t)hoz_bswap32_raw((uint32_t)v) << 32) |
           (uint64_t)hoz_bswap32_raw((uint32_t)(v >> 32));
}}

static inline uint64_t hoz_load_u8(uintptr_t addr) {{
    uint8_t v = 0; memcpy(&v, (const void *)addr, 1); return (uint64_t)v;
}}
static inline uint64_t hoz_load_u16(uintptr_t addr) {{
    uint16_t v = 0; memcpy(&v, (const void *)addr, 2);
    if (HOZ_BIG_ENDIAN) v = hoz_bswap16_raw(v);
    return (uint64_t)v;
}}
static inline uint64_t hoz_load_u32(uintptr_t addr) {{
    uint32_t v = 0; memcpy(&v, (const void *)addr, 4);
    if (HOZ_BIG_ENDIAN) v = hoz_bswap32_raw(v);
    return (uint64_t)v;
}}
static inline uint64_t hoz_load_u64(uintptr_t addr) {{
    uint64_t v = 0; memcpy(&v, (const void *)addr, 8);
    if (HOZ_BIG_ENDIAN) v = hoz_bswap64_raw(v);
    return v;
}}
static inline hoz_u128 hoz_load_u128(uintptr_t addr) {{
    hoz_u128 v;
    v.lo = hoz_load_u64(addr);
    v.hi = hoz_load_u64(addr + 8u);
    if (HOZ_BIG_ENDIAN) {{ uint64_t t = v.lo; v.lo = v.hi; v.hi = t; }}
    return v;
}}

static inline void hoz_store_u8(uintptr_t addr, uint64_t val) {{
    uint8_t v = (uint8_t)val; memcpy((void *)addr, &v, 1);
}}
static inline void hoz_store_u16(uintptr_t addr, uint64_t val) {{
    uint16_t v = (uint16_t)val;
    if (HOZ_BIG_ENDIAN) v = hoz_bswap16_raw(v);
    memcpy((void *)addr, &v, 2);
}}
static inline void hoz_store_u32(uintptr_t addr, uint64_t val) {{
    uint32_t v = (uint32_t)val;
    if (HOZ_BIG_ENDIAN) v = hoz_bswap32_raw(v);
    memcpy((void *)addr, &v, 4);
}}
static inline void hoz_store_u64(uintptr_t addr, uint64_t val) {{
    uint64_t v = val;
    if (HOZ_BIG_ENDIAN) v = hoz_bswap64_raw(v);
    memcpy((void *)addr, &v, 8);
}}
static inline void hoz_store_u128(uintptr_t addr, hoz_u128 val) {{
    if (HOZ_BIG_ENDIAN) {{
        hoz_store_u64(addr, val.hi);
        hoz_store_u64(addr + 8u, val.lo);
    }} else {{
        hoz_store_u64(addr, val.lo);
        hoz_store_u64(addr + 8u, val.hi);
    }}
}}

static inline uint64_t hoz_shl32(uint64_t a, uint64_t b) {{ return (uint64_t)((uint32_t)a << ((uint32_t)b & 31u)); }}
static inline uint64_t hoz_shl64(uint64_t a, uint64_t b) {{ return a << ((uint32_t)b & 63u); }}
static inline uint64_t hoz_shl16(uint64_t a, uint64_t b) {{ return (uint64_t)(uint16_t)((uint16_t)a << ((uint32_t)b & 15u)); }}
static inline uint64_t hoz_shl8(uint64_t a, uint64_t b) {{ return (uint64_t)(uint8_t)((uint8_t)a << ((uint32_t)b & 7u)); }}

static inline uint64_t hoz_lshr32(uint64_t a, uint64_t b) {{ return (uint64_t)((uint32_t)a >> ((uint32_t)b & 31u)); }}
static inline uint64_t hoz_lshr64(uint64_t a, uint64_t b) {{ return a >> ((uint32_t)b & 63u); }}
static inline uint64_t hoz_lshr16(uint64_t a, uint64_t b) {{ return (uint64_t)(uint16_t)((uint16_t)a >> ((uint32_t)b & 15u)); }}
static inline uint64_t hoz_lshr8(uint64_t a, uint64_t b) {{ return (uint64_t)(uint8_t)((uint8_t)a >> ((uint32_t)b & 7u)); }}

static inline uint64_t hoz_ashr64(uint64_t a, uint64_t b) {{
    uint32_t s = (uint32_t)b & 63u;
    if (s == 0u) return a;
    if ((a >> 63) == 0ULL) return a >> s;
    return (a >> s) | (~0ULL << (64u - s));
}}
static inline uint64_t hoz_ashr32(uint64_t a, uint64_t b) {{
    uint32_t s = (uint32_t)b & 31u;
    uint32_t u = (uint32_t)a;
    if (s == 0u) return (uint64_t)u;
    if ((u >> 31) == 0u) return (uint64_t)(u >> s);
    return (uint64_t)((u >> s) | (~0u << (32u - s)));
}}
static inline uint64_t hoz_ashr16(uint64_t a, uint64_t b) {{ return (uint64_t)(uint16_t)hoz_ashr32((uint64_t)(int32_t)(int16_t)(uint16_t)a, (uint32_t)b & 15u); }}
static inline uint64_t hoz_ashr8(uint64_t a, uint64_t b) {{ return (uint64_t)(uint8_t)hoz_ashr32((uint64_t)(int32_t)(int8_t)(uint8_t)a, (uint32_t)b & 7u); }}

static inline uint64_t hoz_udiv32(uint64_t a, uint64_t b) {{ uint32_t d = (uint32_t)b; return d ? (uint64_t)((uint32_t)a / d) : 0ULL; }}
static inline uint64_t hoz_udiv64(uint64_t a, uint64_t b) {{ return b ? (a / b) : 0ULL; }}
static inline uint64_t hoz_udiv16(uint64_t a, uint64_t b) {{ return hoz_udiv32((uint16_t)a, (uint16_t)b); }}
static inline uint64_t hoz_udiv8(uint64_t a, uint64_t b) {{ return hoz_udiv32((uint8_t)a, (uint8_t)b); }}

static inline uint64_t hoz_urem32(uint64_t a, uint64_t b) {{ uint32_t d = (uint32_t)b; return d ? (uint64_t)((uint32_t)a % d) : 0ULL; }}
static inline uint64_t hoz_urem64(uint64_t a, uint64_t b) {{ return b ? (a % b) : 0ULL; }}
static inline uint64_t hoz_urem16(uint64_t a, uint64_t b) {{ return hoz_urem32((uint16_t)a, (uint16_t)b); }}
static inline uint64_t hoz_urem8(uint64_t a, uint64_t b) {{ return hoz_urem32((uint8_t)a, (uint8_t)b); }}

static inline uint64_t hoz_sdiv32(uint64_t a, uint64_t b) {{
    int32_t sa = (int32_t)(uint32_t)a, sb = (int32_t)(uint32_t)b;
    if (sb == 0) return 0ULL;
    if (sa == INT32_MIN && sb == -1) return (uint64_t)(uint32_t)sa;
    return (uint64_t)(uint32_t)(sa / sb);
}}
static inline uint64_t hoz_sdiv64(uint64_t a, uint64_t b) {{
    int64_t sa = (int64_t)a, sb = (int64_t)b;
    if (sb == 0) return 0ULL;
    if (sa == INT64_MIN && sb == -1) return (uint64_t)sa;
    return (uint64_t)(sa / sb);
}}
static inline uint64_t hoz_sdiv16(uint64_t a, uint64_t b) {{ return (uint64_t)(uint16_t)(int16_t)hoz_sdiv32((uint64_t)(uint32_t)(int32_t)(int16_t)(uint16_t)a, (uint64_t)(uint32_t)(int32_t)(int16_t)(uint16_t)b); }}
static inline uint64_t hoz_sdiv8(uint64_t a, uint64_t b) {{ return (uint64_t)(uint8_t)(int8_t)hoz_sdiv32((uint64_t)(uint32_t)(int32_t)(int8_t)(uint8_t)a, (uint64_t)(uint32_t)(int32_t)(int8_t)(uint8_t)b); }}

static inline uint64_t hoz_srem32(uint64_t a, uint64_t b) {{
    int32_t sa = (int32_t)(uint32_t)a, sb = (int32_t)(uint32_t)b;
    if (sb == 0 || (sa == INT32_MIN && sb == -1)) return 0ULL;
    return (uint64_t)(uint32_t)(sa % sb);
}}
static inline uint64_t hoz_srem64(uint64_t a, uint64_t b) {{
    int64_t sa = (int64_t)a, sb = (int64_t)b;
    if (sb == 0 || (sa == INT64_MIN && sb == -1)) return 0ULL;
    return (uint64_t)(sa % sb);
}}
static inline uint64_t hoz_srem16(uint64_t a, uint64_t b) {{ return (uint64_t)(uint16_t)(int16_t)hoz_srem32((uint64_t)(uint32_t)(int32_t)(int16_t)(uint16_t)a, (uint64_t)(uint32_t)(int32_t)(int16_t)(uint16_t)b); }}
static inline uint64_t hoz_srem8(uint64_t a, uint64_t b) {{ return (uint64_t)(uint8_t)(int8_t)hoz_srem32((uint64_t)(uint32_t)(int32_t)(int8_t)(uint8_t)a, (uint64_t)(uint32_t)(int32_t)(int8_t)(uint8_t)b); }}

static inline uint64_t hoz_umulh_u32(uint64_t a, uint64_t b) {{
    return ((uint64_t)(uint32_t)a * (uint64_t)(uint32_t)b) >> 32;
}}
static inline uint64_t hoz_smulh_i32(uint64_t a, uint64_t b) {{
    int64_t p = (int64_t)(int32_t)(uint32_t)a * (int64_t)(int32_t)(uint32_t)b;
    return (uint64_t)(uint32_t)(p >> 32);
}}
static inline uint64_t hoz_umulh_u64(uint64_t a, uint64_t b) {{
    uint64_t a0 = (uint32_t)a, a1 = a >> 32, b0 = (uint32_t)b, b1 = b >> 32;
    uint64_t p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
    uint64_t mid = (p00 >> 32) + (uint32_t)p01 + (uint32_t)p10;
    return p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
}}
static inline uint64_t hoz_smulh_i64(uint64_t a, uint64_t b) {{
    uint64_t hi = hoz_umulh_u64(a, b);
    if ((int64_t)a < 0) hi -= b;
    if ((int64_t)b < 0) hi -= a;
    return hi;
}}

static inline uint64_t hoz_carry_out_u8(uint64_t a, uint64_t b) {{ return (((uint16_t)(uint8_t)a + (uint16_t)(uint8_t)b) > 0xFFu) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_carry_out_u16(uint64_t a, uint64_t b) {{ return (((uint32_t)(uint16_t)a + (uint32_t)(uint16_t)b) > 0xFFFFu) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_carry_out_u32(uint64_t a, uint64_t b) {{ return (((uint64_t)(uint32_t)a + (uint64_t)(uint32_t)b) > 0xFFFFFFFFULL) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_carry_out_u64(uint64_t a, uint64_t b) {{ return (a + b < a) ? 1ULL : 0ULL; }}

static inline uint64_t hoz_insert_bits(uint64_t dst, uint64_t val, uint64_t off, uint32_t width) {{
    uint32_t sh = (uint32_t)(off & 63ULL);
    uint64_t mask = (width >= 64u) ? ~0ULL : ((1ULL << width) - 1ULL);
    return (dst & ~(mask << sh)) | ((val & mask) << sh);
}}

static inline uint64_t hoz_clz32(uint64_t x) {{ uint32_t u = (uint32_t)x; uint64_t c = 0; if (!u) return 32ULL; while ((u & 0x80000000u) == 0u) {{ c++; u <<= 1; }} return c; }}
static inline uint64_t hoz_clz64(uint64_t x) {{ uint64_t c = 0; if (!x) return 64ULL; while ((x & (1ULL << 63)) == 0ULL) {{ c++; x <<= 1; }} return c; }}
static inline uint64_t hoz_ctz32(uint64_t x) {{ uint32_t u = (uint32_t)x; uint64_t c = 0; if (!u) return 32ULL; while ((u & 1u) == 0u) {{ c++; u >>= 1; }} return c; }}
static inline uint64_t hoz_ctz64(uint64_t x) {{ uint64_t c = 0; if (!x) return 64ULL; while ((x & 1ULL) == 0ULL) {{ c++; x >>= 1; }} return c; }}
static inline uint64_t hoz_popcnt32(uint64_t x) {{ uint32_t u = (uint32_t)x; uint64_t c = 0; while (u) {{ c += u & 1u; u >>= 1; }} return c; }}
static inline uint64_t hoz_popcnt64(uint64_t x) {{ uint64_t c = 0; while (x) {{ c += x & 1ULL; x >>= 1; }} return c; }}
static inline uint64_t hoz_rotl32(uint64_t x, uint64_t r) {{ uint32_t u = (uint32_t)x, s = (uint32_t)r & 31u; return s ? (uint64_t)((u << s) | (u >> (32u - s))) : (uint64_t)u; }}
static inline uint64_t hoz_rotr32(uint64_t x, uint64_t r) {{ uint32_t u = (uint32_t)x, s = (uint32_t)r & 31u; return s ? (uint64_t)((u >> s) | (u << (32u - s))) : (uint64_t)u; }}
static inline uint64_t hoz_rotl64(uint64_t x, uint64_t r) {{ uint32_t s = (uint32_t)r & 63u; return s ? ((x << s) | (x >> (64u - s))) : x; }}
static inline uint64_t hoz_rotr64(uint64_t x, uint64_t r) {{ uint32_t s = (uint32_t)r & 63u; return s ? ((x >> s) | (x << (64u - s))) : x; }}
static inline uint64_t hoz_rbit32(uint64_t x) {{ uint32_t u = (uint32_t)x, r = 0; for (int i = 0; i < 32; i++) {{ r = (r << 1) | (u & 1u); u >>= 1; }} return (uint64_t)r; }}
static inline uint64_t hoz_rbit64(uint64_t x) {{ uint64_t r = 0; for (int i = 0; i < 64; i++) {{ r = (r << 1) | (x & 1ULL); x >>= 1; }} return r; }}
static inline uint64_t hoz_bswap16(uint64_t x) {{ return (uint64_t)hoz_bswap16_raw((uint16_t)x); }}
static inline uint64_t hoz_bswap32(uint64_t x) {{ return (uint64_t)hoz_bswap32_raw((uint32_t)x); }}
static inline uint64_t hoz_bswap64(uint64_t x) {{ return hoz_bswap64_raw(x); }}

static inline float hoz_f32_from_bits(uint64_t v) {{ uint32_t u = (uint32_t)v; float f = 0.0f; memcpy(&f, &u, 4); return f; }}
static inline uint64_t hoz_f32_to_bits(float f) {{ uint32_t u = 0; memcpy(&u, &f, 4); return (uint64_t)u; }}
static inline double hoz_f64_from_bits(uint64_t v) {{ double d = 0.0; memcpy(&d, &v, 8); return d; }}
static inline uint64_t hoz_f64_to_bits(double d) {{ uint64_t u = 0; memcpy(&u, &d, 8); return u; }}
static inline uint64_t hoz_fadd32(uint64_t a, uint64_t b) {{ return hoz_f32_to_bits(hoz_f32_from_bits(a) + hoz_f32_from_bits(b)); }}
static inline uint64_t hoz_fsub32(uint64_t a, uint64_t b) {{ return hoz_f32_to_bits(hoz_f32_from_bits(a) - hoz_f32_from_bits(b)); }}
static inline uint64_t hoz_fmul32(uint64_t a, uint64_t b) {{ return hoz_f32_to_bits(hoz_f32_from_bits(a) * hoz_f32_from_bits(b)); }}
static inline uint64_t hoz_fdiv32(uint64_t a, uint64_t b) {{ return hoz_f32_to_bits(hoz_f32_from_bits(a) / hoz_f32_from_bits(b)); }}
static inline uint64_t hoz_fadd64(uint64_t a, uint64_t b) {{ return hoz_f64_to_bits(hoz_f64_from_bits(a) + hoz_f64_from_bits(b)); }}
static inline uint64_t hoz_fsub64(uint64_t a, uint64_t b) {{ return hoz_f64_to_bits(hoz_f64_from_bits(a) - hoz_f64_from_bits(b)); }}
static inline uint64_t hoz_fmul64(uint64_t a, uint64_t b) {{ return hoz_f64_to_bits(hoz_f64_from_bits(a) * hoz_f64_from_bits(b)); }}
static inline uint64_t hoz_fdiv64(uint64_t a, uint64_t b) {{ return hoz_f64_to_bits(hoz_f64_from_bits(a) / hoz_f64_from_bits(b)); }}
static inline uint64_t hoz_fcmp32(uint64_t a, uint64_t b, int code) {{
    float fa = hoz_f32_from_bits(a), fb = hoz_f32_from_bits(b);
    switch (code) {{
        case 0: return (uint64_t)(fa == fb);
        case 1: return (uint64_t)(fa != fb);
        case 2: return (uint64_t)(fa < fb);
        case 3: return (uint64_t)(fa <= fb);
        case 4: return (uint64_t)(fa > fb);
        case 5: return (uint64_t)(fa >= fb);
        case 6: return (uint64_t)isunordered(fa, fb);
        case 7: return (uint64_t)(!isunordered(fa, fb));
        default: return 0ULL;
    }}
}}
static inline uint64_t hoz_fcmp64(uint64_t a, uint64_t b, int code) {{
    double da = hoz_f64_from_bits(a), db = hoz_f64_from_bits(b);
    switch (code) {{
        case 0: return (uint64_t)(da == db);
        case 1: return (uint64_t)(da != db);
        case 2: return (uint64_t)(da < db);
        case 3: return (uint64_t)(da <= db);
        case 4: return (uint64_t)(da > db);
        case 5: return (uint64_t)(da >= db);
        case 6: return (uint64_t)isunordered(da, db);
        case 7: return (uint64_t)(!isunordered(da, db));
        default: return 0ULL;
    }}
}}
static inline uint64_t hoz_i2f32(uint64_t a) {{ return hoz_f32_to_bits((float)(int64_t)a); }}
static inline uint64_t hoz_u2f32(uint64_t a) {{ return hoz_f32_to_bits((float)a); }}
static inline uint64_t hoz_i2f64(uint64_t a) {{ return hoz_f64_to_bits((double)(int64_t)a); }}
static inline uint64_t hoz_u2f64(uint64_t a) {{ return hoz_f64_to_bits((double)a); }}
static inline uint64_t hoz_f2i32(uint64_t a) {{ return (uint64_t)(int64_t)hoz_f32_from_bits(a); }}
static inline uint64_t hoz_f2u32(uint64_t a) {{ return (uint64_t)hoz_f32_from_bits(a); }}
static inline uint64_t hoz_f2i64(uint64_t a) {{ return (uint64_t)(int64_t)hoz_f64_from_bits(a); }}
static inline uint64_t hoz_f2u64(uint64_t a) {{ return (uint64_t)hoz_f64_from_bits(a); }}

static inline uint64_t hoz_x86_div8(uint64_t lo, uint64_t hi, uint64_t div) {{
    uint16_t d = (uint8_t)div; if (!d) return 0ULL;
    uint16_t num = (uint16_t)(((uint8_t)hi << 8) | (uint8_t)lo);
    return (uint64_t)((uint8_t)(num / d)) | ((uint64_t)((uint8_t)(num % d)) << 8);
}}
static inline uint64_t hoz_x86_idiv8(uint64_t lo, uint64_t hi, uint64_t div) {{
    int16_t d = (int8_t)(uint8_t)div; if (!d) return 0ULL;
    int16_t num = (int16_t)(((uint16_t)(uint8_t)hi << 8) | (uint8_t)lo);
    return (uint64_t)((uint8_t)(num / d)) | ((uint64_t)((uint8_t)(num % d)) << 8);
}}
static inline uint64_t hoz_x86_div16(uint64_t lo, uint64_t hi, uint64_t div) {{
    uint32_t d = (uint16_t)div; if (!d) return 0ULL;
    uint32_t num = ((uint32_t)(uint16_t)hi << 16) | (uint16_t)lo;
    return (uint64_t)((uint16_t)(num / d)) | ((uint64_t)((uint16_t)(num % d)) << 16);
}}
static inline uint64_t hoz_x86_idiv16(uint64_t lo, uint64_t hi, uint64_t div) {{
    int32_t d = (int16_t)(uint16_t)div; if (!d) return 0ULL;
    int32_t num = (int32_t)(((uint32_t)(uint16_t)hi << 16) | (uint16_t)lo);
    return (uint64_t)((uint16_t)(num / d)) | ((uint64_t)((uint16_t)(num % d)) << 16);
}}
static inline uint64_t hoz_x86_div32(uint64_t lo, uint64_t hi, uint64_t div) {{
    uint64_t d = (uint32_t)div; if (!d) return 0ULL;
    uint64_t num = ((uint64_t)(uint32_t)hi << 32) | (uint32_t)lo;
    return (uint64_t)((uint32_t)(num / d)) | ((uint64_t)((uint32_t)(num % d)) << 32);
}}
static inline uint64_t hoz_x86_idiv32(uint64_t lo, uint64_t hi, uint64_t div) {{
    int64_t d = (int32_t)(uint32_t)div; if (!d) return 0ULL;
    int64_t num = (int64_t)(((uint64_t)(uint32_t)hi << 32) | (uint32_t)lo);
    return (uint64_t)((uint32_t)(num / d)) | ((uint64_t)((uint32_t)(num % d)) << 32);
}}
static inline hoz_u128 hoz_x86_div64(uint64_t lo, uint64_t hi, uint64_t div) {{
    hoz_u128 r = {{0ULL, 0ULL}};
    if (div == 0ULL) return r;
    if (hi == 0ULL) {{ r.lo = lo / div; r.hi = lo % div; return r; }}
    uint64_t rem = hi, quot = 0ULL;
    for (int i = 63; i >= 0; i--) {{
        uint64_t carry = rem >> 63;
        rem = (rem << 1) | ((lo >> i) & 1ULL);
        if (carry || rem >= div) {{ rem -= div; quot |= (1ULL << i); }}
    }}
    r.lo = quot; r.hi = rem; return r;
}}
static inline hoz_u128 hoz_x86_idiv64(uint64_t lo, uint64_t hi, uint64_t div) {{
    hoz_u128 r = {{0ULL, 0ULL}};
    int64_t sd = (int64_t)div;
    if (sd == 0) return r;
    bool neg_num = ((hi >> 63) != 0ULL);
    bool neg_div = (sd < 0);
    uint64_t u_lo = lo, u_hi = hi;
    if (neg_num) {{ u_lo = ~u_lo + 1ULL; u_hi = ~u_hi + (u_lo == 0ULL ? 1ULL : 0ULL); }}
    uint64_t u_div = neg_div ? (uint64_t)(-(sd + 1)) + 1ULL : (uint64_t)sd;
    hoz_u128 ur = hoz_x86_div64(u_lo, u_hi, u_div);
    r.lo = (neg_num != neg_div) ? (uint64_t)(-(int64_t)ur.lo) : ur.lo;
    r.hi = neg_num ? (uint64_t)(-(int64_t)ur.hi) : ur.hi;
    return r;
}}

/* ARM64 NZCV helpers */
static inline uint64_t hoz_arm64_add_flags(uint64_t a, uint64_t b, int bits) {{
    uint64_t mask = (bits == 32) ? 0xFFFFFFFFULL : ~0ULL;
    uint64_t sign = (bits == 32) ? 0x80000000ULL : (1ULL << 63);
    a &= mask; b &= mask;
    uint64_t res = (a + b) & mask;
    uint64_t n = (res & sign) ? 8ULL : 0ULL;
    uint64_t z = (res == 0ULL) ? 4ULL : 0ULL;
    uint64_t c = (res < a) ? 2ULL : 0ULL;
    uint64_t v = (((a ^ res) & (b ^ res) & sign) != 0ULL) ? 1ULL : 0ULL;
    return n | z | c | v;
}}
static inline uint64_t hoz_arm64_sub_flags(uint64_t a, uint64_t b, int bits) {{
    uint64_t mask = (bits == 32) ? 0xFFFFFFFFULL : ~0ULL;
    uint64_t sign = (bits == 32) ? 0x80000000ULL : (1ULL << 63);
    a &= mask; b &= mask;
    uint64_t res = (a - b) & mask;
    uint64_t n = (res & sign) ? 8ULL : 0ULL;
    uint64_t z = (res == 0ULL) ? 4ULL : 0ULL;
    uint64_t c = (a >= b) ? 2ULL : 0ULL;
    uint64_t v = (((a ^ b) & (a ^ res) & sign) != 0ULL) ? 1ULL : 0ULL;
    return n | z | c | v;
}}
static inline uint64_t hoz_arm64_and_flags(uint64_t a, uint64_t b, int bits) {{
    uint64_t mask = (bits == 32) ? 0xFFFFFFFFULL : ~0ULL;
    uint64_t sign = (bits == 32) ? 0x80000000ULL : (1ULL << 63);
    uint64_t res = (a & b) & mask;
    return ((res & sign) ? 8ULL : 0ULL) | ((res == 0ULL) ? 4ULL : 0ULL);
}}
static inline uint64_t hoz_arm64_bics_flags(uint64_t a, uint64_t b, int bits) {{
    return hoz_arm64_and_flags(a, ~b, bits);
}}
static inline uint64_t hoz_arm64_fcmp_flags(uint64_t a, uint64_t b, int bits) {{
    if (bits == 32) {{
        float fa = hoz_f32_from_bits(a), fb = hoz_f32_from_bits(b);
        if (isnan(fa) || isnan(fb)) return 3ULL;
        if (fa < fb) return 8ULL;
        if (fa == fb) return 6ULL;
        return 2ULL;
    }} else {{
        double da = hoz_f64_from_bits(a), db = hoz_f64_from_bits(b);
        if (isnan(da) || isnan(db)) return 3ULL;
        if (da < db) return 8ULL;
        if (da == db) return 6ULL;
        return 2ULL;
    }}
}}
static inline uint64_t hoz_arm64_unknown_flags(uint64_t a, uint64_t b, int bits) {{ (void)a; (void)b; (void)bits; return 0ULL; }}
static inline uint64_t hoz_arm64_eq(uint64_t f) {{ return (f & 4ULL) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_arm64_ne(uint64_t f) {{ return (f & 4ULL) ? 0ULL : 1ULL; }}
static inline uint64_t hoz_arm64_hs(uint64_t f) {{ return (f & 2ULL) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_arm64_lo(uint64_t f) {{ return (f & 2ULL) ? 0ULL : 1ULL; }}
static inline uint64_t hoz_arm64_mi(uint64_t f) {{ return (f & 8ULL) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_arm64_pl(uint64_t f) {{ return (f & 8ULL) ? 0ULL : 1ULL; }}
static inline uint64_t hoz_arm64_vs(uint64_t f) {{ return (f & 1ULL) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_arm64_vc(uint64_t f) {{ return (f & 1ULL) ? 0ULL : 1ULL; }}
static inline uint64_t hoz_arm64_hi(uint64_t f) {{ return ((f & 2ULL) && !(f & 4ULL)) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_arm64_ls(uint64_t f) {{ return (!(f & 2ULL) || (f & 4ULL)) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_arm64_ge(uint64_t f) {{ return (((f >> 3) & 1ULL) == (f & 1ULL)) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_arm64_lt(uint64_t f) {{ return (((f >> 3) & 1ULL) != (f & 1ULL)) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_arm64_gt(uint64_t f) {{ return (!(f & 4ULL) && (((f >> 3) & 1ULL) == (f & 1ULL))) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_arm64_le(uint64_t f) {{ return ((f & 4ULL) || (((f >> 3) & 1ULL) != (f & 1ULL))) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_arm64_al(uint64_t f) {{ (void)f; return 1ULL; }}

/* x86 EFLAGS helpers matching zeus-ir/src/x86.rs bit layout (C=0, P=1, A=2, Z=3, S=4, O=5) */
static inline uint64_t hoz_x86_szp(uint64_t v, int bits) {{
    uint64_t mask = (bits == 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    uint64_t sign = 1ULL << (bits - 1);
    v &= mask;
    uint64_t z = (v == 0ULL) ? 8ULL : 0ULL;
    uint64_t s = (v & sign) ? 16ULL : 0ULL;
    uint8_t b = (uint8_t)v;
    b ^= b >> 4; b ^= b >> 2; b ^= b >> 1;
    uint64_t p = ((b & 1u) == 0u) ? 2ULL : 0ULL;
    return z | s | p;
}}
static inline uint64_t hoz_x86_add_flags(uint64_t a, uint64_t b, int bits, uint64_t extra) {{
    (void)extra;
    uint64_t mask = (bits == 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    uint64_t sign = 1ULL << (bits - 1);
    a &= mask; b &= mask;
    uint64_t res = (a + b) & mask;
    uint64_t cf = (res < a) ? 1ULL : 0ULL;
    uint64_t of = ((~(a ^ b) & (a ^ res) & sign) != 0ULL) ? 32ULL : 0ULL;
    return hoz_x86_szp(res, bits) | cf | of;
}}
static inline uint64_t hoz_x86_sub_flags(uint64_t a, uint64_t b, int bits, uint64_t extra) {{
    (void)extra;
    uint64_t mask = (bits == 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    uint64_t sign = 1ULL << (bits - 1);
    a &= mask; b &= mask;
    uint64_t res = (a - b) & mask;
    uint64_t cf = (a < b) ? 1ULL : 0ULL;
    uint64_t of = (((a ^ b) & (a ^ res) & sign) != 0ULL) ? 32ULL : 0ULL;
    return hoz_x86_szp(res, bits) | cf | of;
}}
static inline uint64_t hoz_x86_adc_flags(uint64_t a, uint64_t b, int bits, uint64_t extra) {{
    return hoz_x86_add_flags(a, b + (extra & 1ULL), bits, extra);
}}
static inline uint64_t hoz_x86_sbb_flags(uint64_t a, uint64_t b, int bits, uint64_t extra) {{
    return hoz_x86_sub_flags(a, b + (extra & 1ULL), bits, extra);
}}
static inline uint64_t hoz_x86_inc_flags(uint64_t a, uint64_t b, int bits, uint64_t extra) {{
    return (hoz_x86_add_flags(a, b, bits, extra) & ~1ULL) | (extra & 1ULL);
}}
static inline uint64_t hoz_x86_dec_flags(uint64_t a, uint64_t b, int bits, uint64_t extra) {{
    return (hoz_x86_sub_flags(a, b, bits, extra) & ~1ULL) | (extra & 1ULL);
}}
static inline uint64_t hoz_x86_and_flags(uint64_t a, uint64_t b, int bits, uint64_t extra) {{ (void)extra; return hoz_x86_szp(a & b, bits); }}
static inline uint64_t hoz_x86_or_flags(uint64_t a, uint64_t b, int bits, uint64_t extra) {{ (void)extra; return hoz_x86_szp(a | b, bits); }}
static inline uint64_t hoz_x86_xor_flags(uint64_t a, uint64_t b, int bits, uint64_t extra) {{ (void)extra; return hoz_x86_szp(a ^ b, bits); }}
static inline uint64_t hoz_x86_shl_flags(uint64_t a, uint64_t b, int bits, uint64_t extra) {{
    uint32_t c = (uint32_t)b & ((bits == 64) ? 63u : 31u);
    if (!c) return extra;
    uint64_t mask = (bits == 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    uint64_t res = ((a & mask) << c) & mask;
    uint64_t cf = (c <= (uint32_t)bits) ? (((a >> (bits - (int)c)) & 1ULL)) : 0ULL;
    return hoz_x86_szp(res, bits) | cf;
}}
static inline uint64_t hoz_x86_shr_flags(uint64_t a, uint64_t b, int bits, uint64_t extra) {{
    uint32_t c = (uint32_t)b & ((bits == 64) ? 63u : 31u);
    if (!c) return extra;
    uint64_t mask = (bits == 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    uint64_t res = (a & mask) >> c;
    uint64_t cf = (c <= (uint32_t)bits) ? ((a >> (c - 1u)) & 1ULL) : 0ULL;
    return hoz_x86_szp(res, bits) | cf;
}}
static inline uint64_t hoz_x86_sar_flags(uint64_t a, uint64_t b, int bits, uint64_t extra) {{
    uint32_t c = (uint32_t)b & ((bits == 64) ? 63u : 31u);
    if (!c) return extra;
    uint64_t res = (bits == 32) ? hoz_ashr32(a, c) : hoz_ashr64(a, c);
    return hoz_x86_szp(res, bits);
}}
static inline uint64_t hoz_x86_fp_compare_flags(uint64_t a, uint64_t b, int bits, uint64_t extra) {{
    (void)extra;
    if (bits == 32) {{
        float fa = hoz_f32_from_bits(a), fb = hoz_f32_from_bits(b);
        if (isnan(fa) || isnan(fb)) return 11ULL;
        if (fa < fb) return 1ULL;
        if (fa == fb) return 8ULL;
        return 0ULL;
    }} else {{
        double da = hoz_f64_from_bits(a), db = hoz_f64_from_bits(b);
        if (isnan(da) || isnan(db)) return 11ULL;
        if (da < db) return 1ULL;
        if (da == db) return 8ULL;
        return 0ULL;
    }}
}}
static inline uint64_t hoz_x86_clc_flags(uint64_t a, uint64_t b, int bits, uint64_t extra) {{ (void)b; (void)bits; (void)extra; return a & ~1ULL; }}
static inline uint64_t hoz_x86_stc_flags(uint64_t a, uint64_t b, int bits, uint64_t extra) {{ (void)b; (void)bits; (void)extra; return a | 1ULL; }}
static inline uint64_t hoz_x86_cmc_flags(uint64_t a, uint64_t b, int bits, uint64_t extra) {{ (void)b; (void)bits; (void)extra; return a ^ 1ULL; }}
static inline uint64_t hoz_x86_bt_flags(uint64_t a, uint64_t b, int bits, uint64_t extra) {{
    uint32_t bit = (uint32_t)(b & (uint64_t)(bits - 1));
    return ((a >> bit) & 1ULL) | (extra & 8ULL);
}}
static inline uint64_t hoz_unknown_x86_flags(uint64_t a, uint64_t b, int bits, uint64_t extra) {{ (void)a; (void)b; (void)bits; (void)extra; return 0ULL; }}
static inline uint64_t hoz_x86_o(uint64_t f) {{ return (f & 32ULL) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_x86_no(uint64_t f) {{ return (f & 32ULL) ? 0ULL : 1ULL; }}
static inline uint64_t hoz_x86_b(uint64_t f) {{ return (f & 1ULL) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_x86_ae(uint64_t f) {{ return (f & 1ULL) ? 0ULL : 1ULL; }}
static inline uint64_t hoz_x86_e(uint64_t f) {{ return (f & 8ULL) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_x86_ne(uint64_t f) {{ return (f & 8ULL) ? 0ULL : 1ULL; }}
static inline uint64_t hoz_x86_be(uint64_t f) {{ return ((f & 1ULL) || (f & 8ULL)) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_x86_a(uint64_t f) {{ return (!(f & 1ULL) && !(f & 8ULL)) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_x86_s(uint64_t f) {{ return (f & 16ULL) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_x86_ns(uint64_t f) {{ return (f & 16ULL) ? 0ULL : 1ULL; }}
static inline uint64_t hoz_x86_p(uint64_t f) {{ return (f & 2ULL) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_x86_np(uint64_t f) {{ return (f & 2ULL) ? 0ULL : 1ULL; }}
static inline uint64_t hoz_x86_l(uint64_t f) {{ return (((f >> 4) & 1ULL) != ((f >> 5) & 1ULL)) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_x86_ge(uint64_t f) {{ return (((f >> 4) & 1ULL) == ((f >> 5) & 1ULL)) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_x86_le(uint64_t f) {{ return ((f & 8ULL) || (((f >> 4) & 1ULL) != ((f >> 5) & 1ULL))) ? 1ULL : 0ULL; }}
static inline uint64_t hoz_x86_g(uint64_t f) {{ return (!(f & 8ULL) && (((f >> 4) & 1ULL) == ((f >> 5) & 1ULL))) ? 1ULL : 0ULL; }}

/* Portable 128-bit SIMD helpers */
static inline hoz_u128 hoz_vector_and(hoz_u128 a, hoz_u128 b) {{ hoz_u128 r = {{a.lo & b.lo, a.hi & b.hi}}; return r; }}
static inline hoz_u128 hoz_vector_andnot(hoz_u128 a, hoz_u128 b) {{ hoz_u128 r = {{~a.lo & b.lo, ~a.hi & b.hi}}; return r; }}
static inline hoz_u128 hoz_vector_or(hoz_u128 a, hoz_u128 b) {{ hoz_u128 r = {{a.lo | b.lo, a.hi | b.hi}}; return r; }}
static inline hoz_u128 hoz_vector_xor(hoz_u128 a, hoz_u128 b) {{ hoz_u128 r = {{a.lo ^ b.lo, a.hi ^ b.hi}}; return r; }}
static inline hoz_u128 hoz_vector_splat_u64(uint64_t v) {{ hoz_u128 r = {{v, v}}; return r; }}
static inline hoz_u128 hoz_vector_splat_u32(uint64_t v) {{ uint64_t w = (uint32_t)v | ((uint64_t)(uint32_t)v << 32); return hoz_vector_splat_u64(w); }}
static inline hoz_u128 hoz_vector_splat_u16(uint64_t v) {{ uint32_t h = (uint16_t)v | ((uint32_t)(uint16_t)v << 16); return hoz_vector_splat_u32(h); }}
static inline hoz_u128 hoz_vector_splat_u8(uint64_t v) {{ uint16_t b = (uint8_t)v | ((uint16_t)(uint8_t)v << 8); return hoz_vector_splat_u16(b); }}
static inline uint64_t hoz_vector_get_u64_lane0(hoz_u128 v) {{ return v.lo; }}
static inline uint64_t hoz_vector_get_u64_lane1(hoz_u128 v) {{ return v.hi; }}
static inline uint64_t hoz_vector_get_u32_lane0(hoz_u128 v) {{ return (uint32_t)v.lo; }}
static inline uint64_t hoz_vector_get_u32_lane1(hoz_u128 v) {{ return (uint32_t)(v.lo >> 32); }}
static inline uint64_t hoz_vector_get_u32_lane2(hoz_u128 v) {{ return (uint32_t)v.hi; }}
static inline uint64_t hoz_vector_get_u32_lane3(hoz_u128 v) {{ return (uint32_t)(v.hi >> 32); }}
static inline uint64_t hoz_vector_get_u16_lane0(hoz_u128 v) {{ return (uint16_t)v.lo; }}
static inline uint64_t hoz_vector_get_u16_lane1(hoz_u128 v) {{ return (uint16_t)(v.lo >> 16); }}
static inline uint64_t hoz_vector_get_u16_lane2(hoz_u128 v) {{ return (uint16_t)(v.lo >> 32); }}
static inline uint64_t hoz_vector_get_u16_lane3(hoz_u128 v) {{ return (uint16_t)(v.lo >> 48); }}
static inline uint64_t hoz_vector_get_u16_lane4(hoz_u128 v) {{ return (uint16_t)v.hi; }}
static inline uint64_t hoz_vector_get_u16_lane5(hoz_u128 v) {{ return (uint16_t)(v.hi >> 16); }}
static inline uint64_t hoz_vector_get_u16_lane6(hoz_u128 v) {{ return (uint16_t)(v.hi >> 32); }}
static inline uint64_t hoz_vector_get_u16_lane7(hoz_u128 v) {{ return (uint16_t)(v.hi >> 48); }}
static inline uint64_t hoz_vector_get_u8_lane0(hoz_u128 v) {{ return (uint8_t)v.lo; }}
static inline uint64_t hoz_vector_get_u8_lane1(hoz_u128 v) {{ return (uint8_t)(v.lo >> 8); }}
static inline uint64_t hoz_vector_get_u8_lane2(hoz_u128 v) {{ return (uint8_t)(v.lo >> 16); }}
static inline uint64_t hoz_vector_get_u8_lane3(hoz_u128 v) {{ return (uint8_t)(v.lo >> 24); }}
static inline uint64_t hoz_vector_get_u8_lane4(hoz_u128 v) {{ return (uint8_t)(v.lo >> 32); }}
static inline uint64_t hoz_vector_get_u8_lane5(hoz_u128 v) {{ return (uint8_t)(v.lo >> 40); }}
static inline uint64_t hoz_vector_get_u8_lane6(hoz_u128 v) {{ return (uint8_t)(v.lo >> 48); }}
static inline uint64_t hoz_vector_get_u8_lane7(hoz_u128 v) {{ return (uint8_t)(v.lo >> 56); }}
static inline uint64_t hoz_vector_get_u8_lane8(hoz_u128 v) {{ return (uint8_t)v.hi; }}
static inline uint64_t hoz_vector_get_u8_lane9(hoz_u128 v) {{ return (uint8_t)(v.hi >> 8); }}
static inline uint64_t hoz_vector_get_u8_lane10(hoz_u128 v) {{ return (uint8_t)(v.hi >> 16); }}
static inline uint64_t hoz_vector_get_u8_lane11(hoz_u128 v) {{ return (uint8_t)(v.hi >> 24); }}
static inline uint64_t hoz_vector_get_u8_lane12(hoz_u128 v) {{ return (uint8_t)(v.hi >> 32); }}
static inline uint64_t hoz_vector_get_u8_lane13(hoz_u128 v) {{ return (uint8_t)(v.hi >> 40); }}
static inline uint64_t hoz_vector_get_u8_lane14(hoz_u128 v) {{ return (uint8_t)(v.hi >> 48); }}
static inline uint64_t hoz_vector_get_u8_lane15(hoz_u128 v) {{ return (uint8_t)(v.hi >> 56); }}
static inline hoz_u128 hoz_vector_set_u64_lane0(hoz_u128 v, uint64_t x) {{ v.lo = x; return v; }}
static inline hoz_u128 hoz_vector_set_u64_lane1(hoz_u128 v, uint64_t x) {{ v.hi = x; return v; }}
static inline hoz_u128 hoz_vector_add_u32(hoz_u128 a, hoz_u128 b) {{
    uint32_t a0 = (uint32_t)a.lo, a1 = (uint32_t)(a.lo >> 32), a2 = (uint32_t)a.hi, a3 = (uint32_t)(a.hi >> 32);
    uint32_t b0 = (uint32_t)b.lo, b1 = (uint32_t)(b.lo >> 32), b2 = (uint32_t)b.hi, b3 = (uint32_t)(b.hi >> 32);
    hoz_u128 r = {{ (uint64_t)(a0 + b0) | ((uint64_t)(a1 + b1) << 32), (uint64_t)(a2 + b2) | ((uint64_t)(a3 + b3) << 32) }};
    return r;
}}
static inline hoz_u128 hoz_vector_sub_u32(hoz_u128 a, hoz_u128 b) {{
    uint32_t a0 = (uint32_t)a.lo, a1 = (uint32_t)(a.lo >> 32), a2 = (uint32_t)a.hi, a3 = (uint32_t)(a.hi >> 32);
    uint32_t b0 = (uint32_t)b.lo, b1 = (uint32_t)(b.lo >> 32), b2 = (uint32_t)b.hi, b3 = (uint32_t)(b.hi >> 32);
    hoz_u128 r = {{ (uint64_t)(a0 - b0) | ((uint64_t)(a1 - b1) << 32), (uint64_t)(a2 - b2) | ((uint64_t)(a3 - b3) << 32) }};
    return r;
}}
static inline hoz_u128 hoz_vector_mul_u32(hoz_u128 a, hoz_u128 b) {{
    uint32_t a0 = (uint32_t)a.lo, a1 = (uint32_t)(a.lo >> 32), a2 = (uint32_t)a.hi, a3 = (uint32_t)(a.hi >> 32);
    uint32_t b0 = (uint32_t)b.lo, b1 = (uint32_t)(b.lo >> 32), b2 = (uint32_t)b.hi, b3 = (uint32_t)(b.hi >> 32);
    hoz_u128 r = {{ (uint64_t)(a0 * b0) | ((uint64_t)(a1 * b1) << 32), (uint64_t)(a2 * b2) | ((uint64_t)(a3 * b3) << 32) }};
    return r;
}}
static inline hoz_u128 hoz_vector_add_u64(hoz_u128 a, hoz_u128 b) {{ hoz_u128 r = {{a.lo + b.lo, a.hi + b.hi}}; return r; }}
static inline hoz_u128 hoz_vector_sub_u64(hoz_u128 a, hoz_u128 b) {{ hoz_u128 r = {{a.lo - b.lo, a.hi - b.hi}}; return r; }}
static inline hoz_u128 hoz_vector_lane_lshr(hoz_u128 a, hoz_u128 b, int bits) {{
    uint64_t mask = (bits >= 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    uint64_t out[2] = {{0ULL, 0ULL}}, av[2] = {{a.lo, a.hi}}, bv[2] = {{b.lo, b.hi}};
    for (int w = 0; w < 2; w++) {{
        for (int off = 0; off < 64; off += bits) {{
            uint64_t lane = (av[w] >> off) & mask;
            uint64_t sh = (bv[w] >> off) & mask;
            uint64_t val = (sh >= (uint64_t)bits) ? 0ULL : (lane >> (unsigned)sh);
            out[w] |= (val & mask) << off;
        }}
    }}
    hoz_u128 r = {{out[0], out[1]}}; return r;
}}
static inline hoz_u128 hoz_vector_lane_shl(hoz_u128 a, hoz_u128 b, int bits) {{
    uint64_t mask = (bits >= 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    uint64_t out[2] = {{0ULL, 0ULL}}, av[2] = {{a.lo, a.hi}}, bv[2] = {{b.lo, b.hi}};
    for (int w = 0; w < 2; w++) {{
        for (int off = 0; off < 64; off += bits) {{
            uint64_t lane = (av[w] >> off) & mask;
            uint64_t sh = (bv[w] >> off) & mask;
            uint64_t val = (sh >= (uint64_t)bits) ? 0ULL : ((lane << (unsigned)sh) & mask);
            out[w] |= (val & mask) << off;
        }}
    }}
    hoz_u128 r = {{out[0], out[1]}}; return r;
}}
static inline hoz_u128 hoz_vector_lane_ashr(hoz_u128 a, hoz_u128 b, int bits) {{
    uint64_t mask = (bits >= 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    int sext = 64 - bits;
    uint64_t out[2] = {{0ULL, 0ULL}}, av[2] = {{a.lo, a.hi}}, bv[2] = {{b.lo, b.hi}};
    for (int w = 0; w < 2; w++) {{
        for (int off = 0; off < 64; off += bits) {{
            uint64_t lane = (av[w] >> off) & mask;
            int64_t sv = (int64_t)(lane << sext) >> sext;
            uint64_t sh = (bv[w] >> off) & mask;
            uint64_t val = (sh >= (uint64_t)bits) ? (sv < 0 ? mask : 0ULL) : ((uint64_t)(sv >> (unsigned)sh) & mask);
            out[w] |= val << off;
        }}
    }}
    hoz_u128 r = {{out[0], out[1]}}; return r;
}}
static inline hoz_u128 hoz_vector_lane_cmpeq(hoz_u128 a, hoz_u128 b, int bits) {{
    uint64_t mask = (bits >= 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    uint64_t out[2] = {{0ULL, 0ULL}}, av[2] = {{a.lo, a.hi}}, bv[2] = {{b.lo, b.hi}};
    for (int w = 0; w < 2; w++) {{
        for (int off = 0; off < 64; off += bits) {{
            if (((av[w] >> off) & mask) == ((bv[w] >> off) & mask)) out[w] |= mask << off;
        }}
    }}
    hoz_u128 r = {{out[0], out[1]}}; return r;
}}
static inline hoz_u128 hoz_vector_lane_cmpgt(hoz_u128 a, hoz_u128 b, int bits) {{
    uint64_t mask = (bits >= 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    int sext = 64 - bits;
    uint64_t out[2] = {{0ULL, 0ULL}}, av[2] = {{a.lo, a.hi}}, bv[2] = {{b.lo, b.hi}};
    for (int w = 0; w < 2; w++) {{
        for (int off = 0; off < 64; off += bits) {{
            int64_t sa = (int64_t)(((av[w] >> off) & mask) << sext) >> sext;
            int64_t sb = (int64_t)(((bv[w] >> off) & mask) << sext) >> sext;
            if (sa > sb) out[w] |= mask << off;
        }}
    }}
    hoz_u128 r = {{out[0], out[1]}}; return r;
}}
static inline hoz_u128 hoz_vector_lshr_u8(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_lane_lshr(a, b, 8); }}
static inline hoz_u128 hoz_vector_lshr_u16(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_lane_lshr(a, b, 16); }}
static inline hoz_u128 hoz_vector_lshr_u32(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_lane_lshr(a, b, 32); }}
static inline hoz_u128 hoz_vector_lshr_u64(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_lane_lshr(a, b, 64); }}
static inline hoz_u128 hoz_vector_shl_u8(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_lane_shl(a, b, 8); }}
static inline hoz_u128 hoz_vector_shl_u16(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_lane_shl(a, b, 16); }}
static inline hoz_u128 hoz_vector_shl_u32(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_lane_shl(a, b, 32); }}
static inline hoz_u128 hoz_vector_shl_u64(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_lane_shl(a, b, 64); }}
static inline hoz_u128 hoz_vector_ashr_i8(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_lane_ashr(a, b, 8); }}
static inline hoz_u128 hoz_vector_ashr_i16(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_lane_ashr(a, b, 16); }}
static inline hoz_u128 hoz_vector_ashr_i32(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_lane_ashr(a, b, 32); }}
static inline hoz_u128 hoz_vector_ashr_i64(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_lane_ashr(a, b, 64); }}
static inline hoz_u128 hoz_vector_cmpeq_u8(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_lane_cmpeq(a, b, 8); }}
static inline hoz_u128 hoz_vector_cmpeq_u16(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_lane_cmpeq(a, b, 16); }}
static inline hoz_u128 hoz_vector_cmpeq_u32(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_lane_cmpeq(a, b, 32); }}
static inline hoz_u128 hoz_vector_cmpeq_u64(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_lane_cmpeq(a, b, 64); }}
static inline hoz_u128 hoz_vector_cmpgt_i8(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_lane_cmpgt(a, b, 8); }}
static inline hoz_u128 hoz_vector_cmpgt_i16(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_lane_cmpgt(a, b, 16); }}
static inline hoz_u128 hoz_vector_cmpgt_i32(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_lane_cmpgt(a, b, 32); }}
static inline hoz_u128 hoz_vector_cmpgt_i64(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_lane_cmpgt(a, b, 64); }}
static inline hoz_u128 hoz_vector_packus_u8(hoz_u128 a, hoz_u128 b) {{
    uint64_t src[2] = {{a.lo, a.hi}}, bsrc[2] = {{b.lo, b.hi}}, lo = 0ULL, hi = 0ULL;
    for (int i = 0; i < 8; i++) {{
        int16_t va = (int16_t)((src[i / 4] >> ((i % 4) * 16)) & 0xFFFFULL);
        int16_t vb = (int16_t)((bsrc[i / 4] >> ((i % 4) * 16)) & 0xFFFFULL);
        uint8_t ca = va < 0 ? 0u : (va > 255 ? 255u : (uint8_t)va);
        uint8_t cb = vb < 0 ? 0u : (vb > 255 ? 255u : (uint8_t)vb);
        lo |= (uint64_t)ca << (i * 8);
        hi |= (uint64_t)cb << (i * 8);
    }}
    hoz_u128 r = {{lo, hi}}; return r;
}}
static inline hoz_u128 hoz_vector_packus_u16(hoz_u128 a, hoz_u128 b) {{
    uint64_t lo = 0ULL, hi = 0ULL;
    for (int i = 0; i < 4; i++) {{
        int32_t va = (int32_t)(uint32_t)(((i < 2 ? a.lo : a.hi) >> ((i % 2) * 32)) & 0xFFFFFFFFULL);
        int32_t vb = (int32_t)(uint32_t)(((i < 2 ? b.lo : b.hi) >> ((i % 2) * 32)) & 0xFFFFFFFFULL);
        uint16_t ca = va < 0 ? 0u : (va > 65535 ? 65535u : (uint16_t)va);
        uint16_t cb = vb < 0 ? 0u : (vb > 65535 ? 65535u : (uint16_t)vb);
        lo |= (uint64_t)ca << (i * 16);
        hi |= (uint64_t)cb << (i * 16);
    }}
    hoz_u128 r = {{lo, hi}}; return r;
}}
static inline hoz_u128 hoz_vector_packss_i8(hoz_u128 a, hoz_u128 b) {{
    uint64_t src[2] = {{a.lo, a.hi}}, bsrc[2] = {{b.lo, b.hi}}, lo = 0ULL, hi = 0ULL;
    for (int i = 0; i < 8; i++) {{
        int16_t va = (int16_t)((src[i / 4] >> ((i % 4) * 16)) & 0xFFFFULL);
        int16_t vb = (int16_t)((bsrc[i / 4] >> ((i % 4) * 16)) & 0xFFFFULL);
        uint8_t ca = (uint8_t)(int8_t)(va < -128 ? -128 : (va > 127 ? 127 : va));
        uint8_t cb = (uint8_t)(int8_t)(vb < -128 ? -128 : (vb > 127 ? 127 : vb));
        lo |= (uint64_t)ca << (i * 8);
        hi |= (uint64_t)cb << (i * 8);
    }}
    hoz_u128 r = {{lo, hi}}; return r;
}}
static inline hoz_u128 hoz_vector_packss_i16(hoz_u128 a, hoz_u128 b) {{
    uint64_t lo = 0ULL, hi = 0ULL;
    for (int i = 0; i < 4; i++) {{
        int32_t va = (int32_t)(uint32_t)(((i < 2 ? a.lo : a.hi) >> ((i % 2) * 32)) & 0xFFFFFFFFULL);
        int32_t vb = (int32_t)(uint32_t)(((i < 2 ? b.lo : b.hi) >> ((i % 2) * 32)) & 0xFFFFFFFFULL);
        uint16_t ca = (uint16_t)(int16_t)(va < -32768 ? -32768 : (va > 32767 ? 32767 : va));
        uint16_t cb = (uint16_t)(int16_t)(vb < -32768 ? -32768 : (vb > 32767 ? 32767 : vb));
        lo |= (uint64_t)ca << (i * 16);
        hi |= (uint64_t)cb << (i * 16);
    }}
    hoz_u128 r = {{lo, hi}}; return r;
}}
static inline hoz_u128 hoz_vector_unpack_helper(hoz_u128 a, hoz_u128 b, int bits, int high) {{
    int n = 64 / bits;
    uint64_t mask = (bits == 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    uint64_t lo = 0ULL, hi = 0ULL;
    for (int i = 0; i < n; i++) {{
        uint64_t sa = high ? ((a.hi >> (i * bits)) & mask) : ((a.lo >> (i * bits)) & mask);
        uint64_t sb = high ? ((b.hi >> (i * bits)) & mask) : ((b.lo >> (i * bits)) & mask);
        int dst0 = 2 * i, dst1 = 2 * i + 1;
        if (dst0 < n) lo |= sa << (dst0 * bits); else hi |= sa << ((dst0 - n) * bits);
        if (dst1 < n) lo |= sb << (dst1 * bits); else hi |= sb << ((dst1 - n) * bits);
    }}
    hoz_u128 r = {{lo, hi}}; return r;
}}
static inline hoz_u128 hoz_vector_unpack_low_u8(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_unpack_helper(a, b, 8, 0); }}
static inline hoz_u128 hoz_vector_unpack_low_u16(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_unpack_helper(a, b, 16, 0); }}
static inline hoz_u128 hoz_vector_unpack_low_u32(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_unpack_helper(a, b, 32, 0); }}
static inline hoz_u128 hoz_vector_unpack_low_u64(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_unpack_helper(a, b, 64, 0); }}
static inline hoz_u128 hoz_vector_unpack_high_u8(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_unpack_helper(a, b, 8, 1); }}
static inline hoz_u128 hoz_vector_unpack_high_u16(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_unpack_helper(a, b, 16, 1); }}
static inline hoz_u128 hoz_vector_unpack_high_u32(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_unpack_helper(a, b, 32, 1); }}
static inline hoz_u128 hoz_vector_unpack_high_u64(hoz_u128 a, hoz_u128 b) {{ return hoz_vector_unpack_helper(a, b, 64, 1); }}
static inline hoz_u128 hoz_vector_psrldq_helper(hoz_u128 a, int shift) {{
    if (shift <= 0) return a;
    if (shift >= 16) {{ hoz_u128 z = {{0ULL, 0ULL}}; return z; }}
    int bbits = shift * 8;
    if (bbits >= 64) {{
        hoz_u128 r = {{a.hi >> (bbits - 64), 0ULL}};
        return r;
    }}
    hoz_u128 r = {{(a.lo >> bbits) | (a.hi << (64 - bbits)), a.hi >> bbits}};
    return r;
}}
static inline hoz_u128 hoz_vector_pslldq_helper(hoz_u128 a, int shift) {{
    if (shift <= 0) return a;
    if (shift >= 16) {{ hoz_u128 z = {{0ULL, 0ULL}}; return z; }}
    int bbits = shift * 8;
    if (bbits >= 64) {{
        hoz_u128 r = {{0ULL, a.lo << (bbits - 64)}};
        return r;
    }}
    hoz_u128 r = {{a.lo << bbits, (a.hi << bbits) | (a.lo >> (64 - bbits))}};
    return r;
}}
#define HOZ_DEF_BYTESHIFT(n) \
    static inline hoz_u128 hoz_vector_psrldq_##n(hoz_u128 a) {{ return hoz_vector_psrldq_helper(a, n); }} \
    static inline hoz_u128 hoz_vector_pslldq_##n(hoz_u128 a) {{ return hoz_vector_pslldq_helper(a, n); }}
HOZ_DEF_BYTESHIFT(0) HOZ_DEF_BYTESHIFT(1) HOZ_DEF_BYTESHIFT(2) HOZ_DEF_BYTESHIFT(3)
HOZ_DEF_BYTESHIFT(4) HOZ_DEF_BYTESHIFT(5) HOZ_DEF_BYTESHIFT(6) HOZ_DEF_BYTESHIFT(7)
HOZ_DEF_BYTESHIFT(8) HOZ_DEF_BYTESHIFT(9) HOZ_DEF_BYTESHIFT(10) HOZ_DEF_BYTESHIFT(11)
HOZ_DEF_BYTESHIFT(12) HOZ_DEF_BYTESHIFT(13) HOZ_DEF_BYTESHIFT(14) HOZ_DEF_BYTESHIFT(15)
HOZ_DEF_BYTESHIFT(16)
#undef HOZ_DEF_BYTESHIFT

#endif /* HOZ_RUNTIME_H */
"#
    )
}

pub(super) fn sanitize_c_ident(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for (i, ch) in raw.chars().enumerate() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            if i == 0 && ch.is_ascii_digit() {
                out.push('_');
            }
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() { "fn".to_owned() } else { out }
}

pub(super) fn sanitize_comment(raw: &str) -> String {
    raw.replace("*/", "* /").replace('\n', " ")
}

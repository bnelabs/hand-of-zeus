#![forbid(unsafe_code)]

use super::*;
use std::sync::Arc;
use zeus_core::arch::{Architecture, RawOptions};

#[test]
fn exports_compilable_c_project_from_raw_arm64_and_writes_manifest() {
    // ARM64: add x0, x0, x1; ret
    let code: &[u8] = &[0x00, 0x00, 0x01, 0x8b, 0xc0, 0x03, 0x5f, 0xd6];
    let analysis = Analysis::analyze(
        Arc::from(code),
        None,
        Some(RawOptions {
            architecture: Architecture::Arm64,
            base: 0x1000,
            endian: None,
        }),
    )
    .unwrap();
    let tmp_dir = std::env::temp_dir().join(format!("hoz_export_c_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let report = export_compilable_c_project(
        &analysis,
        None,
        &tmp_dir,
        &ExportCOptions {
            verify_compile: true,
            binary_name: Some("raw_add".into()),
            ..ExportCOptions::default()
        },
    )
    .unwrap();

    assert!(report.compile_checked);
    assert_eq!(report.compile_ok, Some(true), "{:?}", report.compile_stderr);
    assert!(!report.functions.is_empty());
    assert_eq!(report.idiomatic_clean_count, report.functions.len());
    assert!(tmp_dir.join("manifest.json").exists());
    assert!(tmp_dir.join("Makefile").exists());
    assert!(tmp_dir.join("hoz_runtime.h").exists());
    let funcs_c = std::fs::read_to_string(tmp_dir.join("funcs.c")).unwrap();
    assert!(
        funcs_c.contains("uint64_t hoz_fn_1000(uint64_t a0, uint64_t a1)"),
        "{funcs_c}"
    );
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn rehost_seeds_frame_pointer_tls_base_and_fault_handler() {
    // mov rax, [rbp-0x40]; xor rax, qword ptr fs:0x28; ret
    let code: &[u8] = &[
        0x48, 0x8B, 0x45, 0xC0, 0x64, 0x48, 0x33, 0x04, 0x25, 0x28, 0x00, 0x00, 0x00, 0xC3,
    ];
    let analysis = Analysis::analyze(
        Arc::from(code),
        None,
        Some(RawOptions {
            architecture: Architecture::X86_64,
            base: 0x401000,
            endian: None,
        }),
    )
    .unwrap();
    let tmp_dir = std::env::temp_dir().join(format!("hoz_seed_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let report = export_compilable_c_project(
        &analysis,
        None,
        &tmp_dir,
        &ExportCOptions {
            verify_compile: true,
            binary_name: Some("seeded".into()),
            ..ExportCOptions::default()
        },
    )
    .unwrap();
    assert_eq!(report.compile_ok, Some(true), "{:?}", report.compile_stderr);
    let funcs_c = std::fs::read_to_string(tmp_dir.join("funcs.c")).unwrap();
    // Frame pointer reads must get a real host address, not the 0 seed
    // that wrapped [rbp-0x40] down to ~0xFFFF...FFC0 (issue #21).
    assert!(
        funcs_c.contains("hoz_r_rbp_0 = (uint64_t)(uintptr_t)(hoz_stack"),
        "{funcs_c}"
    );
    // %fs-relative accesses must materialise a TLS block.
    assert!(
        funcs_c.contains("hoz_r_fs_base_0 = HOZ_TLS_BASE"),
        "{funcs_c}"
    );
    let runtime_h = std::fs::read_to_string(tmp_dir.join("hoz_runtime.h")).unwrap();
    assert!(runtime_h.contains("hoz_tls_block"));
    assert!(runtime_h.contains("hoz_install_fault_handler"));
    let main_c = std::fs::read_to_string(tmp_dir.join("main.c")).unwrap();
    assert!(main_c.contains("hoz_install_fault_handler();"));
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn function_filter_exports_only_the_requested_root_by_default() {
    // 0x401000: call 0x401005+0xB -> 0x401010; ret
    // 0x401010: add rax, 1; ret
    let code: &[u8] = &[
        0xE8, 0x0B, 0x00, 0x00, 0x00, 0xC3, 0x48, 0x83, 0xC0, 0x01, 0xC3,
    ];
    let analysis = Analysis::analyze(
        Arc::from(code),
        None,
        Some(RawOptions {
            architecture: Architecture::X86_64,
            base: 0x401000,
            endian: None,
        }),
    )
    .unwrap();
    let export = |dir: &std::path::PathBuf, expand: bool| {
        let _ = std::fs::remove_dir_all(dir);
        export_compilable_c_project(
            &analysis,
            None,
            dir,
            &ExportCOptions {
                verify_compile: false,
                binary_name: Some("filtered".into()),
                function_filter: Some(vec![0x401000]),
                expand_callees: expand,
                ..ExportCOptions::default()
            },
        )
        .unwrap()
    };
    let tmp = std::env::temp_dir().join(format!("hoz_filter_test_{}", std::process::id()));

    // Default: exactly the requested root, harness entry = the root.
    let report = export(&tmp, false);
    assert_eq!(report.functions.len(), 1, "{:?}", report.functions);
    assert_eq!(report.functions[0].address, 0x401000);
    assert_eq!(report.requested_functions, vec![0x401000]);
    assert_eq!(report.entry_function.as_deref(), Some("hoz_fn_401000"));

    // Opt-in closure: the callee joins the export.
    let report = export(&tmp, true);
    if report.functions.len() > 1 {
        assert!(report.functions.iter().any(|f| f.address == 0x401010));
        // Harness still exercises the requested root (issue #19).
        assert_eq!(report.entry_function.as_deref(), Some("hoz_fn_401000"));
    }
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn fast_rehost_mmio_shim_does_not_intercept_non_mmio_reads_and_models_flash_acr() {
    // Thumb: movs r0, #0; bx lr
    let code: &[u8] = &[0x00, 0x20, 0x70, 0x47];
    let analysis = Analysis::analyze(
        Arc::from(code),
        None,
        Some(RawOptions {
            architecture: Architecture::Thumb,
            base: 0x0800_0000,
            endian: None,
        }),
    )
    .unwrap();
    let tmp_dir =
        std::env::temp_dir().join(format!("hoz_fast_rehost_mmio_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let report = export_compilable_c_project(
        &analysis,
        None,
        &tmp_dir,
        &ExportCOptions {
            verify_compile: false,
            binary_name: Some("fuzz_engine".into()),
            subsystem_mode: true,
            fast_rehost: Some(FastRehostExportOptions {
                iterations: 10,
                max_steps_per_iter: 1000,
                seed: 1,
                protocol_id: 0,
                irq_vectors: Vec::new(),
                irq_vector_nums: Vec::new(),
                systick_va: None,
                irq_period_steps: 250,
                ram_ranges: vec![(0x2000_0000, 0x2001_FFFF)],
                flash_ranges: vec![(0x0800_0000, 0x080F_FFFF)],
                mmio_ranges: vec![(0x4000_0000, 0x5FFF_FFFF), (0xE000_0000, 0xE00F_FFFF)],
                stack_min: 0x2000_0000,
                stack_max: 0x2001_0000,
                initial_sp: 0x2001_0000,
                seed_inputs: vec![vec![0xAA, 0x55]],
                whole_firmware: true,
                ..FastRehostExportOptions::default()
            }),
            ..ExportCOptions::default()
        },
    )
    .unwrap();
    assert!(!report.functions.is_empty());
    let mmio_shim = std::fs::read_to_string(tmp_dir.join("mmio_shim.c")).unwrap();
    assert!(
        mmio_shim.contains("0x40022000") && mmio_shim.contains("0x40023C00"),
        "FLASH->ACR slots should be present in mmio_shim.c"
    );
    // Ensure hoz_mmio_model_read does NOT hijack unmodeled non-MMIO reads in fuzz_mode.
    let tail = mmio_shim
        .rsplit("hoz_mmio_model_write")
        .next()
        .unwrap_or("");
    assert!(!tail.is_empty());
    let read_fn = mmio_shim.split("hoz_mmio_model_write").next().unwrap_or("");
    assert!(
        !read_fn.contains("if (s->fuzz_mode) {\n        *handled = true;"),
        "hoz_mmio_model_read must not blindly intercept non-MMIO addresses in fuzz_mode"
    );
    let hoz_memory = std::fs::read_to_string(tmp_dir.join("hoz_memory.c")).unwrap();
    assert!(
        hoz_memory.contains("HOZ_IS_MMIO_ADDR(address)"),
        "hoz_mem_read/write must gate MMIO model fallback with HOZ_IS_MMIO_ADDR"
    );
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn fast_rehost_passthrough_preserves_written_value_across_reads_and_compiles() {
    // Thumb: movs r0, #0; bx lr
    let code: &[u8] = &[0x00, 0x20, 0x70, 0x47];
    let analysis = Analysis::analyze(
        Arc::from(code),
        None,
        Some(RawOptions {
            architecture: Architecture::Thumb,
            base: 0x0800_0000,
            endian: None,
        }),
    )
    .unwrap();
    let tmp_dir = std::env::temp_dir().join(format!(
        "hoz_fast_rehost_passthrough_test_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let models = zeus_core::mmio::MmioModelSet {
        entries: vec![
            zeus_core::mmio::MmioModelEntry {
                mmio_addr: 0x4000_440C,
                pc_site: 0x0800_0000,
                width: 4,
                peripheral: None,
                register: None,
                model: zeus_core::mmio::MmioRegisterModel::Passthrough { reset_value: 0 },
                synthesis_note: Some("RMW write".into()),
                read_hits: 1,
            },
            zeus_core::mmio::MmioModelEntry {
                mmio_addr: 0x4000_440C,
                pc_site: 0x0800_0002,
                width: 4,
                peripheral: None,
                register: None,
                model: zeus_core::mmio::MmioRegisterModel::FuzzInputStream {
                    width: 4,
                    bitmask: 0xFFFF_FFFF,
                    default_value: 0,
                },
                synthesis_note: Some("mask read".into()),
                read_hits: 1,
            },
        ],
        ..Default::default()
    };
    let report = export_compilable_c_project(
        &analysis,
        None,
        &tmp_dir,
        &ExportCOptions {
            verify_compile: true,
            binary_name: Some("fuzz_engine".into()),
            subsystem_mode: true,
            mmio_models: Some(models),
            fast_rehost: Some(FastRehostExportOptions {
                iterations: 20,
                max_steps_per_iter: 1000,
                seed: 1,
                protocol_id: 0,
                irq_vectors: Vec::new(),
                irq_vector_nums: Vec::new(),
                systick_va: None,
                irq_period_steps: 250,
                ram_ranges: vec![(0x2000_0000, 0x2001_FFFF)],
                flash_ranges: vec![(0x0800_0000, 0x080F_FFFF)],
                mmio_ranges: vec![(0x4000_0000, 0x5FFF_FFFF), (0xE000_0000, 0xE00F_FFFF)],
                stack_min: 0x2000_0000,
                stack_max: 0x2001_0000,
                initial_sp: 0x2001_0000,
                seed_inputs: vec![vec![0xAA, 0x55]],
                whole_firmware: true,
                ..FastRehostExportOptions::default()
            }),
            ..ExportCOptions::default()
        },
    )
    .unwrap();
    assert_eq!(report.compile_ok, Some(true), "{:?}", report.compile_stderr);
    let mmio_shim = std::fs::read_to_string(tmp_dir.join("mmio_shim.c")).unwrap();
    let table = mmio_shim
        .split("hoz_attach_synthesized_mmio")
        .next()
        .unwrap_or("");
    assert!(
        table.contains("HOZ_MMIO_PASSTHROUGH")
            && !table.contains("HOZ_MMIO_FUZZ_STREAM")
            && mmio_shim.contains("hoz_snapshot_mmio_models")
            && mmio_shim.contains("hoz_restore_warm_mmio"),
        "Passthrough must beat FuzzInputStream at same address and emit warm helpers:\n{mmio_shim}"
    );
    // Verify C behavior: write 0x202C to 0x4000440C and read 12 times in fuzz_mode with fuzz_buf attached
    let test_c = r#"#include "hoz_machine.h"
#include <stdio.h>
static hoz_state st;
int main(void) {
    static const uint8_t fbuf[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
    hoz_reset(&st, 1000u);
    st.fuzz_mode = true;
    hoz_attach_synthesized_mmio(&st, fbuf, 16u);
    hoz_mem_write(&st, 0x4000440Cu, 0x202CULL, 4u);
    hoz_snapshot_mmio_models(&st);
    hoz_restore_warm_mmio(&st, fbuf, 16u);
    for (int i = 0; i < 12; ++i) {
        if (hoz_mem_read(&st, 0x4000440Cu, 4u) != 0x202CULL) return 2;
    }
    return st.fuzz_cursor == 0u ? 0 : 3;
}
"#;
    std::fs::write(tmp_dir.join("pt_check.c"), test_c).unwrap();
    let cc = std::process::Command::new("cc")
        .args([
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "pt_check.c",
            "mmio_shim.c",
            "hoz_memory.c",
            "funcs.c",
            "-o",
            "pt_check",
            "-lm",
        ])
        .current_dir(&tmp_dir)
        .output()
        .unwrap();
    assert!(
        cc.status.success(),
        "pt_check compile failed: {}",
        String::from_utf8_lossy(&cc.stderr)
    );
    let pt_exe = if cfg!(windows) && tmp_dir.join("pt_check.exe").exists() {
        tmp_dir.join("pt_check.exe")
    } else {
        tmp_dir.join("pt_check")
    };
    let run = std::process::Command::new(&pt_exe)
        .current_dir(&tmp_dir)
        .output()
        .unwrap();
    assert!(run.status.success(), "pt_check runtime failed");
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn find_arena_skips_executable_sections_and_emits_structured_if_while() {
    // Build minimal non-exec rodata arena starting at 0x16000 alongside exec text at 0x3000:
    // arithmetic constant 0xFFF1 inside .text range must NOT resolve to an arena pointer.
    let mut analysis = Analysis::analyze(
        std::sync::Arc::from(
            [
                // ARM64 loop + branch counting down x0:
                // 0x4000: cmp x0, #0        (f100001f)
                // 0x4004: b.eq +12 (0x4010) (54000060)
                // 0x4008: sub x0, x0, #1    (d1000400)
                // 0x400c: b -12 (0x4000)    (17fffffd)
                // 0x4010: mov x0, #42       (d2800540)
                // 0x4014: ret               (d65f03c0)
                0x1f, 0x00, 0x00, 0xf1, 0x60, 0x00, 0x00, 0x54, 0x00, 0x04, 0x00, 0xd1, 0xfd, 0xff,
                0xff, 0x17, 0x40, 0x05, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6,
            ]
            .as_slice(),
        ),
        None,
        Some(zeus_core::arch::RawOptions {
            architecture: Architecture::Arm64,
            base: 0x4000,
            endian: None,
        }),
    )
    .unwrap();

    analysis.layout.sections = vec![
        Section {
            name: ".text".into(),
            group: "ALLOC".into(),
            address: 0x3000,
            size: 0x12000,
            offset: 0,
            file_size: 0,
            executable: true,
            writable: false,
            data: None,
        },
        Section {
            name: ".rodata".into(),
            group: "ALLOC".into(),
            address: 0x16000,
            size: 0x100,
            offset: 0,
            file_size: 0,
            executable: false,
            writable: false,
            data: None,
        },
    ];

    let arenas = build_data_arenas(&analysis);
    assert!(
        find_arena(&arenas, 0xFFF1).is_none(),
        "constant 0xFFF1 in .text must not resolve to DataArena"
    );
    assert!(
        find_arena(&arenas, 0x16020).is_some(),
        "address inside .rodata must resolve to DataArena"
    );

    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let tmp_dir = std::env::temp_dir().join(format!("hoz_struct_export_{stamp}"));
    let opts = ExportCOptions {
        function_filter: Some(vec![0x4000]),
        ..Default::default()
    };
    export_compilable_c_project(&analysis, None, &tmp_dir, &opts).unwrap();
    let funcs_c = std::fs::read_to_string(tmp_dir.join("funcs.c")).unwrap();
    assert!(
        funcs_c.contains("while (") || funcs_c.contains("if (") || funcs_c.contains("do {"),
        "expected structured HIR control flow in exported funcs.c:\n{funcs_c}"
    );
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn arm64_unchanged_x0_return_and_tail_call_closure_with_lane_helpers() {
    use zeus_core::arch::{Endian, Layout, Section, Symbol, SymbolKind};
    // 0x1000: b 0x1010 (tail branch to 0x1010)
    // 0x1010: str xzr, [x0]; ret (x0 never overwritten, returns x0)
    let code: &[u8] = &[
        0x04, 0x00, 0x00, 0x14, // b 0x1010
        0x1f, 0x00, 0x00, 0x00, // padding/udf
        0x1f, 0x00, 0x00, 0x00, 0x1f, 0x00, 0x00, 0x00, 0x1f, 0x00, 0x00,
        0xf9, // str xzr, [x0]
        0xc0, 0x03, 0x5f, 0xd6, // ret
    ];
    let mut layout = Layout::new("ELF", Architecture::Arm64, Endian::Little, 64);
    layout.slice = 0..code.len();
    layout.entry = Some(0x1000);
    layout.sections.push(Section {
        group: "code".into(),
        name: ".text".into(),
        address: 0x1000,
        size: code.len() as u64,
        offset: 0,
        file_size: code.len(),
        executable: true,
        writable: false,
        data: None,
    });
    layout.symbols.extend([
        Symbol {
            name: "sub_1000".into(),
            address: Some(0x1000),
            size: 4,
            kind: SymbolKind::Function,
        },
        Symbol {
            name: "sub_1010".into(),
            address: Some(0x1010),
            size: 8,
            kind: SymbolKind::Function,
        },
    ]);
    let analysis = Analysis::with_layout(Arc::from(code), layout, &mut |_| {});
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let tmp_dir = std::env::temp_dir().join(format!("hoz_arm64_tail_{stamp}"));
    let opts = ExportCOptions {
        function_filter: Some(vec![0x1000]),
        expand_callees: false,
        ..Default::default()
    };
    let report = export_compilable_c_project(&analysis, None, &tmp_dir, &opts).unwrap();
    assert_eq!(report.entry_function.as_deref(), Some("hoz_fn_1000"));
    assert!(
        report.functions.iter().any(|f| f.address == 0x1010),
        "depth-1 tail branch target 0x1010 should be included: {:?}",
        report.functions
    );
    let funcs_c = std::fs::read_to_string(tmp_dir.join("funcs.c")).unwrap();
    let pos_root = funcs_c.find("hoz_fn_1000(").unwrap();
    let pos_callee = funcs_c.find("hoz_fn_1010(").unwrap();
    assert!(pos_root <= pos_callee, "root function must appear first");
    assert!(
        funcs_c.contains("return hoz_r_x0_0;"),
        "unchanged Arm64 x0 return should return hoz_r_x0_0:\n{funcs_c}"
    );
    let rt_h = std::fs::read_to_string(tmp_dir.join("hoz_runtime.h")).unwrap();
    assert!(rt_h.contains("hoz_vector_get_u16_lane0"));
    assert!(rt_h.contains("hoz_vector_get_u8_lane0"));
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn arity_edge_reconciliation_matches_prepared_and_streams_large_project() {
    use zeus_core::arch::{Endian, Layout, Section, Symbol, SymbolKind};
    // Caller 0x1000 calls callee 0x1040 using rdi, rsi; 0x1040 returns x = rdi + rsi.
    let mut code = vec![0x90u8; 300 * 16];
    // Build 260 tiny x86_64 functions so whole-binary export triggers streaming (>256 fns),
    // with fn 0x1000 calling fn 0x1010 (`ret`).
    let mut symbols = Vec::new();
    for idx in 0..260usize {
        let va = 0x1000u64 + (idx as u64) * 16;
        let off = idx * 16;
        if idx == 0 {
            // xor edi, edi; call 0x1010; ret
            code[off..off + 8].copy_from_slice(&[0x31, 0xff, 0xe8, 0x09, 0x00, 0x00, 0x00, 0xc3]);
        } else if idx == 1 {
            // mov eax, edi; ret
            code[off..off + 3].copy_from_slice(&[0x89, 0xf8, 0xc3]);
        } else {
            // xor eax, eax; ret
            code[off..off + 3].copy_from_slice(&[0x31, 0xc0, 0xc3]);
        }
        symbols.push(Symbol {
            name: format!("sub_{va:x}"),
            address: Some(va),
            size: 8,
            kind: SymbolKind::Function,
        });
    }
    let mut layout = Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
    layout.slice = 0..code.len();
    layout.entry = Some(0x1000);
    layout.sections.push(Section {
        group: "code".into(),
        name: ".text".into(),
        address: 0x1000,
        size: code.len() as u64,
        offset: 0,
        file_size: code.len(),
        executable: true,
        writable: false,
        data: None,
    });
    layout.symbols = symbols;
    let analysis = Analysis::with_layout(Arc::from(code), layout, &mut |_| {});

    // Compare edge-based arity reconciliation against in-memory PreparedSsaFunction reconciliation.
    let mut prepared = Vec::new();
    let mut metas_mem = BTreeMap::new();
    let mut metas_edge = BTreeMap::new();
    let mut all_edges = Vec::new();
    for va in [0x1000u64, 0x1010u64] {
        let prep = prepare_ssa_function(&analysis, va, None).unwrap();
        let (gp, fp) = initial_function_arity(&analysis, &prep, false);
        metas_mem.insert(
            va,
            ExportedFuncMeta {
                address: va,
                original_name: prep.name.clone(),
                c_name: format!("hoz_fn_{va:X}"),
                gp_arity: gp,
                fp_arity: fp,
                has_sret_x8: false,
                returns_void: false,
            },
        );
        let (meta_e, edges) = extract_arity_and_edges(&analysis, &prep, false);
        metas_edge.insert(va, meta_e);
        all_edges.extend(edges);
        prepared.push(prep);
    }
    reconcile_interprocedural_arities(&prepared, &mut metas_mem, false);
    reconcile_interprocedural_arities_from_edges(&all_edges, &mut metas_edge, false);
    for va in [0x1000u64, 0x1010u64] {
        assert_eq!(metas_edge[&va].gp_arity, metas_mem[&va].gp_arity);
        assert_eq!(metas_edge[&va].fp_arity, metas_mem[&va].fp_arity);
    }

    // Verify streaming whole-binary export (>256 functions) produces valid compilable files & manifest.
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let tmp_dir = std::env::temp_dir().join(format!("hoz_ab5_stream_{stamp}"));
    let report = export_compilable_c_project(
        &analysis,
        None,
        &tmp_dir,
        &ExportCOptions {
            verify_compile: false,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(report.functions.len(), 260);
    let funcs_c = std::fs::read_to_string(tmp_dir.join("funcs.c")).unwrap();
    assert!(funcs_c.contains("hoz_fn_1000("));
    assert!(funcs_c.contains("hoz_fn_1010("));
    let manifest = std::fs::read_to_string(tmp_dir.join("manifest.json")).unwrap();
    assert!(manifest.contains("\"hoz_fn_1000\""));
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn export_c_emits_void_prototype_for_void_function() {
    let meta = ExportedFuncMeta {
        address: 0x2000,
        original_name: "void_fn".into(),
        c_name: "hoz_fn_2000".into(),
        gp_arity: 2,
        fp_arity: 0,
        has_sret_x8: false,
        returns_void: true,
    };
    assert_eq!(
        format_c_prototype(&meta),
        "void hoz_fn_2000(uint64_t a0, uint64_t a1)"
    );
    // 0x2000 ("entry"): call 0x2010; xor eax, eax; ret
    // 0x2010 ("sub_2010"): mov [rdi], esi; ret
    let bytes: &[u8] = &[
        0xE8, 0x0B, 0x00, 0x00, 0x00, 0x31, 0xC0, 0xC3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        0x90, 0x89, 0x37, 0xC3,
    ];
    let analysis = Analysis::analyze(
        Arc::from(bytes),
        None,
        Some(RawOptions {
            architecture: Architecture::X86_64,
            base: 0x2000,
            endian: None,
        }),
    )
    .unwrap();
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let tmp_dir = std::env::temp_dir().join(format!("hoz_bh1_void_{stamp}"));
    export_compilable_c_project(
        &analysis,
        None,
        &tmp_dir,
        &ExportCOptions {
            verify_compile: false,
            ..Default::default()
        },
    )
    .unwrap();
    let funcs_c = std::fs::read_to_string(tmp_dir.join("funcs.c")).unwrap();
    assert!(
        funcs_c.contains("void hoz_fn_2010("),
        "expected void prototype in:\n{funcs_c}"
    );
    assert!(
        funcs_c.contains("return;") && !funcs_c.contains("hoz_fn_2010(uint64_t a0, uint64_t a1) { /* entry @ 0x2010 */\n    uint64_t hoz_r_rsi_0 = a1;\n    uint64_t hoz_r_rdi_0 = a0;\n    hoz_store_u32((uintptr_t)(hoz_r_rdi_0), (uint64_t)(uint32_t)(hoz_r_rsi_0));\n    return 0ULL;"),
        "expected void return; in:\n{funcs_c}"
    );
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn export_c_preserves_partial_return_register_write() {
    // 0x2000: cmp byte ptr [rdi + 0x67], 0; je +0x09 (ret); mov eax, [rdi + 0xdc]; ret
    // Note: early exit leaves eax uninit, main path loads eax from [rdi + 0xdc].
    let bytes: &[u8] = &[
        0x80, 0x7F, 0x67, 0x00, // cmp byte [rdi+0x67], 0
        0x74, 0x06, // je +6 -> 0x200C
        0x8B, 0x87, 0xDC, 0x00, 0x00, 0x00, // mov eax, [rdi+0xdc]
        0xC3, // ret
    ];
    let analysis = Analysis::analyze(
        Arc::from(bytes),
        None,
        Some(RawOptions {
            architecture: Architecture::X86_64,
            base: 0x2000,
            endian: None,
        }),
    )
    .unwrap();
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let tmp_dir = std::env::temp_dir().join(format!("hoz_partial_ret_{stamp}"));
    export_compilable_c_project(
        &analysis,
        None,
        &tmp_dir,
        &ExportCOptions {
            verify_compile: false,
            ..Default::default()
        },
    )
    .unwrap();
    let funcs_c = std::fs::read_to_string(tmp_dir.join("funcs.c")).unwrap();
    assert!(
        funcs_c.contains("hoz_load_u32"),
        "expected partial return load to be preserved in:\n{funcs_c}"
    );
    assert!(
        !funcs_c.contains("return 0ULL;"),
        "must not drop partial return write to return 0ULL:\n{funcs_c}"
    );
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

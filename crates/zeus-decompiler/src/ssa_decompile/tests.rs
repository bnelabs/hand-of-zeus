use super::*;
use std::sync::Arc;
use zeus_core::arch::{Architecture, RawOptions};
use zeus_ir::{ZirBlock, ZirFunction, ZirInsn};

#[test]
fn ssa_decompiler_types_a_dereferenced_object_from_its_caller() {
    let code: &[u8] = &[
        0x00, 0xb5, // push {lr}
        0x02, 0x48, // ldr r0, [pc, #8]
        0x00, 0xf0, 0x04, 0xf8, // bl 0x1010
        0x00, 0xbd, // pop {pc}
        0x00, 0xbf, // nop
        0x00, 0x00, 0x00, 0x40, // peripheral base at 0x100c
        0x40, 0x68, // ldr r0, [r0, #4]
        0x70, 0x47, // bx lr
    ];
    let analysis = Analysis::analyze(
        Arc::from(code),
        None,
        Some(RawOptions {
            architecture: Architecture::Thumb,
            base: 0x1000,
            endian: None,
        }),
    )
    .unwrap();
    let mut types = TypeLibrary::default();
    let name = TypeKind::Named("ADC_TypeDef".into());
    types.data_object_types.insert(0x4000_0000, name.clone());
    let result = decompile_ssa(&analysis, 0x1010, Some(&types)).unwrap();
    assert!(
        result.signature.contains("ADC_TypeDef *"),
        "{}",
        result.signature
    );
    assert!(
        result.hir.parameters.iter().any(|parameter| {
            parameter.register.as_deref() == Some("r0")
                && parameter.ty == TypeFact::Concrete(TypeKind::Pointer(Box::new(name.clone())))
        }),
        "{:?}",
        result.hir.parameters,
    );
}

#[test]
fn ssa_decompiler_structures_diamond_if_else_and_folds_constants() {
    let code: &[u8] = &[
        0x83, 0xff, 0x00, // cmp edi, 0
        0x74, 0x09, // je +9 (0x400E)
        0xb8, 0x0a, 0x00, 0x00, 0x00, // mov eax, 10
        0x83, 0xc0, 0x05, // add eax, 5
        0xc3, // ret
        0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
        0xc3, // ret
    ];
    let analysis = Analysis::analyze(
        Arc::from(code),
        None,
        Some(RawOptions {
            architecture: Architecture::X86_64,
            base: 0x4000,
            endian: None,
        }),
    )
    .unwrap();

    let result = decompile_ssa(&analysis, 0x4000, None).unwrap();
    let rendered = result.pseudocode.text("check");
    assert!(
        result.ssa_folded >= 1,
        "expected constant folding:\n{rendered}"
    );
    assert!(
        rendered.contains("0xF") || rendered.contains("15"),
        "{rendered}"
    );
    assert!(rendered.contains("return 1;"), "{rendered}");
}

#[test]
fn ssa_decompiler_applies_c_header_signatures_to_signal_survey() {
    let analysis = Analysis::analyze(
        Arc::from(include_bytes!("../../../../demo/signal-survey").as_slice()),
        None,
        None,
    )
    .unwrap();
    let mut types = TypeLibrary::default();
    types
            .load_c_header(
                "int summarize_readings(const int *samples, unsigned int count); int normalize_sample(int raw);",
            )
            .unwrap();
    let addr = analysis.by_name("_summarize_readings").unwrap();
    let result = decompile_ssa(&analysis, addr, Some(&types)).unwrap();
    assert_eq!(
        result.signature,
        "int32_t _summarize_readings(int32_t *samples, uint32_t count) {"
    );
    let text = result.pseudocode.text("_summarize_readings");
    assert!(text.contains("samples"), "{text}");
    assert!(
        text.contains("_normalize_sample(") && !text.contains("_normalize_sample()"),
        "expected recovered ABI call argument:\n{text}"
    );

    // Verify `_main` now lifts cleanly with ZERO unlifted lines!
    let main_addr = analysis.by_name("_main").unwrap();
    let main_res = decompile_ssa(&analysis, main_addr, Some(&types)).unwrap();
    let main_text = main_res.pseudocode.text("_main");
    assert!(
        !main_text.contains("unlifted("),
        "expected 0 unlifted lines in _main:\n{main_text}"
    );
}

#[test]
fn ssa_decompiler_recovers_struct_pointer_fields() {
    // x86-64:
    //   mov rax, qword ptr [rdi + 8]  ; 48 8B 47 08
    //   ret                           ; C3
    let code: &[u8] = &[0x48, 0x8B, 0x47, 0x08, 0xC3];
    let analysis = Analysis::analyze(
        Arc::from(code),
        None,
        Some(RawOptions {
            architecture: Architecture::X86_64,
            base: 0x6000,
            endian: None,
        }),
    )
    .unwrap();
    let fn_name = &analysis.functions[0].name;
    let mut types = TypeLibrary::default();
    types
            .load_c_header(&format!(
                "struct packet {{ uint32_t tag; uint64_t payload; }}; uint64_t {fn_name}(struct packet *pkt);"
            ))
            .unwrap();
    let res = decompile_ssa(&analysis, 0x6000, Some(&types)).unwrap();
    let rendered = res.pseudocode.text(fn_name);
    assert!(
        rendered.contains("pkt->payload"),
        "expected struct field deref `pkt->payload`, got:\n{rendered}"
    );
}

#[test]
fn natural_loop_finder_identifies_multi_block_while_loop() {
    let mut zir = ZirFunction {
        name: "sum_loop".into(),
        architecture: Architecture::X86_64,
        entry: 0,
        is_ssa: false,
        blocks: vec![
            // block 0: header checks rcx < rdx else exit block 2
            ZirBlock {
                id: 0,
                start_address: 0x1000,
                insns: vec![
                    ZirInsn {
                        address: 0x1000,
                        op: Op::ULt,
                        output: Some(VarNode::temp(1, 1)),
                        inputs: vec![VarNode::reg("rcx", 8), VarNode::reg("rdx", 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1004,
                        op: Op::CBranch,
                        output: None,
                        inputs: vec![VarNode::temp(1, 1), VarNode::constant(0x1010, 8)],
                        note: None,
                    },
                ],
                predecessors: vec![1],
                successors: vec![2, 1],
            },
            // block 1: body increments rcx, jumps back to block 0
            ZirBlock {
                id: 1,
                start_address: 0x1010,
                insns: vec![
                    ZirInsn {
                        address: 0x1010,
                        op: Op::Add,
                        output: Some(VarNode::reg("rcx", 8)),
                        inputs: vec![VarNode::reg("rcx", 8), VarNode::constant(1, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1014,
                        op: Op::Branch,
                        output: None,
                        inputs: vec![VarNode::constant(0x1000, 8)],
                        note: None,
                    },
                ],
                predecessors: vec![0],
                successors: vec![0],
            },
            // block 2: exit returns rax
            ZirBlock {
                id: 2,
                start_address: 0x1020,
                insns: vec![ZirInsn {
                    address: 0x1020,
                    op: Op::Return,
                    output: None,
                    inputs: vec![VarNode::reg("rax", 8)],
                    note: None,
                }],
                predecessors: vec![0],
                successors: vec![],
            },
        ],
    };
    let dom = zeus_ir::to_ssa(&mut zir);
    let loops = find_natural_loops(&zir, &dom);
    assert!(loops.contains_key(&0));
    assert_eq!(loops[&0].exit, Some(2));
    assert!(loops[&0].body.contains(&1));
}

#[test]
fn ssa_decompiler_supports_local_var_rename_and_struct_type_override() {
    // x86-64 (two uses of rbx -> explicit local variable):
    //   mov rbx, qword ptr [rdi]      ; 48 8B 1F
    //   mov rax, qword ptr [rbx + 8]  ; 48 8B 43 08
    //   add rax, qword ptr [rbx]      ; 48 03 03
    //   ret                           ; C3
    let code: &[u8] = &[
        0x48, 0x8B, 0x1F, 0x48, 0x8B, 0x43, 0x08, 0x48, 0x03, 0x03, 0xC3,
    ];
    let analysis = Analysis::analyze(
        Arc::from(code),
        None,
        Some(RawOptions {
            architecture: Architecture::X86_64,
            base: 0x7000,
            endian: None,
        }),
    )
    .unwrap();
    let mut types = TypeLibrary::default();
    types
        .load_c_header("struct frame { uint64_t hdr; uint64_t payload; };")
        .unwrap();
    let base_res = decompile_ssa(&analysis, 0x7000, Some(&types)).unwrap();
    assert!(
        !base_res.local_vars.is_empty(),
        "expected local_vars, got code:\n{}",
        base_res.pseudocode.text("f")
    );
    let target_key = base_res.local_vars[0].key.clone();
    let overrides = BTreeMap::from([(
        target_key,
        LocalVarOverride {
            name: Some("frm".into()),
            c_type: Some("struct frame *".into()),
        },
    )]);
    let typed =
        decompile_ssa_with_overrides(&analysis, 0x7000, Some(&types), Some(&overrides)).unwrap();
    let rendered = typed.pseudocode.text("f");
    assert!(
        rendered.contains("frm") && rendered.contains("frm->payload"),
        "expected local struct override in:\n{rendered}"
    );
}

#[test]
fn ssa_decompiler_renders_x86_float_arithmetic_cleanly() {
    // addsd xmm0, xmm1       ; F2 0F 58 C1
    // cvttsd2si rax, xmm0    ; F2 48 0F 2C C0
    // ret                    ; C3
    let code: &[u8] = &[0xF2, 0x0F, 0x58, 0xC1, 0xF2, 0x48, 0x0F, 0x2C, 0xC0, 0xC3];
    let analysis = Analysis::analyze(
        Arc::from(code),
        None,
        Some(RawOptions {
            architecture: Architecture::X86_64,
            base: 0x8000,
            endian: None,
        }),
    )
    .unwrap();
    let res = decompile_ssa(&analysis, 0x8000, None).unwrap();
    let rendered = res.pseudocode.text("fp");
    assert!(
        rendered.contains("+") && rendered.contains("int64_t"),
        "expected double FP lifting:\n{rendered}"
    );
}

#[test]
fn ssa_decompiler_eliminates_duplicate_gotos_and_renders_c_derefs() {
    let analysis = Analysis::analyze(
        Arc::from(include_bytes!("../../../../demo/signal-survey").as_slice()),
        None,
        None,
    )
    .unwrap();
    let main_addr = analysis.by_name("_main").unwrap();
    let res = decompile_ssa(&analysis, main_addr, None).unwrap();
    let rendered = res.pseudocode.text("_main");
    assert!(!rendered.contains("load32("), "{rendered}");
    assert!(!rendered.contains("store32("), "{rendered}");
    let lines: Vec<&str> = rendered.lines().collect();
    for w in lines.windows(2) {
        if w[0].trim().starts_with("goto ") {
            assert_ne!(w[0].trim(), w[1].trim(), "duplicate goto:\n{rendered}");
        }
    }
}

#[test]
fn arm64_phi_width_promotion_and_unsigned_loop_comparison() {
    // Simulates an ARM64 64-bit loop accumulator whose pre-loop seed is a 32-bit `mov w0, #1`
    // and whose exit test is `cmp x8, #1; b.hi` (Op::ULt inverted / Op::ULe).
    let rv = |name: &str, off: u64, sz: u16, ver: u32| {
        let mut v = VarNode::reg(name, sz);
        v.offset = off;
        v.version = ver;
        v
    };
    let w0_seed = rv("x0", 0, 4, 1);
    let x0_phi = rv("x0", 0, 4, 2);
    let x0_next = rv("x0", 0, 8, 3);
    let x9 = rv("x9", 72, 8, 1);
    let x8 = rv("x8", 64, 8, 1);
    let t_cond = VarNode::temp(1, 1);

    let zir = ZirFunction {
        name: "phi64_ule".into(),
        architecture: Architecture::Arm64,
        entry: 0,
        is_ssa: true,
        blocks: vec![
            ZirBlock {
                id: 0,
                start_address: 0x1000,
                insns: vec![
                    ZirInsn {
                        address: 0x1000,
                        op: Op::Copy,
                        output: Some(w0_seed.clone()),
                        inputs: vec![VarNode::constant(1, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1004,
                        op: Op::Branch,
                        output: None,
                        inputs: vec![VarNode::constant(0x1010, 8)],
                        note: None,
                    },
                ],
                predecessors: vec![],
                successors: vec![1],
            },
            ZirBlock {
                id: 1,
                start_address: 0x1010,
                insns: vec![
                    ZirInsn {
                        address: 0x1010,
                        op: Op::Phi,
                        output: Some(x0_phi.clone()),
                        inputs: vec![w0_seed.clone(), x0_next.clone()],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1014,
                        op: Op::Add,
                        output: Some(x0_next.clone()),
                        inputs: vec![x0_phi.clone(), x9.clone()],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1018,
                        op: Op::ULe,
                        output: Some(t_cond.clone()),
                        inputs: vec![x8.clone(), VarNode::constant(1, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x101c,
                        op: Op::CBranch,
                        output: None,
                        inputs: vec![t_cond, VarNode::constant(0x1030, 8)],
                        note: None,
                    },
                ],
                predecessors: vec![0, 1],
                successors: vec![2, 1],
            },
            ZirBlock {
                id: 2,
                start_address: 0x1030,
                insns: vec![ZirInsn {
                    address: 0x1030,
                    op: Op::Return,
                    output: None,
                    inputs: vec![x0_next],
                    note: None,
                }],
                predecessors: vec![1],
                successors: vec![],
            },
        ],
    };
    let empty = Analysis::analyze(
        Arc::from(&[0xc0, 0x03, 0x5f, 0xd6][..]),
        None,
        Some(RawOptions {
            architecture: Architecture::Arm64,
            base: 0x1000,
            endian: None,
        }),
    )
    .unwrap();
    let res = decompile_zir_function(&empty, &zir, None).unwrap();
    let rendered = res.pseudocode.text("phi64_ule");
    assert!(
        !rendered.contains("(uint32_t)"),
        "64-bit Phi must not be truncated to (uint32_t):\n{rendered}"
    );
    assert!(
        rendered.contains("(uint64_t)("),
        "Op::ULe must preserve unsigned comparison cast:\n{rendered}"
    );
}

#[test]
fn zero_deadline_triggers_budget_exceeded_cleanly() {
    let empty = Analysis::analyze(
        Arc::from(&[0xc0, 0x03, 0x5f, 0xd6][..]),
        None,
        Some(RawOptions {
            architecture: Architecture::Arm64,
            base: 0x1000,
            endian: None,
        }),
    )
    .unwrap();
    let res = decompile_ssa_with_options(
        &empty,
        0x1000,
        None,
        None,
        None,
        None,
        DecompileOptions {
            deadline_ms: Some(0),
            ..DecompileOptions::default()
        },
    )
    .unwrap();
    assert!(matches!(
        res.status,
        DecompileStatus::BudgetExceeded | DecompileStatus::Partial
    ));
    assert!(res.budget_reason.is_some());
}

#[test]
fn interactive_decompile_never_dumps_large_rodata_arrays_and_resolves_ptr_len_slices() {
    use zeus_core::arch::{Endian, Layout, Section, Symbol, SymbolKind};

    // fn1 @ 0x1000: references 0x3000 (4 KiB binary blob) via movabs rax, 0x3000; movzx eax, byte ptr [rax]; ret
    // fn2 @ 0x1020: calls 0x1040 with rdi=0x2000, esi=10 ("hello_rust" without NUL)
    // fn3 @ 0x1040: ret
    let mut image = vec![0u8; 0x3000];
    let fn1: &[u8] = &[
        0x48, 0xb8, 0x00, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax, 0x3000
        0x0f, 0xb6, 0x00, // movzx eax, byte ptr [rax]
        0xc3, // ret
    ];
    image[0..fn1.len()].copy_from_slice(fn1);

    let fn2: &[u8] = &[
        0x48, 0xbf, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rdi, 0x2000
        0xbe, 0x0a, 0x00, 0x00, 0x00, // mov esi, 10
        0xe8, 0x0c, 0x00, 0x00, 0x00, // call 0x1040
        0xc3, // ret
    ];
    image[0x20..0x20 + fn2.len()].copy_from_slice(fn2);
    let fn3: &[u8] = &[
        0x48, 0x8b, 0x07, // mov rax, qword ptr [rdi]
        0x01, 0xf0, // add eax, esi
        0xc3, // ret
    ];
    image[0x40..0x40 + fn3.len()].copy_from_slice(fn3);

    // .rodata starts at VA 0x2000 (file offset 0x1000), size 0x2000 (0x2000..0x4000)
    // 0x2000: "hello_rust" followed immediately by 0xff, 0xff (non-NUL-terminated!)
    image[0x1000..0x1000 + 10].copy_from_slice(b"hello_rust");
    image[0x1000 + 10] = 0xff;
    image[0x1000 + 11] = 0xff;
    // 0x3000 (file offset 0x2000..0x3000): 4096 bytes of non-string binary data
    for (i, b) in image[0x2000..0x3000].iter_mut().enumerate() {
        *b = ((i * 37) & 0xff) as u8;
    }

    let mut layout = Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
    layout.slice = 0..image.len();
    layout.entry = Some(0x1000);
    layout.symbols.extend([
        Symbol {
            name: "read_table".into(),
            address: Some(0x1000),
            size: fn1.len() as u64,
            kind: SymbolKind::Function,
        },
        Symbol {
            name: "pass_slice".into(),
            address: Some(0x1020),
            size: fn2.len() as u64,
            kind: SymbolKind::Function,
        },
        Symbol {
            name: "consume_str".into(),
            address: Some(0x1040),
            size: fn3.len() as u64,
            kind: SymbolKind::Function,
        },
    ]);
    layout.sections.push(Section {
        group: "code".into(),
        name: ".text".into(),
        address: 0x1000,
        size: 0x100,
        offset: 0,
        file_size: 0x100,
        executable: true,
        writable: false,
        data: None,
    });
    layout.sections.push(Section {
        group: "rodata".into(),
        name: ".rodata".into(),
        address: 0x2000,
        size: 0x2000,
        offset: 0x1000,
        file_size: 0x2000,
        executable: false,
        writable: false,
        data: None,
    });

    let analysis = Analysis::with_layout(Arc::from(image), layout, &mut |_| {});

    // 1. Default interactive options: extern declaration + comment preview, no 4 KiB hex dump.
    let default_res = decompile_ssa_with_options(
        &analysis,
        0x1000,
        None,
        None,
        None,
        None,
        DecompileOptions::default(),
    )
    .unwrap();
    let default_text = default_res.pseudocode.text("read_table");
    assert!(
        !default_text.contains("static const uint8_t g_3000"),
        "interactive mode must not dump static const byte array:\n{default_text}"
    );
    assert!(
        default_text.contains("#define g_3000 (*(const uint8_t (*)[4096])0x3000ULL)"),
        "expected VA-bound lvalue array-deref macro declaration:\n{default_text}"
    );
    assert!(
        default_text.contains("/* rodata @ 0x3000"),
        "expected rodata preview comment:\n{default_text}"
    );
    let max_len = default_text.lines().map(str::len).max().unwrap_or(0);
    assert!(
        max_len < 200,
        "max line len {max_len} too long:\n{default_text}"
    );

    // 2. Explicit standalone compilation mode: inline_rodata_arrays = true still emits array.
    let inline_res = decompile_ssa_with_options(
        &analysis,
        0x1000,
        None,
        None,
        None,
        None,
        DecompileOptions {
            inline_rodata_arrays: true,
            ..DecompileOptions::default()
        },
    )
    .unwrap();
    let inline_text = inline_res.pseudocode.text("read_table");
    assert!(
        inline_text.contains("static const uint8_t g_3000["),
        "inline_rodata_arrays=true must emit static const array:\n{inline_text}"
    );

    // 3. Non-NUL-terminated (ptr, len) Rust-style UTF-8 slice resolution in call arguments.
    let slice_res = decompile_ssa_with_options(
        &analysis,
        0x1020,
        None,
        None,
        None,
        None,
        DecompileOptions::default(),
    )
    .unwrap();
    let slice_text = slice_res.pseudocode.text("pass_slice");
    assert!(
        slice_text.contains("\"hello_rust\""),
        "expected (ptr, len) UTF-8 slice to resolve to \"hello_rust\":\n{slice_text}"
    );
}

#[test]
fn ast_used_idents_and_render_plain_match_full_render() {
    use zeus_core::arch::{Architecture, Endian, Layout, Section};

    let mut image = vec![0u8; 0x3000];
    let code = [
        0x48u8, 0x8d, 0x05, 0xf9, 0x1f, 0x00, 0x00, // lea rax, [rip + 0x1ff9] -> 0x3000
        0x48, 0x63, 0xff, // movsxd rdi, edi
        0x0f, 0xb6, 0x04, 0x38, // movzx eax, byte ptr [rax + rdi]
        0x85, 0xff, // test edi, edi
        0x74, 0x03, // je +3
        0x83, 0xc0, 0x07, // add eax, 7
        0xc3, // ret
    ];
    image[..code.len()].copy_from_slice(&code);
    image[0x2000..0x2008].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    let mut layout = Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
    layout.format = "ELF";
    layout.architecture = Architecture::X86_64;
    layout.bits = 64;
    layout.entry = Some(0x1000);
    layout.slice = 0..image.len();
    layout.sections.push(Section {
        group: "code".into(),
        name: ".text".into(),
        address: 0x1000,
        size: 0x100,
        offset: 0,
        file_size: 0x100,
        executable: true,
        writable: false,
        data: None,
    });
    layout.sections.push(Section {
        group: "rodata".into(),
        name: ".rodata".into(),
        address: 0x2000,
        size: 0x2000,
        offset: 0x1000,
        file_size: 0x2000,
        executable: false,
        writable: false,
        data: None,
    });
    let analysis = Analysis::with_layout(Arc::from(image), layout, &mut |_| {});

    let full = decompile_ssa_with_options(
        &analysis,
        0x1000,
        None,
        None,
        None,
        None,
        DecompileOptions::default(),
    )
    .unwrap();
    let sweep = decompile_ssa_with_options(
        &analysis,
        0x1000,
        None,
        None,
        None,
        None,
        DecompileOptions {
            interproc: InterprocBudget::Sweep,
            emit_tokens: false,
            ..DecompileOptions::default()
        },
    )
    .unwrap();

    let (ast_idents, has_value_ret) = full.hir.collect_used_idents_and_value_return();
    let raw_lines = full.hir.render();
    let line_idents = collect_line_idents(&raw_lines);
    let expected_value_ret = raw_lines
        .iter()
        .any(|l| l.text.trim_start().starts_with("return ") && l.text.trim() != "return;");
    assert_eq!(has_value_ret, expected_value_ret);
    for ident in line_idents {
        if ident.starts_with("arg") || ident.starts_with("g_") || ident.starts_with("local_") {
            assert!(
                ast_idents.contains(ident),
                "AST used_idents missed '{ident}' from rendered HIR"
            );
        }
    }

    let plain_lines = sweep.hir.render_plain();
    assert_eq!(sweep.signature, full.signature);
    assert_eq!(
        plain_lines.iter().map(|l| &l.text).collect::<Vec<_>>(),
        full.pseudocode
            .lines
            .iter()
            .map(|l| &l.text)
            .collect::<Vec<_>>()
    );
    assert!(plain_lines.iter().all(|l| l.tokens.is_empty()));
    assert!(sweep.provenance.instructions.is_empty());
}

#[test]
fn synthesized_struct_supports_interior_fixed_arrays_and_wide_fields() {
    use crate::aggregates::{Access, AggregateField, AggregateLayout, AggregateRootKind};
    let layout = AggregateLayout {
        parameter: "arg0".into(),
        register: "rdi".into(),
        root_kind: AggregateRootKind::StackLocal { base_offset: -64 },
        minimum_observed_size: Some(68),
        container_hint: None,
        has_write: true,
        uniform_element: None,
        union_groups: vec![],
        array_struct: None,
        fields: vec![
            AggregateField {
                offset: 0,
                bytes: 4,
                stride: None,
                ty: TypeFact::Bits(32),
                overlaps: false,
                callable: false,
                self_referential: false,
                accesses: vec![Access {
                    function: 0x1000,
                    address: 0x1000,
                    write: true,
                }],
                field_name: Some("tag".into()),
                declared_array_length: None,
                fixed_array_len: None,
                nested_fields: Vec::new(),
            },
            AggregateField {
                offset: 4,
                bytes: 4,
                stride: Some(4),
                ty: TypeFact::Bits(32),
                overlaps: false,
                callable: false,
                self_referential: false,
                accesses: vec![Access {
                    function: 0x1000,
                    address: 0x1004,
                    write: true,
                }],
                field_name: Some("items".into()),
                declared_array_length: None,
                fixed_array_len: Some(8),
                nested_fields: Vec::new(),
            },
            AggregateField {
                offset: 36,
                bytes: 24,
                stride: None,
                ty: TypeFact::Unknown,
                overlaps: false,
                callable: false,
                self_referential: false,
                accesses: vec![Access {
                    function: 0x1000,
                    address: 0x1024,
                    write: false,
                }],
                field_name: Some("blob".into()),
                declared_array_length: None,
                fixed_array_len: None,
                nested_fields: Vec::new(),
            },
        ],
    };
    assert!(crate::aggregates::qualifies_for_struct_synthesis(&layout));
    let synth = build_synthesized_struct(&layout, &FunctionTypes::empty(8), "test_fn", 0);
    assert!(synth.def.contains("uint32_t tag;"), "{}", synth.def);
    assert!(synth.def.contains("uint32_t items[8];"), "{}", synth.def);
    assert!(synth.def.contains("uint8_t blob[24];"), "{}", synth.def);
    assert_eq!(synth.byte_size, 60);
}

#[test]
fn synthesized_struct_packs_misaligned_fields_and_preserves_header() {
    use crate::aggregates::{Access, AggregateField, AggregateLayout, AggregateRootKind};
    let layout = AggregateLayout {
        parameter: "arg0".into(),
        register: "rdi".into(),
        root_kind: AggregateRootKind::Parameter,
        minimum_observed_size: Some(12),
        container_hint: None,
        has_write: true,
        uniform_element: None,
        union_groups: vec![],
        array_struct: None,
        fields: vec![
            AggregateField {
                offset: 0,
                bytes: 1,
                stride: None,
                ty: TypeFact::Bits(8),
                overlaps: false,
                callable: false,
                self_referential: false,
                accesses: vec![Access {
                    function: 0x1000,
                    address: 0x1000,
                    write: true,
                }],
                field_name: None,
                declared_array_length: None,
                fixed_array_len: None,
                nested_fields: Vec::new(),
            },
            AggregateField {
                offset: 4,
                bytes: 8,
                stride: None,
                ty: TypeFact::Concrete(TypeKind::Int {
                    signed: false,
                    bits: 32,
                }),
                overlaps: false,
                callable: false,
                self_referential: false,
                accesses: vec![Access {
                    function: 0x1000,
                    address: 0x1004,
                    write: true,
                }],
                field_name: None,
                declared_array_length: None,
                fixed_array_len: None,
                nested_fields: Vec::new(),
            },
        ],
    };
    let synth = build_synthesized_struct(&layout, &FunctionTypes::empty(8), "hash_init", 0);
    assert!(
        synth.def.starts_with("struct auto_s_hash_init_0 {"),
        "header must remain clean:\n{}",
        synth.def
    );
    assert!(
        synth
            .def
            .contains("uint64_t field_4 __attribute__((packed));"),
        "misaligned 8-byte field at offset 4 must be clamped to uint64_t and packed:\n{}",
        synth.def
    );
}

#[test]
fn arm64_byte_load_pointer_and_udiv_guard_emit_safely() {
    // 0x1000: ldrb w2, [x0]; udiv x0, x2, x1; ret
    let code: &[u8] = &[
        0x02, 0x00, 0x40, 0x39, // ldrb w2, [x0]
        0x40, 0x08, 0xc1, 0x9a, // udiv x0, x2, x1
        0xc0, 0x03, 0x5f, 0xd6, // ret
    ];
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
    let res = decompile_ssa_with_options(
        &analysis,
        0x1000,
        None,
        None,
        None,
        None,
        DecompileOptions::default(),
    )
    .unwrap();
    let text = res.pseudocode.text("sub_1000");
    assert!(
        text.contains("const uint8_t *arg0") || text.contains("uint8_t *arg0"),
        "ldrb pointer element must stay 8-bit:\n{text}"
    );
    assert!(
        text.contains("!= 0"),
        "Arm64 udiv must guard against division by zero:\n{text}"
    );
}

#[test]
fn reconcile_stmt_override_coerces_return_with_trailing_comment_and_rewrites_void_subscript() {
    let mut vars = BTreeMap::new();
    vars.insert("res".to_owned(), "uint64_t".to_owned());
    vars.insert("v16".to_owned(), "void *".to_owned());
    vars.insert("v5".to_owned(), "int64_t".to_owned());
    let empty_fields = BTreeMap::new();

    let ret_rw = super::types_structs::reconcile_stmt_override(
        "return res; // return value unresolved",
        zeus_ir::Op::Return,
        &vars,
        &empty_fields,
        "uint8_t *",
        &BTreeSet::new(),
    )
    .unwrap();
    assert_eq!(ret_rw, "return (uint8_t *)res; // return value unresolved");

    let sub_void = super::types_structs::rewrite_void_ptr_derefs("v25 = v16[1];", &vars);
    assert_eq!(sub_void, "v25 = ((uint8_t *)v16)[1];");

    let sub_int = super::types_structs::rewrite_void_ptr_derefs("i = v5[0];", &vars);
    assert_eq!(sub_int, "i = ((uint8_t *)(uintptr_t)v5)[0];");

    let cast_deref = super::types_structs::rewrite_void_ptr_derefs("x = (uint8_t)*v5;", &vars);
    assert_eq!(cast_deref, "x = (uint8_t)*(uint8_t *)(uintptr_t)v5;");
}

#[test]
fn resolves_pe_iat_arm64_adrp_ldr_and_elf_got_relative_calls() {
    use zeus_core::arch::{Architecture, Endian, Layout, Section, Symbol, SymbolKind};

    // 1. PE x64 IAT call (`call qword ptr [rip + ...]`): KERNEL32.dll!HeapAlloc -> HeapAlloc(...)
    let mut pe_layout = Layout::new("PE", Architecture::X86_64, Endian::Little, 64);
    pe_layout.image_base = Some(0x1_8000_0000);
    pe_layout.sections.push(Section {
        group: "Code".into(),
        name: ".text".into(),
        address: 0x1_8000_1000,
        size: 0x100,
        offset: 0,
        file_size: 0x100,
        executable: true,
        writable: false,
        data: None,
    });
    pe_layout.sections.push(Section {
        group: "Data".into(),
        name: ".idata".into(),
        address: 0x1_8000_2000,
        size: 0x100,
        offset: 0x100,
        file_size: 0x100,
        executable: false,
        writable: true,
        data: None,
    });
    let heap_alloc_slot = 0x1_8000_2010u64;
    pe_layout.pe_iat_slots.insert(heap_alloc_slot);
    pe_layout.symbols.push(Symbol {
        name: "KERNEL32.dll!HeapAlloc".into(),
        kind: SymbolKind::Import,
        size: 0,
        address: Some(heap_alloc_slot),
    });
    pe_layout.function_starts.push(0x1_8000_1000);
    let mut pe_bytes = vec![0u8; 0x200];
    pe_layout.slice = 0..pe_bytes.len();
    // 0x180001000: sub rsp, 0x28; call [rip + 0x1008] (-> 0x180002010); add rsp, 0x28; ret
    let pe_code: &[u8] = &[
        0x48, 0x83, 0xec, 0x28, // sub rsp, 0x28
        0xff, 0x15, 0x06, 0x10, 0x00, 0x00, // call qword ptr [rip + 0x1006] -> 0x180002010
        0x48, 0x83, 0xc4, 0x28, // add rsp, 0x28
        0xc3, // ret
    ];
    pe_bytes[..pe_code.len()].copy_from_slice(pe_code);
    let pe_an = Analysis::with_layout(Arc::from(pe_bytes), pe_layout, &mut |_| {});
    let pe_res = decompile_ssa_with_options(
        &pe_an,
        0x1_8000_1000,
        None,
        None,
        None,
        None,
        DecompileOptions::default(),
    )
    .unwrap();
    let pe_c = pe_res.pseudocode.text("sub_180001000");
    assert!(
        pe_c.contains("HeapAlloc("),
        "expected stripped Win32 IAT call HeapAlloc:\n{pe_c}"
    );
    assert!(
        !pe_c.contains("KERNEL32_dll_HeapAlloc") && !pe_c.contains("auto_s_"),
        "must not emit KERNEL32_dll_ prefix or global struct for IAT slot:\n{pe_c}"
    );

    // 2. PE ARM64 `adrp x16, page; ldr x16, [x16, #off]; blr x16` IAT call
    let mut arm_layout = Layout::new("PE", Architecture::Arm64, Endian::Little, 64);
    arm_layout.image_base = Some(0x1_8000_0000);
    arm_layout.sections.push(Section {
        group: "Code".into(),
        name: ".text".into(),
        address: 0x1_8000_1000,
        size: 0x100,
        offset: 0,
        file_size: 0x100,
        executable: true,
        writable: false,
        data: None,
    });
    arm_layout.sections.push(Section {
        group: "Data".into(),
        name: ".idata".into(),
        address: 0x1_8000_2000,
        size: 0x100,
        offset: 0x100,
        file_size: 0x100,
        executable: false,
        writable: true,
        data: None,
    });
    let arm_iat_slot = 0x1_8000_2010u64;
    arm_layout.pe_iat_slots.insert(arm_iat_slot);
    arm_layout.symbols.push(Symbol {
        name: "KERNEL32.dll!GetLastError".into(),
        kind: SymbolKind::Import,
        size: 0,
        address: Some(arm_iat_slot),
    });
    arm_layout.function_starts.push(0x1_8000_1000);
    let mut arm_bytes = vec![0u8; 0x200];
    arm_layout.slice = 0..arm_bytes.len();
    // 0x180001000: adrp x16, #0x1000 (-> 0x180002000); ldr x16, [x16, #0x10]; br x16
    let arm_code: &[u8] = &[
        0x10, 0x00, 0x00, 0xb0, // adrp x16, 0x180002000 (imm=1 page from 0x180001000)
        0x10, 0x0a, 0x40, 0xf9, // ldr x16, [x16, #0x10]
        0x00, 0x02, 0x1f, 0xd6, // br x16
    ];
    arm_bytes[..arm_code.len()].copy_from_slice(arm_code);
    let arm_an = Analysis::with_layout(Arc::from(arm_bytes), arm_layout, &mut |_| {});
    let arm_res = decompile_ssa_with_options(
        &arm_an,
        0x1_8000_1000,
        None,
        None,
        None,
        None,
        DecompileOptions::default(),
    )
    .unwrap();
    let arm_c = arm_res.pseudocode.text("sub_180001000");
    assert!(
        arm_c.contains("GetLastError("),
        "expected ARM64 adrp+ldr+br IAT resolution to GetLastError:\n{arm_c}"
    );
    assert!(
        !arm_c.contains("(*)") && !arm_c.contains("auto_s_"),
        "ARM64 IAT tail call must not emit indirect wrapper or struct:\n{arm_c}"
    );

    // 3. ELF GOT (`elf_got_imports`) + RELATIVE (`elf_relative_targets`) indirect call resolution
    let mut elf_layout = Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
    elf_layout.sections.push(Section {
        group: "Code".into(),
        name: ".text".into(),
        address: 0x1000,
        size: 0x200,
        offset: 0,
        file_size: 0x200,
        executable: true,
        writable: false,
        data: None,
    });
    elf_layout.sections.push(Section {
        group: "Data".into(),
        name: ".got".into(),
        address: 0x3000,
        size: 0x100,
        offset: 0x200,
        file_size: 0x100,
        executable: false,
        writable: true,
        data: None,
    });
    elf_layout.elf_got_imports.insert(0x3010, "memcpy".into());
    elf_layout.elf_relative_targets.insert(0x3018, 0x1100);
    elf_layout.function_starts.extend([0x1000, 0x1100]);
    let mut elf_bytes = vec![0u8; 0x300];
    elf_layout.slice = 0..elf_bytes.len();
    // 0x1000: sub rsp, 8; call [rip+0x2006] (0x3010); call [rip+0x2008] (0x3018); add rsp, 8; ret
    // 0x1100: ret
    let elf_code: &[u8] = &[
        0x48, 0x83, 0xec, 0x08, // sub rsp, 8 @ 0x1000
        0xff, 0x15, 0x06, 0x20, 0x00, 0x00, // call [0x3010] @ 0x1004 (next=0x100a)
        0xff, 0x15, 0x08, 0x20, 0x00, 0x00, // call [0x3018] @ 0x100a (next=0x1010)
        0x48, 0x83, 0xc4, 0x08, // add rsp, 8
        0xc3, // ret
    ];
    elf_bytes[..elf_code.len()].copy_from_slice(elf_code);
    elf_bytes[0x100] = 0xc3; // 0x1100: ret
    let elf_an = Analysis::with_layout(Arc::from(elf_bytes), elf_layout, &mut |_| {});
    let elf_res = decompile_ssa_with_options(
        &elf_an,
        0x1000,
        None,
        None,
        None,
        None,
        DecompileOptions::default(),
    )
    .unwrap();
    let elf_c = elf_res.pseudocode.text("sub_1000");
    assert!(
        elf_c.contains("memcpy(") && elf_c.contains("sub_1100("),
        "expected ELF GOT + RELATIVE calls to resolve directly:\n{elf_c}"
    );
    assert!(
        !elf_c.contains("(*)"),
        "ELF GOT/RELATIVE calls must not emit indirect call wrappers:\n{elf_c}"
    );
}

#[test]
fn win64_multiblock_stack_vararg_float_and_go_abi() {
    use zeus_core::arch::{Architecture, Endian, Layout, Section};
    use zeus_formats::metadata::GoModuleData;

    // 1. Win64: multi-block stack param [rsp+0x28] + variadic callee spilling rdx/r8/r9 + movss xmm0 float return
    let mut pe_layout = Layout::new("PE", Architecture::X86_64, Endian::Little, 64);
    pe_layout.image_base = Some(0x1_4000_0000);
    pe_layout.sections.push(Section {
        group: "Code".into(),
        name: ".text".into(),
        address: 0x1_4000_1000,
        size: 0x300,
        offset: 0,
        file_size: 0x300,
        executable: true,
        writable: false,
        data: None,
    });
    pe_layout.sections.push(Section {
        group: "Data".into(),
        name: ".rdata".into(),
        address: 0x1_4000_2000,
        size: 0x100,
        offset: 0x300,
        file_size: 0x100,
        executable: false,
        writable: false,
        data: None,
    });
    pe_layout.function_starts.extend([
        0x1_4000_1000, // multi-block stack arg function
        0x1_4000_1040, // variadic caller (calls 0x1_4000_1080 with 1 fixed arg + returns movss xmm0)
        0x1_4000_1080, // variadic callee (Win64 va_start @ rsp+0x10, home spills rdx/r8/r9)
    ]);
    let mut pe_bytes = vec![0u8; 0x400];
    pe_bytes[..0x300].fill(0xcc);
    pe_layout.slice = 0..pe_bytes.len();
    // 0x140001000: sub rsp, 0x20 (shadow home [rsp+0x28..0x40], stack arg0 @ rsp+0x48 = entry+0x28)
    // test rcx, rcx; je L1 (0x140001014)
    // mov rax, qword ptr [rsp+0x48]; jmp L2 (0x140001017)
    // L1: xor eax, eax
    // L2: add rsp, 0x20; ret
    let stack_fn: &[u8] = &[
        0x48, 0x83, 0xec, 0x20, // sub rsp, 0x20 @ 1000
        0x48, 0x85, 0xc9, // test rcx, rcx @ 1004
        0x74, 0x07, // je +7 -> 1010 @ 1007
        0x48, 0x8b, 0x44, 0x24, 0x48, // mov rax, [rsp+0x48] @ 1009
        0xeb, 0x02, // jmp +2 -> 1012 @ 100e
        0x31, 0xc0, // xor eax, eax @ 1010
        0x48, 0x83, 0xc4, 0x20, // add rsp, 0x20 @ 1012
        0xc3, // ret @ 1016
    ];
    pe_bytes[..stack_fn.len()].copy_from_slice(stack_fn);

    // 0x140001040: sub rsp, 0x28; lea rcx, [rip+0xfb5] (.rdata); call 0x140001080; movss xmm0, [rip+0xfad]; add rsp, 0x28; ret
    let var_caller: &[u8] = &[
        0x48, 0x83, 0xec, 0x28, // sub rsp, 0x28 @ 1040
        0x48, 0x8d, 0x0d, 0xb5, 0x0f, 0x00, 0x00, // lea rcx, [0x140002000] @ 1044 (next=104b)
        0xe8, 0x30, 0x00, 0x00, 0x00, // call 0x140001080 @ 104b (next=1050)
        0xf3, 0x0f, 0x10, 0x05, 0xac, 0x0f, 0x00,
        0x00, // movss xmm0, [0x140002004] @ 1050 (next=1058)
        0x48, 0x83, 0xc4, 0x28, // add rsp, 0x28 @ 1058
        0xc3, // ret @ 105c
    ];
    pe_bytes[0x40..0x40 + var_caller.len()].copy_from_slice(var_caller);
    pe_bytes[0x300..0x304].copy_from_slice(b"hi\0\0");
    pe_bytes[0x304..0x308].copy_from_slice(&1.0f32.to_le_bytes());

    // 0x140001080: sub rsp, 0x38; mov [rsp+0x48], rdx; lea rax, [rsp+0x48]; mov [rsp+0x50], r8; mov [rsp+0x58], r9; mov rax, [rcx]; add rsp, 0x38; ret
    let var_callee: &[u8] = &[
        0x48, 0x83, 0xec, 0x38, // sub rsp, 0x38 @ 1080
        0x48, 0x89, 0x54, 0x24, 0x48, // mov [rsp+0x48], rdx @ 1084
        0x48, 0x8d, 0x44, 0x24, 0x48, // lea rax, [rsp+0x48] @ 1089
        0x4c, 0x89, 0x44, 0x24, 0x50, // mov [rsp+0x50], r8 @ 108e
        0x4c, 0x89, 0x4c, 0x24, 0x58, // mov [rsp+0x58], r9 @ 1093
        0x48, 0x8b, 0x01, // mov rax, [rcx] @ 1098
        0x48, 0x83, 0xc4, 0x38, // add rsp, 0x38 @ 109b
        0xc3, // ret @ 109f
    ];
    pe_bytes[0x80..0x80 + var_callee.len()].copy_from_slice(var_callee);

    let pe_an = Analysis::with_layout(Arc::from(pe_bytes), pe_layout, &mut |_| {});
    let stack_res = decompile_ssa_with_options(
        &pe_an,
        0x1_4000_1000,
        None,
        None,
        None,
        None,
        DecompileOptions::default(),
    )
    .unwrap();
    let stack_c = stack_res.pseudocode.text("sub_140001000");
    assert!(
        stack_c.contains("arg_stack_28"),
        "expected multi-block Win64 stack argument arg_stack_28:\n{stack_c}"
    );
    let caller_res = decompile_ssa_with_options(
        &pe_an,
        0x1_4000_1040,
        None,
        None,
        None,
        None,
        DecompileOptions::default(),
    )
    .unwrap();
    let caller_c = caller_res.pseudocode.text("sub_140001040");
    assert!(
        caller_c.starts_with("float sub_140001040(void)"),
        "expected 0-param float return when calling Win64 vararg callee + movss xmm0:\n{caller_c}"
    );

    // 2. Go ABIInternal x86_64: detects GoAbiX64 params (rax, rbx) and excludes r14 goroutine pointer
    let mut go_layout = Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
    go_layout.sections.push(Section {
        group: "Code".into(),
        name: ".text".into(),
        address: 0x401000,
        size: 0x100,
        offset: 0,
        file_size: 0x100,
        executable: true,
        writable: false,
        data: None,
    });
    go_layout.function_starts.push(0x401000);
    go_layout.symbols.push(zeus_core::arch::Symbol {
        name: "main.addPair".into(),
        kind: zeus_core::arch::SymbolKind::Function,
        address: Some(0x401000),
        size: 0x20,
    });
    let mut go_bytes = vec![0u8; 0x100];
    go_bytes.fill(0xcc);
    go_layout.slice = 0..go_bytes.len();
    // mov rdx, [r14+0x10]; add rax, rbx; ret
    let go_code: &[u8] = &[
        0x49, 0x8b, 0x56, 0x10, // mov rdx, [r14+0x10]
        0x48, 0x01, 0xd8, // add rax, rbx
        0xc3, // ret
    ];
    go_bytes[..go_code.len()].copy_from_slice(go_code);
    let mut go_an = Analysis::with_layout(Arc::from(go_bytes), go_layout, &mut |_| {});
    go_an.metadata.go_module = Some(GoModuleData {
        pclntab_va: 0x402000,
        text_start: 0x401000,
        text_end: 0x402000,
        min_pc: 0x401000,
        max_pc: 0x402000,
        func_count: 1,
        go_version: Some("go1.22".into()),
    });
    let go_res = decompile_ssa_with_options(
        &go_an,
        0x401000,
        None,
        None,
        None,
        None,
        DecompileOptions::default(),
    )
    .unwrap();
    assert_eq!(
        go_res.hir.parameters.len(),
        2,
        "expected 2 Go ABIInternal params (rax, rbx), got {:?}",
        go_res.hir.parameters
    );
}

#[test]
fn promote_semantic_local_types_covers_str_void_bool_size_uptr() {
    use crate::hir::{HirFunction, Instruction, StatementKind};
    use crate::ssa_decompile::LocalVarInfo;
    use zeus_ir::Op;

    let make_ev = |sid: usize, ov: &str| {
        Event::new(
            0x1000 + sid as u64,
            0,
            EventKind::Statement(StatementKind::Instruction {
                instruction: Instruction {
                    op: Op::Copy,
                    note: None,
                    result: None,
                    operands: vec![],
                    format_override: Some(ov.into()),
                    needs_review: false,
                    line_kind: crate::LineKind::Statement,
                },
            }),
        )
    };
    let events = vec![
        make_ev(0, "s_var = (uint8_t *)\"hello\";"),
        make_ev(1, "h_var = malloc(0x20);"),
        make_ev(2, "if (h_var != 0) use_ptr(h_var);"),
        make_ev(3, "b_var = (uint32_t)(n == 0);"),
        make_ev(4, "len_var = strlen(s_var);"),
        make_ev(5, "addr_var = (uintptr_t)h_var;"),
    ];
    let hir = HirFunction::from_events("test_fn".into(), 0x1000, events, vec![]).unwrap();

    let mut var_c_types = BTreeMap::from([
        ("s_var".into(), "uint8_t *".into()),
        ("h_var".into(), "uint8_t *".into()),
        ("b_var".into(), "uint32_t".into()),
        ("len_var".into(), "uint64_t".into()),
        ("addr_var".into(), "uint64_t".into()),
    ]);
    let mut raw_locals = vec![
        LocalVarInfo {
            key: "k0".into(),
            display_name: "s_var".into(),
            c_type: "uint8_t *".into(),
        },
        LocalVarInfo {
            key: "k1".into(),
            display_name: "h_var".into(),
            c_type: "uint8_t *".into(),
        },
        LocalVarInfo {
            key: "k2".into(),
            display_name: "b_var".into(),
            c_type: "uint32_t".into(),
        },
        LocalVarInfo {
            key: "k3".into(),
            display_name: "len_var".into(),
            c_type: "uint64_t".into(),
        },
        LocalVarInfo {
            key: "k4".into(),
            display_name: "addr_var".into(),
            c_type: "uint64_t".into(),
        },
    ];

    types_structs::promote_semantic_local_types(
        &hir,
        &mut var_c_types,
        &mut raw_locals,
        &[],
        &BTreeSet::new(),
        &BTreeSet::new(),
        "uint64_t",
        &BTreeMap::new(),
        &BTreeSet::new(),
        8,
    );

    assert_eq!(var_c_types["s_var"], "char *");
    assert_eq!(var_c_types["h_var"], "void *");
    assert_eq!(var_c_types["b_var"], "bool");
    assert_eq!(var_c_types["len_var"], "size_t");
    assert_eq!(var_c_types["addr_var"], "uintptr_t");
}

#[test]
fn propagate_copy_phi_struct_local_types_tracks_callee_saved_aliases() {
    use zeus_ir::{Op, Space, VarNode};

    let arg0_reg = VarNode::reg("rdi", 8);
    let mut v5_node = VarNode::reg("rbx", 8);
    v5_node.version = 1;
    let mut mixed_node = VarNode::reg("r12", 8);
    mixed_node.version = 1;
    let mut add_node = VarNode::reg("r13", 8);
    add_node.version = 1;

    let mut zir = ZirFunction {
        name: "test_copy_phi".into(),
        architecture: Architecture::X86_64,
        entry: 0,
        blocks: Vec::new(),
        is_ssa: true,
    };
    zir.blocks.push(ZirBlock {
        id: 0,
        start_address: 0x1000,
        insns: vec![
            ZirInsn {
                address: 0x1000,
                op: Op::Copy,
                output: Some(v5_node.clone()),
                inputs: vec![arg0_reg.clone()],
                note: None,
            },
            ZirInsn {
                address: 0x1004,
                op: Op::Phi,
                output: Some(mixed_node.clone()),
                inputs: vec![arg0_reg.clone(), VarNode::constant(0x10, 8)],
                note: None,
            },
            ZirInsn {
                address: 0x1008,
                op: Op::Add,
                output: Some(add_node.clone()),
                inputs: vec![arg0_reg, VarNode::constant(0x10, 8)],
                note: None,
            },
        ],
        successors: Vec::new(),
        predecessors: Vec::new(),
    });

    let param_decls = vec![("arg0".into(), "struct Foo *".into())];
    let param_map = BTreeMap::from([("rdi".into(), "arg0".into())]);
    let ssa_names = BTreeMap::from([
        ((Space::Register, v5_node.offset, 1), "v5".into()),
        ((Space::Register, mixed_node.offset, 1), "mixed".into()),
        ((Space::Register, add_node.offset, 1), "biased".into()),
    ]);
    let mut local_structs =
        BTreeMap::from([("arg0".into(), BTreeMap::from([(0x88, "field_88".into())]))]);
    let mut union_fields = BTreeMap::new();
    let mut array_structs = BTreeMap::new();
    let mut fixed_struct_arrays = BTreeMap::new();
    let mut var_pointee_types = BTreeMap::new();
    let mut raw_locals = vec![
        LocalVarInfo {
            key: "k_v5".into(),
            display_name: "v5".into(),
            c_type: "int64_t".into(),
        },
        LocalVarInfo {
            key: "k_mixed".into(),
            display_name: "mixed".into(),
            c_type: "int64_t".into(),
        },
        LocalVarInfo {
            key: "k_biased".into(),
            display_name: "biased".into(),
            c_type: "int64_t".into(),
        },
    ];

    let mut typed_pointer_elems_t = BTreeMap::new();
    types_structs::propagate_copy_phi_struct_local_types(
        &zir,
        &param_decls,
        &param_map,
        &ssa_names,
        &[],
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        &mut typed_pointer_elems_t,
        &mut local_structs,
        &mut union_fields,
        &mut array_structs,
        &mut fixed_struct_arrays,
        &mut var_pointee_types,
        &mut raw_locals,
    );

    assert_eq!(raw_locals[0].c_type, "struct Foo *");
    assert!(local_structs.contains_key("v5"));
    assert_eq!(raw_locals[1].c_type, "int64_t");
    assert_eq!(raw_locals[2].c_type, "int64_t");
}

#[test]
fn align_local_signedness_flips_safe_and_preserves_unsafe() {
    use crate::hir::{Event, EventKind, HirFunction, Instruction, StatementKind};
    use zeus_ir::Op;

    let make_ev = |sid: usize, ov: &str| {
        Event::new(
            0x2000 + sid as u64,
            0,
            EventKind::Statement(StatementKind::Instruction {
                instruction: Instruction {
                    op: Op::Copy,
                    note: None,
                    result: None,
                    operands: vec![],
                    format_override: Some(ov.into()),
                    needs_review: false,
                    line_kind: crate::LineKind::Statement,
                },
            }),
        )
    };
    let events = vec![
        make_ev(0, "safe_u = *(uint32_t *)arg0;"),
        make_ev(1, "if ((uint32_t)safe_u == 0) out = (uint32_t)safe_u;"),
        make_ev(2, "safe_s = *(int32_t *)arg0;"),
        make_ev(3, "if (safe_s != 0) s_out = (int32_t)safe_s;"),
        make_ev(4, "if (unsafe_v < 0) out = (uint32_t)unsafe_v;"),
        make_ev(5, "w64 = (uint64_t)widen_v;"),
        make_ev(6, "if ((uint32_t)widen_v == 0) out = 1;"),
    ];
    let mut hir = HirFunction::from_events("signed_test".into(), 0x2000, events, vec![]).unwrap();
    let mut var_c_types = BTreeMap::from([
        ("safe_u".into(), "int32_t".into()),
        ("safe_s".into(), "uint32_t".into()),
        ("unsafe_v".into(), "int32_t".into()),
        ("widen_v".into(), "int32_t".into()),
        ("out".into(), "uint32_t".into()),
        ("s_out".into(), "int32_t".into()),
        ("w64".into(), "uint64_t".into()),
    ]);
    let mut raw_locals = vec![
        LocalVarInfo {
            key: "k0".into(),
            display_name: "safe_u".into(),
            c_type: "int32_t".into(),
        },
        LocalVarInfo {
            key: "k1".into(),
            display_name: "safe_s".into(),
            c_type: "uint32_t".into(),
        },
        LocalVarInfo {
            key: "k2".into(),
            display_name: "unsafe_v".into(),
            c_type: "int32_t".into(),
        },
        LocalVarInfo {
            key: "k3".into(),
            display_name: "widen_v".into(),
            c_type: "int32_t".into(),
        },
    ];

    types_structs::align_local_signedness(
        &mut hir,
        &mut var_c_types,
        &mut raw_locals,
        &[],
        "uint32_t",
        &BTreeMap::new(),
    );
    assert_eq!(var_c_types["safe_u"], "uint32_t");
    assert_eq!(raw_locals[0].c_type, "uint32_t");
    assert_eq!(var_c_types["safe_s"], "int32_t");
    assert_eq!(raw_locals[1].c_type, "int32_t");
    assert_eq!(var_c_types["unsafe_v"], "int32_t");
    assert_eq!(var_c_types["widen_v"], "int32_t");
}

#[test]
fn primitive_pointee_cleared_and_does_not_block_struct_fields() {
    use zeus_ir::{Op, Space, VarNode};

    let arg0_reg = VarNode::reg("rdi", 8);
    let mut alias = VarNode::reg("rbx", 8);
    alias.version = 1;

    let mut zir = ZirFunction {
        name: "test_clear_primitive_pointee".into(),
        architecture: Architecture::X86_64,
        entry: 0,
        blocks: Vec::new(),
        is_ssa: true,
    };
    zir.blocks.push(ZirBlock {
        id: 0,
        start_address: 0x3000,
        insns: vec![ZirInsn {
            address: 0x3000,
            op: Op::Copy,
            output: Some(alias.clone()),
            inputs: vec![arg0_reg],
            note: None,
        }],
        predecessors: Vec::new(),
        successors: Vec::new(),
    });

    let param_decls = vec![("arg0".into(), "struct Bar *".into())];
    let param_map = BTreeMap::from([("rdi".into(), "arg0".into())]);
    let ssa_names = BTreeMap::from([((Space::Register, alias.offset, 1), "v1".into())]);
    let mut local_structs =
        BTreeMap::from([("arg0".into(), BTreeMap::from([(0x18, "field_18".into())]))]);
    let mut union_fields = BTreeMap::new();
    let mut array_structs = BTreeMap::new();
    let mut fixed_struct_arrays = BTreeMap::new();
    let mut var_pointee_types = BTreeMap::from([(
        "v1".into(),
        zeus_types::TypeKind::Int {
            bits: 8,
            signed: false,
        },
    )]);
    let mut raw_locals = vec![LocalVarInfo {
        key: "k_v1".into(),
        display_name: "v1".into(),
        c_type: "uint8_t *".into(),
    }];

    let mut typed_pointer_elems_t = BTreeMap::new();
    types_structs::propagate_copy_phi_struct_local_types(
        &zir,
        &param_decls,
        &param_map,
        &ssa_names,
        &[],
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        &mut typed_pointer_elems_t,
        &mut local_structs,
        &mut union_fields,
        &mut array_structs,
        &mut fixed_struct_arrays,
        &mut var_pointee_types,
        &mut raw_locals,
    );

    assert_eq!(raw_locals[0].c_type, "struct Bar *");
    assert!(!var_pointee_types.contains_key("v1"));
    assert!(local_structs.contains_key("v1"));
}

#[test]
fn expr_c_type_with_fields_handles_array_field_deref_and_ternary() {
    let vars = BTreeMap::from([
        ("ret".into(), "struct Outer *".into()),
        ("p".into(), "uint8_t *".into()),
        ("c".into(), "bool".into()),
        ("j".into(), "uint32_t".into()),
    ]);
    let fields = BTreeMap::from([(
        ("struct Outer".into(), "field_b8".into()),
        "struct Elem[16]".into(),
    )]);

    assert_eq!(
        types_structs::expr_c_type_with_fields("ret->field_b8[j]", &vars, &fields).as_deref(),
        Some("struct Elem")
    );
    assert_eq!(
        types_structs::expr_c_type_with_fields("*(uint32_t *)(p + 8)", &vars, &fields).as_deref(),
        Some("uint32_t")
    );
    assert_eq!(
        types_structs::expr_c_type_with_fields("(c ? 0 : 1)", &vars, &fields).as_deref(),
        Some("int32_t")
    );
}

#[test]
fn propagate_struct_metadata_preserves_distinct_struct_union_fields() {
    use zeus_ir::{Op, Space, VarNode};

    let src_reg = VarNode::reg("rdi", 8);
    let mut dst_reg = VarNode::reg("rbx", 8);
    dst_reg.version = 1;

    let mut zir = ZirFunction {
        name: "test_distinct_union_guard".into(),
        architecture: Architecture::X86_64,
        entry: 0,
        blocks: Vec::new(),
        is_ssa: true,
    };
    zir.blocks.push(ZirBlock {
        id: 0,
        start_address: 0x4000,
        insns: vec![ZirInsn {
            address: 0x4000,
            op: Op::Copy,
            output: Some(dst_reg.clone()),
            inputs: vec![src_reg],
            note: None,
        }],
        predecessors: Vec::new(),
        successors: Vec::new(),
    });

    let param_map = BTreeMap::from([("rdi".into(), "arg0".into())]);
    let ssa_names = BTreeMap::from([((Space::Register, dst_reg.offset, 1), "v1".into())]);
    let library = zeus_types::TypeLibrary::default();
    let mut local_structs = BTreeMap::from([
        ("arg0".into(), BTreeMap::from([(0x0, "src_f0".into())])),
        ("v1".into(), BTreeMap::from([(0x0, "dst_f0".into())])),
    ]);
    let mut union_fields = BTreeMap::from([(
        "arg0".into(),
        BTreeMap::from([((0x0, 4u16), "field_0_u32".into())]),
    )]);
    let mut array_structs = BTreeMap::new();
    let mut var_pointee_types = BTreeMap::new();
    let mut var_pointer_bias = BTreeMap::new();

    types_structs::propagate_struct_metadata(
        &zir,
        &param_map,
        &ssa_names,
        &library,
        8,
        &mut local_structs,
        &mut union_fields,
        &mut array_structs,
        &mut var_pointee_types,
        &mut var_pointer_bias,
    );

    assert!(
        !union_fields.contains_key("v1"),
        "distinct struct variable v1 must not inherit arg0's union_fields"
    );
}

#[test]
fn void_ptr_and_unsigned_bias_frequency_rules() {
    use crate::hir::{Event, EventKind, HirFunction, Instruction, StatementKind};
    use zeus_ir::Op;

    let make_ev = |sid: usize, ov: &str| {
        Event::new(
            0x5000 + sid as u64,
            0,
            EventKind::Statement(StatementKind::Instruction {
                instruction: Instruction {
                    op: Op::Copy,
                    note: None,
                    result: None,
                    operands: vec![],
                    format_override: Some(ov.into()),
                    needs_review: false,
                    line_kind: crate::LineKind::Statement,
                },
            }),
        )
    };
    let mut events = Vec::new();
    // ptr_only receives malloc (via custom void* extern) and compares against NULL -> void *.
    events.push(make_ev(0, "ptr_only = custom_valloc(16);"));
    events.push(make_ev(1, "if ((uintptr_t)ptr_only == 0) return;"));
    events.push(make_ev(2, "memcpy((uint8_t *)ptr_only, arg0, 8);"));
    // biased_i32 has 10 (uint32_t) casts vs 1 (int32_t) cast -> flipped to uint32_t.
    for idx in 0..10 {
        events.push(make_ev(10 + idx, "out_u = (uint32_t)biased_i32;"));
    }
    events.push(make_ev(20, "out_i = (int32_t)biased_i32;"));

    let hir = HirFunction::from_events("cut3_test".into(), 0x5000, events, vec![]).unwrap();
    let mut var_c_types = BTreeMap::from([
        ("ptr_only".into(), "uint64_t".into()),
        ("biased_i32".into(), "int32_t".into()),
        ("out_u".into(), "uint32_t".into()),
        ("out_i".into(), "int32_t".into()),
        ("arg0".into(), "void *".into()),
    ]);
    let mut raw_locals = vec![
        LocalVarInfo {
            key: "k0".into(),
            display_name: "ptr_only".into(),
            c_type: "uint64_t".into(),
        },
        LocalVarInfo {
            key: "k1".into(),
            display_name: "biased_i32".into(),
            c_type: "int32_t".into(),
        },
    ];
    let void_ext = BTreeSet::from(["custom_valloc".to_owned()]);

    types_structs::promote_unsigned_biased_int_locals(
        &hir,
        &mut var_c_types,
        &mut raw_locals,
        &[("arg0".into(), "void *".into())],
        &BTreeSet::new(),
        "void",
        &BTreeMap::new(),
    );
    types_structs::promote_semantic_local_types(
        &hir,
        &mut var_c_types,
        &mut raw_locals,
        &[("arg0".into(), "void *".into())],
        &BTreeSet::new(),
        &BTreeSet::new(),
        "void",
        &BTreeMap::new(),
        &void_ext,
        8,
    );

    assert_eq!(var_c_types["ptr_only"], "void *");
    assert_eq!(raw_locals[0].c_type, "void *");
    assert_eq!(var_c_types["biased_i32"], "uint32_t");
    assert_eq!(raw_locals[1].c_type, "uint32_t");
}

#[test]
fn promote_deref_typed_pointers_and_read_spill_void_ptr() {
    use crate::hir::{Event, EventKind, HirFunction, Instruction, StatementKind};
    use zeus_ir::Op;

    let make_ev = |sid: usize, ov: &str| {
        Event::new(
            0x6000 + sid as u64,
            0,
            EventKind::Statement(StatementKind::Instruction {
                instruction: Instruction {
                    op: Op::Copy,
                    note: None,
                    result: None,
                    operands: vec![],
                    format_override: Some(ov.into()),
                    needs_review: false,
                    line_kind: crate::LineKind::Statement,
                },
            }),
        )
    };
    let events = vec![
        make_ev(0, "local_820 = (uintptr_t)arg0;"),
        make_ev(1, "use_ext(local_820);"),
        make_ev(2, "v_u32 = malloc(4);"),
        make_ev(3, "*(uint32_t *)v_u32 = 1;"),
        make_ev(4, "out_u = *(uint32_t *)v_u32;"),
        make_ev(5, "*(uint32_t *)v_mixed = 1;"),
        make_ev(6, "*(uint64_t *)v_mixed = 2;"),
        make_ev(7, "*(uint64_t *)v_arith = 1;"),
        make_ev(8, "p2 = v_arith + 8;"),
    ];
    let mut hir =
        HirFunction::from_events("ws3b_deref_test".into(), 0x6000, events, vec![]).unwrap();
    let mut var_c_types = BTreeMap::from([
        ("local_820".into(), "int64_t".into()),
        ("v_u32".into(), "uint8_t *".into()),
        ("v_mixed".into(), "uint8_t *".into()),
        ("v_arith".into(), "uint8_t *".into()),
        ("p2".into(), "uint8_t *".into()),
        ("out_u".into(), "uint32_t".into()),
        ("arg0".into(), "struct Foo *".into()),
    ]);
    let mut raw_locals = vec![
        LocalVarInfo {
            key: "k0".into(),
            display_name: "local_820".into(),
            c_type: "int64_t".into(),
        },
        LocalVarInfo {
            key: "k1".into(),
            display_name: "v_u32".into(),
            c_type: "uint8_t *".into(),
        },
        LocalVarInfo {
            key: "k2".into(),
            display_name: "v_mixed".into(),
            c_type: "uint8_t *".into(),
        },
        LocalVarInfo {
            key: "k3".into(),
            display_name: "v_arith".into(),
            c_type: "uint8_t *".into(),
        },
    ];
    let param_decls = vec![("arg0".into(), "struct Foo *".into())];

    types_structs::promote_semantic_local_types(
        &hir,
        &mut var_c_types,
        &mut raw_locals,
        &param_decls,
        &BTreeSet::new(),
        &BTreeSet::new(),
        "void",
        &BTreeMap::new(),
        &BTreeSet::new(),
        8,
    );
    types_structs::promote_deref_typed_pointers(
        &mut hir,
        &mut var_c_types,
        &mut raw_locals,
        &param_decls,
        &BTreeSet::new(),
        &BTreeSet::new(),
        "void",
        &BTreeMap::new(),
        &BTreeSet::new(),
    );

    assert_eq!(var_c_types["local_820"], "void *");
    assert_eq!(raw_locals[0].c_type, "void *");
    assert_eq!(var_c_types["v_u32"], "uint32_t *");
    assert_eq!(raw_locals[1].c_type, "uint32_t *");
    assert_ne!(var_c_types["v_mixed"], "uint32_t *");
    assert_eq!(var_c_types["v_arith"], "uint8_t *");
}

#[test]
fn uniform_voidpp_and_struct_compound_add_preserves_byte_step() {
    use crate::hir::{Event, EventKind, HirFunction, Instruction, StatementKind};
    use zeus_ir::Op;

    let make_ev = |sid: usize, ov: &str| {
        Event::new(
            0x7000 + sid as u64,
            0,
            EventKind::Statement(StatementKind::Instruction {
                instruction: Instruction {
                    op: Op::Copy,
                    note: None,
                    result: None,
                    operands: vec![],
                    format_override: Some(ov.into()),
                    needs_review: false,
                    line_kind: crate::LineKind::Statement,
                },
            }),
        )
    };
    let events = vec![
        make_ev(0, "*(void **)v_vpp = arg0;"),
        make_ev(1, "*(void **)v_vpp = arg1;"),
    ];
    let mut hir =
        HirFunction::from_events("ws3e_deref_void".into(), 0x7000, events, vec![]).unwrap();
    let mut var_c_types = BTreeMap::from([
        ("v_vpp".into(), "uint8_t *".into()),
        ("s".into(), "struct Node *".into()),
        ("arg0".into(), "void *".into()),
        ("arg1".into(), "uint64_t *".into()),
    ]);
    let mut raw_locals = vec![LocalVarInfo {
        key: "k1".into(),
        display_name: "v_vpp".into(),
        c_type: "uint8_t *".into(),
    }];
    let param_decls = vec![
        ("arg0".into(), "void *".into()),
        ("arg1".into(), "uint64_t *".into()),
    ];
    types_structs::promote_semantic_local_types(
        &hir,
        &mut var_c_types,
        &mut raw_locals,
        &param_decls,
        &BTreeSet::new(),
        &BTreeSet::new(),
        "void",
        &BTreeMap::new(),
        &BTreeSet::new(),
        8,
    );
    types_structs::promote_deref_typed_pointers(
        &mut hir,
        &mut var_c_types,
        &mut raw_locals,
        &param_decls,
        &BTreeSet::new(),
        &BTreeSet::new(),
        "void",
        &BTreeMap::new(),
        &BTreeSet::new(),
    );
    assert_eq!(var_c_types["v_vpp"], "void **");

    let empty_fields = BTreeMap::new();
    let step_rw = super::types_structs::reconcile_stmt_override(
        "s += 0x18;",
        zeus_ir::Op::Add,
        &var_c_types,
        &empty_fields,
        "void",
        &BTreeSet::new(),
    )
    .unwrap();
    assert_eq!(step_rw, "s = (struct Node *)((uint8_t *)(s) + (0x18));");

    // WS3-F: deref before binop precedence bug fix (`*(uint32_t *)v |= 1;`, `*(uint32_t *)v + 2`) + double-ptr (`**(uint64_t **)p`).
    let events_f = vec![
        make_ev(10, "*(uint32_t *)v_bit |= 1;"),
        make_ev(11, "x = *(uint32_t *)v_bit + 2;"),
        make_ev(12, "**(uint64_t **)v_pp = 1;"),
    ];
    let mut hir_f =
        HirFunction::from_events("ws3f_deref_prec".into(), 0x7100, events_f, vec![]).unwrap();
    let mut vars_f = BTreeMap::from([
        ("v_bit".into(), "uint8_t *".into()),
        ("v_pp".into(), "uint8_t *".into()),
        ("x".into(), "uint32_t".into()),
    ]);
    let mut raw_f = vec![
        LocalVarInfo {
            key: "k0".into(),
            display_name: "v_bit".into(),
            c_type: "uint8_t *".into(),
        },
        LocalVarInfo {
            key: "k1".into(),
            display_name: "v_pp".into(),
            c_type: "uint8_t *".into(),
        },
    ];
    types_structs::promote_deref_typed_pointers(
        &mut hir_f,
        &mut vars_f,
        &mut raw_f,
        &[],
        &BTreeSet::new(),
        &BTreeSet::new(),
        "void",
        &BTreeMap::new(),
        &BTreeSet::new(),
    );
    assert_eq!(vars_f["v_bit"], "uint32_t *");
    assert_eq!(vars_f["v_pp"], "uint64_t **");

    // WS3-L: pointer arithmetic typing (`u8ptr + 0x28` -> `uint8_t *`, `u8ptr_a - u8ptr_b` -> `int64_t`)
    // and integer candidate promotion when deref count outweighs incompatible assigns by >= 2.
    let ptr_vars = BTreeMap::from([
        ("p1".into(), "uint8_t *".into()),
        ("p2".into(), "const uint8_t *".into()),
        ("v8".into(), "int64_t".into()),
        ("v30".into(), "int64_t".into()),
    ]);
    assert_eq!(
        types_structs::expr_c_type_with_fields("p1 + 0x28", &ptr_vars, &empty_fields).as_deref(),
        Some("uint8_t *")
    );
    assert_eq!(
        types_structs::expr_c_type_with_fields("p1 - p2", &ptr_vars, &empty_fields).as_deref(),
        Some("int64_t")
    );
    let events_l = vec![
        make_ev(1, "v30 = v8 + 8;"),
        make_ev(2, "a = *(uint8_t *)v30;"),
        make_ev(3, "b = *(uint8_t *)v30;"),
        make_ev(4, "*(uint8_t *)v30 = 1;"),
    ];
    let mut hir_l =
        HirFunction::from_events("ws3l_int_ptr_prom".into(), 0x7200, events_l, vec![]).unwrap();
    let mut vars_l = BTreeMap::from([
        ("v30".into(), "int64_t".into()),
        ("v8".into(), "int64_t".into()),
        ("a".into(), "uint8_t".into()),
        ("b".into(), "uint8_t".into()),
    ]);
    let mut raw_l = vec![LocalVarInfo {
        key: "k0".into(),
        display_name: "v30".into(),
        c_type: "int64_t".into(),
    }];
    types_structs::promote_deref_typed_pointers(
        &mut hir_l,
        &mut vars_l,
        &mut raw_l,
        &[],
        &BTreeSet::new(),
        &BTreeSet::new(),
        "void",
        &empty_fields,
        &BTreeSet::new(),
    );
    assert_eq!(vars_l["v30"], "uint8_t *");

    // WS3-M: dominant-type promotion for explicit mixed-width derefs, and negative bare-deref guard.
    let events_m = vec![
        make_ev(1, "v_dom = (uint8_t *)(arg0 + 0x28);"),
        make_ev(2, "a = *(uint64_t *)v_dom;"),
        make_ev(3, "*(uint64_t *)v_dom = a + 1;"),
        make_ev(4, "b = *(uint64_t *)v_dom;"),
        make_ev(5, "*(uint64_t *)v_dom = b + 2;"),
        make_ev(6, "c = *(uint32_t *)v_dom;"),
        make_ev(7, "d = *v_bare;"),
        make_ev(8, "a = *(uint64_t *)v_bare;"),
        make_ev(9, "b = *(uint64_t *)v_bare;"),
        make_ev(10, "e = *(uint64_t *)v_bare;"),
    ];
    let mut hir_m =
        HirFunction::from_events("ws3m_dom_ptr".into(), 0x7300, events_m, vec![]).unwrap();
    let mut vars_m = BTreeMap::from([
        ("v_dom".into(), "uint8_t *".into()),
        ("v_bare".into(), "uint8_t *".into()),
        ("arg0".into(), "uint8_t *".into()),
        ("a".into(), "uint64_t".into()),
        ("b".into(), "uint64_t".into()),
        ("c".into(), "uint32_t".into()),
        ("d".into(), "uint8_t".into()),
        ("e".into(), "uint64_t".into()),
    ]);
    let mut raw_m = vec![
        LocalVarInfo {
            key: "k0".into(),
            display_name: "v_dom".into(),
            c_type: "uint8_t *".into(),
        },
        LocalVarInfo {
            key: "k1".into(),
            display_name: "v_bare".into(),
            c_type: "uint8_t *".into(),
        },
    ];
    types_structs::promote_deref_typed_pointers(
        &mut hir_m,
        &mut vars_m,
        &mut raw_m,
        &[],
        &BTreeSet::new(),
        &BTreeSet::new(),
        "void",
        &empty_fields,
        &BTreeSet::new(),
    );
    assert_eq!(vars_m["v_dom"], "uint64_t *");
    assert_eq!(vars_m["v_bare"], "uint8_t *");

    // WS4-F: never leave a dereferenced or indexed variable typed as `void *`.
    let events_vp = vec![
        make_ev(1, "v_void_deref = malloc(16);"),
        make_ev(
            2,
            "if ((*v_void_deref != 0x2D) || (v_void_deref[1] != 0)) return;",
        ),
    ];
    let hir_vp =
        HirFunction::from_events("ws4f_void_deref_guard".into(), 0x7400, events_vp, vec![])
            .unwrap();
    let mut vars_vp = BTreeMap::from([("v_void_deref".into(), "uintptr_t".into())]);
    let mut raw_vp = vec![LocalVarInfo {
        key: "k_vp".into(),
        display_name: "v_void_deref".into(),
        c_type: "uintptr_t".into(),
    }];
    types_structs::promote_semantic_local_types(
        &hir_vp,
        &mut vars_vp,
        &mut raw_vp,
        &[],
        &BTreeSet::new(),
        &BTreeSet::new(),
        "void",
        &empty_fields,
        &BTreeSet::new(),
        8,
    );
    assert_ne!(vars_vp["v_void_deref"], "void *");
    assert_ne!(raw_vp[0].c_type, "void *");

    // Desync case: raw_local_vars starts as `void *` while var_c_types was normalized to `uint8_t *`.
    let mut vars_desync = BTreeMap::from([("v_void_deref".into(), "uint8_t *".into())]);
    let mut raw_desync = vec![LocalVarInfo {
        key: "k_desync".into(),
        display_name: "v_void_deref".into(),
        c_type: "void *".into(),
    }];
    types_structs::promote_semantic_local_types(
        &hir_vp,
        &mut vars_desync,
        &mut raw_desync,
        &[],
        &BTreeSet::new(),
        &BTreeSet::new(),
        "void",
        &empty_fields,
        &BTreeSet::new(),
        8,
    );
    assert_eq!(vars_desync["v_void_deref"], "uint8_t *");
    assert_eq!(raw_desync[0].c_type, "uint8_t *");

    // WS4-I: Scalar `uint64_t` candidate with 1 typed deref and 0 incompatible assigns promotes to `uint32_t *`.
    let events_one = vec![
        make_ev(1, "v_one_deref = v_in;"),
        make_ev(2, "r0 = *(uint32_t *)v_one_deref;"),
    ];
    let mut hir_one =
        HirFunction::from_events("ws4i_one_deref_promote".into(), 0x7500, events_one, vec![])
            .unwrap();
    let mut vars_one = BTreeMap::from([
        ("v_one_deref".into(), "uint64_t".into()),
        ("v_in".into(), "void *".into()),
    ]);
    let mut raw_one = vec![LocalVarInfo {
        key: "k_one".into(),
        display_name: "v_one_deref".into(),
        c_type: "uint64_t".into(),
    }];
    types_structs::promote_deref_typed_pointers(
        &mut hir_one,
        &mut vars_one,
        &mut raw_one,
        &[],
        &BTreeSet::new(),
        &BTreeSet::new(),
        "void",
        &empty_fields,
        &BTreeSet::new(),
    );
    assert_eq!(vars_one["v_one_deref"], "uint32_t *");
    assert_eq!(raw_one[0].c_type, "uint32_t *");
}

#[test]
fn bc2_track_c_f_d_regressions_ptr_arith_ternary_fp_bits_and_line_wrapping() {
    use crate::hir::c_backend::{CEmitMode, render_hir_with_tokens};
    use crate::hir::{HirFunction, Region};
    use crate::tokens::{DisplayOverrides, TokenizeContext};

    let empty_fields = BTreeMap::new();
    let vars = BTreeMap::from([
        ("v3".to_owned(), "uint16_t *".to_owned()),
        ("s".to_owned(), "uint8_t *".to_owned()),
        ("v22".to_owned(), "uint8_t *".to_owned()),
        ("arg0".to_owned(), "int64_t".to_owned()),
        ("d".to_owned(), "double".to_owned()),
    ]);

    // 1. `(uintptr_t)ptr - 6` must NOT be stripped to `ptr - 6` on non-byte pointers.
    let coerced = types_structs::coerce_for_target_with_fields(
        "(uintptr_t)v3 - 6",
        "uint16_t *",
        &vars,
        &empty_fields,
    );
    assert!(
        coerced.contains("(uintptr_t)v3 - 6"),
        "must preserve byte-scaled (uintptr_t)v3 - 6: {coerced}"
    );
    let ptr_exprs = vec![
        crate::hir::HirExpression {
            address: 0x1000,
            ty: zeus_types::TypeFact::Unknown,
            kind: crate::hir::ExpressionKind::Variable {
                name: "v3".to_owned(),
                space: zeus_ir::Space::Register,
                offset: 0,
                version: 1,
                bits: 64,
            },
            format_override: Some("(uintptr_t)v3 - 6".to_owned()),
        },
        crate::hir::HirExpression {
            address: 0x1000,
            ty: zeus_types::TypeFact::Concrete(zeus_types::TypeKind::Int {
                signed: false,
                bits: 16,
            }),
            kind: crate::hir::ExpressionKind::Operation {
                op: zeus_ir::Op::Load,
                operands: vec![0],
                note: None,
            },
            format_override: None,
        },
    ];
    let loaded = crate::hir::printer::render_expr(&ptr_exprs, 1);
    assert!(
        loaded.contains("(uintptr_t)v3 - 6"),
        "format_load_expr must preserve (uintptr_t)v3 - 6: {loaded}"
    );

    // 2. `double` bitwise masking emits `double_to_bits` + `double_from_bits`.
    let bw =
        types_structs::rewrite_bw_or_sub_expr("d & 0xFFFFFFFFFC000000", &vars, &empty_fields, 0);
    assert_eq!(bw, "double_to_bits(d) & 0xFFFFFFFFFC000000");
    let fp_rw = types_structs::reconcile_stmt_override(
        "d = d & 0xFFFFFFFFFC000000;",
        zeus_ir::Op::And,
        &vars,
        &empty_fields,
        "void",
        &BTreeSet::new(),
    )
    .unwrap();
    assert_eq!(
        fp_rw,
        "d = double_from_bits(double_to_bits(d) & 0xFFFFFFFFFC000000);"
    );

    // 3. `'?'` inside a string literal argument of a `void *` call must NOT trip ternary logic,
    //    and mixed `ptr : 0` ternaries must reconcile cleanly.
    let void_externs = BTreeSet::from(["dcgettext".to_owned(), "sub_F488F".to_owned()]);
    let call_rw = types_structs::reconcile_stmt_override(
        "arg0 = (void *)dcgettext(0, \"what?\", 5);",
        zeus_ir::Op::Call,
        &vars,
        &empty_fields,
        "void",
        &void_externs,
    );
    assert_eq!(
        call_rw.as_deref(),
        Some("arg0 = (uintptr_t)((void *)dcgettext(0, \"what?\", 5));")
    );
    let tern_rw = types_structs::reconcile_stmt_override(
        "arg0 = ((arg0 & 4) == 0) ? v22 : 0;",
        zeus_ir::Op::Select,
        &vars,
        &empty_fields,
        "void",
        &void_externs,
    )
    .unwrap();
    assert!(
        tern_rw.contains("(uintptr_t)"),
        "pointer/0 ternary assigned to integer must cast to uintptr_t: {tern_rw}"
    );

    // 4. long `Region::Case` & long `format_fn_header` wrap, and `render_hir_with_tokens`
    //    splits multi-line headers cleanly into separate `Line` entries without `\n`.
    let many_cases: Vec<i64> = (0..40).collect();
    let wrapped_case = crate::hir::printer::render_region_header(
        &ptr_exprs,
        &Region::Case {
            values: many_cases.clone(),
            target: 0x2000,
            is_default: true,
        },
    );
    assert!(wrapped_case.contains('\n'));
    assert!(wrapped_case.lines().all(|l| l.len() <= 130));

    let long_params: Vec<(String, String)> = (0..12)
        .map(|i| (format!("arg{i}"), "uint64_t".to_owned()))
        .collect();
    let wrapped_hdr =
        types_structs::format_fn_header("uint64_t", "very_long_cpp_mangled_fn_name", &long_params);
    assert!(wrapped_hdr.contains('\n'));
    assert!(wrapped_hdr.lines().all(|l| l.len() <= 160));

    let hir = HirFunction::from_events(
        "wrap_case".into(),
        0x2000,
        vec![
            crate::hir::Event::new(
                0x2000,
                0,
                crate::hir::EventKind::Open(Region::Case {
                    values: many_cases,
                    target: 0x2000,
                    is_default: true,
                }),
            ),
            crate::hir::Event::new(0x2010, 0, crate::hir::EventKind::Close(None)),
        ],
        Vec::new(),
    )
    .unwrap();
    let rendered = render_hir_with_tokens(
        &hir,
        CEmitMode::Interactive,
        &TokenizeContext::default(),
        &DisplayOverrides::default(),
    );
    assert!(rendered.len() >= 2);
    assert!(
        rendered
            .iter()
            .all(|l| !l.text.contains('\n') && l.text.len() <= 130)
    );

    // 5. BC2 FP comparison bitcast round-trip elimination & coerce_fp_bits_if_needed.
    let fp_vars = BTreeMap::from([
        ("xmm0".to_owned(), "double".to_owned()),
        ("v2".to_owned(), "int64_t".to_owned()),
    ]);
    assert_eq!(
        types_structs::coerce_fp_bits_if_needed(
            "double_to_bits(xmm0)",
            "double",
            &fp_vars,
            &empty_fields
        ),
        "xmm0"
    );
    assert_eq!(
        types_structs::coerce_fp_bits_if_needed(
            "*(uint64_t *)g_140E20",
            "double",
            &fp_vars,
            &empty_fields
        ),
        "double_from_bits(*(uint64_t *)g_140E20)"
    );

    // 6. `wrap_long_c_line` wraps giant `if (&&)` and nested XOR expressions without splitting strings.
    let long_if = format!(
        "if (({}) && ({}) && ({}) && ({})) {{",
        "check_alpha_long_condition(arg0, \"a && b && c\") != 0",
        "check_beta_long_condition(arg1, \"x ^ y\") != 0",
        "check_gamma_long_condition(arg2, 12345) != 0",
        "check_delta_long_condition(arg3, 67890) != 0",
    );
    let wrapped_if = crate::hir::c_backend::wrap_long_c_line(&long_if, 2);
    assert!(wrapped_if.contains('\n'));
    assert!(wrapped_if.contains("\"a && b && c\""));
    assert!(wrapped_if.lines().all(|l| l.len() <= 200));

    let long_crc = format!(
        "v17 = (((((({0} ^ {1}) ^ {2}) ^ {3}) ^ {4}) ^ {5}) ^ {6});",
        "*(uint32_t *)(g_18180 + ((uint8_t)res * 4))",
        "*(uint32_t *)(g_18180 + ((res >> 0x38) * 4) + 0x400)",
        "*(uint32_t *)(g_18180 + (((res >> 0x30) & 0xFF) * 4) + 0x800)",
        "*(uint32_t *)(g_18180 + (((res >> 0x28) & 0xFF) * 4) + 0xC00)",
        "*(uint32_t *)(g_18180 + (((res >> 0x20) & 0xFF) * 4) + 0x1000)",
        "*(uint32_t *)(g_18180 + (((res >> 0x18) & 0xFF) * 4) + 0x1400)",
        "*(uint32_t *)(g_18180 + (((res >> 0x10) & 0xFF) * 4) + 0x1800)",
    );
    let wrapped_crc = crate::hir::c_backend::wrap_long_c_line(&long_crc, 2);
    assert!(wrapped_crc.contains('\n'));
    assert!(wrapped_crc.lines().all(|l| l.len() <= 200));
}

#[test]
fn bc3_x86_simd_intrinsics_and_abi_return_classification() {
    use zeus_ir::{ZirBlock, ZirFunction, ZirInsn, simd::VectorOp};

    // 1. x86_64 16B VectorOps map to Intel `_mm_*` intrinsics + valid C11 inline macros.
    let v_in = VarNode::reg("xmm0", 16);
    let v_in2 = VarNode::reg("xmm1", 16);
    let cases = vec![
        (
            VectorOp::MoveMask(1),
            vec![v_in.clone()],
            VarNode::reg("eax", 4),
            "_mm_movemask_epi8(a)",
        ),
        (
            VectorOp::Shuffle32(0x4E),
            vec![v_in.clone()],
            v_in.clone(),
            "_mm_shuffle_epi32(a, 0x4E)",
        ),
        (
            VectorOp::UnpackLow(8),
            vec![v_in.clone(), v_in2.clone()],
            v_in.clone(),
            "_mm_unpacklo_epi64(a, b)",
        ),
        (
            VectorOp::CvtI32ToF32,
            vec![v_in.clone()],
            v_in.clone(),
            "_mm_cvtepi32_ps(a)",
        ),
        (
            VectorOp::CvtF32ToI32Trunc,
            vec![v_in.clone()],
            v_in.clone(),
            "_mm_cvttps_epi32(a)",
        ),
        (
            VectorOp::ShuffleFloat32(0xE4),
            vec![v_in.clone(), v_in2.clone()],
            v_in.clone(),
            "_mm_shuffle_ps(a, b, 0xE4)",
        ),
    ];
    for (op, inputs, output, expected) in cases {
        let insn = ZirInsn {
            address: 0x1000,
            op: Op::Vector(op),
            output: Some(output),
            inputs,
            note: None,
        };
        let argc = insn.inputs.len();
        let rendered = format_ir_intrinsic(
            Architecture::X86_64,
            &insn,
            ["a", "b"].into_iter().take(argc).map(str::to_owned),
        );
        assert_eq!(rendered, expected);
    }
    assert!(pipeline::inline_simd_helper_macro("_mm_movemask_epi8").is_some());
    assert!(pipeline::inline_simd_helper_macro("_mm_shuffle_epi32").is_some());
    assert!(pipeline::inline_simd_helper_macro("_mm_loadu_si128").is_some());
    assert!(pipeline::inline_simd_helper_macro("_mm_unpacklo_epi64").is_some());

    // 2. `clear_void_clobbered_returns` clears uninit `rax` on side-effecting Win64 functions,
    //    but NEVER touches live-in parameter returns on Aapcs64 (`x0`) or Go (`rax`).
    let mut win_fn = ZirFunction {
        name: "win_void".into(),
        architecture: Architecture::X86_64,
        entry: 0,
        is_ssa: true,
        blocks: vec![ZirBlock {
            id: 0,
            start_address: 0x1000,
            predecessors: Vec::new(),
            successors: Vec::new(),
            insns: vec![
                ZirInsn {
                    address: 0x1000,
                    op: Op::Store,
                    output: None,
                    inputs: vec![VarNode::reg("rcx", 8), VarNode::constant(1, 4)],
                    note: None,
                },
                ZirInsn {
                    address: 0x1008,
                    op: Op::Return,
                    output: None,
                    inputs: vec![VarNode {
                        version: 0,
                        ..VarNode::reg("rax", 8)
                    }],
                    note: None,
                },
            ],
        }],
    };
    let mut arm_fn = win_fn.clone();
    arm_fn.architecture = Architecture::Arm64;
    arm_fn.blocks[0].insns[1].inputs[0] = VarNode {
        version: 0,
        ..VarNode::reg("x0", 8)
    };
    let mut go_fn = win_fn.clone();
    native_abi::clear_void_clobbered_returns(&mut win_fn, zeus_types::CallingConvention::Win64);
    assert!(win_fn.blocks[0].insns[1].inputs.is_empty());
    native_abi::clear_void_clobbered_returns(&mut arm_fn, zeus_types::CallingConvention::Aapcs64);
    assert_eq!(arm_fn.blocks[0].insns[1].inputs.len(), 1);
    native_abi::clear_void_clobbered_returns(&mut go_fn, zeus_types::CallingConvention::GoAbiX64);
    assert_eq!(go_fn.blocks[0].insns[1].inputs.len(), 1);

    // 3. `choose_scalar_return` selects 4-byte `xmm0` even when `rax` is `Phi(call_ret, rax_0)`.
    let rax_v0 = VarNode {
        version: 0,
        ..VarNode::reg("rax", 8)
    };
    let rax_call = VarNode {
        version: 1,
        ..VarNode::reg("rax", 8)
    };
    let rax_phi = VarNode {
        version: 2,
        ..VarNode::reg("rax", 8)
    };
    let xmm_val = VarNode {
        version: 1,
        ..VarNode::reg("xmm0", 4)
    };
    let mut float_fn = ZirFunction {
        name: "op_float".into(),
        architecture: Architecture::X86_64,
        entry: 0,
        is_ssa: true,
        blocks: vec![
            ZirBlock {
                id: 0,
                start_address: 0x2000,
                predecessors: Vec::new(),
                successors: vec![1, 2],
                insns: vec![ZirInsn {
                    address: 0x2000,
                    op: Op::Call,
                    output: Some(rax_call.clone()),
                    inputs: vec![VarNode::constant(0x9000, 8)],
                    note: None,
                }],
            },
            ZirBlock {
                id: 1,
                start_address: 0x2010,
                predecessors: vec![0],
                successors: vec![2],
                insns: vec![ZirInsn {
                    address: 0x2010,
                    op: Op::Load,
                    output: Some(xmm_val.clone()),
                    inputs: vec![VarNode::reg("rcx", 8)],
                    note: None,
                }],
            },
            ZirBlock {
                id: 2,
                start_address: 0x2020,
                predecessors: vec![0, 1],
                successors: Vec::new(),
                insns: vec![
                    ZirInsn {
                        address: 0x2020,
                        op: Op::Phi,
                        output: Some(rax_phi.clone()),
                        inputs: vec![rax_call, rax_v0],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x2024,
                        op: Op::Return,
                        output: None,
                        inputs: vec![rax_phi, xmm_val],
                        note: None,
                    },
                ],
            },
        ],
    };
    assert_eq!(native_abi::choose_scalar_return(&mut float_fn), Some(4));
}

#[test]
fn fn_ptr_t_coercion_avoids_double_casts_and_body_stars() {
    assert!(is_fn_ptr_c_type("fn_ptr_t"));
    assert!(is_fn_ptr_c_type("uintptr_t (*)()"));
    assert!(is_pointer_c_type("fn_ptr_t"));

    let mut vars = BTreeMap::new();
    vars.insert("fp_local".to_owned(), "fn_ptr_t".to_owned());
    vars.insert("field_src".to_owned(), "uintptr_t (*)()".to_owned());

    // Already-typed fn_ptr source requires no wrapper cast.
    let same = coerce_for_target("field_src", "fn_ptr_t", &vars);
    assert_eq!(same, "field_src");
    assert!(!same.contains("(*"));

    // Existing function-pointer cast is rewritten cleanly without double-casting.
    let rewrapped = coerce_for_target("(uintptr_t (*)())(*(uint64_t *)v7)", "fn_ptr_t", &vars);
    assert_eq!(rewrapped, "(fn_ptr_t)(*(uint64_t *)v7)");
    assert!(!rewrapped.contains("(*)"));

    // Already `fn_ptr_t` cast is preserved idempotently.
    let idemp = coerce_for_target("(fn_ptr_t)(*(uint64_t *)v7)", "fn_ptr_t", &vars);
    assert_eq!(idemp, "(fn_ptr_t)(*(uint64_t *)v7)");
}

#[test]
fn bc5_msvc_security_check_cookie_preserves_return_value() {
    use zeus_core::arch::{Endian, Section};

    let cookie_thunk: [u8; 21] = [
        0x48, 0x3B, 0x0D, 0x00, 0x00, 0x00, 0x00, // cmp rcx, [rip + disp]
        0x75, 0x10, // jne report_gsfailure
        0x48, 0xC1, 0xC1, 0x10, // rol rcx, 16
        0x66, 0xF7, 0xC1, 0xFF, 0xFF, // test cx, 0xffff
        0x75, 0x04, // jne ...
        0xC3, // ret
    ];
    let mut text = vec![0x90u8; 0x1000];
    text.extend_from_slice(&cookie_thunk);
    text.extend_from_slice(&[0xCCu8; 16]);
    let thunk_va = 0x1_4000_2000u64;

    let mut layout = zeus_core::arch::Layout::new("PE", Architecture::X86_64, Endian::Little, 64);
    layout.slice = 0..text.len();
    layout.entry = Some(0x1_4000_1000);
    layout.sections.push(Section {
        group: "Memory".into(),
        name: ".text".into(),
        address: 0x1_4000_1000,
        size: text.len() as u64,
        offset: 0,
        file_size: text.len(),
        executable: true,
        writable: false,
        data: None,
    });
    let analysis = Analysis::with_layout(Arc::from(text), layout, &mut |_| {});

    let rax = VarNode::reg("rax", 8);
    let rcx = VarNode::reg("rcx", 8);
    let rsp = VarNode::reg("rsp", 8);
    let mut zir = ZirFunction {
        entry: 0,
        name: "sub_cookie".into(),
        architecture: Architecture::X86_64,
        is_ssa: false,
        blocks: vec![ZirBlock {
            id: 0,
            start_address: 0x1_4000_1000,
            predecessors: Vec::new(),
            successors: Vec::new(),
            insns: vec![
                ZirInsn {
                    address: 0x1_4000_1000,
                    op: Op::Load,
                    output: Some(rcx.clone()),
                    inputs: vec![VarNode {
                        space: Space::Stack,
                        offset: 0x20,
                        size: 8,
                        name: None,
                        version: 0,
                    }],
                    note: None,
                },
                ZirInsn {
                    address: 0x1_4000_1004,
                    op: Op::Xor,
                    output: Some(rcx.clone()),
                    inputs: vec![rcx, rsp],
                    note: None,
                },
                ZirInsn {
                    address: 0x1_4000_1008,
                    op: Op::Copy,
                    output: Some(rax.clone()),
                    inputs: vec![VarNode::constant(0xB, 8)],
                    note: None,
                },
                ZirInsn {
                    address: 0x1_4000_1010,
                    op: Op::Call,
                    output: None,
                    inputs: vec![VarNode::constant(thunk_va, 8)],
                    note: None,
                },
                ZirInsn {
                    address: 0x1_4000_1015,
                    op: Op::Return,
                    output: None,
                    inputs: vec![rax],
                    note: None,
                },
            ],
        }],
    };
    let stripped = stack_cfg::strip_msvc_security_cookie_calls(&mut zir, &analysis);
    assert!(stripped.contains(&0x1_4000_1010), "{stripped:?}");
    assert!(!zir.blocks[0].insns.iter().any(|i| i.op == Op::Call));
    assert!(
        zir.blocks[0]
            .insns
            .iter()
            .any(|i| i.op == Op::Copy && i.inputs.first().is_some_and(|v| v.offset == 0xB))
    );
    assert!(zir.blocks[0].insns.iter().any(|i| i.op == Op::Return));
}

#[test]
fn bc5_struct_field_pointer_width_mismatch_emits_scalar() {
    use crate::aggregates::{AggregateField, AggregateLayout, AggregateRootKind};
    let agg = AggregateLayout {
        parameter: "arg0".into(),
        register: "rdi".into(),
        root_kind: AggregateRootKind::Parameter,
        minimum_observed_size: Some(0x68),
        container_hint: None,
        has_write: true,
        uniform_element: None,
        union_groups: Vec::new(),
        array_struct: None,
        fields: vec![
            AggregateField {
                offset: 0x5C,
                bytes: 2,
                stride: None,
                ty: TypeFact::Concrete(TypeKind::Pointer(Box::new(TypeKind::Int {
                    bits: 8,
                    signed: true,
                }))),
                overlaps: false,
                callable: false,
                self_referential: false,
                accesses: Vec::new(),
                field_name: None,
                declared_array_length: None,
                fixed_array_len: None,
                nested_fields: Vec::new(),
            },
            AggregateField {
                offset: 0x64,
                bytes: 4,
                stride: None,
                ty: TypeFact::Concrete(TypeKind::Int {
                    bits: 32,
                    signed: false,
                }),
                overlaps: false,
                callable: false,
                self_referential: false,
                accesses: Vec::new(),
                field_name: None,
                declared_array_length: None,
                fixed_array_len: None,
                nested_fields: Vec::new(),
            },
        ],
    };
    let types = FunctionTypes::empty(8);
    let out = types_structs::build_synthesized_struct(&agg, &types, "sub_1800682F0", 0);
    assert!(out.def.contains("uint16_t field_5c;"), "{}", out.def);
    assert!(!out.def.contains("*field_5c"), "{}", out.def);
    assert!(out.def.contains("pad_5e[6]"), "{}", out.def);
    assert!(out.def.contains("uint32_t field_64;"), "{}", out.def);
}

#[test]
fn mips16e_unmodeled_micromips_and_empty_body_never_report_complete() {
    use zeus_core::arch::{Endian, Layout, Section};
    // 1. MIPS16e function with genuinely reserved/unmodeled opcode (i8 func=6: 0x6600)
    let mut raw = vec![0u8; 0x80];
    raw[0x42..0x44].copy_from_slice(&0x64fd_u16.to_le_bytes()); // save $ra, 104
    raw[0x44..0x46].copy_from_slice(&0x6600_u16.to_le_bytes()); // i8 0x6600 (reserved)
    raw[0x46..0x48].copy_from_slice(&0x647d_u16.to_le_bytes()); // restore $ra, 104

    let mut layout = Layout::new("ELF", Architecture::Mips32, Endian::Little, 32);
    layout.slice = 0..raw.len();
    layout.elf_mips16 = true;
    layout.elf_sectionless = true;
    layout.entry = Some(0x0040_0042);
    layout.function_starts.push(0x0040_0042);
    layout.sections.push(Section {
        group: "Memory".into(),
        name: "LOAD 0".into(),
        address: 0x0040_0000,
        size: raw.len() as u64,
        offset: 0,
        file_size: raw.len(),
        executable: true,
        writable: false,
        data: None,
    });
    let analysis = Analysis::with_source_lazy(
        Arc::<[u8]>::from(raw).into(),
        layout,
        "mips16_unmodeled".into(),
        &mut |_| {},
    );
    let res = decompile_ssa_with_options(
        &analysis,
        0x0040_0042,
        None,
        None,
        None,
        None,
        DecompileOptions::default(),
    )
    .expect("decompile mips16e");
    assert_eq!(res.status, DecompileStatus::Partial);
    assert!(
        res.budget_reason
            .as_deref()
            .is_some_and(|r| r.contains("unmodeled_instructions")),
        "expected unmodeled_instructions reason, got {:?}",
        res.budget_reason
    );

    // 2. microMIPS-flagged MIPS32 binary with a simple `jr $ra; nop`
    let mut umips_raw = vec![0u8; 0x40];
    umips_raw[0..4].copy_from_slice(&0x03e0_0008_u32.to_le_bytes()); // jr $ra
    umips_raw[4..8].copy_from_slice(&0_u32.to_le_bytes()); // nop
    let mut umips_layout = Layout::new("ELF", Architecture::Mips32, Endian::Little, 32);
    umips_layout.slice = 0..umips_raw.len();
    umips_layout.elf_micromips = true;
    umips_layout.entry = Some(0x0040_0000);
    umips_layout.sections.push(Section {
        group: "Memory".into(),
        name: ".text".into(),
        address: 0x0040_0000,
        size: umips_raw.len() as u64,
        offset: 0,
        file_size: umips_raw.len(),
        executable: true,
        writable: false,
        data: None,
    });
    let umips_analysis = Analysis::with_layout(Arc::from(umips_raw), umips_layout, &mut |_| {});
    let umips_res = decompile_ssa_with_options(
        &umips_analysis,
        0x0040_0000,
        None,
        None,
        None,
        None,
        DecompileOptions::default(),
    )
    .expect("decompile micromips");
    assert_eq!(umips_res.status, DecompileStatus::Partial);
    assert!(
        umips_res
            .budget_reason
            .as_deref()
            .is_some_and(|r| r.contains("micromips_ase_unsupported")),
        "expected micromips_ase_unsupported reason, got {:?}",
        umips_res.budget_reason
    );

    // 3. Empty body without return instruction reports Partial
    let mut empty_layout = Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
    let empty_raw = vec![0x90u8; 4]; // nop only, no ret
    empty_layout.slice = 0..empty_raw.len();
    empty_layout.entry = Some(0x1000);
    empty_layout.sections.push(Section {
        group: "Memory".into(),
        name: ".text".into(),
        address: 0x1000,
        size: empty_raw.len() as u64,
        offset: 0,
        file_size: empty_raw.len(),
        executable: true,
        writable: false,
        data: None,
    });
    let empty_analysis = Analysis::with_layout(Arc::from(empty_raw), empty_layout, &mut |_| {});
    let empty_res = decompile_ssa_with_options(
        &empty_analysis,
        0x1000,
        None,
        None,
        None,
        None,
        DecompileOptions::default(),
    )
    .expect("decompile nop-only");
    assert_eq!(empty_res.status, DecompileStatus::Partial);
}

#[test]
fn mips32_o32_abi_and_zero_write_elimination() {
    use zeus_core::arch::{Endian, Layout, Section};
    // Caller at 0x1000 reads $a0, $a1, $a2, writes $zero, calls callee 0x1040(a0, a1, a2)
    let caller_words: &[u32] = &[
        0x27bd_ffe0, // 0x1000: addiu $sp, $sp, -0x20
        0xafbf_001c, // 0x1004: sw $ra, 0x1c($sp)
        0x03e0_0025, // 0x1008: or $zero, $ra, $zero
        0x0080_8025, // 0x100c: or $s0, $a0, $zero
        0x0c00_0410, // 0x1010: jal 0x1040
        0x0000_0000, // 0x1014: nop
        0x0050_1021, // 0x1018: addu $v0, $v0, $s0
        0x8fbf_001c, // 0x101c: lw $ra, 0x1c($sp)
        0x03e0_0008, // 0x1020: jr $ra
        0x27bd_0020, // 0x1024: addiu $sp, $sp, 0x20
    ];
    let callee_words: &[u32] = &[
        0x0085_1021, // 0x1040: addu $v0, $a0, $a1
        0x0046_1021, // 0x1044: addu $v0, $v0, $a2
        0x03e0_0008, // 0x1048: jr $ra
        0x0000_0000, // 0x104c: nop
    ];
    let mut raw = vec![0u8; 0x80];
    for (i, w) in caller_words.iter().enumerate() {
        raw[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
    }
    for (i, w) in callee_words.iter().enumerate() {
        let off = 0x40 + i * 4;
        raw[off..off + 4].copy_from_slice(&w.to_be_bytes());
    }
    let mut layout = Layout::new("ELF", Architecture::Mips32, Endian::Big, 32);
    layout.slice = 0..raw.len();
    layout.entry = Some(0x1000);
    layout.function_starts = vec![0x1000, 0x1040];
    layout.sections.push(Section {
        group: "Memory".into(),
        name: ".text".into(),
        address: 0x1000,
        size: raw.len() as u64,
        offset: 0,
        file_size: raw.len(),
        executable: true,
        writable: false,
        data: None,
    });
    let analysis = Analysis::with_layout(Arc::from(raw), layout, &mut |_| {});
    let res = decompile_ssa_with_options(
        &analysis,
        0x1000,
        None,
        None,
        None,
        None,
        DecompileOptions::default(),
    )
    .expect("decompile mips o32");
    let text = res
        .pseudocode
        .lines
        .iter()
        .map(|l| l.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !res.signature.contains("(void)"),
        "expected non-void O32 signature, got: {}",
        res.signature
    );
    assert!(
        !text.contains("0 = ") && !text.contains("0ULL = "),
        "unexpected write to zero:\n{text}"
    );
    assert!(
        !text.contains("$a0") && !text.contains("$sp") && !text.contains("$t9"),
        "unexpected raw MIPS register leak:\n{text}"
    );
    assert!(
        text.contains("sub_1040(") && !text.contains("sub_1040()"),
        "expected callee args preserved:\n{text}"
    );
}

#[test]
fn mips32_pic_got_call_and_local_got_string_resolve() {
    use zeus_core::arch::{Endian, Layout, Section};
    // Function at 0x1800:
    //   $gp = 0x20000 + 0x67f0 + $t9(=0x1800) = 0x27ff0 (DT_PLTGOT=0x20000)
    //   local GOT slot 0x20008 (gp - 0x7fe8) = 0x0000_0000 -> +0x3000 = "mkfs.ext4 -q %s"
    //   global GOT slot 0x20010 (gp - 0x7fe0) = snprintf
    let words: &[u32] = &[
        0x3c1c_0002, // 0x1800: lui $gp, 0x2
        0x279c_67f0, // 0x1804: addiu $gp, $gp, 0x67f0
        0x0399_e021, // 0x1808: addu $gp, $gp, $t9
        0x27bd_ffe0, // 0x180c: addiu $sp, $sp, -0x20
        0xafbc_0010, // 0x1810: sw $gp, 0x10($sp)
        0xafbf_001c, // 0x1814: sw $ra, 0x1c($sp)
        0x8f86_8018, // 0x1818: lw $a2, -0x7fe8($gp)  [local GOT 0x20008 = 0]
        0x24c6_3000, // 0x181c: addiu $a2, $a2, 0x3000 -> 0x3000
        0x8f99_8020, // 0x1820: lw $t9, -0x7fe0($gp)  [GOT import 0x20010 = snprintf]
        0x0080_1825, // 0x1824: or $v1, $a0, $zero
        0x0320_f809, // 0x1828: jalr $t9
        0x2405_0080, // 0x182c: addiu $a1, $zero, 0x80
        0x8fbc_0010, // 0x1830: lw $gp, 0x10($sp)
        0x8fbf_001c, // 0x1834: lw $ra, 0x1c($sp)
        0x03e0_0008, // 0x1838: jr $ra
        0x27bd_0020, // 0x183c: addiu $sp, $sp, 0x20
    ];
    let mut raw = vec![0u8; 0x21000];
    for (i, w) in words.iter().enumerate() {
        let off = 0x1800 + i * 4;
        raw[off..off + 4].copy_from_slice(&w.to_le_bytes());
    }
    let fmt = b"mkfs.ext4 -q %s\0";
    raw[0x3000..0x3000 + fmt.len()].copy_from_slice(fmt);
    // local GOT entry at 0x20008 = 0x0000_0000 (already 0)
    let mut layout = Layout::new("ELF", Architecture::Mips32, Endian::Little, 32);
    layout.slice = 0..raw.len();
    layout.entry = Some(0x1800);
    layout.function_starts = vec![0x1800];
    layout.elf_mips_local_got_range = Some((0x20008, 0x20010));
    layout.elf_got_imports.insert(0x20010, "snprintf".into());
    layout.sections.push(Section {
        group: "Memory".into(),
        name: ".text".into(),
        address: 0x1000,
        size: 0x1000,
        offset: 0x1000,
        file_size: 0x1000,
        executable: true,
        writable: false,
        data: None,
    });
    layout.sections.push(Section {
        group: "Memory".into(),
        name: ".rodata".into(),
        address: 0x3000,
        size: 0x100,
        offset: 0x3000,
        file_size: 0x100,
        executable: false,
        writable: false,
        data: None,
    });
    layout.sections.push(Section {
        group: "Memory".into(),
        name: ".got".into(),
        address: 0x20000,
        size: 0x100,
        offset: 0x20000,
        file_size: 0x100,
        executable: false,
        writable: true,
        data: None,
    });
    let analysis = Analysis::with_layout(Arc::from(raw), layout, &mut |_| {});
    let res = decompile_ssa_with_options(
        &analysis,
        0x1800,
        None,
        None,
        None,
        None,
        DecompileOptions::default(),
    )
    .expect("decompile mips pic");
    let text = res
        .pseudocode
        .lines
        .iter()
        .map(|l| l.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        text.contains("snprintf("),
        "expected resolved snprintf GOT call:\n{text}"
    );
    assert!(
        text.contains("\"mkfs.ext4 -q %s\""),
        "expected inlined local-GOT string:\n{text}"
    );
}

#[test]
fn c_preamble_std_prototype_covers_common_libc_calls() {
    assert_eq!(
        c_preamble_std_prototype("strerror"),
        Some("extern char *strerror(int);")
    );
    assert_eq!(
        c_preamble_std_prototype("free"),
        Some("extern void free(void *);")
    );
    assert_eq!(
        c_preamble_std_prototype("calloc"),
        Some("extern void *calloc(size_t, size_t);")
    );
    assert_eq!(
        c_preamble_std_prototype("memcpy"),
        Some("extern void *memcpy(void *, const void *, size_t);")
    );
    assert_eq!(
        c_preamble_std_prototype("memset"),
        Some("extern void *memset(void *, int, size_t);")
    );
    assert!(is_c_preamble_std_func("strerror"));
    assert!(is_c_preamble_std_func("free"));
    assert!(is_c_preamble_std_func("div"));
    assert!(!is_c_preamble_std_func("printf"));
}

#[test]
fn expr_c_type_with_fields_resolves_unary_addr_of_field_access() {
    let mut vars = BTreeMap::new();
    vars.insert("arg0".to_owned(), "struct S *".to_owned());
    vars.insert("a".to_owned(), "uint32_t".to_owned());
    vars.insert("b".to_owned(), "uint32_t".to_owned());
    let mut fields = BTreeMap::new();
    fields.insert(
        ("struct S".to_owned(), "field_94".to_owned()),
        "uint32_t".to_owned(),
    );
    fields.insert(
        ("struct S".to_owned(), "field_a8".to_owned()),
        "struct S *".to_owned(),
    );
    fields.insert(
        ("struct S".to_owned(), "field_30".to_owned()),
        "uint64_t[4]".to_owned(),
    );
    fields.insert(
        ("struct S".to_owned(), "field_fn".to_owned()),
        "uintptr_t (*)()".to_owned(),
    );

    assert_eq!(
        types_structs::expr_c_type_with_fields("&arg0->field_94", &vars, &fields).as_deref(),
        Some("uint32_t *")
    );
    assert_eq!(
        types_structs::expr_c_type_with_fields("&arg0->field_a8", &vars, &fields).as_deref(),
        Some("struct S **")
    );
    assert_eq!(
        types_structs::expr_c_type_with_fields("&arg0->field_30", &vars, &fields).as_deref(),
        Some("__addr__ *")
    );
    assert_eq!(
        types_structs::expr_c_type_with_fields("&arg0->field_fn", &vars, &fields).as_deref(),
        Some("__addr__ *")
    );
    assert_eq!(
        types_structs::expr_c_type_with_fields("&a & b", &vars, &fields),
        None
    );
    assert_eq!(
        types_structs::expr_c_type_with_fields("&&lbl", &vars, &fields),
        None
    );
}

#[test]
fn expr_c_type_deeply_nested_rsp_arith_is_linear() {
    let mut vars = BTreeMap::new();
    vars.insert("rsp".to_owned(), "uint64_t".to_owned());
    let fields = BTreeMap::new();
    let mut expr = "rsp".to_owned();
    for i in 0..32 {
        if i % 2 == 0 {
            expr = format!("({expr} - 8)");
        } else {
            expr = format!("({expr} + 8)");
        }
    }
    let start = std::time::Instant::now();
    let ty = types_structs::expr_c_type_with_fields(&expr, &vars, &fields);
    assert!(
        start.elapsed() < std::time::Duration::from_millis(5),
        "deeply nested expr_c_type_with_fields took {:?}",
        start.elapsed()
    );
    assert!(ty.is_none() || ty.as_deref() == Some("uint64_t"));
}

#[test]
fn relro_and_rodata_two_level_dispatch_devirtualize_but_data_does_not() {
    use zeus_core::arch::{Endian, Layout, Section};

    // Synthetic x86_64 image:
    //   .text       0x1000..0x1200 (executable)
    //   .data.rel.ro 0x2000..0x2100 (writable=true, RELRO!)
    //     0x2000: pointer -> 0x2040 (vtable/dispatch table base)
    //     0x2050: pointer -> 0x1080 (concrete target function)
    //   .data       0x3000..0x3100 (writable=true, mutable!)
    //     0x3000: pointer -> 0x3040
    //     0x3050: pointer -> 0x1080
    let mut raw = vec![0u8; 0x4000];
    raw[0x2000..0x2008].copy_from_slice(&0x2040u64.to_le_bytes());
    raw[0x2050..0x2058].copy_from_slice(&0x1080u64.to_le_bytes());
    raw[0x3000..0x3008].copy_from_slice(&0x3040u64.to_le_bytes());
    raw[0x3050..0x3058].copy_from_slice(&0x1080u64.to_le_bytes());

    let mut layout = Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
    layout.slice = 0..raw.len();
    layout.entry = Some(0x1000);
    layout.function_starts = vec![0x1000, 0x1080];
    layout.sections.push(Section {
        group: "Memory".into(),
        name: ".text".into(),
        address: 0x1000,
        size: 0x200,
        offset: 0x1000,
        file_size: 0x200,
        executable: true,
        writable: false,
        data: None,
    });
    layout.sections.push(Section {
        group: "Memory".into(),
        name: ".data.rel.ro".into(),
        address: 0x2000,
        size: 0x100,
        offset: 0x2000,
        file_size: 0x100,
        executable: false,
        writable: true,
        data: None,
    });
    layout.sections.push(Section {
        group: "Memory".into(),
        name: ".data".into(),
        address: 0x3000,
        size: 0x100,
        offset: 0x3000,
        file_size: 0x100,
        executable: false,
        writable: true,
        data: None,
    });
    assert!(crate::dispatch::is_readonly_or_relro(
        &layout,
        &layout.sections[1]
    ));
    assert!(!crate::dispatch::is_readonly_or_relro(
        &layout,
        &layout.sections[2]
    ));
    let analysis = Analysis::with_layout(Arc::from(raw), layout, &mut |_| {});

    // Test 1: 2-level load through .data.rel.ro resolves to Op::Call(0x1080)
    let make_zir = |global_va: u64, is_ssa: bool| ZirFunction {
        name: "f".into(),
        architecture: Architecture::X86_64,
        entry: 0,
        is_ssa,
        blocks: vec![zeus_ir::ZirBlock {
            id: 0,
            start_address: 0x1000,
            predecessors: Vec::new(),
            successors: Vec::new(),
            insns: vec![
                ZirInsn {
                    address: 0x1000,
                    op: Op::Load,
                    output: Some(VarNode {
                        space: Space::Register,
                        offset: 0,
                        size: 8,
                        name: Some("rax".into()),
                        version: if is_ssa { 1 } else { 0 },
                    }),
                    inputs: vec![VarNode::constant(global_va, 8)],
                    note: None,
                },
                ZirInsn {
                    address: 0x1007,
                    op: Op::Add,
                    output: Some(VarNode {
                        space: Space::Register,
                        offset: 0,
                        size: 8,
                        name: Some("rax".into()),
                        version: if is_ssa { 2 } else { 0 },
                    }),
                    inputs: vec![
                        VarNode {
                            space: Space::Register,
                            offset: 0,
                            size: 8,
                            name: Some("rax".into()),
                            version: if is_ssa { 1 } else { 0 },
                        },
                        VarNode::constant(0x10, 8),
                    ],
                    note: None,
                },
                ZirInsn {
                    address: 0x100b,
                    op: Op::Load,
                    output: Some(VarNode {
                        space: Space::Register,
                        offset: 0,
                        size: 8,
                        name: Some("rax".into()),
                        version: if is_ssa { 3 } else { 0 },
                    }),
                    inputs: vec![VarNode {
                        space: Space::Register,
                        offset: 0,
                        size: 8,
                        name: Some("rax".into()),
                        version: if is_ssa { 2 } else { 0 },
                    }],
                    note: None,
                },
                ZirInsn {
                    address: 0x100e,
                    op: Op::CallInd,
                    output: None,
                    inputs: vec![VarNode {
                        space: Space::Register,
                        offset: 0,
                        size: 8,
                        name: Some("rax".into()),
                        version: if is_ssa { 3 } else { 0 },
                    }],
                    note: None,
                },
            ],
        }],
    };

    for is_ssa in [false, true] {
        let mut z_relro = make_zir(0x2000, is_ssa);
        pipeline::resolve_constant_indirect_calls(&analysis, &mut z_relro, &BTreeSet::new());
        let call = &z_relro.blocks[0].insns[3];
        assert_eq!(call.op, Op::Call, "is_ssa={is_ssa} should resolve RELRO");
        assert_eq!(call.inputs[0].space, Space::Constant);
        assert_eq!(call.inputs[0].offset, 0x1080);

        let mut z_data = make_zir(0x3000, is_ssa);
        pipeline::resolve_constant_indirect_calls(&analysis, &mut z_data, &BTreeSet::new());
        assert_eq!(
            z_data.blocks[0].insns[3].op,
            Op::CallInd,
            "is_ssa={is_ssa} must NOT resolve mutable .data"
        );
    }
}

#[test]
fn be3_semantic_parity_regressions() {
    // 1. Compound shift assignment on pointer-typed local rewrites via uintptr_t cast.
    let mut vars = BTreeMap::new();
    vars.insert("v6".into(), "uint8_t *".into());
    vars.insert("v4".into(), "double".into());
    vars.insert("arg0".into(), "double *".into());
    vars.insert("arg1".into(), "uint32_t".into());
    vars.insert("arg4".into(), "uint32_t".into());
    let empty_fields = BTreeMap::new();
    let empty_externs = BTreeSet::new();

    let shift_rw = types_structs::reconcile_stmt_override(
        "v6 >>= 1;",
        Op::LShr,
        &vars,
        &empty_fields,
        "void",
        &empty_externs,
    );
    assert_eq!(
        shift_rw.as_deref(),
        Some("v6 = (uint8_t *)((uintptr_t)(v6) >> 1);")
    );

    // 2. Signed order comparison on compound unsigned expression casts to int32_t.
    let (l_co, r_co) =
        types_structs::maybe_coerce_cmp_with_signed("arg1 ^ arg4", "0", true, 4, &vars);
    assert_eq!(l_co, "(int32_t)(arg1 ^ arg4)");
    assert_eq!(r_co, "0");

    // 3. Double bitwise mask without format_override gets double_from_bits(...) via reconcile_hir_c11_types.
    let mut hir = crate::hir::HirFunction {
        name: "fp_mask_test".into(),
        address: 0x1000,
        parameters: Vec::new(),
        return_type: TypeFact::Concrete(TypeKind::Void),
        declared_signature: false,
        parameter_order: crate::hir::ParameterOrder::RegisterOrder,
        return_evidence: crate::hir::ReturnEvidence::Declared,
        aggregate_layouts: Vec::new(),
        stack_var_offsets: BTreeMap::new(),
        body: vec![0],
        statements: vec![crate::hir::HirStatement {
            address: 0x1000,
            indent: 1,
            kind: crate::hir::StatementKind::Instruction {
                instruction: crate::hir::Instruction {
                    op: Op::And,
                    note: None,
                    result: Some(0),
                    operands: vec![1, 2],
                    format_override: None,
                    needs_review: false,
                    line_kind: LineKind::Statement,
                },
            },
        }],
        expressions: vec![
            crate::hir::HirExpression {
                address: 0x1000,
                ty: TypeFact::Concrete(TypeKind::Float { bits: 64 }),
                kind: crate::hir::ExpressionKind::Variable {
                    name: "v4".into(),
                    space: Space::Temp,
                    offset: 0,
                    version: 1,
                    bits: 64,
                },
                format_override: None,
            },
            crate::hir::HirExpression {
                address: 0x1000,
                ty: TypeFact::Concrete(TypeKind::Float { bits: 64 }),
                kind: crate::hir::ExpressionKind::Variable {
                    name: "arg0[0]".into(),
                    space: Space::Temp,
                    offset: 1,
                    version: 1,
                    bits: 64,
                },
                format_override: Some("arg0[0]".into()),
            },
            crate::hir::HirExpression {
                address: 0x1000,
                ty: TypeFact::Bits(64),
                kind: crate::hir::ExpressionKind::Constant {
                    value: 0xFFFF_FFFF_FC00_0000,
                },
                format_override: Some("0xFFFFFFFFFC000000".into()),
            },
        ],
    };
    types_structs::reconcile_hir_c11_types(&mut hir, &vars, "void", &empty_fields, &empty_externs);
    let rendered = match &hir.statements[0].kind {
        crate::hir::StatementKind::Instruction { instruction } => {
            instruction.format_override.clone().unwrap_or_default()
        }
        _ => String::new(),
    };
    assert_eq!(
        rendered,
        "v4 = double_from_bits(double_to_bits(arg0[0]) & 0xFFFFFFFFFC000000);"
    );

    // 4. InsertBits(0, "(v9 < v8)", 0) preserves outer parens.
    let ins_insn = ZirInsn {
        address: 0x2000,
        op: Op::InsertBits,
        output: Some(VarNode::temp(1, 8).with_version(1)),
        inputs: vec![
            VarNode::constant(0, 8),
            VarNode::temp(2, 1).with_version(1),
            VarNode::constant(0, 1),
        ],
        note: None,
    };
    let ins_text = types_structs::format_ir_intrinsic(
        Architecture::X86_64,
        &ins_insn,
        ["0".into(), "(v9 < v8)".into(), "0".into()].into_iter(),
    );
    assert_eq!(ins_text, "(v9 < v8)");

    // 5. Inline C11 helper macros exist for isunordered and SSE2 ops.
    assert!(pipeline::inline_simd_helper_macro("isunordered").is_some());
    assert!(pipeline::inline_simd_helper_macro("_mm_add_epi64").is_some());
    assert!(pipeline::inline_simd_helper_macro("_mm_sub_epi32").is_some());
    assert!(pipeline::inline_simd_helper_macro("_mm_cmpeq_epi32").is_some());
    assert!(pipeline::inline_simd_helper_macro("_mm_cmpgt_epi32").is_some());
    assert!(pipeline::inline_simd_helper_macro("_mm_shufflelo_epi16").is_some());

    // 6. AArch64 64-bit `rev x0, x0` emits `__builtin_bswap64`, 32-bit `rev w0, w0` emits `__builtin_bswap32`.
    let rev64_code: &[u8] = &[
        0x00, 0x0c, 0xc0, 0xda, // rev x0, x0
        0xc0, 0x03, 0x5f, 0xd6, // ret
    ];
    let rev64_a = Analysis::analyze(
        Arc::from(rev64_code),
        None,
        Some(RawOptions {
            architecture: Architecture::Arm64,
            base: 0x4000,
            endian: None,
        }),
    )
    .unwrap();
    let rev64_c = decompile_ssa(&rev64_a, 0x4000, None)
        .unwrap()
        .pseudocode
        .text("rev64");
    assert!(rev64_c.contains("__builtin_bswap64"), "{rev64_c}");

    let rev32_code: &[u8] = &[
        0x00, 0x08, 0xc0, 0x5a, // rev w0, w0
        0xc0, 0x03, 0x5f, 0xd6, // ret
    ];
    let rev32_a = Analysis::analyze(
        Arc::from(rev32_code),
        None,
        Some(RawOptions {
            architecture: Architecture::Arm64,
            base: 0x4000,
            endian: None,
        }),
    )
    .unwrap();
    let rev32_c = decompile_ssa(&rev32_a, 0x4000, None)
        .unwrap()
        .pseudocode
        .text("rev32");
    assert!(rev32_c.contains("__builtin_bswap32"), "{rev32_c}");

    // 7. AArch64 `fcmp d0, d0; cset w0, vs; ret` folds to inline `isunordered` with no weak extern.
    let nan_code: &[u8] = &[
        0x00, 0x20, 0x60, 0x1e, // fcmp d0, d0
        0xe0, 0x77, 0x9f, 0x1a, // cset w0, vs
        0xc0, 0x03, 0x5f, 0xd6, // ret
    ];
    let nan_a = Analysis::analyze(
        Arc::from(nan_code),
        None,
        Some(RawOptions {
            architecture: Architecture::Arm64,
            base: 0x4000,
            endian: None,
        }),
    )
    .unwrap();
    let nan_c = decompile_ssa(&nan_a, 0x4000, None)
        .unwrap()
        .pseudocode
        .text("is_nan");
    assert!(nan_c.contains("isunordered"), "{nan_c}");
    assert!(nan_c.contains("#define isunordered"), "{nan_c}");
    assert!(!nan_c.contains("arm64_fcmp_flags"), "{nan_c}");

    // 8. `~0xFEULL` InsertBits collapse consumes matching closing paren cleanly.
    assert_eq!(
        types_structs::elide_identity_scalar_casts(
            "return ((v3 & ~0xFFULL) | (v3 & 1));",
            &vars,
            &empty_fields,
        ),
        "return ((v3 & ~0xFEULL));"
    );
    assert_eq!(
        types_structs::elide_identity_scalar_casts(
            "return (v3 & ~0xFFULL) | (v3 & 1);",
            &vars,
            &empty_fields,
        ),
        "return (v3 & ~0xFEULL);"
    );
    assert_eq!(
        types_structs::elide_identity_scalar_casts(
            "return (v3 & ~0xFFULL) | (v3 & 16);",
            &vars,
            &empty_fields,
        ),
        "return (v3 & ~0xFFULL) | (v3 & 16);"
    );
}

#[test]
fn be5_thumb_literal_pool_and_riscv_prologue_tls_folding() {
    use zeus_core::arch::{Architecture, Endian, Layout, RawOptions, Section};

    // 1. Thumb PC-relative literal pool fold:
    // 0x8005340: ldr r0, [pc, #0x4] (0x4801) -> loads 0x8005348
    // 0x8005342: bx lr              (0x4770)
    // 0x8005344: nop                (0xbf00)
    // 0x8005346: nop                (0xbf00)
    // 0x8005348: .word 0x0020c49b
    let mut tcode = vec![0u8; 0x10];
    tcode[0..2].copy_from_slice(&0x4801_u16.to_le_bytes());
    tcode[2..4].copy_from_slice(&0x4770_u16.to_le_bytes());
    tcode[4..6].copy_from_slice(&0xbf00_u16.to_le_bytes());
    tcode[6..8].copy_from_slice(&0xbf00_u16.to_le_bytes());
    tcode[8..12].copy_from_slice(&0x0020_c49b_u32.to_le_bytes());
    let mut tlayout = Layout::new("ELF", Architecture::Thumb, Endian::Little, 32);
    tlayout.slice = 0..tcode.len();
    tlayout.entry = Some(0x8005340);
    tlayout.sections.push(Section {
        group: "Memory".into(),
        name: ".text".into(),
        address: 0x8005340,
        size: tcode.len() as u64,
        offset: 0,
        file_size: tcode.len(),
        executable: true,
        writable: false,
        data: None,
    });
    let ta = Analysis::with_layout(Arc::from(tcode), tlayout, &mut |_| {});
    let tc = decompile_ssa(&ta, 0x8005340, None)
        .expect("decompile thumb literal pool")
        .pseudocode
        .text("lit_fn");
    assert!(
        tc.contains("0x20C49B"),
        "expected folded literal 0x20C49B, got:\n{tc}"
    );
    assert!(
        !tc.contains("*(uint32_t *)0x8005348"),
        "expected literal pool deref folded away:\n{tc}"
    );

    // 2. RISC-V 64 prologue/epilogue callee-saved save & c.sw operand order:
    // c.addi sp, -16 (0x1141); c.sdsp s0, 8(sp) (0xe422); c.addi4spn s0, sp, 16 (0x0800);
    // c.li a4, 9 (0x4725); c.sw a4, 0(a0) (0xc118);
    // c.ldsp s0, 8(sp) (0x6422); c.addi sp, 16 (0x0141); ret (0x8082)
    let rv_bytes: [u8; 16] = [
        0x41, 0x11, 0x22, 0xe4, 0x00, 0x08, 0x25, 0x47, 0x18, 0xc1, 0x22, 0x64, 0x41, 0x01, 0x82,
        0x80,
    ];
    let rva = Analysis::analyze(
        Arc::from(rv_bytes.as_slice()),
        None,
        Some(RawOptions {
            architecture: Architecture::RiscV64,
            base: 0x10000,
            endian: Some(Endian::Little),
        }),
    )
    .expect("analyze rv64");
    let rvc = decompile_ssa(&rva, 0x10000, None)
        .expect("decompile rv64")
        .pseudocode
        .text("rv_store");
    assert!(
        rvc.contains("= 9;"),
        "expected store RHS = 9 (not swapped LHS):\n{rvc}"
    );
    assert!(
        !rvc.contains("sp = 0"),
        "expected dead prologue sp save eliminated:\n{rvc}"
    );
}

#[test]
fn finalize_decompile_status_enforces_partial_for_all_incomplete_conditions() {
    use zeus_core::arch::{Endian, Layout, Section};

    let mut layout = Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
    layout.slice = 0..32;
    layout.entry = Some(0x1000);
    layout.sections.push(Section {
        group: "Memory".into(),
        name: ".text".into(),
        address: 0x1000,
        size: 32,
        offset: 0,
        file_size: 32,
        executable: true,
        writable: false,
        data: None,
    });
    let analysis = Analysis::with_layout(Arc::from(vec![0x90u8; 32]), layout, &mut |_| {});

    let clean_pseudo = Pseudocode {
        lines: vec![crate::Line {
            address: 0x1000,
            indent: 1,
            text: "return 0;".into(),
            kind: LineKind::Control,
            tokens: Vec::new(),
        }],
        instructions: 1,
        blocks: 1,
        review: 0,
        signature: Some("int f(void)".into()),
    };
    let clean_prov = FunctionProvenance::default();

    // Baseline clean function is Complete.
    let (st, reason) = pipeline::finalize_decompile_status(
        &analysis,
        Architecture::X86_64,
        0x1000,
        None,
        0,
        0,
        true,
        &clean_pseudo,
        &clean_prov,
    );
    assert_eq!(st, DecompileStatus::Complete);
    assert_eq!(reason, None);

    // 1. opaque > 0 forces Partial.
    let mut opq_prov = clean_prov.clone();
    opq_prov.summary.opaque = 2;
    let (st, reason) = pipeline::finalize_decompile_status(
        &analysis,
        Architecture::X86_64,
        0x1000,
        None,
        0,
        0,
        true,
        &clean_pseudo,
        &opq_prov,
    );
    assert_eq!(st, DecompileStatus::Partial);
    assert!(
        reason
            .as_deref()
            .is_some_and(|r| r.contains("opaque_instructions:2")),
        "{reason:?}"
    );

    // 2. unaccounted > 0 forces Partial.
    let mut unacc_prov = clean_prov.clone();
    unacc_prov.summary.unaccounted = 3;
    let (st, reason) = pipeline::finalize_decompile_status(
        &analysis,
        Architecture::X86_64,
        0x1000,
        None,
        0,
        0,
        true,
        &clean_pseudo,
        &unacc_prov,
    );
    assert_eq!(st, DecompileStatus::Partial);
    assert!(
        reason
            .as_deref()
            .is_some_and(|r| r.contains("unaccounted_instructions:3")),
        "{reason:?}"
    );

    // 3. review > 0 forces Partial.
    let mut rev_pseudo = clean_pseudo.clone();
    rev_pseudo.review = 4;
    let (st, reason) = pipeline::finalize_decompile_status(
        &analysis,
        Architecture::X86_64,
        0x1000,
        None,
        0,
        0,
        true,
        &rev_pseudo,
        &clean_prov,
    );
    assert_eq!(st, DecompileStatus::Partial);
    assert!(
        reason
            .as_deref()
            .is_some_and(|r| r.contains("needs_review_lines:4")),
        "{reason:?}"
    );

    // 4. unresolved_indirect_branches > 0 forces Partial.
    let (st, reason) = pipeline::finalize_decompile_status(
        &analysis,
        Architecture::X86_64,
        0x1000,
        None,
        0,
        1,
        true,
        &clean_pseudo,
        &clean_prov,
    );
    assert_eq!(st, DecompileStatus::Partial);
    assert!(
        reason
            .as_deref()
            .is_some_and(|r| r.contains("unresolved_indirect_branches:1")),
        "{reason:?}"
    );

    // 5. Real x86_64 opaque instruction (cli; ret) forces Partial end-to-end.
    let opaque_code: [u8; 2] = [0xfa, 0xc3];
    let opaque_analysis = Analysis::analyze(
        Arc::from(opaque_code.as_slice()),
        None,
        Some(RawOptions {
            architecture: Architecture::X86_64,
            base: 0x401000,
            endian: Some(Endian::Little),
        }),
    )
    .expect("analyze opaque cli");
    let opaque_res = decompile_ssa(&opaque_analysis, 0x401000, None).expect("decompile opaque cli");
    assert_eq!(
        opaque_res.status,
        DecompileStatus::Partial,
        "opaque `cli` must force Partial, got {:?} reason={:?}",
        opaque_res.status,
        opaque_res.budget_reason
    );
    assert!(
        opaque_res
            .budget_reason
            .as_deref()
            .is_some_and(|r| r.contains("opaque_instructions:")),
        "expected opaque_instructions reason, got {:?}",
        opaque_res.budget_reason
    );

    // 5b. x86_64 port I/O (in eax, dx; ret) now lifts to __indword and completes cleanly.
    let in_code: [u8; 2] = [0xed, 0xc3];
    let in_analysis = Analysis::analyze(
        Arc::from(in_code.as_slice()),
        None,
        Some(RawOptions {
            architecture: Architecture::X86_64,
            base: 0x401100,
            endian: Some(Endian::Little),
        }),
    )
    .expect("analyze in eax, dx");
    let in_res = decompile_ssa(&in_analysis, 0x401100, None).expect("decompile in eax, dx");
    assert_eq!(
        in_res.status,
        DecompileStatus::Complete,
        "lifted `in eax, dx` should complete, got {:?} reason={:?}",
        in_res.status,
        in_res.budget_reason
    );
    assert!(
        in_res.pseudocode.text("").contains("__indword"),
        "expected __indword intrinsic:\n{}",
        in_res.pseudocode.text("")
    );

    // 6. Real i386 unresolved indirect jump (jmp eax) forces Partial end-to-end.
    let jmp_eax: [u8; 2] = [0xff, 0xe0];
    let jmp_analysis = Analysis::analyze(
        Arc::from(jmp_eax.as_slice()),
        None,
        Some(RawOptions {
            architecture: Architecture::X86,
            base: 0x8048000,
            endian: Some(Endian::Little),
        }),
    )
    .expect("analyze jmp eax");
    let jmp_res = decompile_ssa(&jmp_analysis, 0x8048000, None).expect("decompile jmp eax");
    assert_eq!(
        jmp_res.status,
        DecompileStatus::Partial,
        "unresolved jmp eax must force Partial, got {:?} reason={:?}",
        jmp_res.status,
        jmp_res.budget_reason
    );
    assert!(
        jmp_res
            .budget_reason
            .as_deref()
            .is_some_and(|r| r.contains("unresolved_indirect_branches:")),
        "expected unresolved_indirect_branches reason, got {:?}",
        jmp_res.budget_reason
    );
}

#[test]
fn semantic_correctness_and_readability() {
    // 1. Sub-word compare width preserved on `==`/`!=` AND signed `< 0`/`>= 0` never compares raw ptr.
    let mut vars = BTreeMap::new();
    vars.insert("ret".to_owned(), "int64_t".to_owned());
    vars.insert("ptr".to_owned(), "uint8_t *".to_owned());
    vars.insert("u".to_owned(), "uint64_t".to_owned());
    vars.insert("p".to_owned(), "uintptr_t".to_owned());
    assert_eq!(
        types_structs::maybe_coerce_cmp_with_signed("ret", "0x2B", false, 2, &vars),
        ("(uint16_t)(ret)".to_owned(), "0x2B".to_owned())
    );
    assert_eq!(
        types_structs::maybe_coerce_cmp_with_signed("ret", "0x7F", false, 1, &vars),
        ("(uint8_t)(ret)".to_owned(), "0x7F".to_owned())
    );
    assert_eq!(
        types_structs::maybe_coerce_cmp_with_signed("ret", "5", false, 4, &vars),
        ("(uint32_t)(ret)".to_owned(), "5".to_owned())
    );
    assert_eq!(
        types_structs::maybe_coerce_cmp_with_signed("ptr", "0", true, 8, &vars),
        ("(intptr_t)(ptr)".to_owned(), "0".to_owned())
    );
    assert_eq!(
        types_structs::maybe_coerce_cmp_with_signed("u", "0", true, 8, &vars),
        ("(int64_t)(u)".to_owned(), "0".to_owned())
    );
    assert_eq!(
        types_structs::maybe_coerce_cmp_with_signed("p", "0", true, 8, &vars),
        ("(int64_t)(p)".to_owned(), "0".to_owned())
    );

    // 2. Known noreturn names include standard fatal/assert runtime imports.
    for name in [
        "gpgrt_log_fatal",
        "_gpgrt_log_assert",
        "gpgrt_log_bug",
        "g_assertion_message_expr",
        "OPENSSL_die",
        "xalloc_die",
        "__assert_func",
    ] {
        assert!(
            crate::call_graph::is_known_noreturn_name(name),
            "expected {name} to be known noreturn"
        );
    }

    // 3. Real x86_64 `cmp ax, 0x2b; jne` emits `(uint16_t)` narrowing cast end-to-end.
    //    66 83 f8 2b   cmp ax, 0x2b
    //    75 03         jne +3
    //    31 c0         xor eax, eax
    //    c3            ret
    //    b8 01 00 00 00 mov eax, 1
    //    c3            ret
    let cmp_ax: [u8; 14] = [
        0x66, 0x83, 0xf8, 0x2b, 0x75, 0x03, 0x31, 0xc0, 0xc3, 0xb8, 0x01, 0x00, 0x00, 0x00,
    ];
    let mut cmp_code = cmp_ax.to_vec();
    cmp_code.push(0xc3);
    let cmp_analysis = Analysis::analyze(
        Arc::from(cmp_code.as_slice()),
        None,
        Some(RawOptions {
            architecture: Architecture::X86_64,
            base: 0x402000,
            endian: Some(zeus_core::arch::Endian::Little),
        }),
    )
    .expect("analyze cmp ax");
    let cmp_res = decompile_ssa(&cmp_analysis, 0x402000, None).expect("decompile cmp ax");
    assert!(
        cmp_res.pseudocode.text("").contains("(uint16_t)"),
        "expected (uint16_t) cast for `cmp ax, 0x2b`:\n{}",
        cmp_res.pseudocode.text("")
    );

    // 4. Win64 `rsi`/`rdi` are callee-saved and arch-scoped unmapped regs exclude MIPS `at` on x86_64.
    assert!(types_structs::is_callee_saved_reg_for_conv(
        "rsi",
        zeus_types::CallingConvention::Win64
    ));
    assert!(types_structs::is_callee_saved_reg_for_conv(
        "rdi",
        zeus_types::CallingConvention::Win64
    ));
    assert!(!types_structs::is_callee_saved_reg_for_conv(
        "rsi",
        zeus_types::CallingConvention::SysVAmd64
    ));
    assert!(!types_structs::is_unmapped_live_in_reg_ident_for_arch(
        "at",
        Architecture::X86_64
    ));
    assert!(types_structs::is_unmapped_live_in_reg_ident_for_arch(
        "fs_base",
        Architecture::X86_64
    ));

    // 5. `collect_used_idents_and_value_return` ignores identifiers inside string literals.
    let hir = crate::hir::HirFunction::from_events(
        "f".into(),
        0x1000,
        vec![crate::hir::Event {
            address: 0x1000,
            indent: 1,
            kind: crate::hir::EventKind::Statement(StatementKind::Instruction {
                instruction: crate::hir::Instruction {
                    op: Op::Call,
                    note: None,
                    result: None,
                    operands: Vec::new(),
                    format_override: Some("log_msg(\"there is a bug at dx ax\");".to_owned()),
                    needs_review: false,
                    line_kind: crate::LineKind::Statement,
                },
            }),
        }],
        Vec::new(),
    )
    .expect("hir");
    let (idents, _) = hir.collect_used_idents_and_value_return();
    assert!(idents.contains("log_msg"), "{idents:?}");
    assert!(
        !idents.contains("at"),
        "string literal leaked `at`: {idents:?}"
    );
    assert!(
        !idents.contains("dx"),
        "string literal leaked `dx`: {idents:?}"
    );
    assert!(
        !idents.contains("ax"),
        "string literal leaked `ax`: {idents:?}"
    );

    // 6. Win64 indirect call captures 5th & 6th stack args at [rsp+0x20] and [rsp+0x28].
    let mut callind_fn = zeus_ir::ZirFunction {
        name: "win64_callind".into(),
        architecture: Architecture::X86_64,
        blocks: vec![zeus_ir::ZirBlock {
            id: 0,
            start_address: 0x1000,
            insns: vec![
                zeus_ir::ZirInsn {
                    address: 0x1000,
                    op: Op::Store,
                    output: None,
                    inputs: vec![
                        zeus_ir::VarNode::stack(0x20, 8),
                        zeus_ir::VarNode::constant(0x55, 8),
                    ],
                    note: None,
                },
                zeus_ir::ZirInsn {
                    address: 0x1004,
                    op: Op::Store,
                    output: None,
                    inputs: vec![
                        zeus_ir::VarNode::stack(0x28, 8),
                        zeus_ir::VarNode::constant(0x66, 8),
                    ],
                    note: None,
                },
                zeus_ir::ZirInsn {
                    address: 0x1008,
                    op: Op::CallInd,
                    output: None,
                    inputs: vec![
                        zeus_ir::VarNode::reg("rax", 8),
                        zeus_ir::VarNode::reg("rcx", 8),
                        zeus_ir::VarNode::reg("rdx", 8),
                        zeus_ir::VarNode::reg("r8", 8),
                        zeus_ir::VarNode::reg("r9", 8),
                    ],
                    note: Some("call_sp:0".into()),
                },
                zeus_ir::ZirInsn {
                    address: 0x100c,
                    op: Op::Return,
                    output: None,
                    inputs: vec![],
                    note: None,
                },
            ],
            predecessors: vec![],
            successors: vec![],
        }],
        entry: 0,
        is_ssa: false,
    };
    let empty_layouts = BTreeMap::new();
    let empty_stack = BTreeMap::new();
    let empty_regparm = BTreeMap::new();
    let empty_arities = BTreeMap::new();
    let empty_set = BTreeSet::new();
    let empty_u64_set = BTreeSet::new();
    let empty_fixed = BTreeMap::new();
    let empty_hints = BTreeMap::new();
    let empty_ind_arities = BTreeMap::new();
    let abi_ctx = crate::native_abi::CallBindings {
        convention: zeus_types::CallingConvention::Win64,
        is_darwin: false,
        layouts: &empty_layouts,
        stack_arguments: &empty_stack,
        regparm_regs: &empty_regparm,
        arities: &empty_arities,
        debug_void: &empty_u64_set,
        go_write_barriers: &empty_u64_set,
        sret_x8: &empty_u64_set,
        variadic: &empty_set,
        fixed_vararg_arities: &empty_fixed,
        vararg_hints: &empty_hints,
        indirect_call_arities: &empty_ind_arities,
    };
    let _ = abi_ctx.prepare(0x1000, &mut callind_fn, false);
    let call_insn = callind_fn.blocks[0]
        .insns
        .iter()
        .find(|i| i.op == Op::CallInd)
        .expect("CallInd");
    assert_eq!(
        call_insn.inputs.len(),
        7,
        "expected target + 4 reg args + 2 Win64 stack args, got {:?}",
        call_insn.inputs
    );
}

#[cfg(unix)]
#[test]
fn stack_canary_folds_void_and_preserves_nonvoid_return() {
    let dir = std::env::temp_dir().join(format!("hoz-canary-test-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let src_path = dir.join("canary.c");
    let so_path = dir.join("canary.so");
    std::fs::write(
        &src_path,
        r#"#include <stdint.h>
__attribute__((noinline))
void touch_buf(uint8_t *p);
__attribute__((noinline))
void void_canary(uint64_t x) {
    uint8_t buf[32];
    buf[0] = (uint8_t)x;
    touch_buf(buf);
}
__attribute__((noinline))
uint64_t value_canary(uint64_t x) {
    volatile uint8_t buf[32];
    buf[0] = (uint8_t)x;
    buf[1] = (uint8_t)(x >> 8);
    return (uint64_t)buf[0] + (uint64_t)buf[1];
}
"#,
    )
    .expect("write bf2_canary.c");
    let st = std::process::Command::new("cc")
        .args([
            "-O2",
            "-shared",
            "-fPIC",
            "-fstack-protector-all",
            src_path.to_str().unwrap(),
            "-o",
            so_path.to_str().unwrap(),
        ])
        .status()
        .expect("compile bf2_canary.so");
    assert!(st.success(), "cc failed for bf2_canary.so");
    let raw = std::fs::read(&so_path).expect("read bf2_canary.so");
    let _ = std::fs::remove_dir_all(&dir);
    let analysis = Analysis::analyze(Arc::from(raw), None, None).expect("analyze bf2_canary.so");

    let void_va = analysis
        .functions
        .iter()
        .find(|f| f.name == "void_canary")
        .expect("void_canary")
        .start;
    let void_res = decompile_ssa(&analysis, void_va, None).expect("decompile void_canary");
    let void_c = void_res.pseudocode.text("");
    assert!(
        !void_c.contains("fs_base"),
        "void canary should fold fs_base away:\n{void_c}"
    );
    assert!(
        void_c.contains("void void_canary("),
        "void canary should return void:\n{void_c}"
    );

    let val_va = analysis
        .functions
        .iter()
        .find(|f| f.name == "value_canary")
        .expect("value_canary")
        .start;
    let val_res = decompile_ssa(&analysis, val_va, None).expect("decompile value_canary");
    let val_c = val_res.pseudocode.text("");
    assert!(
        !val_c.contains("fs_base"),
        "value canary should fold fs_base away:\n{val_c}"
    );
    assert!(
        val_c.contains("return "),
        "value canary must preserve real return value:\n{val_c}"
    );
}

#[test]
fn i386_calling_conventions_stack_args_and_scalar_abi() {
    use zeus_types::{AbiLocation, CallingConvention, ScalarAbi, TypeLibrary};
    let mut lib = TypeLibrary::default();
    lib.load_c_header("double mix(int a, double b, int c);")
        .expect("parse header");
    let sig = lib.get_function("mix").expect("mix signature");
    let cdecl = ScalarAbi::classify(sig, &lib, CallingConvention::Cdecl).expect("cdecl");
    assert_eq!(cdecl.arguments[0].location, AbiLocation::Stack(4));
    assert_eq!(cdecl.arguments[1].location, AbiLocation::Stack(8));
    assert_eq!(cdecl.arguments[2].location, AbiLocation::Stack(16));
    assert_eq!(cdecl.result.unwrap().name, "st0");

    let fast = ScalarAbi::classify(sig, &lib, CallingConvention::Fastcall).expect("fastcall");
    assert_eq!(fast.arguments[0].location, AbiLocation::Register("ecx"));
    assert_eq!(fast.arguments[1].location, AbiLocation::Stack(4));
    assert_eq!(fast.arguments[2].location, AbiLocation::Register("edx"));

    let thisc = ScalarAbi::classify(sig, &lib, CallingConvention::Thiscall).expect("thiscall");
    assert_eq!(thisc.arguments[0].location, AbiLocation::Register("ecx"));
    assert_eq!(thisc.arguments[1].location, AbiLocation::Stack(4));
    assert_eq!(thisc.arguments[2].location, AbiLocation::Stack(12));

    let mut fn_cdecl = ZirFunction {
        name: "cdecl_fn".into(),
        architecture: Architecture::X86,
        entry: 0,
        is_ssa: false,
        blocks: vec![ZirBlock {
            id: 0,
            start_address: 0x1000,
            predecessors: vec![],
            successors: vec![],
            insns: vec![
                ZirInsn {
                    address: 0x1000,
                    op: Op::Load,
                    output: Some(VarNode::temp(1, 4)),
                    inputs: vec![VarNode::stack(4, 4)],
                    note: None,
                },
                ZirInsn {
                    address: 0x1004,
                    op: Op::Load,
                    output: Some(VarNode::temp(2, 4)),
                    inputs: vec![VarNode::stack(8, 4)],
                    note: None,
                },
                ZirInsn {
                    address: 0x1008,
                    op: Op::Add,
                    output: Some(VarNode::reg("eax", 4)),
                    inputs: vec![VarNode::temp(1, 4), VarNode::temp(2, 4)],
                    note: None,
                },
                ZirInsn {
                    address: 0x100a,
                    op: Op::Return,
                    output: None,
                    inputs: vec![VarNode::reg("eax", 4)],
                    note: None,
                },
            ],
        }],
    };
    zeus_ir::to_ssa(&mut fn_cdecl);
    let args = crate::native_types::entry_stack_arguments(&fn_cdecl, CallingConvention::Cdecl);
    assert_eq!(args.get(&4), Some(&4));
    assert_eq!(args.get(&8), Some(&4));
}

#[test]
fn i386_st0_double_return_with_canary_diff_and_fst_store() {
    let mut zir = ZirFunction {
        name: "x87_ret".into(),
        architecture: Architecture::X86,
        entry: 0,
        is_ssa: false,
        blocks: vec![ZirBlock {
            id: 0,
            start_address: 0x1000,
            predecessors: vec![],
            successors: vec![],
            insns: vec![
                ZirInsn {
                    address: 0x1000,
                    op: Op::Load,
                    output: Some(VarNode::temp(1, 8)),
                    inputs: vec![VarNode::stack(4, 4)],
                    note: None,
                },
                ZirInsn {
                    address: 0x1004,
                    op: Op::Copy,
                    output: Some(VarNode::reg("st0", 8)),
                    inputs: vec![VarNode::temp(1, 8)],
                    note: None,
                },
                ZirInsn {
                    address: 0x1008,
                    op: Op::Store,
                    output: None,
                    inputs: vec![VarNode::constant(0x4000, 4), VarNode::reg("st0", 8)],
                    note: None,
                },
                ZirInsn {
                    address: 0x100c,
                    op: Op::Add,
                    output: Some(VarNode::temp(2, 4)),
                    inputs: vec![VarNode::reg("gs_base", 4), VarNode::constant(0x14, 4)],
                    note: None,
                },
                ZirInsn {
                    address: 0x1010,
                    op: Op::Load,
                    output: Some(VarNode::temp(3, 4)),
                    inputs: vec![VarNode::temp(2, 4)],
                    note: None,
                },
                ZirInsn {
                    address: 0x1014,
                    op: Op::Sub,
                    output: Some(VarNode::reg("eax", 4)),
                    inputs: vec![VarNode::temp(1, 4), VarNode::temp(3, 4)],
                    note: None,
                },
                ZirInsn {
                    address: 0x1018,
                    op: Op::Return,
                    output: None,
                    inputs: vec![VarNode::reg("eax", 4), VarNode::reg("st0", 8)],
                    note: None,
                },
            ],
        }],
    };
    zeus_ir::to_ssa(&mut zir);
    let chosen = crate::native_abi::choose_scalar_return(&mut zir);
    assert_eq!(
        chosen,
        Some(8),
        "expected st0 8-byte double return even with fst store and gs:[0x14] canary diff in eax"
    );
}

#[test]
fn i386_edx_eax_pair_return_synthesizes_u64() {
    let mut zir = ZirFunction {
        name: "pair_fn".into(),
        architecture: Architecture::X86,
        entry: 0,
        is_ssa: false,
        blocks: vec![ZirBlock {
            id: 0,
            start_address: 0x1000,
            predecessors: vec![],
            successors: vec![],
            insns: vec![
                ZirInsn {
                    address: 0x1000,
                    op: Op::Add,
                    output: Some(VarNode::reg("eax", 4)),
                    inputs: vec![VarNode::constant(1, 4), VarNode::constant(2, 4)],
                    note: None,
                },
                ZirInsn {
                    address: 0x1004,
                    op: Op::SMulH,
                    output: Some(VarNode::reg("edx", 4)),
                    inputs: vec![VarNode::constant(3, 4), VarNode::constant(4, 4)],
                    note: None,
                },
                ZirInsn {
                    address: 0x1008,
                    op: Op::Return,
                    output: None,
                    inputs: vec![VarNode::reg("eax", 4), VarNode::reg("edx", 4)],
                    note: None,
                },
            ],
        }],
    };
    assert!(crate::native_abi::is_x86_pair_candidate(&zir));
    zeus_ir::to_ssa(&mut zir);
    assert!(crate::native_abi::finalize_x86_pair_return(&mut zir));
    assert_eq!(
        zir.blocks[0].insns.last().unwrap().note.as_deref(),
        Some(crate::native_abi::X86_PAIR_RESULT)
    );
}

#[test]
fn i386_structural_gs_canary_folds_unnamed_trap_block() {
    use zeus_core::arch::{Endian, Layout, Section};
    let mut layout = Layout::new("ELF", Architecture::X86, Endian::Little, 32);
    layout.sections.push(Section {
        group: "Memory".into(),
        name: ".text".into(),
        address: 0x1000,
        size: 0x100,
        offset: 0,
        file_size: 0x100,
        executable: true,
        writable: false,
        data: None,
    });
    let analysis = Analysis::with_layout(Arc::from(vec![0u8; 0x100]), layout, &mut |_| {});
    let mut zir = ZirFunction {
        name: "stripped_gs".into(),
        architecture: Architecture::X86,
        entry: 0,
        is_ssa: false,
        blocks: vec![
            ZirBlock {
                id: 0,
                start_address: 0x1000,
                predecessors: vec![],
                successors: vec![1, 2],
                insns: vec![
                    ZirInsn {
                        address: 0x1000,
                        op: Op::Add,
                        output: Some(VarNode::temp(1, 4)),
                        inputs: vec![VarNode::reg("gs_base", 4), VarNode::constant(0x14, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1004,
                        op: Op::Load,
                        output: Some(VarNode::temp(2, 4)),
                        inputs: vec![VarNode::temp(1, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1008,
                        op: Op::Store,
                        output: None,
                        inputs: vec![VarNode::stack(-16, 4), VarNode::temp(2, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x100c,
                        op: Op::Load,
                        output: Some(VarNode::temp(3, 4)),
                        inputs: vec![VarNode::stack(-16, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1010,
                        op: Op::Load,
                        output: Some(VarNode::temp(4, 4)),
                        inputs: vec![VarNode::temp(1, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1014,
                        op: Op::Ne,
                        output: Some(VarNode::temp(5, 1)),
                        inputs: vec![VarNode::temp(3, 4), VarNode::temp(4, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1018,
                        op: Op::CBranch,
                        output: None,
                        inputs: vec![VarNode::temp(5, 1), VarNode::constant(0x1030, 4)],
                        note: None,
                    },
                ],
            },
            ZirBlock {
                id: 1,
                start_address: 0x1020,
                predecessors: vec![0],
                successors: vec![],
                insns: vec![ZirInsn {
                    address: 0x1020,
                    op: Op::Return,
                    output: None,
                    inputs: vec![VarNode::constant(42, 4)],
                    note: None,
                }],
            },
            ZirBlock {
                id: 2,
                start_address: 0x1030,
                predecessors: vec![0],
                successors: vec![],
                insns: vec![ZirInsn {
                    address: 0x1030,
                    op: Op::Call,
                    output: None,
                    inputs: vec![VarNode::constant(0x10f0, 4)], // unnamed static trap
                    note: None,
                }],
            },
        ],
    };
    zeus_ir::to_ssa(&mut zir);
    let (stripped, _) =
        super::stack_cfg::strip_stack_canary_epilogues(&mut zir, &analysis, 4, false);
    assert!(
        !stripped.is_empty(),
        "expected structural gs:[0x14] canary to be stripped"
    );
    assert!(
        !zir.blocks.iter().flat_map(|b| &b.insns).any(|i| i
            .inputs
            .iter()
            .any(|v| v.name.as_deref() == Some("gs_base"))),
        "gs_base should be completely pruned: {zir:?}"
    );
}

#[test]
fn xtensa_windowed_abi_bltui_l32r_string_and_c11() {
    let mut drom = vec![0u8; 0x100];
    let msg = b"MQTT_OK\0";
    drom[..msg.len()].copy_from_slice(msg);

    let mut code = vec![0u8; 0x40];
    // 0x4200_0000: literal pool word pointing to DROM string at 0x3C15_0000
    code[0x00..0x04].copy_from_slice(&0x3C15_0000u32.to_le_bytes());
    // 0x4200_0004: callee(a2, a3) -> entry a1, 32; add.n a2, a2, a3; retw.n
    code[0x04..0x0b].copy_from_slice(&[0x36, 0x41, 0x00, 0x3a, 0x22, 0x1d, 0xf0]);
    // 0x4200_000c: caller ->
    //   0x0c: entry a1, 48        (36 61 00)
    //   0x0f: movi.n a10, 2       (0c 2a)
    //   0x11: addi a11, a1, 16    (b2 c1 10)
    //   0x14: call8 0x4200_0004   (e5 fe ff)
    //   0x17: bltui a10, 2, 0x21  (b6 2a 06)
    //   0x1a: l32r a10, 0x42000000 (a1 f9 ff)
    //   0x1d: mov.n a2, a10       (2d 0a)
    //   0x1f: retw.n              (1d f0)
    //   0x21: movi.n a2, 0        (0c 02)
    //   0x23: retw.n              (1d f0)
    code[0x0c..0x25].copy_from_slice(&[
        0x36, 0x61, 0x00, // entry a1, 48
        0x0c, 0x2a, // movi.n a10, 2
        0xb2, 0xc1, 0x10, // addi a11, a1, 16
        0xe5, 0xfe, 0xff, // call8 0x4200_0004
        0xb6, 0x2a, 0x06, // bltui a10, 2, 0x4200_0021
        0xa1, 0xf9, 0xff, // l32r a10, 0x4200_0000
        0x2d, 0x0a, // mov.n a2, a10
        0x1d, 0xf0, // retw.n
        0x0c, 0x02, // movi.n a2, 0
        0x1d, 0xf0, // retw.n
    ]);

    let mut image = Vec::with_capacity(drom.len() + code.len());
    image.extend_from_slice(&drom);
    image.extend_from_slice(&code);

    let mut layout = zeus_core::arch::Layout::new(
        "ESP32 Firmware",
        zeus_core::arch::Architecture::Xtensa,
        zeus_core::arch::Endian::Little,
        32,
    );
    layout.entry = Some(0x4200_000C);
    layout.slice = 0..image.len();
    layout.sections.push(zeus_core::arch::Section {
        group: "ESP32".into(),
        name: ".drom0.rodata".into(),
        address: 0x3C15_0000,
        size: drom.len() as u64,
        offset: 0,
        file_size: drom.len(),
        executable: false,
        writable: false,
        data: None,
    });
    layout.sections.push(zeus_core::arch::Section {
        group: "ESP32".into(),
        name: ".irom0.text".into(),
        address: 0x4200_0000,
        size: code.len() as u64,
        offset: drom.len(),
        file_size: code.len(),
        executable: true,
        writable: false,
        data: None,
    });

    let analysis = zeus_analysis::analysis::Analysis::with_layout(
        std::sync::Arc::from(image),
        layout,
        &mut |_| {},
    );
    let caller = analysis.function(0x4200_000C).expect("caller function");
    assert_eq!(caller.start, 0x4200_000C);
    let res = decompile_ssa(&analysis, caller.start, None).expect("decompile xtensa caller");
    let text = res.pseudocode.text("");
    assert!(
        !text.contains("xtensa_entry"),
        "xtensa_entry should be stripped:\n{text}"
    );
    assert!(
        !text.contains("xtensa_call_win"),
        "xtensa_call_win should be stripped:\n{text}"
    );
    assert!(
        !text.contains("xtensa_retw"),
        "xtensa_retw should be stripped:\n{text}"
    );
    assert!(
        !text.contains("unlifted("),
        "bltui should lift cleanly:\n{text}"
    );
    assert!(
        text.contains("sub_42000004("),
        "expected call to callee:\n{text}"
    );
    assert!(
        text.contains("\"MQTT_OK\""),
        "expected folded l32r DROM string:\n{text}"
    );

    #[cfg(unix)]
    {
        let c_path = std::env::temp_dir().join(format!("hoz-xtensa-test-{}.c", std::process::id()));
        std::fs::write(&c_path, &text).expect("write c");
        let out = std::process::Command::new("gcc")
            .args(["-std=c11", "-fsyntax-only", "-include", "stdint.h"])
            .arg(&c_path)
            .output()
            .expect("run gcc");
        let _ = std::fs::remove_file(&c_path);
        assert!(
            out.status.success(),
            "gcc failed:\n{}\n--- code ---\n{text}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn noreturn_no_reachable_return_emits_void() {
    let mut z = ZirFunction {
        name: "nr".into(),
        architecture: Architecture::X86_64,
        entry: 0,
        is_ssa: false,
        blocks: vec![zeus_ir::ZirBlock {
            id: 0,
            start_address: 0x4000_1000,
            insns: Vec::new(),
            predecessors: Vec::new(),
            successors: Vec::new(),
        }],
    };
    z.blocks[0].insns.push(zeus_ir::ZirInsn {
        address: 0x4000_1000,
        op: Op::Call,
        output: None,
        inputs: vec![VarNode::constant(0x4000_2000, 8)],
        note: Some("noreturn".into()),
    });
    let ev = crate::native_abi::return_evidence(&z);
    assert!(matches!(ev, crate::hir::ReturnEvidence::NoReachableReturn));
}

#[test]
fn compact_folded_struct_round_trips_field_types() {
    let raw = vec![
        "struct auto_s_test_1 {".to_owned(),
        "    uint64_t field_0;".to_owned(),
        "    uint8_t *field_8;".to_owned(),
        "    union {".to_owned(),
        "        uint32_t as_u32;".to_owned(),
        "        struct { uint8_t _p0[8]; uint64_t at_8_u64; };".to_owned(),
        "    } u_10;".to_owned(),
        "    union {".to_owned(),
        "        uint8_t *as_u64;".to_owned(),
        "        uint64_t as_u64_int;".to_owned(),
        "    } u_20;".to_owned(),
        "};".to_owned(),
    ];
    let compacted = super::types_structs::compact_struct_def_lines(raw);
    assert!(
        compacted.len() <= 3,
        "expected folded struct, got {compacted:?}"
    );
    let defs = vec![compacted.join("\n")];
    let fields = super::types_structs::collect_struct_field_types(&defs);
    assert_eq!(
        fields
            .get(&("struct auto_s_test_1".to_owned(), "field_8".to_owned()))
            .map(String::as_str),
        Some("uint8_t *"),
    );
    assert_eq!(
        fields
            .get(&("struct auto_s_test_1".to_owned(), "u_20.as_u64".to_owned()))
            .map(String::as_str),
        Some("uint8_t *"),
    );
}

#[test]
fn wasm_defined_callee_resolves_fp_literal_params() {
    use zeus_core::arch::{WasmFuncInfo, WasmFuncType, WasmModuleInfo, WasmValType};
    // Build a minimal valid Wasm module:
    // - type 0: (i32, f64) -> ()
    // - type 1: (i32) -> ()
    // - func 0 (0x10000000): defined wrapper `set_line_width(i32, f64)` (type 0)
    // - func 1 (0x10000010): caller(i32) calls func 0 with (local.get 0, f64.const 0.5)
    let mut wasm = WasmModuleInfo::default();
    wasm.types.push(WasmFuncType {
        params: vec![WasmValType::I32, WasmValType::F64],
        results: vec![],
    });
    wasm.types.push(WasmFuncType {
        params: vec![WasmValType::I32],
        results: vec![],
    });
    wasm.functions.push(WasmFuncInfo {
        func_idx: 0,
        type_idx: 0,
        name: "defined_set_line_width".into(),
        va: 0x1000_0000,
        size: 8,
        locals: vec![],
    });
    wasm.functions.push(WasmFuncInfo {
        func_idx: 1,
        type_idx: 1,
        name: "caller".into(),
        va: 0x1000_0010,
        size: 16,
        locals: vec![],
    });
    // Also test O(log N) binary search fast path on sorted functions
    assert_eq!(
        wasm.func_by_va(0x1000_0000).map(|f| f.name.as_str()),
        Some("defined_set_line_width")
    );
    assert_eq!(
        wasm.func_by_va(0x1000_0010).map(|f| f.name.as_str()),
        Some("caller")
    );
    assert_eq!(wasm.func_by_va(0x1000_9999), None);

    let mut wasm_bytes: Vec<u8> = vec![
        // Header: \0asm v1
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
        // Type section (id=1, len=10): type 0 (i32, f64)->(), type 1 (i32)->()
        0x01, 0x0a, 0x02, 0x60, 0x02, 0x7f, 0x7c, 0x00, 0x60, 0x01, 0x7f, 0x00,
        // Function section (id=3, len=3): func 0 -> type 0, func 1 -> type 1
        0x03, 0x03, 0x02, 0x00, 0x01,
    ];
    // Export section (id=7): "defined_set_line_width" -> func 0, "caller" -> func 1
    let mut export_sec = vec![0x02];
    export_sec.push(b"defined_set_line_width".len() as u8);
    export_sec.extend_from_slice(b"defined_set_line_width");
    export_sec.extend_from_slice(&[0x00, 0x00]);
    export_sec.push(b"caller".len() as u8);
    export_sec.extend_from_slice(b"caller");
    export_sec.extend_from_slice(&[0x00, 0x01]);
    wasm_bytes.push(0x07);
    wasm_bytes.push(export_sec.len() as u8);
    wasm_bytes.extend_from_slice(&export_sec);
    // Code section (id=10, len=20):
    //   func 0: 0 locals; end
    //   func 1: 0 locals; local.get 0; f64.const 0.5; call 0; end
    wasm_bytes.extend_from_slice(&[
        0x0a, 0x14, 0x02, 0x02, 0x00, 0x0b, 0x0f, 0x00, 0x20, 0x00, 0x44, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0xe0, 0x3f, 0x10, 0x00, 0x0b,
    ]);
    let analysis = Analysis::analyze(Arc::from(wasm_bytes.as_slice()), None, None).unwrap();
    let caller_va = analysis.by_name("caller").unwrap();
    let res = decompile_ssa(&analysis, caller_va, None).unwrap();
    let code = res
        .pseudocode
        .lines
        .iter()
        .map(|l| l.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        code.contains("defined_set_line_width(") && code.contains("0.5"),
        "expected defined Wasm callee FP arg to emit 0.5 literal:\n{code}"
    );
    assert!(
        !code.contains("3FE0000000000000"),
        "raw IEEE-754 hex literal leaked:\n{code}"
    );
}

#[test]
fn union_array_lane_collapse_and_signedness() {
    use crate::aggregates::{
        AggregateField, AggregateLayout, AggregateRootKind, UnionGroup, UnionMember,
    };

    let mk_field = |offset: u64, bytes: u16, ty: TypeFact, name: &str| AggregateField {
        offset,
        bytes,
        stride: None,
        ty,
        overlaps: true,
        callable: false,
        self_referential: false,
        accesses: Vec::new(),
        field_name: Some(name.into()),
        declared_array_length: None,
        fixed_array_len: None,
        nested_fields: Vec::new(),
    };
    let u32_ty = TypeFact::Concrete(TypeKind::Int {
        bits: 32,
        signed: false,
    });
    let i32_ty = TypeFact::Concrete(TypeKind::Int {
        bits: 32,
        signed: true,
    });
    let layout = AggregateLayout {
        parameter: "arg0".into(),
        register: "rdi".into(),
        root_kind: AggregateRootKind::Parameter,
        minimum_observed_size: Some(16),
        container_hint: None,
        has_write: true,
        uniform_element: None,
        array_struct: None,
        fields: vec![
            mk_field(0, 1, TypeFact::Unknown, "as_u8"),
            mk_field(1, 1, TypeFact::Unknown, "at_1_u8"),
            mk_field(0, 4, u32_ty.clone(), "as_u32"),
            mk_field(4, 4, u32_ty.clone(), "at_4_u32"),
            mk_field(8, 4, u32_ty, "as_u32"),
            mk_field(12, 4, i32_ty, "at_4_u32"),
        ],
        union_groups: vec![
            UnionGroup {
                offset: 0,
                size: 8,
                members: vec![
                    UnionMember {
                        offset: 0,
                        bytes: 1,
                        field_name: "as_u8".into(),
                    },
                    UnionMember {
                        offset: 1,
                        bytes: 1,
                        field_name: "at_1_u8".into(),
                    },
                    UnionMember {
                        offset: 0,
                        bytes: 4,
                        field_name: "as_u32".into(),
                    },
                    UnionMember {
                        offset: 4,
                        bytes: 4,
                        field_name: "at_4_u32".into(),
                    },
                ],
            },
            UnionGroup {
                offset: 8,
                size: 8,
                members: vec![
                    UnionMember {
                        offset: 0,
                        bytes: 4,
                        field_name: "as_u32".into(),
                    },
                    UnionMember {
                        offset: 4,
                        bytes: 4,
                        field_name: "at_4_u32".into(),
                    },
                ],
            },
        ],
    };
    let inferred = FunctionTypes::empty(8);
    let out = build_synthesized_struct(&layout, &inferred, "struct_test", 0);
    assert!(
        out.def.contains("uint8_t b[8];"),
        "expected byte lane b[8]:\n{}",
        out.def
    );
    assert!(
        out.def.contains("uint32_t w[2];"),
        "expected dword lane w[2]:\n{}",
        out.def
    );
    assert!(
        !out.def.contains("_p0, at_1_u8"),
        "micro-struct should be collapsed:\n{}",
        out.def
    );
    // Signedness mismatch in second union must NOT collapse to uint32_t w[2].
    assert!(
        out.def.contains("int32_t at_4_u32;"),
        "signedness must be preserved:\n{}",
        out.def
    );
    assert_eq!(
        out.unions.get(&(0, 1)).map(String::as_str),
        Some("u_0.b[0]")
    );
    assert_eq!(
        out.unions.get(&(1, 1)).map(String::as_str),
        Some("u_0.b[1]")
    );
    assert_eq!(
        out.unions.get(&(4, 4)).map(String::as_str),
        Some("u_0.w[1]")
    );
    let ft = super::types_structs::collect_struct_field_types(std::slice::from_ref(&out.def));
    let mut vars = BTreeMap::new();
    vars.insert("v2".to_owned(), format!("struct {} *", out.type_name));
    assert_eq!(
        super::types_structs::expr_c_type_with_fields("v2->u_0.b[1]", &vars, &ft).as_deref(),
        Some("uint8_t")
    );
    assert_eq!(
        super::types_structs::expr_c_type_with_fields("v2->u_0.w[1]", &vars, &ft).as_deref(),
        Some("uint32_t")
    );
}

#[test]
fn stdio_prototypes_packed_struct_and_fn_ptr_dedup() {
    assert_eq!(
        c_preamble_std_prototype("fwrite"),
        Some("extern size_t fwrite(const void *, size_t, size_t, void *);")
    );
    assert!(!is_c_preamble_std_func("printf"));
    assert!(!is_c_preamble_std_func("fopen"));

    let packed_def = "struct auto_s_p_0 { uint8_t pad_0[46]; uint32_t field_2e, field_32; } __attribute__((packed));".to_owned();
    assert_eq!(
        super::types_structs::extract_struct_def_name(&packed_def),
        Some("auto_s_p_0")
    );
    let ft = super::types_structs::collect_struct_field_types(std::slice::from_ref(&packed_def));
    assert_eq!(
        ft.get(&("struct auto_s_p_0".to_owned(), "field_2e".to_owned()))
            .map(String::as_str),
        Some("uint32_t")
    );
    let packed_set = super::types_structs::collect_packed_struct_fields(&[packed_def]);
    assert!(packed_set.contains(&("auto_s_p_0".to_owned(), "*".to_owned())));

    let vars = BTreeMap::new();
    assert_eq!(
        coerce_for_target("(fn_ptr_t)*(uint32_t *)g_1000", "fn_ptr_t", &vars),
        "(fn_ptr_t)(uintptr_t)(*(uint32_t *)g_1000)"
    );
    assert_eq!(
        coerce_for_target("*(uint32_t *)g_1000", "fn_ptr_t", &vars),
        "(fn_ptr_t)(uintptr_t)(*(uint32_t *)g_1000)"
    );
}

#[test]
fn inline_rodata_typed_u32_table() {
    use zeus_core::arch::{Architecture, Endian, Layout, Section};

    let mut image = vec![0u8; 0x4000];
    // x86_64:
    //   lea rax, [rip + 0x1ff9]  ; -> 0x3000
    //   mov eax, [rax + rdi*4]
    //   ret
    let code: &[u8] = &[
        0x48, 0x8D, 0x05, 0xF9, 0x1F, 0x00, 0x00, // lea rax, [rip + 0x1ff9]
        0x8B, 0x04, 0xB8, // mov eax, [rax + rdi*4]
        0xC3, // ret
    ];
    image[0x1000..0x1000 + code.len()].copy_from_slice(code);
    for (i, &val) in [1u32, 2, 3, 0x1122_3344].iter().enumerate() {
        image[0x3000 + i * 4..0x3000 + (i + 1) * 4].copy_from_slice(&val.to_le_bytes());
    }

    let mut layout = Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
    layout.slice = 0..image.len();
    layout.sections.push(Section {
        group: "Code".into(),
        name: ".text".into(),
        address: 0x1000,
        size: 0x100,
        offset: 0x1000,
        file_size: 0x100,
        executable: true,
        writable: false,
        data: None,
    });
    layout.sections.push(Section {
        group: "Data".into(),
        name: ".rodata".into(),
        address: 0x3000,
        size: 0x100,
        offset: 0x3000,
        file_size: 0x100,
        executable: false,
        writable: false,
        data: None,
    });
    layout.function_starts.push(0x1000);
    let analysis = Analysis::with_layout(Arc::from(image), layout, &mut |_| {});

    let res = decompile_ssa_with_options(
        &analysis,
        0x1000,
        None,
        None,
        None,
        None,
        DecompileOptions {
            inline_rodata_arrays: true,
            ..DecompileOptions::default()
        },
    )
    .expect("decompile typed rodata u32");
    let text = res.pseudocode.text("lookup_u32");
    assert!(
        text.contains("static const uint32_t g_3000[") && text.contains("0x11223344u"),
        "expected typed uint32_t inlined rodata array:\n{text}"
    );
}

#[test]
fn xtensa_abs_emits_std_prototype_and_compiles_c11() {
    use zeus_core::arch::{Architecture, Endian, Layout, Section};

    // entry a1, 32; abs a2, a2; retw.n
    let code_abs: Vec<u8> = vec![0x36, 0x41, 0x00, 0x20, 0x21, 0x60, 0x1d, 0xf0];
    let mut layout = Layout::new("ESP32 Firmware", Architecture::Xtensa, Endian::Little, 32);
    layout.entry = Some(0x4200_0000);
    layout.slice = 0..code_abs.len();
    layout.sections.push(Section {
        group: "ESP32".into(),
        name: ".irom0.text".into(),
        address: 0x4200_0000,
        size: code_abs.len() as u64,
        offset: 0,
        file_size: code_abs.len(),
        executable: true,
        writable: false,
        data: None,
    });
    let analysis = Analysis::with_layout(Arc::from(code_abs), layout, &mut |_| {});
    let res = decompile_ssa(&analysis, 0x4200_0000, None).expect("decompile xtensa abs");
    let text = res.pseudocode.text("xtensa_abs");
    assert!(
        text.contains("abs("),
        "expected abs() call in Xtensa output:\n{text}"
    );
    assert!(
        text.contains("extern int abs(int);"),
        "expected extern int abs(int); prototype in Xtensa output:\n{text}"
    );

    if let Ok(mut child) = std::process::Command::new("gcc")
        .args([
            "-std=c11",
            "-fsyntax-only",
            "-include",
            "stdint.h",
            "-x",
            "c",
            "-",
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
    {
        use std::io::Write;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(text.as_bytes()).expect("write C to gcc");
        }
        let out = child.wait_with_output().expect("wait gcc");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "raw gcc -std=c11 -fsyntax-only failed ({}):\n{stderr}\n--- C ---\n{text}",
            out.status
        );
    }

    // Negative check: function without abs() must not spuriously emit extern int abs(int);.
    // entry a1, 32; movi.n a2, 0; retw.n
    let code_no_abs: Vec<u8> = vec![0x36, 0x41, 0x00, 0x0c, 0x02, 0x1d, 0xf0];
    let mut layout2 = Layout::new("ESP32 Firmware", Architecture::Xtensa, Endian::Little, 32);
    layout2.entry = Some(0x4200_0000);
    layout2.slice = 0..code_no_abs.len();
    layout2.sections.push(Section {
        group: "ESP32".into(),
        name: ".irom0.text".into(),
        address: 0x4200_0000,
        size: code_no_abs.len() as u64,
        offset: 0,
        file_size: code_no_abs.len(),
        executable: true,
        writable: false,
        data: None,
    });
    let analysis2 = Analysis::with_layout(Arc::from(code_no_abs), layout2, &mut |_| {});
    let res2 = decompile_ssa(&analysis2, 0x4200_0000, None).expect("decompile xtensa no abs");
    let text2 = res2.pseudocode.text("xtensa_zero");
    assert!(
        !text2.contains("extern int abs(int);"),
        "unexpected extern int abs(int); in non-abs function:\n{text2}"
    );
}

#[cfg(unix)]
#[test]
fn folds_multi_outparam_stack_addresses_and_coerces_named_data_return() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("hoz_multi_out_{stamp}_{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let src = dir.join("multi_out.c");
    let bin = dir.join("multi_out");
    let code = r#"
#include <stdint.h>
static const uint32_t lut[8] = {11, 22, 33, 44, 55, 66, 77, 88};
__attribute__((noinline)) void write_pair(int32_t x, int32_t *a, int32_t *b) {
    *a = x * 3 + 1;
    *b = x ^ 0x55;
}
__attribute__((noinline)) uint32_t stack_anchor_sum(int32_t x) {
    int32_t a = 0, b = 0;
    write_pair(x, &a, &b);
    return (uint32_t)(a + b) + lut[x & 7];
}
__attribute__((noinline)) void write_triple(int32_t x, int32_t *a, int32_t *b, int32_t *c) {
    *a = x * 3 + 1;
    *b = x ^ 0x55;
    *c = x - 7;
}
__attribute__((noinline)) int32_t triple_sum(int32_t x) {
    int32_t a = 0, b = 0, c = 0;
    write_triple(x, &a, &b, &c);
    return a + b + c;
}
int main(int argc, char **argv) {
    (void)argv;
    return (int)(stack_anchor_sum(argc) + (uint32_t)triple_sum(argc));
}
"#;
    std::fs::write(&src, code).expect("write src");
    let status = std::process::Command::new("gcc")
        .args([
            "-O2",
            "-fPIE",
            "-pie",
            src.to_str().unwrap(),
            "-o",
            bin.to_str().unwrap(),
        ])
        .status();
    let Ok(st) = status else {
        let _ = std::fs::remove_dir_all(&dir);
        return;
    };
    if !st.success() {
        let _ = std::fs::remove_dir_all(&dir);
        return;
    }
    let bytes = std::fs::read(&bin).expect("read bin");
    let _ = std::fs::remove_dir_all(&dir);
    let analysis = Analysis::analyze(Arc::from(bytes), None, None).expect("analyze");

    for fname in ["stack_anchor_sum", "triple_sum"] {
        let va = analysis
            .functions
            .iter()
            .find(|f| f.name == fname)
            .unwrap_or_else(|| panic!("missing {fname}"))
            .start;
        let res = decompile_ssa(&analysis, va, None).expect("decompile");
        let text = res.pseudocode.text(fname);
        assert!(
            !text.contains("uintptr_t rsp = 0") && !text.contains("rsp - 0x"),
            "{fname} leaked raw rsp:\n{text}"
        );
        assert!(
            text.contains("&local_"),
            "{fname} did not fold stack-local addresses:\n{text}"
        );
    }

    if let Some(dereg) = analysis
        .functions
        .iter()
        .find(|f| f.name == "deregister_tm_clones")
    {
        let res = decompile_ssa(&analysis, dereg.start, None).expect("decompile dereg");
        let text = res.pseudocode.text("deregister_tm_clones");
        let full_c = format!("#include <stdint.h>\n{text}\n");
        let check = std::process::Command::new("gcc")
            .args(["-std=c11", "-fsyntax-only", "-Werror", "-x", "c", "-"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn();
        if let Ok(mut child) = check {
            use std::io::Write;
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(full_c.as_bytes()).expect("write C");
            }
            let out = child.wait_with_output().expect("wait gcc");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                out.status.success(),
                "deregister_tm_clones failed raw GCC C11:\n{stderr}\n--- C ---\n{text}"
            );
        }
    }
}

#[test]
fn mips32_static_got_post_call_gp_and_or_move_resolve_le_and_be() {
    use zeus_core::arch::{Endian, Layout, Section};
    for endian in [Endian::Little, Endian::Big] {
        // Function at 0x1000:
        //   lui $gp, 0x2
        //   addiu $gp, $gp, 0x7ff0  -> $gp = 0x27ff0 (.got = 0x20000)
        //   sw $gp, 0x10($sp)
        //   lw $s4, -0x7fe8($gp)    -> local .got[0x20008] = 0x1200 (sub_1200)
        //   or $t9, $s4, $zero      -> move via OR
        //   jalr $t9
        //   nop
        //   lw $t9, -0x7fe4($gp)    -> local .got[0x2000c] = 0x1240 (sub_1240), $gp preserved across call!
        //   jalr $t9
        //   nop
        //   jr $ra
        //   addiu $sp, $sp, 0x20
        let words: &[u32] = &[
            0x3c1c_0002, // lui $gp, 0x2
            0x27bd_ffe0, // addiu $sp, $sp, -0x20
            0x279c_7ff0, // addiu $gp, $gp, 0x7ff0
            0xafbc_0010, // sw $gp, 0x10($sp)
            0xafbf_001c, // sw $ra, 0x1c($sp)
            0x8f94_8018, // lw $s4, -0x7fe8($gp)
            0x0280_c825, // or $t9, $s4, $zero
            0x0320_f809, // jalr $t9
            0x0000_0000, // nop
            0x8f99_801c, // lw $t9, -0x7fe4($gp)
            0x0320_f809, // jalr $t9
            0x0000_0000, // nop
            0x8fbf_001c, // lw $ra, 0x1c($sp)
            0x03e0_0008, // jr $ra
            0x27bd_0020, // addiu $sp, $sp, 0x20
        ];
        let mut raw = vec![0u8; 0x21000];
        let write_u32 = |buf: &mut [u8], off: usize, v: u32| {
            let bs = match endian {
                Endian::Little => v.to_le_bytes(),
                Endian::Big => v.to_be_bytes(),
            };
            buf[off..off + 4].copy_from_slice(&bs);
        };
        for (i, &w) in words.iter().enumerate() {
            write_u32(&mut raw, 0x1000 + i * 4, w);
        }
        // Callees at 0x1200 and 0x1240: jr $ra; nop
        for callee in [0x1200usize, 0x1240usize] {
            write_u32(&mut raw, callee, 0x03e0_0008);
            write_u32(&mut raw, callee + 4, 0x0000_0000);
        }
        // .got entries at 0x20008 and 0x2000c
        write_u32(&mut raw, 0x20008, 0x1200);
        write_u32(&mut raw, 0x2000c, 0x1240);

        let mut layout = Layout::new("ELF", Architecture::Mips32, endian, 32);
        layout.slice = 0..raw.len();
        layout.entry = Some(0x1000);
        layout.function_starts = vec![0x1000, 0x1200, 0x1240];
        layout.elf_mips_local_got_range = Some((0x20008, 0x20010));
        layout.sections.push(Section {
            group: "Memory".into(),
            name: ".text".into(),
            address: 0x1000,
            size: 0x400,
            offset: 0x1000,
            file_size: 0x400,
            executable: true,
            writable: false,
            data: None,
        });
        layout.sections.push(Section {
            group: "Memory".into(),
            name: ".got".into(),
            address: 0x20000,
            size: 0x100,
            offset: 0x20000,
            file_size: 0x100,
            executable: false,
            writable: true,
            data: None,
        });
        let analysis = Analysis::with_layout(Arc::from(raw), layout, &mut |_| {});
        let res = decompile_ssa(&analysis, 0x1000, None).expect("decompile mips static got");
        let text = res.pseudocode.text("sub_1000");
        assert!(
            text.contains("sub_1200(") && text.contains("sub_1240("),
            "expected resolved direct calls (endian={endian:?}):\n{text}"
        );
        assert!(
            !text.contains("((void (*)())"),
            "unexpected raw indirect call cast (endian={endian:?}):\n{text}"
        );
    }
}

#[test]
fn auto_struct_collapses_contiguous_scalar_run_and_wraps_lines() {
    use crate::aggregates::{AggregateField, AggregateLayout, AggregateRootKind};
    let mut fields = vec![AggregateField {
        offset: 0,
        bytes: 4,
        stride: None,
        ty: TypeFact::Concrete(TypeKind::Int {
            bits: 32,
            signed: false,
        }),
        overlaps: false,
        callable: false,
        self_referential: false,
        accesses: Vec::new(),
        field_name: None,
        declared_array_length: None,
        fixed_array_len: None,
        nested_fields: Vec::new(),
    }];
    // 9 contiguous uint32_t fields at 0x20..0x40 (inclusive)
    for i in 0..9u64 {
        fields.push(AggregateField {
            offset: 0x20 + i * 4,
            bytes: 4,
            stride: None,
            ty: TypeFact::Concrete(TypeKind::Int {
                bits: 32,
                signed: false,
            }),
            overlaps: false,
            callable: false,
            self_referential: false,
            accesses: Vec::new(),
            field_name: None,
            declared_array_length: None,
            fixed_array_len: None,
            nested_fields: Vec::new(),
        });
    }
    // 6 contiguous uint8_t fields at 0x50..0x55 (inclusive)
    for i in 0..6u64 {
        fields.push(AggregateField {
            offset: 0x50 + i,
            bytes: 1,
            stride: None,
            ty: TypeFact::Concrete(TypeKind::Int {
                bits: 8,
                signed: false,
            }),
            overlaps: false,
            callable: false,
            self_referential: false,
            accesses: Vec::new(),
            field_name: None,
            declared_array_length: None,
            fixed_array_len: None,
            nested_fields: Vec::new(),
        });
    }
    let agg = AggregateLayout {
        parameter: "arg0".into(),
        register: "r0".into(),
        root_kind: AggregateRootKind::Parameter,
        minimum_observed_size: Some(0x56),
        container_hint: None,
        has_write: true,
        uniform_element: None,
        union_groups: Vec::new(),
        array_struct: None,
        fields,
    };
    let synth = build_synthesized_struct(&agg, &FunctionTypes::empty(4), "dense_s", 0);
    assert!(
        synth.def.contains("uint32_t field_20[9];"),
        "expected collapsed uint32_t run:\n{}",
        synth.def
    );
    assert!(
        synth.def.contains("uint8_t field_50[6];"),
        "expected collapsed uint8_t run:\n{}",
        synth.def
    );
    for line in synth.def.lines() {
        assert!(
            line.len() <= 120,
            "expected wrapped struct line (len={}): {line}",
            line.len()
        );
    }
    assert_eq!(
        synth.non_ov.get(&0x20).map(String::as_str),
        Some("field_20[0]")
    );
    assert_eq!(
        synth.non_ov.get(&0x40).map(String::as_str),
        Some("field_20[8]")
    );
    assert_eq!(
        synth.non_ov.get(&0x50).map(String::as_str),
        Some("field_50[0]")
    );
    assert_eq!(
        synth.non_ov.get(&0x55).map(String::as_str),
        Some("field_50[5]")
    );
    let ft = super::types_structs::collect_struct_field_types(std::slice::from_ref(&synth.def));
    let mut vars = BTreeMap::new();
    vars.insert("arg0".to_owned(), format!("struct {} *", synth.type_name));
    assert_eq!(
        super::types_structs::expr_c_type_with_fields("arg0->field_20[3]", &vars, &ft).as_deref(),
        Some("uint32_t")
    );
    assert_eq!(
        super::types_structs::expr_c_type_with_fields("arg0->field_50[0]", &vars, &ft).as_deref(),
        Some("uint8_t")
    );
}

#[test]
fn xtensa_rodata_shift_table_and_fn_ptr_dispatch() {
    use zeus_core::arch::{Endian, Layout, Section};
    let mut raw = vec![0u8; 0x100];
    let code_base = 0x4200_0000u64;
    let ro_base = 0x3F00_1000u64;
    // Literal pool at 0x42000000 (file off 0x00): rodata table base 0x3F001000
    raw[0x00..0x04].copy_from_slice(&(ro_base as u32).to_le_bytes());
    // Code starts at 0x42000004 (file off 0x04):
    //   0x42000004: entry a1, 32           (36 41 00)
    //   0x42000007: slli a3, a2, 2         (e0 32 11)
    //   0x4200000a: l32r a4, 0x42000000    (41 fd ff)  [0x4200000c + (-3)*4]
    //   0x4200000d: add.n a4, a4, a3       (3a 44)
    //   0x4200000f: l32i.n a8, a4, 0       (88 04)
    //   0x42000011: callx8 a8              (e0 08 00)
    //   0x42000014: retw.n                 (1d f0)
    let code: &[u8] = &[
        0x36, 0x41, 0x00, 0xe0, 0x32, 0x11, 0x41, 0xfd, 0xff, 0x3a, 0x44, 0x88, 0x04, 0xe0, 0x08,
        0x00, 0x1d, 0xf0,
    ];
    raw[0x04..0x04 + code.len()].copy_from_slice(code);
    // Rodata table at file off 0x80 (VA 0x3F001000)
    raw[0x80..0x84].copy_from_slice(&0x4200_1100u32.to_le_bytes());
    raw[0x84..0x88].copy_from_slice(&0x4200_1120u32.to_le_bytes());

    let mut layout = Layout::new("ESP32 Firmware", Architecture::Xtensa, Endian::Little, 32);
    layout.slice = 0..raw.len();
    layout.entry = Some(code_base + 4);
    layout.function_starts = vec![code_base + 4];
    layout.sections.push(Section {
        group: "ESP32".into(),
        name: ".irom0.text".into(),
        address: code_base,
        size: 0x40,
        offset: 0,
        file_size: 0x40,
        executable: true,
        writable: false,
        data: None,
    });
    layout.sections.push(Section {
        group: "ESP32".into(),
        name: ".rodata".into(),
        address: ro_base,
        size: 0x80,
        offset: 0x80,
        file_size: 0x80,
        executable: false,
        writable: false,
        data: None,
    });
    let analysis = Analysis::with_layout(Arc::from(raw), layout, &mut |_| {});
    let res = decompile_ssa(&analysis, code_base + 4, None).expect("decompile xtensa dispatch");
    let text = res.pseudocode.text("sub_42000004");
    assert!(
        text.contains("typedef uintptr_t (*fn_ptr_t)();"),
        "expected fn_ptr_t typedef:\n{text}"
    );
    assert!(
        text.contains("((fn_ptr_t)") && !text.contains("((void (*)())"),
        "expected fn_ptr_t dispatch cast:\n{text}"
    );
    assert!(
        text.contains("g_3F001000["),
        "expected rewritten shift-by-2 rodata table index:\n{text}"
    );
}

#[test]
fn resolve_struct_field_addr_type_handles_indexed_scalar_arrays() {
    let mut field_types = BTreeMap::new();
    field_types.insert(
        ("struct S".to_owned(), "field_20".to_owned()),
        "uint32_t[]".to_owned(),
    );
    field_types.insert(
        ("struct S".to_owned(), "field_44".to_owned()),
        "uint64_t".to_owned(),
    );
    assert_eq!(
        super::types_structs::resolve_struct_field_addr_type(
            &field_types,
            "struct S",
            "field_20[2]"
        )
        .as_deref(),
        Some("uint32_t")
    );
    assert_eq!(
        super::types_structs::resolve_struct_field_addr_type(&field_types, "struct S", "field_20"),
        None
    );
    assert_eq!(
        super::types_structs::resolve_struct_field_addr_type(&field_types, "struct S", "field_44")
            .as_deref(),
        Some("uint64_t")
    );
}

#[test]
fn auto_struct_type_name_caps_long_names_deterministically() {
    let short = super::types_structs::auto_struct_type_name("sub_401000", 3);
    assert_eq!(short, "auto_s_sub_401000_3");
    let long_name = "very_long_demangled_function_name_exceeding_forty_characters_xyz";
    let capped_a = super::types_structs::auto_struct_type_name(long_name, 7);
    let capped_b = super::types_structs::auto_struct_type_name(long_name, 7);
    assert_eq!(capped_a, capped_b);
    assert!(capped_a.len() < 56, "unexpected length: {capped_a}");
    assert!(capped_a.ends_with("_7"));
}

#[test]
fn stack_slot_union_store_width_selects_exact_member() {
    use zeus_core::arch::{Endian, Layout, Section};

    // x86-64 function taking address of a stack buffer with overlapping 4-byte store
    // and 1-byte reads on offset 0:
    //   0x1000: sub   rsp, 0x20
    //   0x1004: mov   dword ptr [rsp + 0x10], 0x01ccbbaa
    //   0x100c: movzx eax, byte ptr [rsp + 0x10]
    //   0x1011: movzx ecx, byte ptr [rsp + 0x11]
    //   0x1016: movzx edx, byte ptr [rsp + 0x12]
    //   0x101b: lea   rdi, [rsp + 0x10]
    //   0x1020: call  0x102a
    //   0x1025: add   rsp, 0x20
    //   0x1029: ret
    //   0x102a: movzx eax, byte ptr [rdi]
    //           movzx ecx, byte ptr [rdi + 1]
    //           movzx edx, byte ptr [rdi + 2]
    //           add   eax, ecx
    //           add   eax, edx
    //           ret
    let code: &[u8] = &[
        0x48, 0x83, 0xec, 0x20, 0xc7, 0x44, 0x24, 0x10, 0xaa, 0xbb, 0xcc, 0x01, 0x0f, 0xb6, 0x44,
        0x24, 0x10, 0x0f, 0xb6, 0x4c, 0x24, 0x11, 0x0f, 0xb6, 0x54, 0x24, 0x12, 0x48, 0x8d, 0x7c,
        0x24, 0x10, 0xe8, 0x05, 0x00, 0x00, 0x00, 0x48, 0x83, 0xc4, 0x20, 0xc3, 0x0f, 0xb6, 0x07,
        0x0f, 0xb6, 0x4f, 0x01, 0x0f, 0xb6, 0x57, 0x02, 0x01, 0xc8, 0x01, 0xd0, 0xc3,
    ];
    let mut raw = vec![0u8; 0x40];
    raw[..code.len()].copy_from_slice(code);

    let mut layout = Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
    layout.slice = 0..raw.len();
    layout.entry = Some(0x1000);
    layout.function_starts = vec![0x1000, 0x102a];
    layout.sections.push(Section {
        group: "ELF".into(),
        name: ".text".into(),
        address: 0x1000,
        size: 0x40,
        offset: 0,
        file_size: 0x40,
        executable: true,
        writable: false,
        data: None,
    });
    let analysis = Analysis::with_layout(Arc::from(raw), layout, &mut |_| {});
    let res = decompile_ssa(&analysis, 0x1000, None).expect("decompile stack union");
    let text = res.pseudocode.text("sub_1000");
    assert!(
        !text.contains(".u_0.b[0] = 0x1CCBBAA"),
        "32-bit store must never be truncated to uint8_t lane b[0]:\n{text}"
    );
    assert!(
        text.contains("u_0.as_u32 = 0x1CCBBAA") || text.contains("= 0x1CCBBAA;"),
        "expected width-exact 32-bit store:\n{text}"
    );
}

#[test]
fn thumb_preindex_writeback_advances_loop_pointer() {
    // 0x8745E: ldrb r3, [r0]; subs r3, #0x30; cmp r3, #9; bhi 0x87472;
    //          ldrb.w r3, [r0, #1]!; cmp r3, #0; bne 0x8745E; movs r0, #1; bx lr;
    //          movs r0, #0; bx lr
    let code: &[u8] = &[
        0x03, 0x78, // ldrb r3, [r0]
        0x30, 0x3b, // subs r3, #0x30
        0x09, 0x2b, // cmp r3, #9
        0x05, 0xd8, // bhi +10 -> 0x87472
        0x10, 0xf8, 0x01, 0x3f, // ldrb.w r3, [r0, #1]!
        0x00, 0x2b, // cmp r3, #0
        0xf7, 0xd1, // bne -18 -> 0x8745E
        0x01, 0x20, // movs r0, #1
        0x70, 0x47, // bx lr
        0x00, 0x20, // movs r0, #0
        0x70, 0x47, // bx lr
    ];
    let analysis = Analysis::analyze(
        Arc::from(code),
        None,
        Some(RawOptions {
            architecture: Architecture::Thumb,
            base: 0x8745E,
            endian: Some(zeus_core::arch::Endian::Little),
        }),
    )
    .unwrap();
    let res = decompile_ssa(&analysis, 0x8745E, None).expect("decompile 0x8745E");
    let text = res.pseudocode.text("sub_8745E");
    assert!(
        text.contains("p += 1")
            || text.contains("arg0 += 1")
            || text.contains("p = p + 1")
            || text.contains("arg0 = arg0 + 1"),
        "pre-indexed writeback ldrb.w [r0, #1]! must advance pointer in loop:\n{text}"
    );
}

#[test]
fn x86_rep_stos_syscall_dec_flags_and_unresolved_live_reg_status() {
    use zeus_core::arch::{Endian, RawOptions};

    // 1. rep stosd with stack buffer (&local), eax=0, ecx=0x26 -> memset(&..., 0, 0x98);
    //    sub rsp, 0xa8; lea rdi, [rsp+0x8]; xor eax, eax; mov ecx, 0x26; rep stosd; add rsp, 0xa8; ret
    let rep_stos_code: &[u8] = &[
        0x48, 0x81, 0xec, 0xa8, 0x00, 0x00, 0x00, // sub rsp, 0xa8
        0x48, 0x8d, 0x7c, 0x24, 0x08, // lea rdi, [rsp+0x8]
        0x31, 0xc0, // xor eax, eax
        0xb9, 0x26, 0x00, 0x00, 0x00, // mov ecx, 0x26
        0xf3, 0xab, // rep stosd
        0x48, 0x81, 0xc4, 0xa8, 0x00, 0x00, 0x00, // add rsp, 0xa8
        0xc3, // ret
    ];
    let analysis_stos = Analysis::analyze(
        Arc::from(rep_stos_code),
        None,
        Some(RawOptions {
            architecture: Architecture::X86_64,
            base: 0x401000,
            endian: Some(Endian::Little),
        }),
    )
    .unwrap();
    let res_stos = decompile_ssa(&analysis_stos, 0x401000, None).expect("decompile rep stosd");
    let text_stos = res_stos.pseudocode.text("sub_401000");
    assert!(
        text_stos.contains("memset(") && text_stos.contains("0x98"),
        "expected memset with folded size 0x98:\n{text_stos}"
    );
    assert!(
        !text_stos.contains("rcx = 0")
            && !text_stos.contains("rdi = 0")
            && !text_stos.contains("al = 0"),
        "rep stosd must not emit zeroed register stubs:\n{text_stos}"
    );

    // 2. Constant-rax rt_sigprocmask syscall (rax=14, rdi=1, rsi=0, rdx=0, r10=8)
    let sys_code: &[u8] = &[
        0xbf, 0x01, 0x00, 0x00, 0x00, // mov edi, 1
        0x31, 0xf6, // xor esi, esi
        0x31, 0xd2, // xor edx, edx
        0x41, 0xba, 0x08, 0x00, 0x00, 0x00, // mov r10d, 8
        0xb8, 0x0e, 0x00, 0x00, 0x00, // mov eax, 14
        0x0f, 0x05, // syscall
        0xc3, // ret
    ];
    let analysis_sys = Analysis::analyze(
        Arc::from(sys_code),
        None,
        Some(RawOptions {
            architecture: Architecture::X86_64,
            base: 0x402000,
            endian: Some(Endian::Little),
        }),
    )
    .unwrap();
    let res_sys = decompile_ssa(&analysis_sys, 0x402000, None).expect("decompile syscall");
    let text_sys = res_sys.pseudocode.text("sub_402000");
    assert!(
        text_sys.contains("sys_rt_sigprocmask("),
        "expected resolved sys_rt_sigprocmask call:\n{text_sys}"
    );
    assert!(
        text_sys.contains("extern int64_t sys_rt_sigprocmask("),
        "expected typed sys_rt_sigprocmask extern prototype:\n{text_sys}"
    );
    assert!(
        !text_sys.contains("x86_syscall("),
        "resolved syscall must not remain raw x86_syscall:\n{text_sys}"
    );

    // 3. dec eax; jle -> folded signed comparison without x86_dec_flags / x86_le
    let dec_code: &[u8] = &[
        0x89, 0xf8, // mov eax, edi
        0xff, 0xc8, // dec eax
        0x7e, 0x06, // jle +6 -> 0x40300c
        0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
        0xc3, // ret
        0x31, 0xc0, // xor eax, eax
        0xc3, // ret
    ];
    let analysis_dec = Analysis::analyze(
        Arc::from(dec_code),
        None,
        Some(RawOptions {
            architecture: Architecture::X86_64,
            base: 0x403000,
            endian: Some(Endian::Little),
        }),
    )
    .unwrap();
    let res_dec = decompile_ssa(&analysis_dec, 0x403000, None).expect("decompile dec/jle");
    let text_dec = res_dec.pseudocode.text("sub_403000");
    assert!(
        !text_dec.contains("x86_dec_flags") && !text_dec.contains("x86_le"),
        "dec/jle must fold away x86_dec_flags and x86_le:\n{text_dec}"
    );

    // 4. Unresolved live-in register forces DecompileStatus::Partial with explicit comment
    let unresolved_rep: &[u8] = &[
        0xf3, 0xab, // rep stosd with unresolved rdi, eax, rcx
        0xc3, // ret
    ];
    let analysis_unres = Analysis::analyze(
        Arc::from(unresolved_rep),
        None,
        Some(RawOptions {
            architecture: Architecture::X86_64,
            base: 0x404000,
            endian: Some(Endian::Little),
        }),
    )
    .unwrap();
    let res_unres =
        decompile_ssa(&analysis_unres, 0x404000, None).expect("decompile unresolved rep");
    let text_unres = res_unres.pseudocode.text("sub_404000");
    assert_eq!(
        res_unres.status,
        DecompileStatus::Partial,
        "unresolved live-in registers must force Partial status:\n{text_unres}"
    );
    assert!(
        res_unres
            .budget_reason
            .as_deref()
            .is_some_and(|r| r.contains("unresolved_live_registers:")),
        "expected unresolved_live_registers reason, got {:?}",
        res_unres.budget_reason
    );
    assert!(
        text_unres.contains("/* unresolved live-in register */"),
        "expected inline provenance comment:\n{text_unres}"
    );
}

#[test]
fn typed_scalar_pointer_step_stays_scaled_and_void_tail_callee_propagates() {
    use zeus_core::arch::{Endian, RawOptions};

    // 1. uint32_t * scan loop (add rax, 4) must keep scaled `p += 1;` and never rewrite to byte add.
    let wcschr_like: &[u8] = &[
        0x8b, 0x17, // mov edx, [rdi]
        0x48, 0x89, 0xf8, // mov rax, rdi
        0x39, 0xd6, // cmp esi, edx
        0x75, 0x0e, // jne +0x0e -> 0x401019
        0xc3, // ret
        0x8b, 0x50, 0x04, // mov edx, [rax + 4]
        0x48, 0x83, 0xc0, 0x04, // add rax, 4
        0x39, 0xf2, // cmp edx, esi
        0x74, 0x04, // je +0x04 -> 0x40101d
        0x85, 0xd2, // test edx, edx
        0x75, 0xf1, // jne -0x0f -> 0x40100a
        0xc3, // ret
    ];
    let analysis_ptr = Analysis::analyze(
        Arc::from(wcschr_like),
        None,
        Some(RawOptions {
            architecture: Architecture::X86_64,
            base: 0x401000,
            endian: Some(Endian::Little),
        }),
    )
    .unwrap();
    let res_ptr = decompile_ssa(&analysis_ptr, 0x401000, None).expect("decompile scan loop");
    let text_ptr = res_ptr.pseudocode.text("sub_401000");
    assert!(
        !text_ptr.contains("((uint8_t *)p + (1))") && !text_ptr.contains("((uint8_t *)(p) + (1))"),
        "uint32_t * step must not be corrupted into byte addition of 1:\n{text_ptr}"
    );
    assert!(
        text_ptr.contains("p += 1;"),
        "expected scaled pointer increment `p += 1;`:\n{text_ptr}"
    );

    // 2. reconcile_stmt_override preserves byte-offset rewrite for unknown-size struct pointers,
    //    and leaves scaled scalar-pointer compound increments untouched.
    let mut vars = BTreeMap::new();
    vars.insert("s".to_owned(), "struct Node *".to_owned());
    vars.insert("p".to_owned(), "uint32_t *".to_owned());
    assert_eq!(
        super::types_structs::reconcile_stmt_override(
            "s += 0x18;",
            zeus_ir::Op::Add,
            &vars,
            &BTreeMap::new(),
            "void",
            &BTreeSet::new(),
        )
        .as_deref(),
        Some("s = (struct Node *)((uint8_t *)(s) + (0x18));")
    );
    assert_eq!(
        super::types_structs::reconcile_stmt_override(
            "p += 1;",
            zeus_ir::Op::Add,
            &vars,
            &BTreeMap::new(),
            "void",
            &BTreeSet::new(),
        ),
        None
    );

    // 3. Stripped void callee (side effects, uninitialized rax) tail-called by wrapper -> wrapper infers void.
    let tail_void_code: &[u8] = &[
        // 0x402000: wrapper(rdi) -> calls 0x402020(*rdi); tail-jumps 0x402020(*(rdi+8))
        0x53, // push rbx
        0x48, 0x89, 0xfb, // mov rbx, rdi
        0x48, 0x8b, 0x3f, // mov rdi, [rdi]
        0xe8, 0x14, 0x00, 0x00, 0x00, // call 0x402020
        0x48, 0x8b, 0x7b, 0x08, // mov rdi, [rbx + 8]
        0x5b, // pop rbx
        0xe9, 0x0a, 0x00, 0x00, 0x00, // jmp 0x402020
        // padding to 0x402020 (current offset = 0x16 -> 10 nops)
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        // 0x402020: void callee(rdi) { if (rdi) *(uint64_t *)rdi = 0; }
        0x48, 0x85, 0xff, // test rdi, rdi
        0x74, 0x07, // je +7 -> 0x40202c
        0x48, 0xc7, 0x07, 0x00, 0x00, 0x00, 0x00, // mov qword ptr [rdi], 0
        0xc3, // ret
    ];
    let mut tv_layout =
        zeus_core::arch::Layout::new("Raw", Architecture::X86_64, Endian::Little, 64);
    tv_layout.slice = 0..tail_void_code.len();
    tv_layout.entry = Some(0x402000);
    tv_layout.function_starts = vec![0x402000, 0x402020];
    tv_layout.sections.push(zeus_core::arch::Section {
        group: "Memory".into(),
        name: ".text".into(),
        address: 0x402000,
        size: tail_void_code.len() as u64,
        offset: 0,
        file_size: tail_void_code.len(),
        executable: true,
        writable: false,
        data: None,
    });
    let analysis_tv = Analysis::with_layout(Arc::from(tail_void_code), tv_layout, &mut |_| {});
    let res_tv = decompile_ssa(&analysis_tv, 0x402000, None).expect("decompile void wrapper");
    let text_tv = res_tv.pseudocode.text("sub_402000");
    assert!(
        res_tv.signature.starts_with("void "),
        "wrapper tail-calling inferred void callee must infer void:\n{text_tv}"
    );
    assert!(
        !text_tv.contains("return sub_402020"),
        "wrapper must not return result of void callee:\n{text_tv}"
    );
}

#[test]
fn escaped_multi_word_stack_slot_is_sized_before_adjacent_local() {
    use zeus_core::arch::{Endian, Layout, Section};

    // 0x403000:
    //   sub rsp, 0x38
    //   mov [rsp+0x10], rdi          ; adjacent local at -0x28
    //   mov qword ptr [rsp], 1       ; escaped 16-byte struct at -0x38 (span to -0x28 = 16)
    //   mov rdi, rsp
    //   call 0x403040
    //   mov rax, [rsp]
    //   add rax, [rsp+0x10]
    //   add rsp, 0x38
    //   ret
    let code: &[u8] = &[
        0x48, 0x83, 0xec, 0x38, // sub rsp, 0x38
        0x48, 0x89, 0x7c, 0x24, 0x10, // mov [rsp+0x10], rdi
        0x48, 0xc7, 0x04, 0x24, 0x01, 0x00, 0x00, 0x00, // mov qword ptr [rsp], 1
        0x48, 0x89, 0xe7, // mov rdi, rsp
        0xe8, 0x27, 0x00, 0x00, 0x00, // call 0x403040 (next pc=0x403019, rel=0x27)
        0x48, 0x8b, 0x04, 0x24, // mov rax, [rsp]
        0x48, 0x03, 0x44, 0x24, 0x10, // add rax, [rsp+0x10]
        0x48, 0x83, 0xc4, 0x38, // add rsp, 0x38
        0xc3, // ret
        // pad 0x403027..0x403040 (25 bytes)
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        // 0x403040: callee(rdi) { [rdi] = 0; [rdi+8] = 0; }
        0x48, 0xc7, 0x07, 0x00, 0x00, 0x00, 0x00, // mov qword ptr [rdi], 0
        0x48, 0xc7, 0x47, 0x08, 0x00, 0x00, 0x00, 0x00, // mov qword ptr [rdi+8], 0
        0xc3, // ret
    ];
    let mut layout = Layout::new("Raw", Architecture::X86_64, Endian::Little, 64);
    layout.slice = 0..code.len();
    layout.entry = Some(0x403000);
    layout.function_starts = vec![0x403000, 0x403040];
    layout.sections.push(Section {
        group: "Memory".into(),
        name: ".text".into(),
        address: 0x403000,
        size: code.len() as u64,
        offset: 0,
        file_size: code.len(),
        executable: true,
        writable: false,
        data: None,
    });
    let analysis = Analysis::with_layout(Arc::from(code), layout, &mut |_| {});
    let res = decompile_ssa(&analysis, 0x403000, None).expect("decompile escaped stack slot");
    let text = res.pseudocode.text("sub_403000");
    assert!(
        text.contains("local_38[16]"),
        "expected escaped 16-byte stack slot to be sized as uint8_t local_38[16]:\n{text}"
    );
}

#[test]
fn heap_local_struct_and_stripped_canary_and_inline_rodata_end_to_end() {
    let dir = std::env::temp_dir().join(format!("hoz-clean-c11-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let src_path = dir.join("sample.c");
    let bin_path = dir.join("sample");
    std::fs::write(
        &src_path,
        r#"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint64_t a;
    uint64_t b;
    uint32_t c;
    uint32_t d;
} Pair;

__attribute__((noinline))
static Pair *alloc_pair(void) {
    return (Pair *)calloc(1, sizeof(Pair));
}

__attribute__((noinline))
Pair *init_pair(uint64_t x, uint32_t y) {
    char guard[64];
    volatile char *p = guard;
    p[0] = (char)(y & 0xffu);
    Pair *n = alloc_pair();
    if (!n) return 0;
    n->a = x;
    n->b = x + 3;
    n->c = y;
    n->d = y ^ 1u;
    return n;
}

__attribute__((noinline))
int is_version_flag(const char *s) {
    return strcmp(s, "-v") == 0;
}

int main(int argc, char **argv) {
    const char *s = argc > 1 ? argv[1] : "-v";
    if (is_version_flag(s)) return 0;
    Pair *p = init_pair(7, 3);
    int r = p ? (int)(p->a + p->c) : 1;
    free(p);
    return r & 0x7f;
}
"#,
    )
    .expect("write sample.c");
    let st = std::process::Command::new("gcc")
        .args(["-O2", "-fstack-protector-strong", "-s"])
        .arg(&src_path)
        .arg("-o")
        .arg(&bin_path)
        .status()
        .expect("gcc");
    assert!(st.success(), "gcc failed");
    let raw = std::fs::read(&bin_path).expect("read sample");
    let _ = std::fs::remove_dir_all(&dir);
    let analysis = Analysis::analyze(Arc::from(raw), None, None).expect("analyze sample");
    let mut saw_heap_struct = false;
    let mut saw_clean_strcmp = false;
    for f in &analysis.functions {
        let Ok(res) = decompile_ssa(&analysis, f.start, None) else {
            continue;
        };
        let text = res.pseudocode.text(&f.name);
        if text.contains("struct auto_s_") && text.contains("->") {
            saw_heap_struct = true;
            assert!(
                !text.contains("fs_base"),
                "stripped static stack canary should fold away:\n{text}"
            );
        }
        if text.contains("strcmp(") || (text.contains("0x2D") && text.contains("0x76")) {
            saw_clean_strcmp = true;
        }
    }
    assert!(
        saw_heap_struct,
        "expected HeapLocal struct synthesis through stripped allocator wrapper"
    );
    assert!(saw_clean_strcmp, "expected version flag helper function");
}

#[test]
fn utf8_string_literals_in_post_hir_helpers_do_not_panic() {
    let sample = "v0 = \"caf\u{00c3}\u{00a9} v0 \\\"v0\\\"\"; bar(v0);";
    assert!(has_ident_word(sample, "v0"));
    assert!(!has_ident_word(sample, "caf"));
    let replaced = replace_ident_word(sample, "v0", "msg");
    assert_eq!(
        replaced,
        "msg = \"caf\u{00c3}\u{00a9} v0 \\\"v0\\\"\"; bar(msg);"
    );
    let cast_line = "puts((char *)\"caf\u{00c3}\u{00a9}\"); v1 = (char *)v0;";
    let stripped = strip_cast_around_ident_in_text(cast_line, "(char *)", "v0");
    assert_eq!(stripped, "puts((char *)\"caf\u{00c3}\u{00a9}\"); v1 = v0;");

    let make_ev = |sid: usize, ov: &str| {
        Event::new(
            0x1000 + sid as u64,
            0,
            EventKind::Statement(StatementKind::Instruction {
                instruction: crate::hir::Instruction {
                    op: Op::Copy,
                    note: None,
                    result: None,
                    operands: vec![],
                    format_override: Some(ov.into()),
                    needs_review: false,
                    line_kind: crate::LineKind::Statement,
                },
            }),
        )
    };
    let events = vec![
        make_ev(
            0,
            "v0 = (int8_t *)\"caf\u{00c3}\u{00a9} \u{00e2}\u{0080}\u{0094} ok\";",
        ),
        make_ev(1, "strlen(v0);"),
    ];
    let mut hir = HirFunction::from_events("utf8_test".into(), 0x1000, events, vec![]).unwrap();
    let mut params = Vec::new();
    let mut locals = vec![LocalVarInfo {
        key: "k0".into(),
        display_name: "v0".into(),
        c_type: "int8_t *".into(),
    }];
    let mut cast_vt = BTreeMap::from([("v0".into(), "int8_t *".into())]);
    let mut var_vt = cast_vt.clone();
    propagate_stdlib_char_and_string_locals(
        &mut hir,
        &mut params,
        &mut locals,
        &mut cast_vt,
        &mut var_vt,
        &BTreeMap::new(),
        "void",
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        8,
        true,
    );
    assert_eq!(locals[0].c_type, "char *");
}

#[test]
fn nested_ternary_and_self_recursive_call_coercion_produce_valid_c11() {
    let var_types = BTreeMap::from([
        ("v11".to_owned(), "uint64_t".to_owned()),
        ("p2".to_owned(), "uint8_t *".to_owned()),
        ("p".to_owned(), "uint8_t *".to_owned()),
        ("v0".to_owned(), "uint8_t *".to_owned()),
        ("arg0".to_owned(), "struct auto_s_rec_0 *".to_owned()),
        ("arg1".to_owned(), "uint64_t".to_owned()),
    ]);
    let field_types = BTreeMap::new();
    let stmt = "*(uint32_t *)p = v11 - (uintptr_t)((((uint32_t)v11 < (uint32_t)(uintptr_t)p2) ? v11 : p2));";
    let fixed_tern =
        super::types_structs::reconcile_nested_ternaries_in_stmt(stmt, &var_types, &field_types);
    assert!(
        fixed_tern.contains("? v11 : (uintptr_t)(p2)")
            || fixed_tern.contains("? v11 : (uintptr_t)p2"),
        "expected nested ternary pointer arm to be cast to uintptr_t, got: {fixed_tern}"
    );
    let rec_stmt = "ret = sub_1E35A0(v0 - 0x18, arg1);";
    let params = vec![
        ("arg0".to_owned(), "struct auto_s_rec_0 *".to_owned()),
        ("arg1".to_owned(), "uint64_t".to_owned()),
    ];
    let fixed_rec = super::types_structs::coerce_self_recursive_call_args(
        rec_stmt,
        "sub_1E35A0",
        &params,
        &var_types,
        &field_types,
    );
    assert_eq!(
        fixed_rec,
        "ret = sub_1E35A0((struct auto_s_rec_0 *)(v0 - 0x18), arg1);"
    );
    let compat_stmt = "ret = sub_1E35A0(arg0, arg1);";
    assert_eq!(
        super::types_structs::coerce_self_recursive_call_args(
            compat_stmt,
            "sub_1E35A0",
            &params,
            &var_types,
            &field_types,
        ),
        compat_stmt
    );
    let ret_var_types = BTreeMap::from([
        ("sum".to_owned(), "const uint8_t *".to_owned()),
        ("i".to_owned(), "int64_t".to_owned()),
    ]);
    let ret_rw = super::types_structs::reconcile_stmt_override(
        "return sum + i;",
        Op::Return,
        &ret_var_types,
        &field_types,
        "uint64_t",
        &BTreeSet::new(),
    )
    .expect("expected pointer-arithmetic return coercion");
    assert_eq!(ret_rw, "return (uintptr_t)(sum + i);");
}

#[test]
fn coerce_array_decay_and_recursive_if_condition_calls() {
    let field_types = BTreeMap::new();
    let arr_var_types = BTreeMap::from([
        ("local_68_w1".to_owned(), "uint8_t[8]".to_owned()),
        ("local_58".to_owned(), "unsigned __int128".to_owned()),
    ]);
    assert_eq!(
        super::types_structs::coerce_for_target_with_fields(
            "local_68_w1",
            "uintptr_t",
            &arr_var_types,
            &field_types,
        ),
        "(uintptr_t)local_68_w1"
    );
    assert_eq!(
        super::types_structs::coerce_for_target_with_fields(
            "local_58 + local_68_w1",
            "uint64_t",
            &arr_var_types,
            &field_types,
        ),
        "(uintptr_t)(local_58 + local_68_w1)"
    );
    let rec_var_types = BTreeMap::from([
        ("ptr".to_owned(), "uint8_t *".to_owned()),
        ("arg1".to_owned(), "struct auto_s_sub_3970_1 *".to_owned()),
    ]);
    let params = vec![
        ("arg0".to_owned(), "struct auto_s_sub_3970_0 *".to_owned()),
        ("arg1".to_owned(), "struct auto_s_sub_3970_1 *".to_owned()),
    ];
    assert_eq!(
        super::types_structs::coerce_self_recursive_call_args(
            "sub_3970(ptr, arg1) != 0",
            "sub_3970",
            &params,
            &rec_var_types,
            &field_types,
        ),
        "sub_3970((struct auto_s_sub_3970_0 *)ptr, arg1) != 0"
    );
}

#[test]
fn format_arg_index_covers_openssl_and_bsd_variadics() {
    assert_eq!(format_arg_index_for_import("BIO_printf"), Some((1, false)));
    assert_eq!(
        format_arg_index_for_import("BIO_snprintf"),
        Some((2, false))
    );
    assert_eq!(format_arg_index_for_import("errx"), Some((1, false)));
    assert_eq!(format_arg_index_for_import("warnx"), Some((1, false)));
    assert_eq!(format_arg_index_for_import("syslog"), Some((1, false)));
    assert_eq!(format_arg_index_for_import("wsprintfW"), Some((1, false)));
    assert_eq!(
        parse_format_specifiers(
            "%s:%s:%d:CMP %s: Failed to delete %s, which should be done to indicate there is no %s%s\n",
            false
        )
        .len(),
        7
    );
}

#[test]
fn multi_hop_void_tail_call_propagates_to_entry_wrapper() {
    use zeus_core::arch::{Endian, Layout, Section};
    // 0x403000: mov eax, 0xe0; mov [rdi], ax; jmp 0x403020
    // 0x403020: mov qword ptr [rdi+8], 0; jmp 0x403040
    // 0x403040: mov dword ptr [rdi+16], 1; ret
    let mut code = vec![0x90u8; 0x60];
    let fn_a: &[u8] = &[
        0xb8, 0xe0, 0x00, 0x00, 0x00, // mov eax, 0xe0
        0x66, 0x89, 0x07, // mov [rdi], ax
        0xe9, 0x13, 0x00, 0x00, 0x00, // jmp 0x403020
    ];
    let fn_b: &[u8] = &[
        0x48, 0xc7, 0x47, 0x08, 0x00, 0x00, 0x00, 0x00, // mov qword ptr [rdi+8], 0
        0xe9, 0x13, 0x00, 0x00, 0x00, // jmp 0x403040
    ];
    let fn_c: &[u8] = &[
        0xc7, 0x47, 0x10, 0x01, 0x00, 0x00, 0x00, // mov dword ptr [rdi+16], 1
        0xc3, // ret
    ];
    code[0..fn_a.len()].copy_from_slice(fn_a);
    code[0x20..0x20 + fn_b.len()].copy_from_slice(fn_b);
    code[0x40..0x40 + fn_c.len()].copy_from_slice(fn_c);
    let mut layout = Layout::new("Raw", Architecture::X86_64, Endian::Little, 64);
    layout.slice = 0..code.len();
    layout.entry = Some(0x403000);
    layout.function_starts = vec![0x403000, 0x403020, 0x403040];
    layout.sections.push(Section {
        group: "Memory".into(),
        name: ".text".into(),
        address: 0x403000,
        size: code.len() as u64,
        offset: 0,
        file_size: code.len(),
        executable: true,
        writable: false,
        data: None,
    });
    let analysis = Analysis::with_layout(Arc::from(code), layout, &mut |_| {});
    let res = decompile_ssa(&analysis, 0x403000, None).expect("decompile 2-hop tail void");
    let text = res.pseudocode.text("sub_403000");
    assert!(
        text.contains("void sub_403000("),
        "expected 2-hop void tail call to propagate void return:\n{text}"
    );
    assert!(
        !text.contains("return sub_403020"),
        "wrapper must not return result of 2-hop void callee:\n{text}"
    );
}

#[test]
fn rewrite_struct_field_addr_casts_handles_void_and_const_void_dest() {
    use crate::LineKind;
    use crate::hir::{
        HirFunction, HirStatement, Instruction as HirInstruction, ParameterOrder, ReturnEvidence,
        StatementKind,
    };
    let mut hir = HirFunction {
        address: 0x1000,
        name: "sub_1000".to_owned(),
        parameters: Vec::new(),
        return_type: TypeFact::Concrete(TypeKind::Void),
        declared_signature: false,
        parameter_order: ParameterOrder::RegisterOrder,
        return_evidence: ReturnEvidence::Declared,
        aggregate_layouts: Vec::new(),
        stack_var_offsets: BTreeMap::new(),
        body: vec![0, 1],
        statements: vec![
            HirStatement {
                address: 0x1000,
                indent: 1,
                kind: StatementKind::Instruction {
                    instruction: HirInstruction {
                        op: Op::Copy,
                        note: None,
                        result: None,
                        operands: Vec::new(),
                        format_override: Some("v2 = (uint8_t *)arg0 + 0x10;".to_owned()),
                        needs_review: false,
                        line_kind: LineKind::Statement,
                    },
                },
            },
            HirStatement {
                address: 0x1004,
                indent: 1,
                kind: StatementKind::Instruction {
                    instruction: HirInstruction {
                        op: Op::Copy,
                        note: None,
                        result: None,
                        operands: Vec::new(),
                        format_override: Some("v3 = (uint8_t *)arg1 + 0x10;".to_owned()),
                        needs_review: false,
                        line_kind: LineKind::Statement,
                    },
                },
            },
        ],
        expressions: Vec::new(),
    };
    let mut vars = BTreeMap::new();
    vars.insert("arg0".to_owned(), "const struct s_demo *".to_owned());
    vars.insert("arg1".to_owned(), "struct s_demo *".to_owned());
    vars.insert("v2".to_owned(), "const void *".to_owned());
    vars.insert("v3".to_owned(), "void *".to_owned());
    let mut f0 = BTreeMap::new();
    f0.insert(0u64, "field_0[0]".to_owned());
    f0.insert(0x10u64, "field_0[4]".to_owned());
    let mut sfields = BTreeMap::new();
    sfields.insert("arg0".to_owned(), f0.clone());
    sfields.insert("arg1".to_owned(), f0);
    let mut ftypes = BTreeMap::new();
    ftypes.insert(
        ("struct s_demo".to_owned(), "field_0".to_owned()),
        "uint32_t[8]".to_owned(),
    );
    super::types_structs::rewrite_struct_field_addr_casts(
        &mut hir,
        &vars,
        &sfields,
        &BTreeMap::new(),
        &ftypes,
        &BTreeSet::new(),
        &BTreeSet::new(),
        8,
    );
    let StatementKind::Instruction { instruction: i0 } = &hir.statements[0].kind else {
        panic!("expected instruction");
    };
    let StatementKind::Instruction { instruction: i1 } = &hir.statements[1].kind else {
        panic!("expected instruction");
    };
    assert_eq!(
        i0.format_override.as_deref(),
        Some("v2 = &arg0->field_0[4];")
    );
    assert_eq!(
        i1.format_override.as_deref(),
        Some("v3 = &arg1->field_0[4];")
    );
}

#[test]
fn low_va_rodata_symbolizes_tables_and_strings_but_rejects_null_and_zero_base() {
    let mut layout = zeus_core::arch::Layout::new(
        "ELF",
        Architecture::Arm64,
        zeus_core::arch::Endian::Little,
        64,
    );
    layout.sections.push(zeus_core::arch::Section {
        group: "ELF".into(),
        name: ".rodata".into(),
        address: 0x830,
        size: 0x30,
        offset: 0,
        file_size: 0x30,
        executable: false,
        writable: false,
        data: None,
    });
    layout.sections.push(zeus_core::arch::Section {
        group: "ELF".into(),
        name: ".text".into(),
        address: 0x700,
        size: 0x100,
        offset: 0x30,
        file_size: 0x100,
        executable: true,
        writable: false,
        data: None,
    });
    let mut bytes = vec![0u8; 0x130];
    let msg = b"hello_low\0";
    bytes[..msg.len()].copy_from_slice(msg);
    let sbox: [u8; 16] = [
        0x6, 0x4, 0xc, 0x5, 0x0, 0x7, 0x2, 0xe, 0x1, 0xf, 0x3, 0xd, 0x8, 0xa, 0x9, 0xb,
    ];
    bytes[0x10..0x20].copy_from_slice(&sbox);
    layout.slice = 0..bytes.len();
    layout.elf_e_type = Some(3);

    // Stripped low-VA .rodata table & C string.
    let analysis_stripped =
        Analysis::with_layout(Arc::from(bytes.as_slice()), layout.clone(), &mut |_| {});
    let zir_stripped = ZirFunction {
        name: "low_va_rodata_fn".into(),
        entry: 0,
        architecture: Architecture::Arm64,
        is_ssa: false,
        blocks: vec![ZirBlock {
            id: 0,
            start_address: 0x740,
            insns: vec![
                ZirInsn {
                    address: 0x740,
                    op: Op::And,
                    output: Some(VarNode::temp(2, 8)),
                    inputs: vec![VarNode::reg("x0", 8), VarNode::constant(0xF, 8)],
                    note: None,
                },
                ZirInsn {
                    address: 0x744,
                    op: Op::Add,
                    output: Some(VarNode::temp(0, 8)),
                    inputs: vec![VarNode::constant(0x840, 8), VarNode::temp(2, 8)],
                    note: None,
                },
                ZirInsn {
                    address: 0x748,
                    op: Op::Load,
                    output: Some(VarNode::temp(1, 1)),
                    inputs: vec![VarNode::temp(0, 8)],
                    note: None,
                },
                ZirInsn {
                    address: 0x74c,
                    op: Op::Call,
                    output: None,
                    inputs: vec![
                        VarNode::constant(0x780, 8),
                        VarNode::constant(0x830, 8),
                        VarNode::temp(1, 1),
                    ],
                    note: None,
                },
                ZirInsn {
                    address: 0x750,
                    op: Op::Return,
                    output: None,
                    inputs: vec![VarNode::temp(1, 1)],
                    note: None,
                },
            ],
            successors: Vec::new(),
            predecessors: Vec::new(),
        }],
    };
    let text_stripped = decompile_zir_function(&analysis_stripped, &zir_stripped, None)
        .unwrap()
        .pseudocode
        .text("low_va_rodata_fn");
    assert!(
        text_stripped.contains("g_840"),
        "expected symbolized g_840 table:\n{text_stripped}"
    );
    assert!(
        text_stripped.contains("\"hello_low\""),
        "expected low-VA C string literal:\n{text_stripped}"
    );

    // Named data symbol at 0x840 emits `extern uint8_t sbox16[];`.
    let mut named_layout = layout.clone();
    named_layout.symbols.push(zeus_core::arch::Symbol {
        name: "sbox16".into(),
        address: Some(0x840),
        kind: zeus_core::arch::SymbolKind::Data,
        size: 16,
    });
    let analysis_named =
        Analysis::with_layout(Arc::from(bytes.as_slice()), named_layout, &mut |_| {});
    let text_named = decompile_zir_function(&analysis_named, &zir_stripped, None)
        .unwrap()
        .pseudocode
        .text("low_va_rodata_fn");
    assert!(
        text_named.contains("sbox16") && !text_named.contains("0x840"),
        "expected symbolized sbox16 reference without raw 0x840:\n{text_named}"
    );

    // 0x0 and small offsets in a base==0 section must NOT resolve as globals.
    let mut zero_layout = zeus_core::arch::Layout::new(
        "ELF",
        Architecture::Arm64,
        zeus_core::arch::Endian::Little,
        64,
    );
    zero_layout.sections.push(zeus_core::arch::Section {
        group: "ELF".into(),
        name: ".rodata".into(),
        address: 0,
        size: 0x100,
        offset: 0,
        file_size: 0x100,
        executable: false,
        writable: false,
        data: None,
    });
    zero_layout.slice = 0..0x100;
    let analysis_zero = Analysis::with_layout(
        Arc::from(vec![0u8; 0x100].as_slice()),
        zero_layout,
        &mut |_| {},
    );
    let zir_zero = ZirFunction {
        name: "zero_base_fn".into(),
        entry: 0,
        architecture: Architecture::Arm64,
        is_ssa: false,
        blocks: vec![ZirBlock {
            id: 0,
            start_address: 0x40,
            insns: vec![
                ZirInsn {
                    address: 0x40,
                    op: Op::Load,
                    output: Some(VarNode::temp(0, 1)),
                    inputs: vec![VarNode::constant(0x0, 8)],
                    note: None,
                },
                ZirInsn {
                    address: 0x44,
                    op: Op::Load,
                    output: Some(VarNode::temp(1, 1)),
                    inputs: vec![VarNode::constant(0x18, 8)],
                    note: None,
                },
                ZirInsn {
                    address: 0x48,
                    op: Op::Return,
                    output: None,
                    inputs: vec![VarNode::temp(1, 1)],
                    note: None,
                },
            ],
            successors: Vec::new(),
            predecessors: Vec::new(),
        }],
    };
    let text_zero = decompile_zir_function(&analysis_zero, &zir_zero, None)
        .unwrap()
        .pseudocode
        .text("zero_base_fn");
    assert!(
        !text_zero.contains("g_0") && !text_zero.contains("g_18"),
        "base==0 section and NULL must not resolve as globals:\n{text_zero}"
    );
}

#[test]
fn sysv_xmm0_movapd_and_store_infers_double_parameter() {
    let mut layout = zeus_core::arch::Layout::file_bytes("test", 0x100);
    layout.architecture = Architecture::X86_64;
    layout.bits = 64;
    layout.format = "ELF";
    layout.slice = 0..0x100;
    let analysis =
        Analysis::with_layout(Arc::from(vec![0u8; 0x100].as_slice()), layout, &mut |_| {});
    let zir = ZirFunction {
        name: "fp_param_fn".into(),
        entry: 0,
        architecture: Architecture::X86_64,
        is_ssa: false,
        blocks: vec![ZirBlock {
            id: 0,
            start_address: 0x1000,
            insns: vec![
                ZirInsn {
                    address: 0x1000,
                    op: Op::Copy,
                    output: Some(VarNode::reg("xmm1", 16)),
                    inputs: vec![VarNode::reg("xmm0", 16)],
                    note: None,
                },
                ZirInsn {
                    address: 0x1004,
                    op: Op::Store,
                    output: None,
                    inputs: vec![VarNode::reg("rdi", 8), VarNode::reg("xmm1", 8)],
                    note: None,
                },
                ZirInsn {
                    address: 0x1008,
                    op: Op::Return,
                    output: None,
                    inputs: vec![VarNode::constant(0, 8)],
                    note: None,
                },
            ],
            successors: Vec::new(),
            predecessors: Vec::new(),
        }],
    };
    let text = decompile_zir_function(&analysis, &zir, None)
        .unwrap()
        .pseudocode
        .text("fp_param_fn");
    assert!(
        !text.contains("unresolved live-in register"),
        "xmm0 should be inferred as FP parameter:\n{text}"
    );
    assert!(
        text.contains("double xmm0") || text.contains("float xmm0"),
        "expected FP parameter declaration for xmm0:\n{text}"
    );
}

#[test]
fn thumb_intrinsic_formatting_never_leaks_arm64_prefix() {
    let insn_flag = ZirInsn {
        address: 0x8000_00d0,
        op: Op::Arm64Flags(zeus_ir::arm64::FlagOperation::FloatCompare),
        output: None,
        inputs: vec![VarNode::reg("s0", 4), VarNode::reg("s1", 4)],
        note: None,
    };
    let insn_cond = ZirInsn {
        address: 0x8000_00d4,
        op: Op::Arm64Condition(zeus_ir::arm64::Condition::Le),
        output: None,
        inputs: vec![VarNode::reg("nzcv", 1)],
        note: None,
    };
    let f = types_structs::format_ir_intrinsic(
        Architecture::Thumb,
        &insn_flag,
        ["s0".to_owned(), "s1".to_owned()].into_iter(),
    );
    let c = types_structs::format_ir_intrinsic(
        Architecture::Thumb,
        &insn_cond,
        ["nzcv".to_owned()].into_iter(),
    );
    assert!(!f.contains("arm64_"), "{f}");
    assert!(!c.contains("arm64_"), "{c}");
    assert!(f.starts_with("arm_fcmp_flags("), "{f}");
    assert!(c.starts_with("arm_le("), "{c}");
}

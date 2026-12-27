#![allow(deprecated)]

use super::*;
use std::sync::Arc;
use zeus_core::arch::RawOptions;

fn raw(bytes: &[u8], architecture: Architecture) -> Analysis {
    Analysis::analyze(
        Arc::from(bytes),
        None,
        Some(RawOptions {
            architecture,
            base: 0x4000,
            endian: None,
        }),
    )
    .unwrap()
}

#[test]
fn variadic_call_keeps_the_value_written_before_the_format_register_changes() {
    let analysis = Analysis::analyze(
        Arc::from(include_bytes!("../../../demo/signal-survey").as_slice()),
        None,
        None,
    )
    .unwrap();
    let address = analysis.by_name("_print_report").unwrap();
    let result = decompile_ssa(&analysis, address, None).unwrap();
    let lines = &result.pseudocode.lines;
    let print = lines
        .iter()
        .find(|line| {
            !line.text.trim_start().starts_with("#define ") && line.text.contains("_printf(")
        })
        .unwrap();
    assert_eq!(print.text.matches("Signal survey:").count(), 1);
    assert!(
        lines
            .iter()
            .any(|line| line.text.contains(" = _classify_signal("))
    );
}

#[test]
fn optimized_arm64_sample_recovers_the_loop_call_and_stack_frame() {
    let analysis = Analysis::analyze(
        Arc::from(include_bytes!("../../../demo/signal-survey").as_slice()),
        None,
        None,
    )
    .unwrap();
    let address = analysis.by_name("_summarize_readings").unwrap();
    let code = decompile(&analysis, address).unwrap();
    let text = code.text("summarize_readings");
    for expected in [
        "if (x20 == 0)",
        "store_pair64(entry_sp - 0x30",
        "do {",
        "call(_normalize_sample);",
        "while (x22 != 0);",
        "signed_divide(w21, w19);",
        "return x0;",
    ] {
        assert!(text.contains(expected), "Missing {expected:?}\n{text}");
    }
    assert_eq!(code.review, 0, "{text}");
    for line in &code.lines {
        assert!(analysis.instruction_index(line.address).is_some());
    }

    let normalize = analysis.by_name("_normalize_sample").unwrap();
    let code = decompile(&analysis, normalize).unwrap();
    let text = code.text("normalize_sample");
    assert!(
        text.contains("signed32(w8) < signed32(0x64) ? w8 : w9"),
        "{text}"
    );
}

#[test]
fn x86_stack_slots_branches_and_indirect_calls_in_a_symbol_free_mapping() {
    let analysis = raw(
        &[
            0x55, // push rbp
            0x48, 0x89, 0xe5, // mov rbp, rsp
            0x48, 0x83, 0xec, 0x20, // sub rsp, 32
            0x89, 0x7d, 0xfc, // mov [rbp - 4], edi
            0x83, 0x7d, 0xfc, 0x07, // cmp [rbp - 4], 7
            0x7c, 0x04, // jl .small
            0xff, 0xd0, // call rax
            0xc9, 0xc3, // leave; ret
            0xb8, 0xff, 0xff, 0xff, 0xff, // .small: mov eax, -1
            0xc9, 0xc3, // leave; ret
        ],
        Architecture::X86_64,
    );
    let code = decompile(&analysis, 0x4000).unwrap();
    let text = code.text("entry");
    assert!(text.contains("store32(entry_sp - 0xC, edi);"), "{text}");
    assert!(
        text.contains("signed32(load32(entry_sp - 0xC)) < signed32(7)"),
        "{text}"
    );
    assert!(text.contains("goto block_3;"), "{text}");
    assert!(text.contains("call_indirect(\"rax\");"), "{text}");
    assert_eq!(code.review, 1);
    assert!(
        code.lines
            .iter()
            .any(|line| line.kind == LineKind::Review && line.address == 0x4011)
    );
}

#[test]
fn ssa_decompiler_tracks_native_store_and_call_on_one_side_of_a_join() {
    use zeus_ir::middle::{MemoryEffect, MemoryLocation};

    let analysis = raw(
        &[
            0x85, 0xff, // test edi, edi
            0x74, 0x04, // je .join
            0x89, 0x0e, // mov [rsi], ecx
            0xff, 0xd0, // call rax
            0x8b, 0x06, // .join: mov eax, [rsi]
            0xc3, // ret
        ],
        Architecture::X86_64,
    );
    let result = decompile_ssa(&analysis, 0x4000, None).unwrap();
    let blocks = &result.memory.blocks;
    let side = blocks.iter().find(|block| block.address == 0x4004).unwrap();
    let join = blocks.iter().find(|block| block.address == 0x4008).unwrap();
    let [store, call] = side.accesses.as_slice() else {
        panic!("the side block must contain a store and a call");
    };
    assert_eq!(store.address, 0x4004);
    assert_eq!(store.input, 0);
    assert_eq!(store.output, Some(call.input));
    assert_eq!(call.address, 0x4006);
    assert_eq!(call.effect, MemoryEffect::Call { target: None });
    assert_eq!(call.output, Some(side.exit));
    assert_eq!(join.phi_inputs.len(), 2);
    assert!(join.phi_inputs.iter().any(|input| input.version == 0));
    assert!(
        join.phi_inputs
            .iter()
            .any(|input| { input.predecessor == Some(side.id) && input.version == side.exit })
    );
    let load = &join.accesses[0];
    assert_eq!(load.address, 0x4008);
    assert_eq!(load.input, join.entry);
    assert_eq!(load.output, None);
    assert_eq!(
        load.effect,
        MemoryEffect::Load {
            location: MemoryLocation::Indirect,
            lifted_bytes: Some(4),
        }
    );
}

#[test]
fn conflicting_stack_offsets_at_a_join_use_the_live_stack_pointer() {
    let analysis = raw(
        &[
            0x48, 0x83, 0xec, 0x20, // sub rsp, 32
            0x85, 0xff, // test edi, edi
            0x74, 0x04, // je next
            0x48, 0x83, 0xec, 0x10, // sub rsp, 16
            0x8b, 0x44, 0x24, 0x04, // next: mov eax, [rsp + 4]
            0xc3,
        ],
        Architecture::X86_64,
    );
    let text = decompile(&analysis, 0x4000).unwrap().text("entry");
    assert!(text.contains("eax = load32(rsp + 0x4);"), "{text}");
    assert!(!text.contains("entry_sp"), "{text}");
    let result = decompile_ssa(&analysis, 0x4000, None).unwrap();
    let load = result
        .memory
        .blocks
        .iter()
        .flat_map(|block| &block.accesses)
        .find(|access| access.address == 0x400c)
        .unwrap();
    assert_eq!(
        load.effect,
        zeus_ir::middle::MemoryEffect::Load {
            location: zeus_ir::middle::MemoryLocation::Indirect,
            lifted_bytes: Some(4),
        }
    );
    assert!(
        result
            .pseudocode
            .lines
            .iter()
            .any(|line| line.address == 0x4000 && line.text.contains(" - 0x20")),
        "{:?}",
        result.pseudocode.lines,
    );
}

#[test]
fn high_ir_recovers_the_type_of_a_call_to_an_undeclared_field_reader() {
    use crate::hir::{ExpressionKind, StatementKind};
    use zeus_ir::Op;
    use zeus_types::{TypeFact, TypeKind, TypeLibrary};

    let bytes: Vec<u8> = [
        0xa9bf7bf3_u32, // stp x19, x30, [sp, #-16]!
        0xaa0103f3,     // mov x19, x1
        0x94000004,     // bl reader
        0xb9000260,     // str w0, [x19]
        0xa8c17bf3,     // ldp x19, x30, [sp], #16
        0xd65f03c0,     // ret
        0xb9400400,     // reader: ldr w0, [x0, #4]
        0xd65f03c0,     // ret
    ]
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect();
    let analysis = raw(&bytes, Architecture::Arm64);
    let mut library = TypeLibrary::default();
    library.load_c_header(
        "struct Parcel { uint32_t marker; uint32_t count; }; void entry(struct Parcel *packet, void *output);",
    ).unwrap();
    let result = decompile_ssa(&analysis, 0x4000, Some(&library)).unwrap();
    let hir = &result.hir;
    assert!(hir.declared_signature);
    assert_eq!(hir.return_type, TypeFact::Concrete(TypeKind::Void));
    let call = hir
        .walk()
        .find_map(|(id, _, _)| match &hir.statements[id].kind {
            StatementKind::Instruction { instruction } if instruction.op == Op::Call => {
                Some(instruction)
            }
            _ => None,
        })
        .unwrap();
    let produced = &hir.expressions[call.result.unwrap()];
    assert_eq!(produced.address, 0x4008);
    assert_eq!(
        produced.ty,
        TypeFact::Concrete(TypeKind::Int {
            bits: 32,
            signed: false
        })
    );
    assert!(matches!(produced.kind, ExpressionKind::Variable { .. }));
    assert!(
        result
            .pseudocode
            .lines
            .iter()
            .any(|line| line.text == "return;")
    );
    let rendered: Vec<_> = hir
        .render()
        .into_iter()
        .map(|l| (l.address, l.indent, l.text, l.kind))
        .collect();
    let expected: Vec<_> = result
        .pseudocode
        .lines
        .iter()
        .map(|l| (l.address, l.indent, l.text.clone(), l.kind))
        .collect();
    assert_eq!(rendered, expected);
}

#[test]
fn high_ir_distinguishes_float_register_views_from_local_names() {
    use crate::hir::ExpressionKind;
    use zeus_types::{TypeFact, TypeKind};

    let bytes: Vec<_> = [
        0x1e612000_u32, // fcmp d0, d1
        0x1a9fa7e0,     // cset w0, lt
        0xd65f03c0,     // ret
    ]
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect();
    let analysis = raw(&bytes, Architecture::Arm64);
    let result = decompile_ssa(&analysis, 0x4000, None).unwrap();
    for register in ["d0", "d1"] {
        assert!(result.hir.expressions.iter().any(|expr| {
            expr.ty == TypeFact::Concrete(TypeKind::Float { bits: 64 })
                && matches!(&expr.kind, ExpressionKind::Variable { name, .. } if name == register)
        }));
    }
}

#[test]
fn high_ir_keeps_zero_extension_from_an_arm64_word_write() {
    use crate::hir::ExpressionKind;
    use zeus_ir::Op;
    use zeus_types::TypeFact;

    let bytes: Vec<_> = [
        0x2a0103e0_u32, // mov w0, w1
        0xeb02001f,     // cmp x0, x2
        0x1a9f17e0,     // cset w0, eq
        0xd65f03c0,     // ret
    ]
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect();
    let analysis = raw(&bytes, Architecture::Arm64);
    let result = decompile_ssa(&analysis, 0x4000, None).unwrap();
    assert!(result.hir.expressions.iter().any(|expr| {
        expr.ty == TypeFact::Bits(64)
            && matches!(expr.kind, ExpressionKind::Operation { op: Op::ZExt, .. })
    }));
    assert!(
        result.pseudocode.lines.iter().any(|line| {
            (line.text.contains("(uint32_t)arg1")
                || line.text.contains("(uint32_t)(arg1)")
                || (result
                    .pseudocode
                    .signature
                    .as_deref()
                    .is_some_and(|s| s.contains("uint32_t arg1"))
                    && line.text.contains("arg1")))
                && line.text.contains("arg2")
        }),
        "sig: {:?}\nactual lines: {:?}",
        result.pseudocode.signature,
        result.pseudocode.lines
    );
}

#[test]
fn high_ir_keeps_loop_header_stores_inside_the_loop() {
    use crate::hir::{Jump, Region, StatementKind};
    use zeus_ir::Op;

    let bytes: Vec<u8> = [
        0xd503201f_u32, // nop (function entry)
        0xb9400008,     // head: ldr w8, [x0]
        0x51000508,     // sub w8, w8, #1
        0xb9000008,     // str w8, [x0]
        0x34000068,     // cbz w8, exit
        0x11000421,     // add w1, w1, #1
        0x17fffffb,     // b head
        0x2a0103e0,     // exit: mov w0, w1
        0xd65f03c0,     // ret
    ]
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect();
    let analysis = raw(&bytes, Architecture::Arm64);
    let result = decompile_ssa(&analysis, 0x4000, None).unwrap();
    let hir = &result.hir;
    let loop_body = hir
        .statements
        .iter()
        .find_map(|statement| match &statement.kind {
            StatementKind::Region {
                header: Region::While { .. },
                body,
                ..
            } => Some(body),
            _ => None,
        })
        .unwrap();
    assert!(loop_body.iter().any(|&id| {
        let statement = &hir.statements[id];
        statement.address == 0x400c && matches!(
            &statement.kind, StatementKind::Instruction { instruction } if instruction.op == Op::Store
        )
    }), "{:?}", result.pseudocode.lines);
    assert!(loop_body.iter().any(|&id| matches!(
        &hir.statements[id].kind,
        StatementKind::ConditionalJump {
            jump: Jump::Break,
            ..
        }
    )));
}

#[test]
fn reaching_store_survives_a_disjoint_frame_write_and_stops_at_partial_overlap() {
    for (displacement, expected) in [(8, Some(0x4004)), (1, None)] {
        let analysis = raw(
            &[
                0x48,
                0x83,
                0xec,
                0x20, // sub rsp, 32
                0x89,
                0x3c,
                0x24, // mov [rsp], edi
                0x85,
                0xd2, // test edx, edx
                0x74,
                0x05, // je .join
                0x40,
                0x88,
                0x74,
                0x24,
                displacement, // mov [rsp + displacement], sil
                0x8b,
                0x04,
                0x24, // .join: mov eax, [rsp]
                0x48,
                0x83,
                0xc4,
                0x20, // add rsp, 32
                0xc3, // ret
            ],
            Architecture::X86_64,
        );
        let result = decompile_ssa(&analysis, 0x4000, None).unwrap();
        let join = result
            .memory
            .blocks
            .iter()
            .find(|block| block.address == 0x4010)
            .unwrap();
        assert_eq!(join.phi_inputs.len(), 2);
        let load = &join.accesses[0];
        assert_eq!(
            load.effect,
            zeus_ir::middle::MemoryEffect::Load {
                location: zeus_ir::middle::MemoryLocation::LiftedFrame { offset: -32 },
                lifted_bytes: Some(4),
            }
        );
        assert_eq!(
            result
                .memory
                .definitions()
                .reaching_store(load)
                .map(|store| store.address),
            expected
        );
    }
}

#[test]
fn expression_folding_keeps_a_widened_load_before_the_store() {
    let analysis = raw(
        &[
            0x0f, 0xbe, 0x07, // movsx eax, byte ptr [rdi]
            0x83, 0xc0, 0x01, // add eax, 1
            0x40, 0x88, 0x37, // mov byte ptr [rdi], sil
            0xc3, // ret
        ],
        Architecture::X86_64,
    );
    let result = decompile_ssa(&analysis, 0x4000, None).unwrap();
    let accesses = &result.memory.blocks[0].accesses;
    let zeus_ir::middle::MemoryEffect::Load { lifted_bytes, .. } = accesses[0].effect else {
        panic!("movsx must read the source byte");
    };
    assert_eq!(lifted_bytes, Some(1));
    let lines = &result.pseudocode.lines;
    assert!(
        lines.iter().any(|line| line.address < 0x4006
            && line.text.contains("arg0")
            && line.text.contains('*')),
        "{lines:?}",
    );
    assert!(
        lines.iter().any(|line| line.address == 0x4009
            && line.text.starts_with("return ")
            && !line.text.contains('*')),
        "{lines:?}",
    );
}

#[test]
fn raw_processor_modes_generate_local_pseudocode() {
    let fixtures: &[(Architecture, &[u8], &str)] = &[
        (
            Architecture::Arm,
            &[7, 0, 0x80, 0xe2, 0x1e, 0xff, 0x2f, 0xe1],
            "return r0;",
        ),
        (Architecture::Thumb, &[7, 0x30, 0x70, 0x47], "return r0;"),
        (Architecture::X86, &[0xb8, 7, 0, 0, 0, 0xc3], "return eax;"),
        (
            Architecture::RiscV32,
            &[0x13, 0x05, 0x15, 0, 0x67, 0x80, 0, 0],
            "return a0;",
        ),
        (
            Architecture::RiscV64,
            &[0x13, 0x05, 0x15, 0, 0x67, 0x80, 0, 0],
            "return a0;",
        ),
    ];
    for &(arch, bytes, expected) in fixtures {
        let analysis = raw(bytes, arch);
        let code = decompile(&analysis, 0x4000).unwrap();
        let text = code.text("entry");
        assert!(text.contains(expected), "{arch:?}\n{text}");
        assert_eq!(code.review, 0, "{arch:?}\n{text}");
    }
}

#[test]
fn arm_and_thumb_address_calculations_use_the_mapped_pc() {
    type AddrFixture<'a> = (Architecture, &'a [u8], &'a [(&'a str, u64, u64)]);
    let fixtures: &[AddrFixture<'_>] = &[
        (
            Architecture::Thumb,
            &[
                0x02, 0xa0, // adr r0, #8
                0x0f, 0xf2, 0x08, 0x02, // addw r2, pc, #8
                0xaf, 0xf2, 0x08, 0x03, // subw r3, pc, #8
                0x70, 0x47, // bx lr
                0, 0, 0, 0,
            ],
            &[
                ("r0", 0x4000, 0x400C),
                ("r2", 0x4002, 0x400C),
                ("r3", 0x4006, 0x4000),
            ],
        ),
        (
            Architecture::Arm,
            &[
                0x04, 0x00, 0x8f, 0xe2, // add r0, pc, #4
                0x0c, 0x20, 0x4f, 0xe2, // sub r2, pc, #0xc
                0x1e, 0xff, 0x2f, 0xe1, // bx lr
                0, 0, 0, 0,
            ],
            &[("r0", 0x4000, 0x400C), ("r2", 0x4004, 0x4000)],
        ),
    ];
    for &(arch, bytes, expected) in fixtures {
        let analysis = raw(bytes, arch);
        let code = decompile(&analysis, 0x4000).unwrap();
        for &(register, from, to) in expected {
            let instruction = &analysis.instructions[analysis.instruction_index(from).unwrap()];
            assert_eq!(instruction.data_target, Some(to));
            assert!(
                analysis
                    .incoming(to)
                    .iter()
                    .any(|reference| reference.from == from)
            );
            let assignment = format!("{register} = 0x{to:X};");
            assert!(
                code.lines
                    .iter()
                    .any(|line| line.address == from && line.text == assignment)
            );
        }
    }
}

#[test]
fn intel_division_uses_the_full_numerator_and_keeps_the_remainder() {
    // xor edx, edx; div ecx; ret
    let analysis = raw(&[0x31, 0xd2, 0xf7, 0xf1, 0xc3], Architecture::X86_64);
    let code = decompile(&analysis, 0x4000).unwrap();
    let text = code.text("entry");
    assert!(
        text.contains("(eax, edx) = unsigned_divide_with_remainder(edx, eax, ecx);"),
        "{text}"
    );
    assert_eq!(code.review, 0, "{text}");
}

#[test]
fn riscv_distinguishes_direct_branch_displacements_from_indirect_offsets() {
    let analysis = raw(
        &[
            0x63, 0x04, 0x05, 0, // beq a0, zero, 8
            0x67, 0, 0x85, 0, // jalr zero, 8(a0)
            0x67, 0x80, 0, 0, // ret
        ],
        Architecture::RiscV64,
    );
    assert_eq!(analysis.instructions[0].target, Some(0x4008));
    assert_eq!(analysis.instructions[1].target, None);
    let code = decompile(&analysis, 0x4000).unwrap();
    let text = code.text("entry");
    assert!(text.contains("if (a0 == 0) goto block_3;"), "{text}");
    assert!(text.contains("jump_indirect("), "{text}");
    assert_eq!(code.review, 1, "{text}");
}

#[test]
fn unsupported_instructions_stay_visible_and_link_to_their_assembly() {
    let analysis = raw(&[0x0f, 0xa2, 0xc3], Architecture::X86_64); // cpuid; ret
    let code = decompile(&analysis, 0x4000).unwrap();
    assert_eq!(code.review, 1);
    assert_eq!(code.lines[0].address, 0x4000);
    assert!(code.text("entry").contains("unlifted(\"cpuid\");"));
}

#[test]
fn c28x_r0h_return_consumed_by_caller_store_keeps_float_signature() {
    // 0x4000 (word addr):
    //   0x4000: lcr 0x4005   (0x7640, 0x4005)
    //   0x4002: mov32 *xar5, r0h (0xE200, 0x00B5)
    //   0x4004: lretr        (0x0006)
    // 0x4005:
    //   0x4005: mpyf32 r0h, r0h, r1h (0xE720, 0x0040 -> rd=0, ra=0<<3=0, rb=1<<6=0x40)
    //   0x4007: lretr        (0x0006)
    let words: &[u16] = &[
        0x7640, 0x4005, // lcr 0x4005
        0xE200, 0x00B5, // mov32 *xar5, r0h
        0x0006, // lretr
        0xE720, 0x0040, // mpyf32 r0h, r0h, r1h
        0x0006, // lretr
    ];
    let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let analysis = raw(&bytes, Architecture::TiC28x);
    let caller = decompile_ssa(&analysis, 0x4000, None).unwrap();
    let callee = decompile_ssa(&analysis, 0x4005, None).unwrap();
    let caller_text = caller.pseudocode.text("entry");
    let callee_text = callee.pseudocode.text("leaf");
    assert!(
        (callee_text.contains("float") || callee_text.contains("r0h"))
            && callee_text.contains("return")
            && !callee_text.contains("unlifted"),
        "expected float r0h return on C28x callee: {callee_text}"
    );
    assert!(
        !caller_text.contains("unlifted"),
        "unexpected unlifted instruction in C28x caller: {caller_text}"
    );
}

#[test]
fn identifier_sanitizes_plt_and_non_c_names_into_valid_c11_identifiers() {
    assert_eq!(identifier("fopen@plt"), "fopen");
    assert_eq!(identifier("fopen@plt.sec"), "fopen");
    assert_eq!(identifier("__stack_chk_fail@plt"), "__stack_chk_fail");
    assert_eq!(identifier("memcpy@@GLIBC_2.14"), "memcpy");
    assert_eq!(identifier("foo.isra.0"), "foo_isra_0");
    assert_eq!(identifier("std::io::print"), "std_io_print");
    assert_eq!(identifier("123bad@plt"), "sym_123bad");
    assert_eq!(identifier("@plt"), "plt_stub");
    assert_eq!(identifier("..."), "sub_unnamed");
    assert_eq!(
        identifier("google.golang.org/grpc.(*Server).Serve"),
        "google_golang_org_grpc__ptr_Server_Serve"
    );

    let exprs = vec![
        hir::HirExpression {
            kind: hir::ExpressionKind::StringLiteral {
                value: "test".into(),
            },
            ty: zeus_types::TypeFact::Unknown,
            address: 0x4000,
            format_override: None,
        },
        hir::HirExpression {
            kind: hir::ExpressionKind::Call {
                target: "fopen@plt".into(),
                args: vec![0],
            },
            ty: zeus_types::TypeFact::Unknown,
            address: 0x4000,
            format_override: None,
        },
        hir::HirExpression {
            kind: hir::ExpressionKind::Symbol {
                name: "strlen@plt".into(),
                address: 0x5000,
            },
            ty: zeus_types::TypeFact::Unknown,
            address: 0x4004,
            format_override: None,
        },
    ];
    let call_s = hir::printer::render_expr(&exprs, 1);
    assert_eq!(call_s, "fopen(\"test\")");
    assert!(!call_s.contains("@plt"));
    let sym_s = hir::printer::render_expr(&exprs, 2);
    assert_eq!(sym_s, "strlen");
}

#[test]
fn c_backend_groups_same_type_decls_and_adds_c11_label_semicolon_at_end() {
    let events = vec![
        hir::Event::new(
            0x4000,
            0,
            hir::EventKind::Statement(hir::StatementKind::Declaration {
                name: "a".into(),
                c_type: "uint32_t".into(),
            }),
        ),
        hir::Event::new(
            0x4000,
            0,
            hir::EventKind::Statement(hir::StatementKind::Declaration {
                name: "b".into(),
                c_type: "uint32_t".into(),
            }),
        ),
        hir::Event::new(
            0x4004,
            0,
            hir::EventKind::Statement(hir::StatementKind::Jump {
                jump: hir::Jump::Block(0),
            }),
        ),
        hir::Event::new(
            0x4008,
            0,
            hir::EventKind::Statement(hir::StatementKind::Label { block: 0 }),
        ),
    ];
    let hir = hir::HirFunction::from_events("grp".into(), 0x4000, events, Vec::new()).unwrap();

    let lines = hir::c_backend::render_hir_plain(&hir, hir::c_backend::CEmitMode::CompilableExport);
    let rendered: Vec<&str> = lines.iter().map(|l| l.text.as_str()).collect();
    assert_eq!(rendered[0], "uint32_t a, b;");
    assert_eq!(rendered.last().copied(), Some("block_1: ;"));
}

#[test]
fn zext_elides_redundant_cast_on_explicit_32bit_cast_but_keeps_subreg_view_cast() {
    let u32_ty = zeus_types::TypeFact::Concrete(zeus_types::TypeKind::Int {
        bits: 32,
        signed: false,
    });
    let u64_ty = zeus_types::TypeFact::Concrete(zeus_types::TypeKind::Int {
        bits: 64,
        signed: false,
    });
    let exprs = vec![
        // 0: explicit 32-bit variable (safe to widen without extra cast)
        hir::HirExpression {
            address: 0x1000,
            ty: u32_ty.clone(),
            kind: hir::ExpressionKind::Variable {
                name: "w0".into(),
                space: zeus_ir::Space::Register,
                offset: 0,
                version: 1,
                bits: 32,
            },
            format_override: None,
        },
        // 1: ZExt(w0) -> u64
        hir::HirExpression {
            address: 0x1000,
            ty: u64_ty.clone(),
            kind: hir::ExpressionKind::Operation {
                op: zeus_ir::Op::ZExt,
                operands: vec![0],
                note: None,
            },
            format_override: None,
        },
        // 2: explicit Cast("uint32_t", w0)
        hir::HirExpression {
            address: 0x1004,
            ty: u32_ty,
            kind: hir::ExpressionKind::Cast {
                target_type: "uint32_t".into(),
                operand: 0,
            },
            format_override: None,
        },
        // 3: ZExt(Cast("uint32_t", w0)) -> u64
        hir::HirExpression {
            address: 0x1004,
            ty: u64_ty,
            kind: hir::ExpressionKind::Operation {
                op: zeus_ir::Op::ZExt,
                operands: vec![2],
                note: None,
            },
            format_override: None,
        },
    ];
    let var_zext = hir::printer::render_expr(&exprs, 1);
    assert!(
        var_zext.contains("(uint32_t)"),
        "Variable ZExt must preserve 32-bit mask cast in case C decl is uint64_t: {var_zext}"
    );
    let cast_zext = hir::printer::render_expr(&exprs, 3);
    assert_eq!(
        cast_zext, "(uint32_t)w0",
        "Cast(uint32_t, ...) must widen implicitly without redundant casts: {cast_zext}"
    );
}

#[test]
fn printer_maps_128bit_and_avoids_arm64_fcmp_or_goto_addr_syntax_errors() {
    let u128_ty = zeus_types::TypeFact::Concrete(zeus_types::TypeKind::Int {
        bits: 128,
        signed: false,
    });
    let u64_ty = zeus_types::TypeFact::Concrete(zeus_types::TypeKind::Int {
        bits: 64,
        signed: false,
    });
    let f64_ty = zeus_types::TypeFact::Concrete(zeus_types::TypeKind::Float { bits: 64 });
    let exprs = vec![
        hir::HirExpression {
            address: 0x1000,
            ty: u64_ty.clone(),
            kind: hir::ExpressionKind::Variable {
                name: "v0".into(),
                space: zeus_ir::Space::Temp,
                offset: 0,
                version: 1,
                bits: 64,
            },
            format_override: None,
        },
        hir::HirExpression {
            address: 0x1000,
            ty: u128_ty.clone(),
            kind: hir::ExpressionKind::Operation {
                op: zeus_ir::Op::ZExt,
                operands: vec![0],
                note: None,
            },
            format_override: None,
        },
        hir::HirExpression {
            address: 0x1004,
            ty: f64_ty,
            kind: hir::ExpressionKind::Variable {
                name: "d0".into(),
                space: zeus_ir::Space::Register,
                offset: 0,
                version: 1,
                bits: 64,
            },
            format_override: None,
        },
        hir::HirExpression {
            address: 0x1004,
            ty: zeus_types::TypeFact::Concrete(zeus_types::TypeKind::Bool),
            kind: hir::ExpressionKind::Operation {
                op: zeus_ir::Op::FCmp,
                operands: vec![2, 2],
                note: Some("<".into()),
            },
            format_override: None,
        },
        hir::HirExpression {
            address: 0x1008,
            ty: u64_ty,
            kind: hir::ExpressionKind::Operation {
                op: zeus_ir::Op::Arm64Condition(zeus_ir::arm64::Condition::Ne),
                operands: vec![0],
                note: None,
            },
            format_override: None,
        },
    ];
    assert!(
        !hir::printer::render_expr(&exprs, 1).contains("uint128_t"),
        "must emit unsigned __int128: {}",
        hir::printer::render_expr(&exprs, 1)
    );
    let fcmp_s = hir::printer::render_expr(&exprs, 3);
    assert!(fcmp_s.contains('<') && !fcmp_s.contains("FCmp"), "{fcmp_s}");
    let cond_s = hir::printer::render_expr(&exprs, 4);
    assert_eq!(cond_s, "arm64_ne(v0)");
    let jmp_s = hir::printer::render_jump(hir::Jump::Address(0x22FB0));
    assert!(!jmp_s.starts_with("goto 0x"), "{jmp_s}");
}

#[test]
fn loop_latch_lifting_converts_while_latch_to_for_and_refuses_unsafe_continue() {
    let bool_ty = zeus_types::TypeFact::Concrete(zeus_types::TypeKind::Bool);
    let u64_ty = zeus_types::TypeFact::Concrete(zeus_types::TypeKind::Int {
        bits: 64,
        signed: false,
    });
    let mut exprs = vec![
        hir::HirExpression {
            address: 0x1000,
            ty: bool_ty,
            kind: hir::ExpressionKind::Constant { value: 1 },
            format_override: None,
        },
        hir::HirExpression {
            address: 0x1004,
            ty: u64_ty.clone(),
            kind: hir::ExpressionKind::Variable {
                name: "p".into(),
                space: zeus_ir::Space::Temp,
                offset: 0,
                version: 1,
                bits: 64,
            },
            format_override: None,
        },
        hir::HirExpression {
            address: 0x1008,
            ty: u64_ty,
            kind: hir::ExpressionKind::Constant { value: 0x18 },
            format_override: None,
        },
    ];
    let one_pred = hir::Predicate {
        expression: 0,
        comparison: None,
        tree: None,
    };
    let make_body = |extra_continue: bool| {
        let mut evs = vec![
            hir::Event::new(
                0x1000,
                1,
                hir::EventKind::Open(hir::Region::While {
                    test: one_pred.clone(),
                }),
            ),
            hir::Event::new(
                0x1001,
                2,
                hir::EventKind::Open(hir::Region::Switch {
                    selector: 1,
                    bounds: crate::switches::Bounds {
                        guard: 0,
                        table: 0,
                        entry_bytes: 4,
                        first_case: 1,
                        last_case: 2,
                        index_bits: 32,
                        out_of_range_target: 0,
                    },
                }),
            ),
            hir::Event::new(
                0x1002,
                3,
                hir::EventKind::Open(hir::Region::Case {
                    values: vec![1],
                    target: 0x1004,
                    is_default: false,
                }),
            ),
            hir::Event::new(
                0x1003,
                4,
                hir::EventKind::Statement(hir::StatementKind::Jump {
                    jump: hir::Jump::Block(35),
                }),
            ),
            hir::Event::new(0x1003, 3, hir::EventKind::Close(None)),
            hir::Event::new(
                0x1004,
                3,
                hir::EventKind::Open(hir::Region::Case {
                    values: vec![2],
                    target: 0x1005,
                    is_default: false,
                }),
            ),
            hir::Event::new(
                0x1005,
                4,
                hir::EventKind::Statement(hir::StatementKind::Jump {
                    jump: if extra_continue {
                        hir::Jump::Continue
                    } else {
                        hir::Jump::Block(35)
                    },
                }),
            ),
            hir::Event::new(0x1005, 3, hir::EventKind::Close(None)),
            hir::Event::new(0x1006, 2, hir::EventKind::Close(None)),
            hir::Event::new(
                0x1007,
                2,
                hir::EventKind::Statement(hir::StatementKind::Instruction {
                    instruction: hir::Instruction {
                        op: zeus_ir::Op::Return,
                        note: None,
                        result: None,
                        operands: vec![1],
                        format_override: None,
                        needs_review: false,
                        line_kind: crate::LineKind::Control,
                    },
                }),
            ),
            hir::Event::new(
                0x1008,
                1,
                hir::EventKind::Statement(hir::StatementKind::Label { block: 35 }),
            ),
        ];
        evs.push(hir::Event::new(
            0x1008,
            2,
            hir::EventKind::Statement(hir::StatementKind::Instruction {
                instruction: hir::Instruction {
                    op: zeus_ir::Op::Add,
                    note: None,
                    result: Some(1),
                    operands: vec![1, 2],
                    format_override: None,
                    needs_review: false,
                    line_kind: crate::LineKind::Statement,
                },
            }),
        ));
        evs.push(hir::Event::new(0x100c, 1, hir::EventKind::Close(None)));
        evs
    };

    // Safe case: `goto block_36` turns into `continue;` inside `for (; ; p += 0x18)`!
    let mut safe_evs = make_body(false);
    hir::cleanup_control_flow(&mut safe_evs, &mut exprs, true, None, None, |_e, _a, p| p);
    let hir_safe = hir::HirFunction::from_events("latch".into(), 0x1000, safe_evs, exprs.clone())
        .expect("safe HIR");
    let rendered_safe = hir_safe.render_plain();
    let txt_safe: Vec<&str> = rendered_safe.iter().map(|l| l.text.as_str()).collect();
    assert!(
        txt_safe
            .iter()
            .any(|l| l.starts_with("for (; ; p += 0x18)")),
        "expected `for (; ; p += 0x18)`, got: {txt_safe:?}"
    );
    assert!(
        !txt_safe.iter().any(|l| l.contains("goto block_36")),
        "goto block_36 must become continue: {txt_safe:?}"
    );

    // Unsafe case: existing bare `continue;` skips the latch, so lifting must NOT happen.
    let mut unsafe_evs = make_body(true);
    hir::cleanup_control_flow(&mut unsafe_evs, &mut exprs, true, None, None, |_e, _a, p| p);
    let hir_unsafe =
        hir::HirFunction::from_events("latch_unsafe".into(), 0x1000, unsafe_evs, exprs)
            .expect("unsafe HIR");
    let rendered_unsafe = hir_unsafe.render_plain();
    let txt_unsafe: Vec<&str> = rendered_unsafe.iter().map(|l| l.text.as_str()).collect();
    assert!(
        txt_unsafe.iter().any(|l| l.starts_with("while (1)")),
        "must keep while (1) when existing continue skips latch: {txt_unsafe:?}"
    );
}

#[test]
fn dead_store_copy_compaction_and_c_backend_else_if_work_cleanly() {
    let bool_ty = zeus_types::TypeFact::Concrete(zeus_types::TypeKind::Bool);
    let u64_ty = zeus_types::TypeFact::Concrete(zeus_types::TypeKind::Int {
        bits: 64,
        signed: false,
    });
    let var = |name: &str| hir::HirExpression {
        address: 0x1000,
        ty: u64_ty.clone(),
        kind: hir::ExpressionKind::Variable {
            name: name.into(),
            space: zeus_ir::Space::Register,
            offset: 0,
            version: 1,
            bits: 64,
        },
        format_override: None,
    };
    let exprs = vec![
        var("v0"),
        var("arg0"),
        var("dead_v"),
        hir::HirExpression {
            address: 0x1004,
            ty: u64_ty,
            kind: hir::ExpressionKind::Constant { value: 42 },
            format_override: None,
        },
        hir::HirExpression {
            address: 0x1008,
            ty: bool_ty.clone(),
            kind: hir::ExpressionKind::Constant { value: 1 },
            format_override: None,
        },
        hir::HirExpression {
            address: 0x100c,
            ty: bool_ty,
            kind: hir::ExpressionKind::Constant { value: 0 },
            format_override: None,
        },
    ];
    let pred_a = hir::Predicate {
        expression: 4,
        comparison: None,
        tree: None,
    };
    let pred_b = hir::Predicate {
        expression: 5,
        comparison: None,
        tree: None,
    };
    let events = vec![
        // Entry immutable copy: `v0 = arg0;`
        hir::Event::new(
            0x1000,
            1,
            hir::EventKind::Statement(hir::StatementKind::Instruction {
                instruction: hir::Instruction {
                    op: zeus_ir::Op::Copy,
                    note: None,
                    result: Some(0),
                    operands: vec![1],
                    format_override: None,
                    needs_review: false,
                    line_kind: crate::LineKind::Statement,
                },
            }),
        ),
        // Dead store: `dead_v = 42;`
        hir::Event::new(
            0x1004,
            1,
            hir::EventKind::Statement(hir::StatementKind::Instruction {
                instruction: hir::Instruction {
                    op: zeus_ir::Op::Copy,
                    note: None,
                    result: Some(2),
                    operands: vec![3],
                    format_override: None,
                    needs_review: false,
                    line_kind: crate::LineKind::Statement,
                },
            }),
        ),
        // if (1) { return v0; } else { if (0) { return 42; } else { return 0; } }
        hir::Event::new(
            0x1008,
            1,
            hir::EventKind::Open(hir::Region::If { test: pred_a }),
        ),
        hir::Event::new(
            0x1008,
            2,
            hir::EventKind::Statement(hir::StatementKind::Instruction {
                instruction: hir::Instruction {
                    op: zeus_ir::Op::Return,
                    note: None,
                    result: None,
                    operands: vec![0],
                    format_override: None,
                    needs_review: false,
                    line_kind: crate::LineKind::Control,
                },
            }),
        ),
        hir::Event::new(0x100c, 1, hir::EventKind::Else),
        hir::Event::new(
            0x100c,
            2,
            hir::EventKind::Open(hir::Region::If { test: pred_b }),
        ),
        hir::Event::new(
            0x100c,
            3,
            hir::EventKind::Statement(hir::StatementKind::Instruction {
                instruction: hir::Instruction {
                    op: zeus_ir::Op::Return,
                    note: None,
                    result: None,
                    operands: vec![3],
                    format_override: None,
                    needs_review: false,
                    line_kind: crate::LineKind::Control,
                },
            }),
        ),
        hir::Event::new(0x1010, 2, hir::EventKind::Else),
        hir::Event::new(
            0x1010,
            3,
            hir::EventKind::Statement(hir::StatementKind::Instruction {
                instruction: hir::Instruction {
                    op: zeus_ir::Op::Return,
                    note: None,
                    result: None,
                    operands: vec![5],
                    format_override: None,
                    needs_review: false,
                    line_kind: crate::LineKind::Control,
                },
            }),
        ),
        hir::Event::new(0x1012, 2, hir::EventKind::Close(None)),
        hir::Event::new(0x1014, 1, hir::EventKind::Close(None)),
    ];
    let mut hir = hir::HirFunction::from_events("compact".into(), 0x1000, events, exprs).unwrap();
    let mut vtypes = std::collections::BTreeMap::new();
    vtypes.insert("v0".into(), "uint64_t".into());
    vtypes.insert("arg0".into(), "uint64_t".into());
    vtypes.insert("dead_v".into(), "uint64_t".into());
    hir::cleanup::compact_hir_stores_and_copies(&mut hir, &vtypes);
    let lines: Vec<String> = hir
        .render_plain()
        .into_iter()
        .map(|l| format!("{}{}", "    ".repeat(l.indent), l.text))
        .collect();
    let joined = lines.join("\n");
    assert!(!joined.contains("dead_v"), "dead store removed:\n{joined}");
    assert!(
        !joined.contains("v0"),
        "immutable copy propagated:\n{joined}"
    );
    assert!(joined.contains("return arg0;"), "{joined}");
    assert!(
        joined.contains("    } else if (0) {"),
        "else-if collapsed cleanly:\n{joined}"
    );
}

#[test]
fn try_format_typed_ptr_index_handles_globals_and_typed_arrays() {
    let mut vtypes = std::collections::BTreeMap::new();
    vtypes.insert("p".into(), "uint8_t *".into());
    vtypes.insert("q".into(), "uint64_t *".into());
    assert_eq!(
        ssa_decompile::try_format_typed_ptr_index("(&g_606E0) + v6", 8, None, &vtypes).as_deref(),
        Some("g_606E0[v6]")
    );
    assert_eq!(
        ssa_decompile::try_format_typed_ptr_index("p + i", 8, None, &vtypes).as_deref(),
        Some("p[i]")
    );
    assert_eq!(
        ssa_decompile::try_format_typed_ptr_index("q + 0x18", 64, None, &vtypes).as_deref(),
        Some("q[3]")
    );
}

#[test]
fn compact_expressions_preserves_forward_cast_refs_and_bounds_dag() {
    use hir::{Event, EventKind};
    use zeus_ir::{Op, Space};
    use zeus_types::TypeFact;

    let mut exprs = vec![
        hir::HirExpression {
            address: 0x1000,
            ty: TypeFact::Bits(64),
            kind: hir::ExpressionKind::Cast {
                target_type: "uintptr_t".into(),
                operand: 2,
            },
            format_override: None,
        },
        hir::HirExpression {
            address: 0x1000,
            ty: TypeFact::Bits(64),
            kind: hir::ExpressionKind::Variable {
                name: "arg0".into(),
                space: Space::Register,
                offset: 0,
                version: 1,
                bits: 64,
            },
            format_override: None,
        },
        hir::HirExpression {
            address: 0x1000,
            ty: TypeFact::Bits(64),
            kind: hir::ExpressionKind::Operation {
                op: Op::Add,
                operands: vec![1, 3],
                note: None,
            },
            format_override: None,
        },
        hir::HirExpression {
            address: 0x1000,
            ty: TypeFact::Bits(64),
            kind: hir::ExpressionKind::Constant { value: 4 },
            format_override: None,
        },
        hir::HirExpression {
            address: 0x1004,
            ty: TypeFact::Bits(64),
            kind: hir::ExpressionKind::Constant { value: 0xDEAD },
            format_override: None,
        },
    ];
    let events = vec![Event::new(
        0x1000,
        1,
        EventKind::Statement(hir::StatementKind::Instruction {
            instruction: hir::Instruction {
                op: Op::Return,
                note: None,
                result: None,
                operands: vec![0],
                format_override: None,
                needs_review: false,
                line_kind: LineKind::Statement,
            },
        }),
    )];
    let mut hir =
        hir::HirFunction::from_events("fwd_cast".into(), 0x1000, events, exprs.clone()).unwrap();
    hir.compact_expressions();
    assert_eq!(hir.expressions.len(), 4);
    assert_eq!(
        hir::printer::render_expr(&hir.expressions, 0),
        "(uintptr_t)(arg0 + 4)"
    );

    // 32-level diamond DAG should finish promptly via the render budget instead of 2^32 recursion.
    let _ = exprs.pop();
    let mut dag = vec![hir::HirExpression {
        address: 0x2000,
        ty: TypeFact::Bits(64),
        kind: hir::ExpressionKind::Variable {
            name: "x".into(),
            space: Space::Register,
            offset: 0,
            version: 1,
            bits: 64,
        },
        format_override: None,
    }];
    for i in 1..=32 {
        dag.push(hir::HirExpression {
            address: 0x2000,
            ty: TypeFact::Bits(64),
            kind: hir::ExpressionKind::Operation {
                op: Op::Add,
                operands: vec![i - 1, i - 1],
                note: None,
            },
            format_override: None,
        });
    }
    let rendered = hir::printer::render_expr(&dag, 32);
    assert!(rendered.contains("/* expr_depth */"), "{rendered}");

    let long_sum = (0..32)
        .map(|k| format!("v{k}"))
        .collect::<Vec<_>>()
        .join(" + ");
    let vtypes = std::collections::BTreeMap::from([("ptr".into(), "uint8_t *".into())]);
    assert_eq!(ssa_decompile::expr_c_type(&long_sum, &vtypes), None);
    let ptr_chain = format!("ptr + {long_sum}");
    assert_eq!(
        ssa_decompile::expr_c_type(&ptr_chain, &vtypes).as_deref(),
        Some("uint8_t *")
    );
}

#[test]
fn exit_break_through_dowhile_and_labeled_do_while_latch() {
    use hir::{Event, EventKind, Jump, Predicate, Region, StatementKind};
    use zeus_ir::{Op, Space};
    use zeus_types::TypeFact;

    let mut exprs = vec![
        hir::HirExpression {
            address: 0x100,
            ty: TypeFact::Bits(32),
            kind: hir::ExpressionKind::Variable {
                name: "arg0".into(),
                space: Space::Register,
                offset: 0,
                version: 1,
                bits: 32,
            },
            format_override: None,
        },
        hir::HirExpression {
            address: 0x100,
            ty: TypeFact::Bits(32),
            kind: hir::ExpressionKind::Constant { value: 0 },
            format_override: None,
        },
        hir::HirExpression {
            address: 0x104,
            ty: TypeFact::Bits(32),
            kind: hir::ExpressionKind::Constant { value: 1 },
            format_override: None,
        },
    ];
    let zero_pred = Predicate {
        expression: 1,
        comparison: None,
        tree: None,
    };
    let one_pred = Predicate {
        expression: 2,
        comparison: None,
        tree: None,
    };
    let cmp_pred = Predicate {
        expression: 0,
        comparison: None,
        tree: None,
    };

    // Case 1: switch inside do { ... } while (0); where goto block_99 falls straight to block_99 -> break;
    let mut sw_events = vec![
        Event::new(0x100, 1, EventKind::Open(Region::DoWhile)),
        Event::new(
            0x100,
            2,
            EventKind::Open(Region::Switch {
                selector: 0,
                bounds: crate::switches::Bounds {
                    guard: 0x100,
                    table: 0x200,
                    entry_bytes: 4,
                    first_case: 0,
                    last_case: 0,
                    index_bits: 32,
                    out_of_range_target: 0x10C,
                },
            }),
        ),
        Event::new(
            0x104,
            3,
            EventKind::Open(Region::Case {
                values: vec![0],
                target: 0x104,
                is_default: false,
            }),
        ),
        Event::new(
            0x104,
            4,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(99),
            }),
        ),
        Event::new(0x108, 3, EventKind::Close(None)),
        Event::new(0x108, 2, EventKind::Close(None)),
        Event::new(0x108, 1, EventKind::Close(Some(zero_pred.clone()))),
        Event::new(
            0x10C,
            1,
            EventKind::Statement(StatementKind::Label { block: 99 }),
        ),
        Event::new(
            0x10C,
            1,
            EventKind::Statement(StatementKind::Instruction {
                instruction: hir::Instruction {
                    op: Op::Return,
                    note: None,
                    result: None,
                    operands: vec![1],
                    format_override: None,
                    needs_review: false,
                    line_kind: LineKind::Control,
                },
            }),
        ),
    ];
    hir::cleanup_control_flow(&mut sw_events, &mut exprs, true, None, None, |_e, _a, p| p);
    assert!(
        sw_events.iter().any(|ev| matches!(
            ev.kind,
            EventKind::Statement(StatementKind::Jump { jump: Jump::Break })
        )),
        "expected switch goto block_99 to become break"
    );
    assert!(
        !sw_events.iter().any(|ev| matches!(
            ev.kind,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(99)
            })
        )),
        "goto block_99 should have been eliminated"
    );

    // Case 2: while (1) { if (arg0) goto 50; x = 1; 50: if (arg0) continue; break; } -> do { ... continue; ... } while (arg0);
    exprs.push(hir::HirExpression {
        address: 0x206,
        ty: TypeFact::Bits(32),
        kind: hir::ExpressionKind::Variable {
            name: "x".into(),
            space: Space::Register,
            offset: 8,
            version: 1,
            bits: 32,
        },
        format_override: None,
    });
    let mut dw_events = vec![
        Event::new(
            0x200,
            1,
            EventKind::Open(Region::While {
                test: one_pred.clone(),
            }),
        ),
        Event::new(
            0x204,
            2,
            EventKind::Open(Region::If {
                test: cmp_pred.clone(),
            }),
        ),
        Event::new(
            0x204,
            3,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(50),
            }),
        ),
        Event::new(0x204, 2, EventKind::Close(None)),
        Event::new(
            0x206,
            2,
            EventKind::Statement(StatementKind::Instruction {
                instruction: hir::Instruction {
                    op: zeus_ir::Op::Copy,
                    note: None,
                    result: Some(3),
                    operands: vec![2],
                    format_override: None,
                    needs_review: false,
                    line_kind: LineKind::Statement,
                },
            }),
        ),
        Event::new(
            0x207,
            2,
            EventKind::Open(Region::If {
                test: cmp_pred.clone(),
            }),
        ),
        Event::new(
            0x207,
            3,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(50),
            }),
        ),
        Event::new(0x207, 2, EventKind::Close(None)),
        Event::new(
            0x207,
            2,
            EventKind::Statement(StatementKind::Instruction {
                instruction: hir::Instruction {
                    op: zeus_ir::Op::Copy,
                    note: None,
                    result: Some(3),
                    operands: vec![2],
                    format_override: None,
                    needs_review: false,
                    line_kind: LineKind::Statement,
                },
            }),
        ),
        Event::new(
            0x208,
            2,
            EventKind::Statement(StatementKind::Label { block: 50 }),
        ),
        Event::new(
            0x208,
            2,
            EventKind::Open(Region::If {
                test: cmp_pred.clone(),
            }),
        ),
        Event::new(
            0x208,
            3,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Continue,
            }),
        ),
        Event::new(0x208, 2, EventKind::Close(None)),
        Event::new(
            0x20C,
            2,
            EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
        ),
        Event::new(0x210, 1, EventKind::Close(None)),
    ];
    hir::cleanup_control_flow(&mut dw_events, &mut exprs, true, None, None, |_e, _a, p| p);
    let dw_rendered: Vec<String> =
        hir::HirFunction::from_events("dw".into(), 0x200, dw_events.clone(), exprs.clone())
            .unwrap()
            .render_plain()
            .into_iter()
            .map(|l| l.text)
            .collect();
    assert!(
        dw_events
            .iter()
            .any(|ev| matches!(ev.kind, EventKind::Open(Region::DoWhile))),
        "expected labeled while(1) latch to normalize into DoWhile:\n{}",
        dw_rendered.join("\n")
    );
    assert!(
        !dw_events.iter().any(|ev| matches!(
            ev.kind,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(50)
            })
        )),
        "goto block_50 should rewrite to continue"
    );

    // Refusal check: existing top-level continue before latch must NOT fold into DoWhile.
    let mut unsafe_dw = vec![
        Event::new(0x300, 1, EventKind::Open(Region::While { test: one_pred })),
        Event::new(
            0x304,
            2,
            EventKind::Open(Region::If {
                test: cmp_pred.clone(),
            }),
        ),
        Event::new(
            0x304,
            3,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Continue,
            }),
        ),
        Event::new(0x304, 2, EventKind::Close(None)),
        Event::new(
            0x308,
            2,
            EventKind::Open(Region::If {
                test: cmp_pred.clone(),
            }),
        ),
        Event::new(
            0x308,
            3,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(60),
            }),
        ),
        Event::new(0x308, 2, EventKind::Close(None)),
        Event::new(
            0x30A,
            2,
            EventKind::Statement(StatementKind::Instruction {
                instruction: hir::Instruction {
                    op: zeus_ir::Op::Copy,
                    note: None,
                    result: Some(3),
                    operands: vec![2],
                    format_override: None,
                    needs_review: false,
                    line_kind: LineKind::Statement,
                },
            }),
        ),
        Event::new(
            0x30C,
            2,
            EventKind::Statement(StatementKind::Label { block: 60 }),
        ),
        Event::new(0x30C, 2, EventKind::Open(Region::If { test: cmp_pred })),
        Event::new(
            0x30C,
            3,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Continue,
            }),
        ),
        Event::new(0x30C, 2, EventKind::Close(None)),
        Event::new(
            0x310,
            2,
            EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
        ),
        Event::new(0x314, 1, EventKind::Close(None)),
    ];
    hir::cleanup_control_flow(&mut unsafe_dw, &mut exprs, true, None, None, |_e, _a, p| p);
    assert!(
        !unsafe_dw
            .iter()
            .any(|ev| matches!(ev.kind, EventKind::Open(Region::DoWhile))),
        "must not fold into DoWhile when an earlier continue skips latch"
    );
}

#[test]
fn preamble_casts_and_single_line_if_compactness() {
    use hir::{Event, EventKind, Predicate, Region, StatementKind};
    use zeus_ir::{Op, Space};
    use zeus_types::{TypeFact, TypeKind};

    assert!(!ssa_decompile::is_c_preamble_std_func("fopen"));
    assert!(!ssa_decompile::is_c_preamble_std_func("printf"));
    assert!(ssa_decompile::is_c_preamble_std_func("memcpy"));
    assert!(ssa_decompile::is_c_preamble_std_func("malloc"));

    let vtypes = std::collections::BTreeMap::from([
        ("v0".into(), "uint64_t".into()),
        ("g_6E2C0".into(), "struct S".into()),
    ]);
    assert_eq!(
        ssa_decompile::try_format_typed_ptr_index("g_6E2C0.field_0 + 0x9C", 8, None, &vtypes),
        None
    );
    assert_eq!(
        ssa_decompile::coerce_for_target("v0", "uint8_t *", &vtypes),
        "(uint8_t *)v0"
    );

    // ZExt 8->32 on Cast(uint8_t) avoids outer (uint32_t) double cast; single-line if assignment compacts.
    let exprs = vec![
        hir::HirExpression {
            address: 0x100,
            ty: TypeFact::Bits(64),
            kind: hir::ExpressionKind::Variable {
                name: "x".into(),
                space: Space::Register,
                offset: 0,
                version: 1,
                bits: 64,
            },
            format_override: None,
        },
        hir::HirExpression {
            address: 0x100,
            ty: TypeFact::Concrete(TypeKind::Int {
                bits: 8,
                signed: false,
            }),
            kind: hir::ExpressionKind::Cast {
                target_type: "uint8_t".into(),
                operand: 0,
            },
            format_override: None,
        },
        hir::HirExpression {
            address: 0x100,
            ty: TypeFact::Bits(32),
            kind: hir::ExpressionKind::Operation {
                op: Op::ZExt,
                operands: vec![1],
                note: None,
            },
            format_override: None,
        },
        hir::HirExpression {
            address: 0x100,
            ty: TypeFact::Bits(32),
            kind: hir::ExpressionKind::Variable {
                name: "y".into(),
                space: Space::Register,
                offset: 8,
                version: 1,
                bits: 32,
            },
            format_override: None,
        },
        hir::HirExpression {
            address: 0x100,
            ty: TypeFact::Bits(32),
            kind: hir::ExpressionKind::Constant { value: 1 },
            format_override: None,
        },
    ];
    assert_eq!(hir::printer::render_expr(&exprs, 2), "(uint8_t)x");

    let events = vec![
        Event::new(
            0x100,
            1,
            EventKind::Open(Region::If {
                test: Predicate {
                    expression: 0,
                    comparison: None,
                    tree: None,
                },
            }),
        ),
        Event::new(
            0x104,
            2,
            EventKind::Statement(StatementKind::Instruction {
                instruction: hir::Instruction {
                    op: zeus_ir::Op::Copy,
                    note: None,
                    result: Some(3),
                    operands: vec![4],
                    format_override: None,
                    needs_review: false,
                    line_kind: LineKind::Statement,
                },
            }),
        ),
        Event::new(0x108, 1, EventKind::Close(None)),
    ];
    let hir = hir::HirFunction::from_events("slim_if".into(), 0x100, events, exprs).unwrap();
    let rendered: Vec<String> = hir.render_plain().into_iter().map(|l| l.text).collect();
    assert_eq!(rendered, vec!["if (x) y = 1;"]);
}

#[test]
fn switch_hoist_stack_chk_else_lines_and_cast_cleanup() {
    use hir::{Event, EventKind, Jump, Predicate, Region, StatementKind};
    use std::collections::BTreeMap;
    use zeus_ir::{Op, Space};
    use zeus_types::TypeFact;

    // 1. simplify_redundant_assign_rhs & coerce_for_target cast cleanup
    let vtypes = BTreeMap::from([
        ("v0".into(), "uint64_t".into()),
        ("u8_var".into(), "uint8_t".into()),
        ("i32_var".into(), "int32_t".into()),
        ("ptr".into(), "uint8_t *".into()),
        ("x".into(), "uint64_t".into()),
    ]);
    let ftypes = BTreeMap::new();
    assert_eq!(
        ssa_decompile::simplify_redundant_assign_rhs(
            "(uint32_t)u8_var",
            "uint64_t",
            &vtypes,
            &ftypes
        ),
        "u8_var"
    );
    assert_eq!(
        ssa_decompile::simplify_redundant_assign_rhs(
            "(uint32_t)(*(uint8_t *)ptr)",
            "uint64_t",
            &vtypes,
            &ftypes
        ),
        "*(uint8_t *)ptr"
    );
    assert_eq!(
        ssa_decompile::simplify_redundant_assign_rhs(
            "(uint32_t)i32_var",
            "uint64_t",
            &vtypes,
            &ftypes
        ),
        "(uint32_t)i32_var"
    );
    assert_eq!(
        ssa_decompile::coerce_for_target("((uint8_t *)(&x))", "uint8_t *", &vtypes),
        "(uint8_t *)(&x)"
    );

    // 2. hoist_switch_dominant_exit_goto Case A (with default + minority break) and Case B (without default)
    let mut exprs = vec![
        hir::HirExpression {
            address: 0x100,
            ty: TypeFact::Bits(32),
            kind: hir::ExpressionKind::Variable {
                name: "sel".into(),
                space: Space::Register,
                offset: 0,
                version: 1,
                bits: 32,
            },
            format_override: None,
        },
        hir::HirExpression {
            address: 0x100,
            ty: TypeFact::Bits(32),
            kind: hir::ExpressionKind::Constant { value: 1 },
            format_override: None,
        },
        hir::HirExpression {
            address: 0x100,
            ty: TypeFact::Bits(32),
            kind: hir::ExpressionKind::Variable {
                name: "ret".into(),
                space: Space::Register,
                offset: 8,
                version: 1,
                bits: 32,
            },
            format_override: None,
        },
        hir::HirExpression {
            address: 0x100,
            ty: TypeFact::Bits(32),
            kind: hir::ExpressionKind::Variable {
                name: "stack_chk".into(),
                space: Space::Ram,
                offset: 0,
                version: 0,
                bits: 64,
            },
            format_override: Some("__stack_chk_fail()".into()),
        },
    ];
    let mk_switch = |with_default: bool, with_break: bool| -> Vec<Event> {
        let mut evs = vec![Event::new(
            0x100,
            1,
            EventKind::Open(Region::Switch {
                selector: 0,
                bounds: switches::Bounds {
                    guard: 0x100,
                    table: 0x200,
                    entry_bytes: 4,
                    first_case: 0,
                    last_case: 4,
                    index_bits: 32,
                    out_of_range_target: 0x150,
                },
            }),
        )];
        for k in 0..5i64 {
            evs.push(Event::new(
                0x110 + k as u64 * 4,
                2,
                EventKind::Open(Region::Case {
                    values: vec![k],
                    target: 0x110 + k as u64 * 4,
                    is_default: with_default && k == 4,
                }),
            ));
            let jump = if with_break && k == 0 {
                Jump::Break
            } else {
                Jump::Block(99)
            };
            evs.push(Event::new(
                0x112 + k as u64 * 4,
                3,
                EventKind::Statement(StatementKind::Jump { jump }),
            ));
            evs.push(Event::new(0x113 + k as u64 * 4, 2, EventKind::Close(None)));
        }
        evs.push(Event::new(0x140, 1, EventKind::Close(None)));
        evs.push(Event::new(
            0x150,
            1,
            EventKind::Statement(StatementKind::Instruction {
                instruction: hir::Instruction {
                    op: zeus_ir::Op::Copy,
                    note: None,
                    result: Some(2),
                    operands: vec![1],
                    format_override: Some("ret = 1;".into()),
                    needs_review: false,
                    line_kind: LineKind::Statement,
                },
            }),
        ));
        evs.push(Event::new(
            0x160,
            0,
            EventKind::Statement(StatementKind::Label { block: 99 }),
        ));
        evs.push(Event::new(
            0x164,
            1,
            EventKind::Statement(StatementKind::Instruction {
                instruction: hir::Instruction {
                    op: Op::Return,
                    note: None,
                    result: None,
                    operands: vec![2],
                    format_override: None,
                    needs_review: false,
                    line_kind: LineKind::Statement,
                },
            }),
        ));
        evs
    };

    let mut ev_case_a = mk_switch(true, true);
    hir::cleanup::cleanup_control_flow(&mut ev_case_a, &mut exprs, true, None, None, |_, _, p| p);
    let hir_a =
        hir::HirFunction::from_events("sw_a".into(), 0x100, ev_case_a, exprs.clone()).unwrap();
    let txt_a: Vec<String> = hir_a.render_plain().into_iter().map(|l| l.text).collect();
    let gotos_99_a: usize = txt_a
        .iter()
        .filter(|l| l.contains("goto block_99;"))
        .count();
    assert!(
        gotos_99_a <= 1,
        "Case A should hoist dominant switch gotos: {txt_a:?}"
    );

    let mut ev_case_b = mk_switch(false, false);
    hir::cleanup::cleanup_control_flow(&mut ev_case_b, &mut exprs, true, None, None, |_, _, p| p);
    let hir_b =
        hir::HirFunction::from_events("sw_b".into(), 0x100, ev_case_b, exprs.clone()).unwrap();
    let txt_b: Vec<String> = hir_b.render_plain().into_iter().map(|l| l.text).collect();
    let gotos_99_b: usize = txt_b
        .iter()
        .filter(|l| l.contains("goto block_99;"))
        .count();
    assert!(
        gotos_99_b <= 1,
        "Case B should hoist dominant switch gotos without default: {txt_b:?}"
    );

    // 3. strip_stack_chk_fail_epilogue Pattern A & Pattern B
    let mut ev_chk_a = vec![
        Event::new(
            0x200,
            1,
            EventKind::Open(Region::If {
                test: Predicate {
                    expression: 0,
                    comparison: None,
                    tree: None,
                },
            }),
        ),
        Event::new(
            0x204,
            2,
            EventKind::Statement(StatementKind::Instruction {
                instruction: hir::Instruction {
                    op: Op::Call,
                    note: None,
                    result: None,
                    operands: vec![3],
                    format_override: Some("__stack_chk_fail();".into()),
                    needs_review: false,
                    line_kind: LineKind::Statement,
                },
            }),
        ),
        Event::new(0x208, 1, EventKind::Close(None)),
        Event::new(
            0x20c,
            1,
            EventKind::Statement(StatementKind::Instruction {
                instruction: hir::Instruction {
                    op: Op::Return,
                    note: None,
                    result: None,
                    operands: vec![1],
                    format_override: None,
                    needs_review: false,
                    line_kind: LineKind::Statement,
                },
            }),
        ),
    ];
    hir::cleanup::cleanup_control_flow(&mut ev_chk_a, &mut exprs, true, None, None, |_, _, p| p);
    let hir_chk_a =
        hir::HirFunction::from_events("chk_a".into(), 0x200, ev_chk_a, exprs.clone()).unwrap();
    let txt_chk_a: Vec<String> = hir_chk_a
        .render_plain()
        .into_iter()
        .map(|l| l.text)
        .collect();
    assert!(
        !txt_chk_a.iter().any(|l| l.contains("__stack_chk_fail")),
        "Pattern A should strip __stack_chk_fail guard: {txt_chk_a:?}"
    );

    let mut ev_chk_b = vec![
        Event::new(
            0x220,
            1,
            EventKind::Open(Region::If {
                test: Predicate {
                    expression: 0,
                    comparison: None,
                    tree: None,
                },
            }),
        ),
        Event::new(
            0x224,
            2,
            EventKind::Statement(StatementKind::Instruction {
                instruction: hir::Instruction {
                    op: Op::Return,
                    note: None,
                    result: None,
                    operands: vec![1],
                    format_override: None,
                    needs_review: false,
                    line_kind: LineKind::Statement,
                },
            }),
        ),
        Event::new(0x228, 1, EventKind::Else),
        Event::new(
            0x22c,
            2,
            EventKind::Statement(StatementKind::Instruction {
                instruction: hir::Instruction {
                    op: Op::Call,
                    note: None,
                    result: None,
                    operands: vec![3],
                    format_override: Some("__stack_chk_fail();".into()),
                    needs_review: false,
                    line_kind: LineKind::Statement,
                },
            }),
        ),
        Event::new(0x230, 1, EventKind::Close(None)),
    ];
    hir::cleanup::cleanup_control_flow(&mut ev_chk_b, &mut exprs, true, None, None, |_, _, p| p);
    let hir_chk_b =
        hir::HirFunction::from_events("chk_b".into(), 0x220, ev_chk_b, exprs.clone()).unwrap();
    let txt_chk_b: Vec<String> = hir_chk_b
        .render_plain()
        .into_iter()
        .map(|l| l.text)
        .collect();
    assert!(
        !txt_chk_b.iter().any(|l| l.contains("__stack_chk_fail"))
            && txt_chk_b.iter().any(|l| l.contains("return 1;")),
        "Pattern B should unwrap then and drop __stack_chk_fail else: {txt_chk_b:?}"
    );

    // 4. c_backend single-line `} else if (...) stmt;` & `} else stmt;` with provenance preserved
    let ev_else = vec![
        Event::new(
            0x300,
            1,
            EventKind::Open(Region::If {
                test: Predicate {
                    expression: 0,
                    comparison: None,
                    tree: None,
                },
            }),
        ),
        Event::new(
            0x304,
            2,
            EventKind::Statement(StatementKind::Instruction {
                instruction: hir::Instruction {
                    op: zeus_ir::Op::Copy,
                    note: None,
                    result: Some(2),
                    operands: vec![1],
                    format_override: Some("ret = 1;".into()),
                    needs_review: false,
                    line_kind: LineKind::Statement,
                },
            }),
        ),
        Event::new(0x308, 1, EventKind::Else),
        Event::new(
            0x30c,
            2,
            EventKind::Statement(StatementKind::Instruction {
                instruction: hir::Instruction {
                    op: zeus_ir::Op::Copy,
                    note: None,
                    result: Some(2),
                    operands: vec![1],
                    format_override: Some("ret = 2;".into()),
                    needs_review: false,
                    line_kind: LineKind::Statement,
                },
            }),
        ),
        Event::new(0x310, 1, EventKind::Close(None)),
    ];
    let hir_else =
        hir::HirFunction::from_events("one_else".into(), 0x300, ev_else, exprs.clone()).unwrap();
    let lines_else = hir::c_backend::render_hir_with_tokens(
        &hir_else,
        hir::c_backend::CEmitMode::Interactive,
        &Default::default(),
        &Default::default(),
    );
    let txt_else: Vec<String> = lines_else
        .iter()
        .map(|l| l.text.trim().to_owned())
        .collect();
    assert_eq!(txt_else, vec!["if (sel) ret = 1; else ret = 2;"]);
    assert!(
        lines_else[0]
            .tokens
            .iter()
            .any(|t| t.statement_id.is_some()),
        "single-line if-else must keep statement provenance: {:?}",
        lines_else[0].tokens
    );

    let ev_elseif = vec![
        Event::new(
            0x400,
            1,
            EventKind::Open(Region::If {
                test: Predicate {
                    expression: 0,
                    comparison: None,
                    tree: None,
                },
            }),
        ),
        Event::new(
            0x404,
            2,
            EventKind::Statement(StatementKind::Instruction {
                instruction: hir::Instruction {
                    op: zeus_ir::Op::Copy,
                    note: None,
                    result: Some(2),
                    operands: vec![1],
                    format_override: Some("ret = 1;".into()),
                    needs_review: false,
                    line_kind: LineKind::Statement,
                },
            }),
        ),
        Event::new(0x408, 1, EventKind::Else),
        Event::new(
            0x40c,
            2,
            EventKind::Open(Region::If {
                test: Predicate {
                    expression: 2,
                    comparison: None,
                    tree: None,
                },
            }),
        ),
        Event::new(
            0x410,
            3,
            EventKind::Statement(StatementKind::Instruction {
                instruction: hir::Instruction {
                    op: zeus_ir::Op::Copy,
                    note: None,
                    result: Some(2),
                    operands: vec![1],
                    format_override: Some("ret = 3;".into()),
                    needs_review: false,
                    line_kind: LineKind::Statement,
                },
            }),
        ),
        Event::new(0x414, 2, EventKind::Close(None)),
        Event::new(0x418, 1, EventKind::Close(None)),
    ];
    let hir_elseif =
        hir::HirFunction::from_events("one_elseif".into(), 0x400, ev_elseif, exprs).unwrap();
    let lines_elseif = hir::c_backend::render_hir_with_tokens(
        &hir_elseif,
        hir::c_backend::CEmitMode::Interactive,
        &Default::default(),
        &Default::default(),
    );
    let txt_elseif: Vec<String> = lines_elseif
        .iter()
        .map(|l| l.text.trim().to_owned())
        .collect();
    assert_eq!(
        txt_elseif,
        vec!["if (sel) {", "ret = 1;", "} else if (ret) ret = 3;"]
    );
    assert!(
        lines_elseif[2]
            .tokens
            .iter()
            .any(|t| t.statement_id.is_some()),
        "single-line else-if must keep statement provenance: {:?}",
        lines_elseif[2].tokens
    );
}

#[test]
fn struct_compaction_post_test_and_partial_tail() {
    use hir::{Event, EventKind, Jump, Predicate, Region, StatementKind};
    use std::collections::BTreeMap;
    use zeus_ir::Space;
    use zeus_types::TypeFact;

    // 1. compact_struct_def_lines + collect_struct_field_types round-trip
    let raw_struct = vec![
        "struct auto_s_test_0 {".to_owned(),
        "    uint8_t field_0;".to_owned(),
        "    uint8_t pad_1[3];".to_owned(),
        "    uint8_t field_4;".to_owned(),
        "    uint8_t * ptr_a;".to_owned(),
        "    uint8_t * ptr_b;".to_owned(),
        "    void (*cb)(void);".to_owned(),
        "    union {".to_owned(),
        "        uint32_t as_u32;".to_owned(),
        "        union {".to_owned(),
        "            uint64_t as_u64;".to_owned(),
        "        } inner;".to_owned(),
        "    } u_18;".to_owned(),
        "};".to_owned(),
    ];
    let compacted = ssa_decompile::compact_struct_def_lines(raw_struct);
    assert!(
        compacted
            .iter()
            .any(|l| l.contains("uint8_t field_0, pad_1[3], field_4;")),
        "expected grouped uint8_t fields: {compacted:?}"
    );
    assert!(
        compacted
            .iter()
            .any(|l| l.contains("uint8_t *ptr_a, *ptr_b;")),
        "expected grouped ptr fields: {compacted:?}"
    );
    let ftypes = ssa_decompile::collect_struct_field_types(&[compacted.join("\n")]);
    assert_eq!(
        ftypes
            .get(&("struct auto_s_test_0".to_owned(), "field_0".to_owned()))
            .map(String::as_str),
        Some("uint8_t")
    );
    assert_eq!(
        ftypes
            .get(&("struct auto_s_test_0".to_owned(), "pad_1".to_owned()))
            .map(String::as_str),
        Some("uint8_t[]")
    );
    assert_eq!(
        ftypes
            .get(&("struct auto_s_test_0".to_owned(), "ptr_b".to_owned()))
            .map(String::as_str),
        Some("uint8_t *")
    );
    assert_eq!(
        ftypes
            .get(&("struct auto_s_test_0".to_owned(), "cb".to_owned()))
            .map(String::as_str),
        Some("void (*)(void)")
    );
    assert_eq!(
        ftypes
            .get(&(
                "struct auto_s_test_0".to_owned(),
                "u_18.inner.as_u64".to_owned()
            ))
            .map(String::as_str),
        Some("uint64_t")
    );

    // 2. split_whole_ptr_cast / coerce_for_target on &local_200
    let vtypes = BTreeMap::from([("local_200".into(), "uint64_t".into())]);
    assert_eq!(
        ssa_decompile::coerce_for_target("((uint8_t *)&local_200)", "uint8_t *", &vtypes),
        "(uint8_t *)&local_200"
    );

    // 3. lift_while_one_labeled_post_test -> do { ... continue; ... } while (cond);
    let mut exprs = vec![
        hir::HirExpression {
            address: 0x100,
            ty: TypeFact::Bits(32),
            kind: hir::ExpressionKind::Variable {
                name: "c".into(),
                space: Space::Register,
                offset: 0,
                version: 1,
                bits: 32,
            },
            format_override: None,
        },
        hir::HirExpression {
            address: 0x100,
            ty: TypeFact::Bits(32),
            kind: hir::ExpressionKind::Constant { value: 1 },
            format_override: None,
        },
    ];
    let mut ev_post = vec![
        Event::new(
            0x100,
            1,
            EventKind::Open(Region::While {
                test: Predicate {
                    expression: 1,
                    comparison: None,
                    tree: None,
                },
            }),
        ),
        Event::new(
            0x102,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: Predicate {
                    expression: 0,
                    comparison: None,
                    tree: None,
                },
                jump: Jump::Block(61),
            }),
        ),
        Event::new(
            0x104,
            2,
            EventKind::Statement(StatementKind::Instruction {
                instruction: hir::Instruction {
                    op: zeus_ir::Op::Copy,
                    note: None,
                    result: Some(0),
                    operands: vec![1],
                    format_override: Some("c = 1;".into()),
                    needs_review: false,
                    line_kind: LineKind::Statement,
                },
            }),
        ),
        Event::new(
            0x106,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: Predicate {
                    expression: 0,
                    comparison: None,
                    tree: None,
                },
                jump: Jump::Block(61),
            }),
        ),
        Event::new(
            0x107,
            2,
            EventKind::Statement(StatementKind::Instruction {
                instruction: hir::Instruction {
                    op: zeus_ir::Op::Return,
                    note: None,
                    result: None,
                    operands: vec![1],
                    format_override: None,
                    needs_review: false,
                    line_kind: LineKind::Statement,
                },
            }),
        ),
        Event::new(
            0x108,
            1,
            EventKind::Statement(StatementKind::Label { block: 61 }),
        ),
        Event::new(
            0x10c,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: Predicate {
                    expression: 0,
                    comparison: None,
                    tree: None,
                },
                jump: Jump::Continue,
            }),
        ),
        Event::new(
            0x110,
            2,
            EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
        ),
        Event::new(0x114, 1, EventKind::Close(None)),
    ];
    hir::cleanup::cleanup_control_flow(&mut ev_post, &mut exprs, true, None, None, |_, _, p| p);
    let hir_post =
        hir::HirFunction::from_events("post_test".into(), 0x100, ev_post, exprs.clone()).unwrap();
    let txt_post: Vec<String> = hir_post
        .render_plain()
        .into_iter()
        .map(|l| l.text.trim().to_owned())
        .collect();
    assert!(
        txt_post.iter().any(|l| l == "do {")
            && txt_post.iter().any(|l| l == "} while (c);")
            && !txt_post.iter().any(|l| l.contains("goto block_61")),
        "expected do/while(c) without goto block_61: {txt_post:?}"
    );

    // 4. duplicate_sailr_tails partial-site scope expansion & 2-stmt ConditionalJump + Jump tail
    let mut ev_partial = vec![
        Event::new(
            0x200,
            1,
            EventKind::Open(Region::While {
                test: Predicate {
                    expression: 1,
                    comparison: None,
                    tree: None,
                },
            }),
        ),
        Event::new(
            0x204,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: Predicate {
                    expression: 0,
                    comparison: None,
                    tree: None,
                },
                jump: Jump::Block(77),
            }),
        ),
        Event::new(
            0x208,
            2,
            EventKind::Open(Region::While {
                test: Predicate {
                    expression: 1,
                    comparison: None,
                    tree: None,
                },
            }),
        ),
        Event::new(
            0x20c,
            3,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(77),
            }),
        ),
        Event::new(0x210, 2, EventKind::Close(None)),
        Event::new(
            0x214,
            1,
            EventKind::Statement(StatementKind::Label { block: 77 }),
        ),
        Event::new(
            0x218,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: Predicate {
                    expression: 0,
                    comparison: None,
                    tree: None,
                },
                jump: Jump::Continue,
            }),
        ),
        Event::new(
            0x21c,
            2,
            EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
        ),
        Event::new(0x220, 1, EventKind::Close(None)),
    ];
    let replaced = sailr::duplicate_sailr_tails(&mut ev_partial, &[], false);
    assert!(
        replaced >= 1,
        "matching outer-loop site should expand partially while keeping inner-loop goto intact"
    );

    // 5. c_backend single-line case arm with statement_id provenance preserved
    let ev_case = vec![
        Event::new(
            0x300,
            1,
            EventKind::Open(Region::Switch {
                selector: 0,
                bounds: switches::Bounds {
                    guard: 0x300,
                    table: 0x340,
                    entry_bytes: 4,
                    first_case: 1,
                    last_case: 1,
                    index_bits: 32,
                    out_of_range_target: 0x320,
                },
            }),
        ),
        Event::new(
            0x304,
            2,
            EventKind::Open(Region::Case {
                values: vec![1],
                target: 0x304,
                is_default: false,
            }),
        ),
        Event::new(
            0x308,
            3,
            EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
        ),
        Event::new(0x30c, 2, EventKind::Close(None)),
        Event::new(0x310, 1, EventKind::Close(None)),
    ];
    let hir_case = hir::HirFunction::from_events("case_one".into(), 0x300, ev_case, exprs).unwrap();
    let lines_case = hir::c_backend::render_hir_with_tokens(
        &hir_case,
        hir::c_backend::CEmitMode::Interactive,
        &Default::default(),
        &Default::default(),
    );
    let case_line = lines_case
        .iter()
        .find(|l| l.text.contains("case 1:"))
        .expect("case line");
    assert_eq!(case_line.text.trim(), "case 1: break;");
    assert!(
        case_line.tokens.iter().any(|t| t.statement_id.is_some()),
        "single-line case must keep inner statement provenance: {:?}",
        case_line.tokens
    );
}

#[test]
fn identity_casts_single_line_struct_and_minority_break_wrap() {
    use hir::{Event, EventKind, Jump, Predicate, Region, StatementKind};
    use std::collections::BTreeMap;
    use zeus_ir::{Op, Space};
    use zeus_types::TypeFact;

    // 1. fn-ptr indirect call must NEVER collapse into `(uintptr_t)()`
    let vtypes = BTreeMap::from([
        ("v10".into(), "uintptr_t".into()),
        ("u64_var".into(), "uint64_t".into()),
        ("x".into(), "uint32_t".into()),
        ("p".into(), "uint8_t *".into()),
        ("u64_ptr".into(), "uint64_t *".into()),
    ]);
    let ftypes = BTreeMap::new();
    let fn_call = "((uint64_t (*)())(v10))()";
    assert_eq!(
        ssa_decompile::coerce_for_target(fn_call, "uintptr_t", &vtypes),
        fn_call
    );
    assert_eq!(
        ssa_decompile::coerce_for_target(fn_call, "uint8_t *", &vtypes),
        format!("(uint8_t *)({fn_call})")
    );

    // 2. elide_identity_scalar_casts rules (a)-(d)
    assert_eq!(
        ssa_decompile::elide_identity_scalar_casts("y = (uint64_t)u64_var;", &vtypes, &ftypes),
        "y = u64_var;"
    );
    assert_eq!(
        ssa_decompile::elide_identity_scalar_casts("y = (uint32_t)((uint8_t)x);", &vtypes, &ftypes),
        "y = ((uint8_t)x);"
    );
    assert_eq!(
        ssa_decompile::elide_identity_scalar_casts(
            "w = (unsigned __int128)(uint64_t)(*(uint64_t *)p);",
            &vtypes,
            &ftypes
        ),
        "w = (unsigned __int128)(*(uint64_t *)p);"
    );
    assert_eq!(
        ssa_decompile::elide_identity_scalar_casts("z = *(uint64_t *)u64_ptr;", &vtypes, &ftypes),
        "z = *u64_ptr;"
    );

    // 3. Single-line struct & packed union `s_at_*` round-trip
    let one_field_struct = vec![
        "struct auto_s_a {".to_owned(),
        "    uint64_t field_0;".to_owned(),
        "};".to_owned(),
    ];
    let compacted_single = ssa_decompile::compact_struct_def_lines(one_field_struct);
    assert_eq!(
        compacted_single,
        vec!["struct auto_s_a { uint64_t field_0; };".to_owned()]
    );
    let packed_union_struct = vec![
        "struct auto_s_u {".to_owned(),
        "    union {".to_owned(),
        "        uint64_t as_u64;".to_owned(),
        "        struct { uint8_t _p[4]; uint64_t at_4_u64; } s_at_4_u64;".to_owned(),
        "        struct { uint8_t _p[8]; uint32_t at_8_u32; } s_at_8_u32;".to_owned(),
        "    } u_0;".to_owned(),
        "};".to_owned(),
    ];
    let compacted_u = ssa_decompile::compact_struct_def_lines(packed_union_struct);
    let ft_u = ssa_decompile::collect_struct_field_types(&[
        compacted_single.join("\n"),
        compacted_u.join("\n"),
    ]);
    assert_eq!(
        ft_u.get(&("struct auto_s_a".to_owned(), "field_0".to_owned()))
            .map(String::as_str),
        Some("uint64_t")
    );
    assert_eq!(
        ft_u.get(&(
            "struct auto_s_u".to_owned(),
            "u_0.s_at_8_u32.at_8_u32".to_owned()
        ))
        .map(String::as_str),
        Some("uint32_t")
    );

    // 4. wrap_forward_cleanup_do_while_zero with minority `break;` inside an enclosing while loop
    let mut exprs = vec![
        hir::HirExpression {
            address: 0x100,
            ty: TypeFact::Bits(32),
            kind: hir::ExpressionKind::Variable {
                name: "c".into(),
                space: Space::Register,
                offset: 0,
                version: 1,
                bits: 32,
            },
            format_override: None,
        },
        hir::HirExpression {
            address: 0x100,
            ty: TypeFact::Bits(32),
            kind: hir::ExpressionKind::Constant { value: 1 },
            format_override: None,
        },
        hir::HirExpression {
            address: 0x100,
            ty: TypeFact::Bits(32),
            kind: hir::ExpressionKind::Variable {
                name: "x".into(),
                space: Space::Register,
                offset: 8,
                version: 1,
                bits: 32,
            },
            format_override: None,
        },
    ];
    let mut ev_wrap = vec![
        Event::new(
            0x100,
            1,
            EventKind::Open(Region::While {
                test: Predicate {
                    expression: 1,
                    comparison: None,
                    tree: None,
                },
            }),
        ),
        // 4 conditional forward gotos to block_90 + 1 minority `break` inside wrapping scope
        Event::new(
            0x104,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: Predicate {
                    expression: 0,
                    comparison: None,
                    tree: None,
                },
                jump: Jump::Block(90),
            }),
        ),
        Event::new(
            0x108,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: Predicate {
                    expression: 0,
                    comparison: None,
                    tree: None,
                },
                jump: Jump::Break,
            }),
        ),
        Event::new(
            0x10c,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: Predicate {
                    expression: 0,
                    comparison: None,
                    tree: None,
                },
                jump: Jump::Block(90),
            }),
        ),
        Event::new(
            0x110,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: Predicate {
                    expression: 0,
                    comparison: None,
                    tree: None,
                },
                jump: Jump::Block(90),
            }),
        ),
        Event::new(
            0x114,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: Predicate {
                    expression: 0,
                    comparison: None,
                    tree: None,
                },
                jump: Jump::Block(90),
            }),
        ),
        Event::new(
            0x118,
            2,
            EventKind::Statement(StatementKind::Instruction {
                instruction: hir::Instruction {
                    op: Op::Return,
                    note: None,
                    result: None,
                    operands: vec![1],
                    format_override: None,
                    needs_review: false,
                    line_kind: LineKind::Statement,
                },
            }),
        ),
        Event::new(
            0x120,
            1,
            EventKind::Statement(StatementKind::Label { block: 90 }),
        ),
        Event::new(
            0x124,
            2,
            EventKind::Statement(StatementKind::Instruction {
                instruction: hir::Instruction {
                    op: zeus_ir::Op::Copy,
                    note: None,
                    result: Some(2),
                    operands: vec![1],
                    format_override: Some("x = 1;".into()),
                    needs_review: false,
                    line_kind: LineKind::Statement,
                },
            }),
        ),
        Event::new(0x128, 1, EventKind::Close(None)),
        Event::new(
            0x130,
            1,
            EventKind::Statement(StatementKind::Instruction {
                instruction: hir::Instruction {
                    op: Op::Return,
                    note: None,
                    result: None,
                    operands: vec![2],
                    format_override: None,
                    needs_review: false,
                    line_kind: LineKind::Statement,
                },
            }),
        ),
    ];
    hir::cleanup::cleanup_control_flow(&mut ev_wrap, &mut exprs, true, None, None, |_, _, p| p);
    let hir_wrap =
        hir::HirFunction::from_events("minority_wrap".into(), 0x100, ev_wrap, exprs.clone())
            .unwrap();
    let txt_wrap: Vec<String> = hir_wrap
        .render_plain()
        .into_iter()
        .map(|l| l.text.trim().to_owned())
        .collect();
    let gotos_90 = txt_wrap
        .iter()
        .filter(|l| l.contains("goto block_90;"))
        .count();
    assert_eq!(
        gotos_90, 0,
        "minority break wrap should eliminate goto block_90: {txt_wrap:?}"
    );

    // 5. c_backend single-line `while (c) x = 1;` keeps provenance
    let ev_while1 = vec![
        Event::new(
            0x400,
            1,
            EventKind::Open(Region::While {
                test: Predicate {
                    expression: 0,
                    comparison: None,
                    tree: None,
                },
            }),
        ),
        Event::new(
            0x404,
            2,
            EventKind::Statement(StatementKind::Instruction {
                instruction: hir::Instruction {
                    op: zeus_ir::Op::Copy,
                    note: None,
                    result: Some(2),
                    operands: vec![1],
                    format_override: Some("x = 1;".into()),
                    needs_review: false,
                    line_kind: LineKind::Statement,
                },
            }),
        ),
        Event::new(0x408, 1, EventKind::Close(None)),
    ];
    let hir_w1 =
        hir::HirFunction::from_events("single_while".into(), 0x400, ev_while1, exprs).unwrap();
    let lines_w1 = hir::c_backend::render_hir_with_tokens(
        &hir_w1,
        hir::c_backend::CEmitMode::Interactive,
        &Default::default(),
        &Default::default(),
    );
    assert_eq!(lines_w1.len(), 1);
    assert_eq!(lines_w1[0].text.trim(), "while (c) x = 1;");
    assert!(
        lines_w1[0].tokens.iter().any(|t| t.statement_id.is_some()),
        "single-line while must keep inner statement provenance: {:?}",
        lines_w1[0].tokens
    );
}

#[test]
fn struct_pack_bw_casts_and_store_load_fusion() {
    use std::collections::BTreeMap;

    // 1. compact_struct_def_lines + extract_struct_def_name + collect_struct_field_types
    let single_struct = vec![
        "struct auto_s_sub_2521A1_3 {".to_owned(),
        "    uint64_t field_0;".to_owned(),
        "};".to_owned(),
    ];
    let compacted_1 = ssa_decompile::compact_struct_def_lines(single_struct);
    assert_eq!(
        compacted_1,
        vec!["struct auto_s_sub_2521A1_3 { uint64_t field_0; };"]
    );
    assert_eq!(
        ssa_decompile::extract_struct_def_name(&compacted_1[0]),
        Some("auto_s_sub_2521A1_3")
    );

    let multi_mixed = vec![
        "struct auto_s_packed_1 {".to_owned(),
        "    uint64_t field_0;".to_owned(),
        "    uint32_t field_8;".to_owned(),
        "    uint8_t *field_10;".to_owned(),
        "    uint16_t field_18;".to_owned(),
        "};".to_owned(),
    ];
    let compacted_mixed = ssa_decompile::compact_struct_def_lines(multi_mixed);
    assert!(
        compacted_mixed.len() <= 2,
        "mixed scalar struct fields must pack tightly: {compacted_mixed:?}"
    );
    let fields = ssa_decompile::collect_struct_field_types(&[
        compacted_1.join("\n"),
        compacted_mixed.join("\n"),
    ]);
    assert_eq!(
        fields.get(&(
            "struct auto_s_sub_2521A1_3".to_owned(),
            "field_0".to_owned()
        )),
        Some(&"uint64_t".to_owned())
    );
    assert_eq!(
        fields.get(&("struct auto_s_packed_1".to_owned(), "field_8".to_owned())),
        Some(&"uint32_t".to_owned())
    );
    assert_eq!(
        fields.get(&("struct auto_s_packed_1".to_owned(), "field_10".to_owned())),
        Some(&"uint8_t *".to_owned())
    );
    assert_eq!(
        fields.get(&("struct auto_s_packed_1".to_owned(), "field_18".to_owned())),
        Some(&"uint16_t".to_owned())
    );

    // 2. rewrite_bw_or_sub_expr outer paren peeling & cast preservation
    let mut vars = BTreeMap::new();
    vars.insert("p".to_owned(), "uint8_t *".to_owned());
    vars.insert("p2".to_owned(), "uint8_t *".to_owned());
    vars.insert("q".to_owned(), "uint8_t *".to_owned());
    vars.insert("v15".to_owned(), "uint8_t *".to_owned());
    vars.insert("ret".to_owned(), "uint64_t".to_owned());

    assert_eq!(
        ssa_decompile::rewrite_bw_or_sub_expr("(uintptr_t)((p + 0xF) & ~0xFu)", &vars, &fields, 0),
        "(uintptr_t)((uintptr_t)(p + 0xF) & ~0xFu)"
    );
    assert_eq!(
        ssa_decompile::rewrite_bw_or_sub_expr(
            "(uint8_t *)((p2) | (uintptr_t)(v15))",
            &vars,
            &fields,
            0
        ),
        "(uint8_t *)((uintptr_t)(p2) | (uintptr_t)(v15))"
    );
    assert_eq!(
        ssa_decompile::rewrite_bw_or_sub_expr("(uint8_t *)((v15) ^ 1)", &vars, &fields, 0),
        "(uint8_t *)((uintptr_t)(v15) ^ 1)"
    );

    // 3. indirect call return type + simplify_redundant_assign_rhs
    assert_eq!(
        ssa_decompile::simplify_redundant_assign_rhs(
            "(uintptr_t)(((uint8_t * (*)())(ret))(ret, v15))",
            "uint64_t",
            &vars,
            &fields,
        ),
        "((uintptr_t (*)())(ret))(ret, v15)"
    );

    // 4. elide_identity_scalar_casts pointer-load fusion (+ negative offset guard)
    assert_eq!(
        ssa_decompile::elide_identity_scalar_casts(
            "q = (uint8_t *)(*(uint64_t *)(p + 8));",
            &vars,
            &fields,
        ),
        "q = *(uint8_t **)(p + 8);"
    );
    assert_eq!(
        ssa_decompile::elide_identity_scalar_casts(
            "q = (uint8_t *)(*(uint64_t *)(p + 8) + 16);",
            &vars,
            &fields,
        ),
        "q = (uint8_t *)(*(uint64_t *)(p + 8) + 16);"
    );

    // 5. fuse_pointer_store_cast
    assert_eq!(
        ssa_decompile::fuse_pointer_store_cast(
            "*(uint64_t *)(p + 8) = (uintptr_t)q;",
            &vars,
            &fields
        ),
        "*(uint8_t **)(p + 8) = q;"
    );
    assert_eq!(
        ssa_decompile::fuse_pointer_store_cast(
            "*(uint64_t *)(p + 8) = (uintptr_t)ret;",
            &vars,
            &fields
        ),
        "*(uint64_t *)(p + 8) = (uintptr_t)ret;"
    );
}

#[test]
fn backward_cast_match_uintptr_elision_and_c_backend_compaction() {
    use std::collections::BTreeMap;

    // 1. find_matching_open_paren + preceding_explicit_cast
    let mut s = "x = (uint32_t)";
    assert_eq!(
        ssa_decompile::find_matching_open_paren(s, s.len() - 1),
        Some(4)
    );
    assert_eq!(
        ssa_decompile::preceding_explicit_cast("x = (uint32_t)", " + 1"),
        (Some("uint32_t".to_owned()), 0)
    );
    assert_eq!(
        ssa_decompile::preceding_explicit_cast("x = (uint32_t)(", ") + 1"),
        (Some("uint32_t".to_owned()), 1)
    );
    assert_eq!(
        ssa_decompile::preceding_explicit_cast("return (uint64_t)", ";"),
        (Some("uint64_t".to_owned()), 0)
    );
    s = "fn((uint32_t))";
    assert_eq!(
        ssa_decompile::find_matching_open_paren(s, s.len() - 1),
        Some(2)
    );

    // 2. elide_identity_scalar_casts for (uintptr_t)((uint32_t)v) & (uintptr_t)u64 vs ptr
    let fields = BTreeMap::new();
    let mut vars = BTreeMap::new();
    vars.insert("v".to_owned(), "uint32_t".to_owned());
    vars.insert("v_i32".to_owned(), "int32_t".to_owned());
    vars.insert("u64_var".to_owned(), "uint64_t".to_owned());
    vars.insert("ptr_var".to_owned(), "uint8_t *".to_owned());

    assert_eq!(
        ssa_decompile::elide_identity_scalar_casts(
            "u64_var = (uintptr_t)((uint32_t)v);",
            &vars,
            &fields
        ),
        "u64_var = v;"
    );
    assert_eq!(
        ssa_decompile::elide_identity_scalar_casts(
            "u64_var = (uintptr_t)((uint32_t)v_i32);",
            &vars,
            &fields
        ),
        "u64_var = ((uint32_t)v_i32);"
    );
    assert_eq!(
        ssa_decompile::elide_identity_scalar_casts(
            "fn((uintptr_t)u64_var, (uintptr_t)ptr_var);",
            &vars,
            &fields
        ),
        "fn(u64_var, (uintptr_t)ptr_var);"
    );

    // 3. c_backend single-line `if (c) x = 1; else x = 2;`, `if (c) x = 1; else {`, `case 5: x = 1; break;`
    let exprs = vec![
        hir::HirExpression {
            address: 0x100,
            ty: zeus_types::TypeFact::Bits(32),
            kind: hir::ExpressionKind::Variable {
                name: "c".into(),
                space: zeus_ir::Space::Register,
                offset: 0,
                version: 1,
                bits: 32,
            },
            format_override: None,
        },
        hir::HirExpression {
            address: 0x100,
            ty: zeus_types::TypeFact::Bits(64),
            kind: hir::ExpressionKind::Variable {
                name: "x".into(),
                space: zeus_ir::Space::Register,
                offset: 0,
                version: 1,
                bits: 64,
            },
            format_override: None,
        },
        hir::HirExpression {
            address: 0x100,
            ty: zeus_types::TypeFact::Bits(64),
            kind: hir::ExpressionKind::Constant { value: 1 },
            format_override: None,
        },
    ];
    let c_pred = hir::Predicate {
        expression: 0,
        comparison: None,
        tree: None,
    };
    let make_stmt = |addr: u64, indent: usize, txt: &str| {
        hir::Event::new(
            addr,
            indent,
            hir::EventKind::Statement(hir::StatementKind::Instruction {
                instruction: hir::Instruction {
                    op: zeus_ir::Op::Copy,
                    note: None,
                    result: Some(1),
                    operands: vec![2],
                    format_override: Some(txt.to_owned()),
                    needs_review: false,
                    line_kind: LineKind::Statement,
                },
            }),
        )
    };

    // Subcase A: single-line if-else
    let ev_a = vec![
        hir::Event::new(
            0x100,
            1,
            hir::EventKind::Open(hir::Region::If {
                test: c_pred.clone(),
            }),
        ),
        make_stmt(0x104, 2, "x = 1;"),
        hir::Event::new(0x108, 1, hir::EventKind::Else),
        make_stmt(0x10c, 2, "x = 2;"),
        hir::Event::new(0x110, 1, hir::EventKind::Close(None)),
    ];
    let hir_a =
        hir::HirFunction::from_events("if_else_1l".into(), 0x100, ev_a, exprs.clone()).unwrap();
    let lines_a = hir::c_backend::render_hir_with_tokens(
        &hir_a,
        hir::c_backend::CEmitMode::Interactive,
        &Default::default(),
        &Default::default(),
    );
    assert_eq!(lines_a.len(), 1);
    assert_eq!(lines_a[0].text.trim(), "if (c) x = 1; else x = 2;");
    assert!(lines_a[0].tokens.iter().any(|t| t.statement_id.is_some()));

    // Subcase B: single-line `then` with multi-line `else {`
    let ev_b = vec![
        hir::Event::new(
            0x200,
            1,
            hir::EventKind::Open(hir::Region::If { test: c_pred }),
        ),
        make_stmt(0x204, 2, "x = 1;"),
        hir::Event::new(0x208, 1, hir::EventKind::Else),
        make_stmt(0x20c, 2, "x = 2;"),
        make_stmt(0x210, 2, "x = 3;"),
        hir::Event::new(0x214, 1, hir::EventKind::Close(None)),
    ];
    let hir_b =
        hir::HirFunction::from_events("if_1l_else_blk".into(), 0x200, ev_b, exprs.clone()).unwrap();
    let lines_b = hir::c_backend::render_hir_with_tokens(
        &hir_b,
        hir::c_backend::CEmitMode::Interactive,
        &Default::default(),
        &Default::default(),
    );
    assert_eq!(lines_b[0].text.trim(), "if (c) x = 1; else {");
    assert_eq!(lines_b.last().unwrap().text.trim(), "}");
    assert_eq!(lines_b.len(), 4);

    // 2-stmt `case 5: x = 1; break;`
    let ev_case = vec![
        hir::Event::new(
            0x300,
            1,
            hir::EventKind::Open(hir::Region::Case {
                values: vec![5],
                target: 0x300,
                is_default: false,
            }),
        ),
        make_stmt(0x304, 2, "x = 1;"),
        hir::Event::new(
            0x308,
            2,
            hir::EventKind::Statement(hir::StatementKind::Jump {
                jump: hir::Jump::Break,
            }),
        ),
        hir::Event::new(0x30c, 1, hir::EventKind::Close(None)),
    ];
    let hir_case = hir::HirFunction::from_events("case_2l".into(), 0x300, ev_case, exprs).unwrap();
    let lines_case = hir::c_backend::render_hir_with_tokens(
        &hir_case,
        hir::c_backend::CEmitMode::Interactive,
        &Default::default(),
        &Default::default(),
    );
    assert_eq!(lines_case.len(), 1);
    assert_eq!(lines_case[0].text.trim(), "case 5: x = 1; break;");
    assert!(
        lines_case[0]
            .tokens
            .iter()
            .any(|t| t.statement_id.is_some())
    );
}

#[test]
fn thumb_it_itt_ittt_lift_into_structured_if_blocks_without_review_lines() {
    // Mirrors the exact Thumb sequence in I2C_Flush_TXDR:
    //   ldr r3, [r0]; ldr r2, [r3, #0x18]; lsls r1, r2, #0x1e
    //   itt mi; movs r2, #0; str r2, [r3, #0x28]
    //   ldr r2, [r3, #0x18]; lsls r2, r2, #0x1f
    //   ittt pl; ldr r2, [r3, #0x18]; orr.w r2, r2, #1; str r2, [r3, #0x18]
    //   bx lr
    let bytes: &[u8] = &[
        0x03, 0x68, // ldr r3, [r0]
        0x9a, 0x69, // ldr r2, [r3, #0x18]
        0x91, 0x07, // lsls r1, r2, #0x1e
        0x44, 0xbf, // itt mi
        0x00, 0x22, // movs r2, #0
        0x9a, 0x62, // str r2, [r3, #0x28]
        0x9a, 0x69, // ldr r2, [r3, #0x18]
        0xd2, 0x07, // lsls r2, r2, #0x1f
        0x5e, 0xbf, // ittt pl
        0x9a, 0x69, // ldr r2, [r3, #0x18]
        0x42, 0xf0, 0x01, 0x02, // orr.w r2, r2, #1
        0x9a, 0x61, // str r2, [r3, #0x18]
        0x70, 0x47, // bx lr
    ];
    let analysis = raw(bytes, Architecture::Thumb);
    let code = decompile(&analysis, 0x4000).unwrap();
    let text = code.text("i2c_flush");
    assert_eq!(code.review, 0, "{text}");
    assert!(!text.contains("unlifted("), "{text}");
    assert!(text.contains("if (signed32(r1) < 0) {"), "{text}");
    assert!(text.contains("if (signed32(r2) >= 0) {"), "{text}");
    assert!(text.contains("r2 = 0;"), "{text}");
    assert!(text.contains("store32(r3 + 0x28, r2);"), "{text}");
    assert!(text.contains("r2 = r2 | 1;"), "{text}");
    assert!(text.contains("return r0;"), "{text}");
    for line in &code.lines {
        assert!(analysis.instruction_index(line.address).is_some());
    }
}

#[test]
fn thumb_ite_and_itete_emit_if_else_with_accurate_polarity() {
    // cmp r0, #10; ite hi; movs r0, #0; movs r0, #1; bx lr
    // hi = 0b1000 (firstcond[0]=0), ite = [T, E] -> mask 0b1100 (0xC)
    let ite_bytes: &[u8] = &[
        0x0a, 0x28, // cmp r0, #10
        0x8c, 0xbf, // ite hi
        0x00, 0x20, // movs r0, #0
        0x01, 0x20, // movs r0, #1
        0x70, 0x47, // bx lr
    ];
    let analysis = raw(ite_bytes, Architecture::Thumb);
    let code = decompile(&analysis, 0x4000).unwrap();
    let text = code.text("ite_hi");
    assert_eq!(code.review, 0, "{text}");
    assert!(!text.contains("unlifted("), "{text}");
    assert!(
        text.contains("if (unsigned32(r0) > unsigned32(0xa)) {"),
        "{text}"
    );
    assert!(text.contains("} else {"), "{text}");

    // cmp r0, #0; itete eq; movs r1, #1; movs r1, #2; movs r2, #3; movs r2, #4; bx lr
    // eq = 0b0000 (firstcond[0]=0), itete = [T, E, T, E] -> mask 0b1011 (0xB)
    let itete_bytes: &[u8] = &[
        0x00, 0x28, // cmp r0, #0
        0x0b, 0xbf, // itete eq (mask 1011: T, E, T, E)
        0x01, 0x21, // movs r1, #1 (T)
        0x02, 0x21, // movs r1, #2 (E)
        0x03, 0x22, // movs r2, #3 (T)
        0x04, 0x22, // movs r2, #4 (E)
        0x70, 0x47, // bx lr
    ];
    let analysis2 = raw(itete_bytes, Architecture::Thumb);
    let code2 = decompile(&analysis2, 0x4000).unwrap();
    let text2 = code2.text("itete_eq");
    assert_eq!(code2.review, 0, "{text2}");
    assert_eq!(text2.matches("} else {").count(), 2, "{text2}");
    assert_eq!(text2.matches("if (r0 == 0) {").count(), 2, "{text2}");
}

#[test]
fn thumb_it_keeps_unsupported_inner_instruction_marked_for_review() {
    // cmp r0, #0; itt eq; ssat r1, #8, r0; movs r0, #1; bx lr
    let bytes: &[u8] = &[
        0x00, 0x28, // cmp r0, #0
        0x04, 0xbf, // itt eq
        0x00, 0xf3, 0x07, 0x01, // ssat r1, #8, r0 (unsupported in legacy lower)
        0x01, 0x20, // movs r0, #1
        0x70, 0x47, // bx lr
    ];
    let analysis = raw(bytes, Architecture::Thumb);
    let code = decompile(&analysis, 0x4000).unwrap();
    let text = code.text("it_ssat");
    assert!(text.contains("if (r0 == 0) {"), "{text}");
    assert!(!text.contains("unlifted(\"itt"), "{text}");
    assert!(text.contains("unlifted(\"ssat"), "{text}");
    assert_eq!(code.review, 1, "{text}");
}

#[test]
fn thumb_it_predicated_bx_lr_lifts_to_conditional_return() {
    // cmp r0, #0; it eq; bx lr; movs r0, #1; bx lr
    let bytes: &[u8] = &[
        0x00, 0x28, // cmp r0, #0
        0x08, 0xbf, // it eq
        0x70, 0x47, // bx lr
        0x01, 0x20, // movs r0, #1
        0x70, 0x47, // bx lr
    ];
    let analysis = raw(bytes, Architecture::Thumb);
    let code = decompile(&analysis, 0x4000).unwrap();
    let text = code.text("it_ret");
    assert_eq!(code.review, 0, "{text}");
    assert!(text.contains("if (r0 == 0) {"), "{text}");
    assert_eq!(text.matches("return r0;").count(), 2, "{text}");
}

#[test]
fn identifier_compaction_and_long_string_wrapping_are_deterministic_and_bounded() {
    let long_sym = format!("std::{}", "time_get_char_istreambuf_iterator_".repeat(8));
    let c1 = identifier(&long_sym);
    let c2 = identifier(&long_sym);
    assert_eq!(c1, c2);
    assert!(c1.len() <= 77, "got len={} ({c1})", c1.len());
    assert!(c1.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'));

    let diff_sym = format!("{long_sym}X");
    let c3 = identifier(&diff_sym);
    assert_ne!(c1, c3);

    let long_line = format!(
        "local_buf = \"{}\";",
        "verbose-help-separator-prefix-input-output-error-".repeat(6)
    );
    let wrapped = hir::c_backend::wrap_long_c_line(&long_line, 2);
    assert!(wrapped.contains('\n'), "{wrapped}");
    for l in wrapped.lines() {
        assert!(8 + l.len() <= 218, "line too long ({}): {l}", 8 + l.len());
    }
}

#[test]
fn c11_shift_overflow_pointer_cmp_and_sign_neutral_cast_elision() {
    let mut vtypes = std::collections::BTreeMap::new();
    vtypes.insert("p".to_owned(), "uint8_t *".to_owned());
    vtypes.insert("q".to_owned(), "uint64_t *".to_owned());
    vtypes.insert("n".to_owned(), "int32_t".to_owned());
    vtypes.insert("u".to_owned(), "uint32_t".to_owned());
    let ftypes = std::collections::BTreeMap::new();

    let sh = hir::cleanup::enforce_c11_uintptr_cast_hygiene("x = 1 << 0x3F;", &vtypes, &ftypes);
    assert_eq!(sh, "x = 1ULL << 0x3F;");

    let cmp_pi =
        hir::cleanup::enforce_c11_uintptr_cast_hygiene("if (p == 0x6F) {}", &vtypes, &ftypes);
    assert!(cmp_pi.contains("(uintptr_t)p == 0x6F"), "{cmp_pi}");

    let cmp_pp = hir::cleanup::enforce_c11_uintptr_cast_hygiene("if (p == q) {}", &vtypes, &ftypes);
    assert!(cmp_pp.contains("(uintptr_t)p == (uintptr_t)q"), "{cmp_pp}");

    let cmp_null =
        hir::cleanup::enforce_c11_uintptr_cast_hygiene("if (p == 0) {}", &vtypes, &ftypes);
    assert_eq!(cmp_null, "if (p == 0) {}");

    let el_zero = ssa_decompile::types_structs::elide_identity_scalar_casts(
        "if ((uint32_t)n == 0) {}",
        &vtypes,
        &ftypes,
    );
    assert_eq!(el_zero, "if (n == 0) {}");

    let el_bw = ssa_decompile::types_structs::elide_identity_scalar_casts(
        "x = (uint32_t)n & 0xFF;",
        &vtypes,
        &ftypes,
    );
    assert_eq!(el_bw, "x = n & 0xFF;");

    let el_u8 = ssa_decompile::types_structs::elide_identity_scalar_casts(
        "y = (uint8_t *)p + 0x10;",
        &vtypes,
        &ftypes,
    );
    assert_eq!(el_u8, "y = p + 0x10;");

    // Sign-sensitive right-shift must NOT strip `(uint32_t)` from `int32_t n`.
    let keep_shr = ssa_decompile::types_structs::elide_identity_scalar_casts(
        "x = (uint32_t)n >> 2;",
        &vtypes,
        &ftypes,
    );
    assert_eq!(keep_shr, "x = (uint32_t)n >> 2;");
}

#[test]
fn thumb_flag_producer_propagates_across_flag_preserving_instructions() {
    // lsls r2, r2, #31; it mi; ldrmi r2, [r4, r5]; ldr r3, [r3, #20]; pop {r4, r5}; it mi; ldrmi r3, [r2, r3]; bx lr
    let bytes: &[u8] = &[
        0xd2, 0x07, // lsls r2, r2, #31
        0x48, 0xbf, // it mi
        0x62, 0x59, // ldrmi r2, [r4, r5]
        0x5b, 0x69, // ldr r3, [r3, #20]
        0x30, 0xbc, // pop {r4, r5}
        0x48, 0xbf, // it mi
        0xd3, 0x58, // ldrmi r3, [r2, r3]
        0x70, 0x47, // bx lr
    ];
    let analysis = raw(bytes, Architecture::Thumb);
    let code = decompile(&analysis, 0x4000).unwrap();
    let text = code.text("on_notify");
    assert_eq!(code.review, 0, "{text}");
    assert!(!text.contains("flags.mi"), "{text}");
    assert_eq!(text.matches("if (signed32(r2) < 0) {").count(), 2, "{text}");

    // A call must clobber active flags so the following IT block falls back honestly to flags.eq.
    let clobber: &[u8] = &[
        0x00, 0x28, // cmp r0, #0
        0x00, 0xf0, 0x04, 0xf8, // bl +8 (0x400e)
        0x08, 0xbf, // it eq
        0x01, 0x20, // moveq r0, #1
        0x70, 0x47, // bx lr
        0x70, 0x47, // callee: bx lr
        0x70, 0x47, // bx lr
    ];
    let analysis2 = raw(clobber, Architecture::Thumb);
    let code2 = decompile(&analysis2, 0x4000).unwrap();
    let text2 = code2.text("call_clobber");
    assert!(text2.contains("if (flags.eq) {"), "{text2}");
    assert!(!text2.contains("if (r0 == 0) {"), "{text2}");
}

#[test]
fn thumb2_lifts_mls_mla_strd_ldrd_clz_bitfield_and_rev_without_review() {
    let bytes: &[u8] = &[
        0x02, 0xfb, 0x10, 0x11, // mls.w r1, r2, r0, r1
        0x02, 0xfb, 0x00, 0x31, // mla.w r1, r2, r0, r3
        0xc0, 0xe9, 0x0c, 0x45, // strd r4, r5, [r0, #0x30]
        0xc0, 0xe9, 0x00, 0x45, // strd r4, r5, [r0]
        0xe0, 0xe9, 0x02, 0x45, // strd r4, r5, [r0, #0x8]!
        0xe0, 0xe8, 0x02, 0x45, // strd r4, r5, [r0], #0x8
        0xd0, 0xe9, 0x0c, 0x45, // ldrd r4, r5, [r0, #0x30]
        0xd0, 0xe9, 0x00, 0x45, // ldrd r4, r5, [r0]
        0xf0, 0xe9, 0x02, 0x45, // ldrd r4, r5, [r0, #0x8]!
        0xf0, 0xe8, 0x02, 0x45, // ldrd r4, r5, [r0], #0x8
        0xb2, 0xfa, 0x82, 0xf1, // clz.w r1, r2
        0xc2, 0xf3, 0x07, 0x11, // ubfx r1, r2, #4, #8
        0x42, 0xf3, 0x07, 0x11, // sbfx r1, r2, #4, #8
        0x62, 0xf3, 0x0b, 0x11, // bfi r1, r2, #4, #8
        0x92, 0xfa, 0xa2, 0xf1, // rbit r1, r2
        0x11, 0xba, // rev r1, r2
        0x51, 0xba, // rev16 r1, r2
        0xd1, 0xba, // revsh r1, r2
        0x70, 0x47, // bx lr
    ];
    let analysis = raw(bytes, Architecture::Thumb);
    let code = decompile(&analysis, 0x4000).unwrap();
    let text = code.text("t2_ops");
    assert_eq!(code.review, 0, "{text}");
    assert!(!text.contains("unlifted("), "{text}");
    for expected in [
        "r1 = r1 - (r2 * r0);",
        "r1 = r3 + (r2 * r0);",
        "store_pair32(r0 + 0x30, r4, r5);",
        "store_pair32(r0, r4, r5);",
        "store_pair32(r0 + 0x8, r4, r5); r0 = r0 + 0x8;",
        "store_pair32(r0, r4, r5); r0 = r0 + 0x8;",
        "(r4, r5) = load_pair32(r0 + 0x30);",
        "(r4, r5) = load_pair32(r0);",
        "(r4, r5) = load_pair32(r0 + 0x8); r0 = r0 + 0x8;",
        "(r4, r5) = load_pair32(r0); r0 = r0 + 0x8;",
        "r1 = count_leading_zeros(r2);",
        "r1 = unsigned_bitfield_extract(r2, 4, 8);",
        "r1 = signed_bitfield_extract(r2, 4, 8);",
        "r1 = bitfield_insert(r1, r2, 4, 8);",
        "r1 = reverse_bits(r2);",
        "r1 = byte_swap32(r2);",
        "r1 = byte_swap16_lanes(r2);",
        "r1 = sign_extend16(byte_swap16(r2));",
    ] {
        assert!(text.contains(expected), "missing {expected:?} in:\n{text}");
    }
}

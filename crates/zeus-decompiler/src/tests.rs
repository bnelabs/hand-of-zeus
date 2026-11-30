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
        .find(|line| line.text.contains("_printf("))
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
        result
            .pseudocode
            .lines
            .iter()
            .any(|line| { line.text.contains("(uint32_t)(arg1)") && line.text.contains("arg2") })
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

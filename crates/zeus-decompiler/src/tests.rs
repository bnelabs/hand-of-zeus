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
        }),
    )
    .unwrap()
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
fn conflicting_stack_offsets_at_a_join_use_the_live_stack_pointer() {
    let analysis = raw(
        &[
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

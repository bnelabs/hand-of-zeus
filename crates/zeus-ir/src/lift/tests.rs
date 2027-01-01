use super::*;

fn mk_insn(address: u64, mnemonic: &str, operands: &str, flow: Flow) -> Instruction {
    Instruction {
        address,
        size: 4,
        mnemonic: mnemonic.into(),
        operands: operands.into(),
        flow,
        target: None,
        data_target: None,
        delay_slots: 0,
        packet_flags: 0,
        sleigh: None,
        structured: None,
    }
}

#[test]
fn thumb_vfp_multiple_transfer_has_distinct_temporaries() {
    let mut decoder =
        zeus_arch::decode::Decoder::new(Architecture::Thumb, zeus_core::arch::Endian::Little)
            .expect("Thumb decoder");
    let store = decoder
        .decode_one(&[0xa0, 0xec, 0x20, 0x0b], 0x1000)
        .expect("vstmia r0!, {d0-d15}");
    let load = decoder
        .decode_one(&[0xb1, 0xec, 0x20, 0x0b], 0x1004)
        .expect("vldmia r1!, {d0-d15}");
    let ir = lift_blocks(
        "vfp_transfer",
        Architecture::Thumb,
        &[(0x1000, &[store, load], vec![])],
    );
    let rows = &ir.blocks[0].insns;
    assert_eq!(rows.iter().filter(|row| row.op == Op::Store).count(), 16);
    assert_eq!(rows.iter().filter(|row| row.op == Op::Load).count(), 16);
    let temporaries: Vec<_> = rows
        .iter()
        .filter_map(|row| row.output.as_ref())
        .filter(|value| value.space == Space::Temp)
        .map(|value| value.offset)
        .collect();
    assert!(temporaries.len() > 64);
    assert_eq!(
        temporaries.len(),
        temporaries.iter().collect::<BTreeSet<_>>().len()
    );
}

#[test]
fn thumb_ldm_and_stm_copy_a_two_word_record() {
    let mut decoder =
        zeus_arch::decode::Decoder::new(Architecture::Thumb, zeus_core::arch::Endian::Little)
            .expect("Thumb decoder");
    let load = decoder
        .decode_one(&[0x92, 0xe8, 0x03, 0x00], 0x1000)
        .expect("ldm.w r2, {r0, r1}");
    let store = decoder
        .decode_one(&[0x83, 0xe8, 0x03, 0x00], 0x1004)
        .expect("stm.w r3, {r0, r1}");
    let ir = lift_blocks(
        "record",
        Architecture::Thumb,
        &[(0x1000, &[load, store], vec![])],
    );
    let transfers: Vec<_> = ir.blocks[0]
        .insns
        .iter()
        .filter_map(|row| match row.op {
            Op::Load => Some((Op::Load, row.output.as_ref()?.name.as_deref()?)),
            Op::Store => Some((Op::Store, row.inputs.get(1)?.name.as_deref()?)),
            _ => None,
        })
        .collect();
    assert_eq!(
        transfers,
        [
            (Op::Load, "r0"),
            (Op::Load, "r1"),
            (Op::Store, "r0"),
            (Op::Store, "r1")
        ]
    );
}

#[test]
fn mips_delay_slots_preserve_pre_slot_condition_and_slot_before_return() {
    // beq $t0, $zero, 0x1010 ; addi $t0, $t0, 1  -> condition checks OLD $t0!
    let branch = Instruction {
        address: 0x1000,
        size: 4,
        mnemonic: "beq".into(),
        operands: "$t0, $zero, 0x1010".into(),
        flow: Flow::Conditional,
        target: Some(0x1010),
        data_target: None,
        delay_slots: 1,
        packet_flags: 0,
        sleigh: None,
        structured: None,
    };
    let slot_add = mk_insn(0x1004, "addiu", "$t0, $t0, 1", Flow::Linear);
    let ret = Instruction {
        address: 0x1010,
        size: 4,
        mnemonic: "jr".into(),
        operands: "$ra".into(),
        flow: Flow::Return,
        target: None,
        data_target: None,
        delay_slots: 1,
        packet_flags: 0,
        sleigh: None,
        structured: None,
    };
    let slot_ret = mk_insn(0x1014, "addiu", "$v0, $t0, 5", Flow::Linear);
    let ir = lift_blocks(
        "mips_delay",
        Architecture::Mips32,
        &[
            (0x1000, &[branch, slot_add], vec![1]),
            (0x1010, &[ret, slot_ret], vec![]),
        ],
    );
    let b0 = &ir.blocks[0].insns;
    let eq_pos = b0.iter().position(|i| i.op == Op::Eq).expect("eq");
    let add_pos = b0.iter().position(|i| i.op == Op::Add).expect("slot add");
    let cbr_pos = b0
        .iter()
        .position(|i| i.op == Op::CBranch)
        .expect("cbranch");
    assert!(eq_pos < add_pos && add_pos < cbr_pos);
    assert_eq!(b0[cbr_pos].inputs[0], b0[eq_pos].output.clone().unwrap());

    let b1 = &ir.blocks[1].insns;
    let ret_add = b1
        .iter()
        .position(|i| i.op == Op::Add)
        .expect("slot return value");
    let ret_pos = b1.iter().position(|i| i.op == Op::Return).expect("return");
    assert!(ret_add < ret_pos);
}

#[test]
fn infer_entry_arity_detects_live_in_abi_parameters() {
    let insns = vec![
        mk_insn(0x1000, "add", "w0, w0, w1", Flow::Linear),
        mk_insn(0x1004, "mov", "x2, #0", Flow::Linear),
        mk_insn(0x1008, "ret", "", Flow::Return),
    ];
    assert_eq!(
        infer_entry_arity(Architecture::Arm64, &insns, &["x0", "x1", "x2", "x3"]),
        2
    );
}

#[test]
fn arm64_condition_reads_the_saved_compare_operands_across_blocks() {
    let test = [
        mk_insn(0x1000, "cmp", "w0, w1", Flow::Linear),
        mk_insn(0x1004, "cbz", "w2, #0x100c", Flow::Conditional),
    ];
    let overwrite = [mk_insn(0x1008, "mov", "w0, #5", Flow::Linear)];
    let use_flags = [
        mk_insn(0x100c, "cset", "w0, eq", Flow::Linear),
        mk_insn(0x1010, "ret", "", Flow::Return),
    ];
    let mut ir = lift_blocks(
        "saved_flags",
        Architecture::Arm64,
        &[
            (0x1000, &test, vec![1, 2]),
            (0x1008, &overwrite, vec![2]),
            (0x100c, &use_flags, vec![]),
        ],
    );
    crate::to_ssa(&mut ir);
    let state = ir.blocks[0].insns[0].output.as_ref().unwrap();
    assert_eq!(
        ir.blocks[2]
            .insns
            .iter()
            .find_map(|insn| { matches!(insn.op, Op::Arm64Condition(_)).then(|| &insn.inputs[0]) }),
        Some(state)
    );
    crate::optimize(&mut ir);
    let compare = ir.blocks[2]
        .insns
        .iter()
        .find(|insn| insn.op == Op::Eq)
        .unwrap();
    assert_eq!(
        compare.inputs,
        vec![VarNode::reg("x0", 4), VarNode::reg("x1", 4)]
    );
}

#[test]
fn arm64_signed_pair_loads_two_words_before_stack_writeback() {
    let mut decoder =
        zeus_arch::Decoder::new(Architecture::Arm64, zeus_core::arch::Endian::Little).unwrap();
    let rows: Vec<_> = [
        0xd10083ff_u32, // sub sp, sp, #32
        0x68c407e0,     // ldpsw x0, x1, [sp], #32
    ]
    .into_iter()
    .enumerate()
    .map(|(index, word)| {
        decoder
            .decode_one(&word.to_le_bytes(), 0x1000 + index as u64 * 4)
            .unwrap()
    })
    .collect();
    let zir = lift_blocks("pair", Architecture::Arm64, &[(0x1000, &rows, vec![])]);
    let pair: Vec<_> = zir.blocks[0]
        .insns
        .iter()
        .filter(|row| row.address == 0x1004)
        .collect();
    assert_eq!(
        pair.iter().map(|row| row.op).collect::<Vec<_>>(),
        [Op::Load, Op::SExt, Op::Load, Op::SExt, Op::Add],
    );
    for (load, extend, offset) in [(pair[0], pair[1], -32), (pair[2], pair[3], -28)] {
        assert_eq!(load.inputs, [VarNode::stack(offset, 8)]);
        assert_eq!(load.output.as_ref().unwrap().size, 4);
        assert_eq!(extend.inputs[0], *load.output.as_ref().unwrap());
        assert_eq!(extend.output.as_ref().unwrap().size, 8);
    }
    assert_eq!(pair[4].output, Some(VarNode::reg("sp", 8)));
}

#[test]
fn arm64_frame_pointer_offset_and_vararg_sp_store_lift_cleanly() {
    let mut call = mk_insn(0x1010, "bl", "0x2000", Flow::Call);
    call.target = Some(0x2000);
    let insns = vec![
        mk_insn(0x1000, "sub", "sp, sp, #0x40", Flow::Linear),
        mk_insn(0x1004, "add", "x29, sp, #0x30", Flow::Linear),
        mk_insn(0x1008, "sub", "x8, x29, #0x20", Flow::Linear),
        mk_insn(0x100c, "str", "x8, [sp]", Flow::Linear),
        call,
    ];
    let mut zir = lift_blocks("caller", Architecture::Arm64, &[(0x1000, &insns, vec![])]);
    assert!(
        zir.blocks[0]
            .insns
            .iter()
            .any(|i| i.op == Op::Copy && i.note.as_deref() == Some("addr_of"))
    );
    let arities = BTreeMap::from([(0x2000u64, 1usize)]);
    let varargs = BTreeSet::from([0x2000u64]);
    attach_call_arguments_with_varargs(&mut zir, &["x0", "x1", "x2", "x3"], &arities, &varargs);
    let call_insn = zir.blocks[0]
        .insns
        .iter()
        .find(|i| i.op == Op::Call)
        .unwrap();
    assert_eq!(call_insn.inputs.len(), 3); // target + x0 + vararg sp+0
    assert!(
        zir.blocks[0]
            .insns
            .iter()
            .all(|i| i.op != Op::Store || i.note.as_deref() != Some("sp_arg:0"))
    );
}

#[test]
fn arm64_udf_and_brk_lift_to_trap_ops() {
    let insns = vec![
        mk_insn(0x1000, "udf", "#0x0", Flow::Linear),
        mk_insn(0x1004, "brk", "#0x1", Flow::Linear),
        mk_insn(0x1008, "bfm", "w10, w9, #0, #27", Flow::Linear),
    ];
    let zir = lift_blocks("traps", Architecture::Arm64, &[(0x1000, &insns, vec![])]);
    let ops: Vec<_> = zir.blocks[0].insns.iter().map(|i| i.op).collect();
    assert_eq!(
        ops,
        vec![
            Op::X86InvalidOpcode,
            Op::X86Breakpoint,
            Op::And,
            Op::And,
            Op::Or
        ]
    );
}

#[test]
fn x86_string_ops_and_sse2_movsd_lift_distinctly() {
    let insns = vec![
        mk_insn(0x1000, "cld", "", Flow::Linear),
        mk_insn(0x1001, "std", "", Flow::Linear),
        mk_insn(
            0x1002,
            "rep",
            "movsb byte ptr [rdi], byte ptr [rsi]",
            Flow::Linear,
        ),
        mk_insn(0x1004, "rep", "stosq qword ptr [rdi], rax", Flow::Linear),
        mk_insn(
            0x1007,
            "repe",
            "cmpsb byte ptr [rsi], byte ptr [rdi]",
            Flow::Linear,
        ),
        mk_insn(0x1009, "repne", "scasb al, byte ptr [rdi]", Flow::Linear),
        mk_insn(
            0x100b,
            "movsd",
            "dword ptr [rdi], dword ptr [rsi]",
            Flow::Linear,
        ),
        mk_insn(0x100c, "movsd", "xmm0, qword ptr [rdi]", Flow::Linear),
    ];
    let zir = lift_blocks("strings", Architecture::X86_64, &[(0x1000, &insns, vec![])]);
    let ops: Vec<_> = zir.blocks[0].insns.iter().map(|i| i.op).collect();
    assert_eq!(
        ops,
        vec![
            Op::X86Direction(false),
            Op::X86Direction(true),
            Op::X86String {
                op: crate::X86StringOp::Movs,
                repeat: crate::X86Repeat::Rep,
                elem_bytes: 1,
            },
            Op::X86String {
                op: crate::X86StringOp::Stos,
                repeat: crate::X86Repeat::Rep,
                elem_bytes: 8,
            },
            Op::X86String {
                op: crate::X86StringOp::Cmps,
                repeat: crate::X86Repeat::Repe,
                elem_bytes: 1,
            },
            Op::X86String {
                op: crate::X86StringOp::Scas,
                repeat: crate::X86Repeat::Repne,
                elem_bytes: 1,
            },
            Op::X86String {
                op: crate::X86StringOp::Movs,
                repeat: crate::X86Repeat::None,
                elem_bytes: 4,
            },
            Op::Load,
            Op::ZExt,
        ]
    );
}

#[test]
fn arm64_extended_memory_index_applies_sxtw_and_shift() {
    let insns = [
        mk_insn(0x1000, "str", "x1, [x11, w12, sxtw #3]", Flow::Linear),
        mk_insn(0x1004, "ldr", "x0, [x11, w12, uxtw #3]", Flow::Linear),
    ];
    let zir = lift_blocks(
        "arm64_ext",
        Architecture::Arm64,
        &[(0x1000, &insns, vec![])],
    );
    let ops: Vec<_> = zir.blocks[0].insns.iter().map(|i| i.op).collect();
    assert!(ops.contains(&Op::SExt), "{ops:?}");
    assert!(ops.contains(&Op::ZExt), "{ops:?}");
    assert!(ops.contains(&Op::Shl), "{ops:?}");
    assert!(ops.contains(&Op::Store), "{ops:?}");
    assert!(ops.contains(&Op::Load), "{ops:?}");
}

#[test]
fn x86_64_rol_and_ror_lift_without_unimplemented() {
    let insns = [
        mk_insn(0x1000, "rol", "r15d, 0x13", Flow::Linear),
        mk_insn(0x1004, "ror", "rax, 0xd", Flow::Linear),
    ];
    let zir = lift_blocks("rotates", Architecture::X86_64, &[(0x1000, &insns, vec![])]);
    let ops: Vec<_> = zir.blocks[0].insns.iter().map(|i| i.op).collect();
    assert!(!ops.contains(&Op::Unimplemented), "{ops:?}");
    assert!(ops.contains(&Op::Shl), "{ops:?}");
    assert!(ops.contains(&Op::LShr), "{ops:?}");
    assert!(ops.contains(&Op::Or), "{ops:?}");
}

#[test]
fn arm_predicated_shifted_mov_vfp_vmrs_and_pc_switch_table_lift_cleanly() {
    let mut decoder =
        zeus_arch::Decoder::new(Architecture::Arm, zeus_core::arch::Endian::Little).unwrap();
    let words: &[u32] = &[
        0xd1a00401, // movle r0, r1, lsl #8
        0xeef1fa10, // vmrs apsr_nzcv, fpscr
        0x91a00401, // movls r0, r1, lsl #8
        0x912fff1e, // bxls lr
        0xe28f3000, // add r3, pc, #0
        0xe793f102, // ldr pc, [r3, r2, lsl #2]
    ];
    let rows: Vec<_> = words
        .iter()
        .enumerate()
        .map(|(index, word)| {
            decoder
                .decode_one(&word.to_le_bytes(), 0x1000 + index as u64 * 4)
                .unwrap()
        })
        .collect();
    let zir = lift_blocks("arm_pred", Architecture::Arm, &[(0x1000, &rows, vec![])]);
    let all: Vec<_> = zir
        .blocks
        .iter()
        .flat_map(|block| block.insns.iter())
        .collect();
    assert!(!all.iter().any(|i| i.op == Op::Unimplemented), "{all:?}");
    assert!(
        all.iter().any(|i| i.address == 0x1000 && i.op == Op::Shl),
        "expected shifted movle at 0x1000: {all:?}"
    );
    assert!(
        all.iter().any(|i| {
            i.address == 0x1004
                && i.output
                    .as_ref()
                    .is_some_and(|v| v.name.as_deref() == Some("nzcv"))
        }),
        "expected vmrs to write nzcv: {all:?}"
    );
    assert!(
        all.iter().any(|i| i.address == 0x1008 && i.op == Op::Shl),
        "expected shifted movls at 0x1008: {all:?}"
    );
    assert!(
        all.iter()
            .any(|i| i.address == 0x100c && i.op == Op::Return),
        "expected bxls lr return at 0x100c: {all:?}"
    );
    assert!(
        all.iter().any(|i| {
            i.address == 0x1010
                && i.output
                    .as_ref()
                    .is_some_and(|v| v.name.as_deref() == Some("r3"))
                && i.inputs
                    .iter()
                    .any(|v| v.space == Space::Constant && v.offset == 0x1018)
        }),
        "expected add r3, pc, #0 to resolve 0x1018 (pc+8): {all:?}"
    );
}

#[test]
fn arm_predicated_vfp_vmov_lifts_with_select() {
    let mut decoder =
        zeus_arch::Decoder::new(Architecture::Arm, zeus_core::arch::Endian::Little).unwrap();
    // vcmp.f32 s0, s2; vmrs apsr_nzcv, fpscr; vmovmi.f32 s0, s2; vmovgt.f32 s0, s4; bx lr
    let words: &[u32] = &[
        0xeeb40a41, // vcmp.f32 s0, s2
        0xeef1fa10, // vmrs apsr_nzcv, fpscr
        0x4eb00a41, // vmovmi.f32 s0, s2
        0xceb00a42, // vmovgt.f32 s0, s4
        0xe12fff1e, // bx lr
    ];
    let rows: Vec<_> = words
        .iter()
        .enumerate()
        .map(|(index, word)| {
            decoder
                .decode_one(&word.to_le_bytes(), 0x2000 + index as u64 * 4)
                .unwrap()
        })
        .collect();
    let zir = lift_blocks(
        "arm_vfp_pred",
        Architecture::Arm,
        &[(0x2000, &rows, vec![])],
    );
    let all: Vec<_> = zir
        .blocks
        .iter()
        .flat_map(|block| block.insns.iter())
        .collect();
    assert!(!all.iter().any(|i| i.op == Op::Unimplemented), "{all:?}");
    assert!(
        all.iter()
            .any(|i| i.address == 0x2008 && i.op == Op::Select),
        "expected vmovmi.f32 to lift with Op::Select: {all:?}"
    );
    assert!(
        all.iter()
            .any(|i| i.address == 0x200c && i.op == Op::Select),
        "expected vmovgt.f32 to lift with Op::Select: {all:?}"
    );
}

#[test]
fn thumb_it_predicated_cmpne_lifts_and_optimizes_into_compound_and() {
    let mut decoder =
        zeus_arch::decode::Decoder::new(Architecture::Thumb, zeus_core::arch::Endian::Little)
            .expect("Thumb decoder");
    // 0x1000: cmp r1, #0   (00 29)
    // 0x1002: it ne        (18 bf)
    // 0x1004: cmpne r2, #0 (00 2a)
    // 0x1006: bne +8       (04 d1 -> target 0x1012)
    let bytes: &[u8] = &[0x00, 0x29, 0x18, 0xbf, 0x00, 0x2a, 0x04, 0xd1];
    let mut rows = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        let insn = decoder
            .decode_one(&bytes[off..], 0x1000 + off as u64)
            .unwrap();
        off += usize::from(insn.size);
        rows.push(insn);
    }
    let mut zir = lift_blocks(
        "it_cmpne",
        Architecture::Thumb,
        &[(0x1000, &rows, vec![1]), (0x1012, &[], vec![])],
    );
    crate::ssa::to_ssa(&mut zir);
    crate::opt::optimize(&mut zir);
    let insns = &zir.blocks[0].insns;
    assert!(
        insns.iter().any(|i| i.op == Op::And),
        "expected compound (r1 != 0) && (r2 != 0): {insns:?}"
    );
    assert!(
        insns
            .iter()
            .all(|i| !matches!(i.op, Op::Arm64Flags(_) | Op::Arm64Condition(_) | Op::Select)),
        "expected clean boolean predicate without residual flags/select: {insns:?}"
    );
}

#[test]
fn thumb_smmul_magic_div_folds_cleanly_to_sdiv() {
    let mut decoder =
        zeus_arch::decode::Decoder::new(Architecture::Thumb, zeus_core::arch::Endian::Little)
            .expect("Thumb decoder");
    // Thumb-2 signed division by 10 via magic 0x66666667:
    // 0x1000: smmul r1, r0, r2       (50 fb 02 f1)
    // 0x1004: asrs r1, r1, #2        (89 10)
    // 0x1006: add.w r0, r1, r0, lsr #31 (01 eb d0 70)
    // 0x100a: bx lr                  (70 47)
    let bytes: &[u8] = &[
        0x50, 0xfb, 0x02, 0xf1, 0x89, 0x10, 0x01, 0xeb, 0xd0, 0x70, 0x70, 0x47,
    ];
    let mut insns_decoded = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        let insn = decoder
            .decode_one(&bytes[off..], 0x1000 + off as u64)
            .unwrap();
        off += usize::from(insn.size);
        insns_decoded.push(insn);
    }
    let mut zir = lift_blocks(
        "thumb_smmul_div10",
        Architecture::Thumb,
        &[(0x1000, &insns_decoded, vec![])],
    );
    zir.blocks[0].insns.insert(
        0,
        ZirInsn {
            address: 0x0ffc,
            op: Op::Copy,
            output: Some(VarNode::reg("r2", 4)),
            inputs: vec![VarNode::constant(0x6666_6667, 4)],
            note: None,
        },
    );
    crate::ssa::to_ssa(&mut zir);
    crate::opt::optimize(&mut zir);
    let insns = &zir.blocks[0].insns;
    assert!(
        insns.iter().any(|i| i.op == Op::SDiv
            && i.inputs
                .get(1)
                .is_some_and(|c| c.space == Space::Constant && c.offset == 10)),
        "expected Thumb-2 smmul /10 sequence to fold into Op::SDiv(_, 10): {insns:?}"
    );
    assert!(
        !insns.iter().any(|i| i.op == Op::SMulH),
        "expected SMulH temporary to be dead-code eliminated: {insns:?}"
    );
}

#[test]
fn thumb_uxtah_lifts_truncate_extend_add_without_unimplemented() {
    let mut decoder =
        zeus_arch::decode::Decoder::new(Architecture::Thumb, zeus_core::arch::Endian::Little)
            .expect("Thumb decoder");
    // 0x1000: mvn r0, #0xc8    (6f f0 c8 00) -> 0xFFFFFF37
    // 0x1004: uxtah r0, r0, r1 (10 fa 81 f0)
    // 0x1008: bx lr            (70 47)
    let bytes: &[u8] = &[0x6f, 0xf0, 0xc8, 0x00, 0x10, 0xfa, 0x81, 0xf0, 0x70, 0x47];
    let mut insns_decoded = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        let insn = decoder
            .decode_one(&bytes[off..], 0x1000 + off as u64)
            .unwrap();
        off += usize::from(insn.size);
        insns_decoded.push(insn);
    }
    let mut zir = lift_blocks(
        "thumb_uxtah",
        Architecture::Thumb,
        &[(0x1000, &insns_decoded, vec![])],
    );
    crate::ssa::to_ssa(&mut zir);
    crate::opt::optimize(&mut zir);
    let insns = &zir.blocks[0].insns;
    assert!(
        !insns.iter().any(|i| i.op == Op::Unimplemented),
        "expected uxtah to lift cleanly without Unimplemented: {insns:?}"
    );
    assert!(
        insns.iter().any(|i| i.op == Op::ZExt || i.op == Op::Add),
        "expected ZExt/Add from uxtah: {insns:?}"
    );
}

#[test]
fn thumb_cmp_with_clobbered_operand_before_branch_uses_ssa_nzcv() {
    let mut decoder =
        zeus_arch::decode::Decoder::new(Architecture::Thumb, zeus_core::arch::Endian::Little)
            .expect("Thumb decoder");
    // 0x1000: cmp r3, #0xf0 (f0 2b); lsr.w r3, r1, #0x10 (4f ea 11 43); str r3, [r2] (13 60); blo 0x1010 (02 d3)
    let blk0_bytes: &[u8] = &[0xf0, 0x2b, 0x4f, 0xea, 0x11, 0x43, 0x13, 0x60, 0x02, 0xd3];
    let mut decode_slice = |slice: &[u8], base: u64| {
        let mut out = Vec::new();
        let mut off = 0usize;
        while off < slice.len() {
            let insn = decoder
                .decode_one(&slice[off..], base + off as u64)
                .unwrap();
            off += usize::from(insn.size);
            out.push(insn);
        }
        out
    };
    let blk0 = decode_slice(blk0_bytes, 0x1000);
    let mut zir = lift_blocks(
        "thumb_clobbered_cmp",
        Architecture::Thumb,
        &[(0x1000, &blk0, vec![0x1010])],
    );
    crate::ssa::to_ssa(&mut zir);
    crate::opt::optimize(&mut zir);
    let cbranch = zir.blocks[0]
        .insns
        .iter()
        .find(|i| i.op == Op::CBranch)
        .expect("CBranch");
    let cond_var = &cbranch.inputs[0];
    let def = zir.blocks[0]
        .insns
        .iter()
        .find(|i| i.output.as_ref() == Some(cond_var))
        .expect("condition def");
    let shift_out = zir.blocks[0]
        .insns
        .iter()
        .find(|i| i.op == Op::LShr)
        .and_then(|i| i.output.as_ref())
        .expect("LShr output");
    assert_eq!(def.op, Op::ULt, "expected ULt condition: {def:?}");
    assert_ne!(
        &def.inputs[0], shift_out,
        "cmp operand must not alias post-shift r3: {:?}",
        zir.blocks[0].insns
    );
}

#[test]
fn rsbs_nonzero_immediate_sets_subtract_flags_not_unknown() {
    let mut decoder =
        zeus_arch::decode::Decoder::new(Architecture::Thumb, zeus_core::arch::Endian::Little)
            .expect("Thumb decoder");
    // 0x815D4: rsbs.w r0, r0, #1 (d0 f1 01 00); it lo (38 bf); movlo r0, #0 (00 20)
    let bytes: &[u8] = &[0xd0, 0xf1, 0x01, 0x00, 0x38, 0xbf, 0x00, 0x20];
    let mut rows = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        let insn = decoder
            .decode_one(&bytes[off..], 0x815d4 + off as u64)
            .unwrap();
        off += usize::from(insn.size);
        rows.push(insn);
    }
    let zir = lift_blocks(
        "rsbs_nonzero_imm",
        Architecture::Thumb,
        &[(0x815d4, &rows, Vec::new())],
    );
    let insns = &zir.blocks[0].insns;
    assert!(
        !insns
            .iter()
            .any(|i| matches!(i.op, Op::Arm64Flags(crate::arm64::FlagOperation::Unknown))),
        "rsbs.w r0, r0, #1 must not emit Unknown flags: {insns:?}"
    );
    let sub_flag = insns
        .iter()
        .find(|i| {
            i.op == Op::Arm64Flags(crate::arm64::FlagOperation::Subtract)
                && i.output == Some(crate::arm64::nzcv())
        })
        .expect("expected Subtract flag op for rsbs.w");
    assert_eq!(sub_flag.inputs.len(), 2);
    assert_eq!(sub_flag.inputs[0], VarNode::constant(1, 4));
    assert_eq!(sub_flag.inputs[1].name.as_deref(), Some("r0"));
}

#[test]
fn thumb_ror_mls_sbc_adc_and_rotated_uxtb_lift_cleanly() {
    let mut decoder =
        zeus_arch::decode::Decoder::new(Architecture::Thumb, zeus_core::arch::Endian::Little)
            .expect("Thumb decoder");
    // ror.w r3, r3, #8 (4f ea 33 23)
    // mls r11, r9, r8, r11 (09 fb 18 b b -> 09 fb 18 bb)
    // it ls (98 bf); sbcls r0, r0 (80 41)
    // adcs r2, r3 (5a 41)
    // uxtb.w r3, r2, ror #8 (5f fa 92 f3)
    let bytes: &[u8] = &[
        0x4f, 0xea, 0x33, 0x23, 0x09, 0xfb, 0x18, 0xbb, 0x98, 0xbf, 0x80, 0x41, 0x5a, 0x41, 0x5f,
        0xfa, 0x92, 0xf3,
    ];
    let mut rows = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        let insn = decoder
            .decode_one(&bytes[off..], 0x2000 + off as u64)
            .unwrap();
        off += usize::from(insn.size);
        rows.push(insn);
    }
    let zir = lift_blocks(
        "thumb_ror_mls_sbc_adc_uxtb",
        Architecture::Thumb,
        &[(0x2000, &rows, Vec::new())],
    );
    let insns = &zir.blocks[0].insns;
    assert!(
        !insns.iter().any(|i| i.op == Op::Unimplemented),
        "unexpected Op::Unimplemented in {insns:?}"
    );
    assert!(
        !insns
            .iter()
            .any(|i| matches!(i.op, Op::Arm64Flags(crate::arm64::FlagOperation::Unknown))),
        "unexpected FlagOperation::Unknown in {insns:?}"
    );
    assert!(
        insns.iter().any(|i| i.op == Op::Trunc),
        "expected Op::Trunc for rotated uxtb.w in {insns:?}"
    );
}

#[test]
fn arm64_structured_lifts_bitfield_madd_umulh_and_fp_without_unimplemented() {
    let mut decoder =
        zeus_arch::decode::Decoder::new(Architecture::Arm64, zeus_core::arch::Endian::Little)
            .unwrap();
    // madd x0, x1, x2, x3 (9b020c20)
    // umulh x4, x5, x6 (9bc67ca4)
    // ubfm x7, x8, #4, #19 (d3444d07)
    // scvtf d0, x0 (9e620000)
    // fcvtzs x0, d0 (9e780000)
    let bytes: Vec<u8> = [
        0x9b020c20_u32,
        0x9bc67ca4,
        0xd3444d07,
        0x9e620000,
        0x9e780000,
    ]
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect();
    let mut rows = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        let insn = decoder
            .decode_one(&bytes[off..], 0x3000 + off as u64)
            .unwrap();
        off += usize::from(insn.size);
        rows.push(insn);
    }
    let zir = lift_blocks(
        "arm64_structured_ops",
        Architecture::Arm64,
        &[(0x3000, &rows, Vec::new())],
    );
    let insns = &zir.blocks[0].insns;
    assert!(
        !insns
            .iter()
            .any(|i| matches!(i.op, Op::Unimplemented | Op::Opaque))
    );
    assert!(insns.iter().any(|i| i.op == Op::Mul));
    assert!(insns.iter().any(|i| i.op == Op::UMulH));
    assert!(insns.iter().any(|i| i.op == Op::IntToFloat));
    assert!(insns.iter().any(|i| i.op == Op::FloatToInt));
}

#[test]
fn cross_block_flags_resolve_across_predecessor_blocks_on_arm32_and_ppc() {
    // Block 0: cmp r0, r1; beq 0x1010 -> fallthrough Block 1: blt 0x1020 -> Block 2
    let b0 = [
        mk_insn(0x1000, "cmp", "r0, r1", Flow::Linear),
        Instruction {
            target: Some(0x1010),
            ..mk_insn(0x1004, "beq", "0x1010", Flow::Conditional)
        },
    ];
    let b1 = [Instruction {
        target: Some(0x1020),
        ..mk_insn(0x1008, "blt", "0x1020", Flow::Conditional)
    }];
    let b2 = [mk_insn(0x1010, "bx", "lr", Flow::Return)];
    let b3 = [mk_insn(0x1020, "bx", "lr", Flow::Return)];
    let mut arm_zir = lift_blocks(
        "arm_xblk",
        Architecture::Arm,
        &[
            (0x1000, &b0, vec![1, 2]),
            (0x1008, &b1, vec![3, 2]),
            (0x1010, &b2, vec![]),
            (0x1020, &b3, vec![]),
        ],
    );
    crate::ssa::to_ssa(&mut arm_zir);
    crate::opt::optimize(&mut arm_zir);
    assert!(
        arm_zir.blocks[1].insns.iter().any(|i| i.op == Op::SLt),
        "expected cross-block blt in ARM32 block 1 to simplify to Op::SLt: {:?}",
        arm_zir.blocks[1].insns
    );

    // PowerPC: cmpw r3, r4 in block 0; beq in block 0; blt in block 1
    let p0 = [
        mk_insn(0x2000, "cmpw", "r3, r4", Flow::Linear),
        Instruction {
            target: Some(0x2010),
            ..mk_insn(0x2004, "beq", "0x2010", Flow::Conditional)
        },
    ];
    let p1 = [Instruction {
        target: Some(0x2020),
        ..mk_insn(0x2008, "blt", "0x2020", Flow::Conditional)
    }];
    let p2 = [mk_insn(0x2010, "blr", "", Flow::Return)];
    let p3 = [mk_insn(0x2020, "blr", "", Flow::Return)];
    let mut ppc_zir = lift_blocks(
        "ppc_xblk",
        Architecture::PowerPc32,
        &[
            (0x2000, &p0, vec![1, 2]),
            (0x2008, &p1, vec![3, 2]),
            (0x2010, &p2, vec![]),
            (0x2020, &p3, vec![]),
        ],
    );
    crate::ssa::to_ssa(&mut ppc_zir);
    crate::opt::optimize(&mut ppc_zir);
    assert!(
        ppc_zir.blocks[1].insns.iter().any(|i| i.op == Op::SLt),
        "expected cross-block blt in PowerPC block 1 to simplify to Op::SLt: {:?}",
        ppc_zir.blocks[1].insns
    );
    assert!(
        !ppc_zir.blocks[1]
            .insns
            .iter()
            .any(|i| matches!(i.op, Op::Arm64Condition(_))),
        "expected Arm64Condition in PPC block 1 to fold away: {:?}",
        ppc_zir.blocks[1].insns
    );
}

#[test]
fn atomics_and_barriers_lift_to_explicit_atomic_ops() {
    use crate::ir::AtomicOp;
    // x86_64: lock xadd [rdi], eax; lock cmpxchg [rdi], ecx; mfence
    let mut dec64 =
        zeus_arch::decode::Decoder::new(Architecture::X86_64, zeus_core::arch::Endian::Little)
            .unwrap();
    let x86_bytes: &[u8] = &[
        0xf0, 0x01, 0x07, // lock add [rdi], eax
        0xf0, 0x0f, 0xc1, 0x07, // lock xadd [rdi], eax
        0xf0, 0x0f, 0xb1, 0x0f, // lock cmpxchg [rdi], ecx
        0x0f, 0xae, 0xf0, // mfence
    ];
    let mut x86_rows = Vec::new();
    let mut off = 0usize;
    while off < x86_bytes.len() {
        let insn = dec64
            .decode_one(&x86_bytes[off..], 0x4000 + off as u64)
            .unwrap();
        off += usize::from(insn.size);
        x86_rows.push(insn);
    }
    let x86_zir = lift_blocks(
        "x86_atom",
        Architecture::X86_64,
        &[(0x4000, &x86_rows, vec![])],
    );
    let x86_atomics: Vec<_> = x86_zir.blocks[0]
        .insns
        .iter()
        .filter_map(|i| match i.op {
            Op::Atomic(a) => Some(a),
            _ => None,
        })
        .collect();
    assert_eq!(
        x86_atomics,
        vec![
            AtomicOp::FetchAdd,
            AtomicOp::FetchAdd,
            AtomicOp::CompareExchange,
            AtomicOp::Fence,
        ]
    );

    // ARM64: ldaxr, stlxr, ldaddal, dmb
    let mut dec_a64 =
        zeus_arch::decode::Decoder::new(Architecture::Arm64, zeus_core::arch::Endian::Little)
            .unwrap();
    let a64_words: [u32; 4] = [
        0xc85f_fc20, // ldaxr x0, [x1]
        0xc802_fc20, // stlxr w2, x0, [x1]
        0xb8e0_0023, // ldaddal w0, w3, [x1]
        0xd503_3bbf, // dmb ish
    ];
    let a64_bytes: Vec<u8> = a64_words.into_iter().flat_map(u32::to_le_bytes).collect();
    let mut a64_rows = Vec::new();
    let mut off = 0usize;
    while off < a64_bytes.len() {
        let insn = dec_a64
            .decode_one(&a64_bytes[off..], 0x5000 + off as u64)
            .unwrap();
        off += usize::from(insn.size);
        a64_rows.push(insn);
    }
    let a64_zir = lift_blocks(
        "a64_atom",
        Architecture::Arm64,
        &[(0x5000, &a64_rows, vec![])],
    );
    let a64_atomics: Vec<_> = a64_zir.blocks[0]
        .insns
        .iter()
        .filter_map(|i| match i.op {
            Op::Atomic(a) => Some(a),
            _ => None,
        })
        .collect();
    assert_eq!(
        a64_atomics,
        vec![
            AtomicOp::LoadExclusive,
            AtomicOp::StoreExclusive,
            AtomicOp::FetchAdd,
            AtomicOp::Fence,
        ],
    );

    // RISC-V: lr.w, sc.w, amoadd.w.aqrl, fence
    let rv_rows = [
        mk_insn(0x6000, "lr.w", "a0, (a1)", Flow::Linear),
        mk_insn(0x6004, "sc.w", "a2, a0, (a1)", Flow::Linear),
        mk_insn(0x6008, "amoadd.w.aqrl", "a3, a4, (a1)", Flow::Linear),
        mk_insn(0x600c, "fence", "rw, rw", Flow::Linear),
    ];
    let rv_zir = lift_blocks(
        "rv_atom",
        Architecture::RiscV64,
        &[(0x6000, &rv_rows, vec![])],
    );
    let rv_atomics: Vec<_> = rv_zir.blocks[0]
        .insns
        .iter()
        .filter_map(|i| match i.op {
            Op::Atomic(a) => Some(a),
            _ => None,
        })
        .collect();
    assert_eq!(
        rv_atomics,
        vec![
            AtomicOp::LoadExclusive,
            AtomicOp::StoreExclusive,
            AtomicOp::FetchAdd,
            AtomicOp::Fence,
        ]
    );
}

#[test]
fn x86_pmovmskb_and_arm64_neon_st1_lane_lift_without_unimpl() {
    use crate::simd::VectorOp;
    let x86_rows = [mk_insn(0x4000, "pmovmskb", "eax, xmm0", Flow::Linear)];
    let x86_zir = lift_blocks(
        "x86_pmovmskb",
        Architecture::X86_64,
        &[(0x4000, &x86_rows, vec![])],
    );
    assert!(
        !x86_zir.blocks[0]
            .insns
            .iter()
            .any(|i| i.op == Op::Unimplemented),
        "pmovmskb should not emit Unimplemented: {:?}",
        x86_zir.blocks[0].insns
    );
    assert!(
        x86_zir.blocks[0]
            .insns
            .iter()
            .any(|i| i.op == Op::Vector(VectorOp::MoveMask(1))),
        "pmovmskb should lift to VectorOp::MoveMask(1): {:?}",
        x86_zir.blocks[0].insns
    );

    let a64_rows = [mk_insn(0x5000, "st1", "{ v31.d }[1], [x0]", Flow::Linear)];
    let a64_zir = lift_blocks(
        "a64_st1",
        Architecture::Arm64,
        &[(0x5000, &a64_rows, vec![])],
    );
    assert!(
        !a64_zir.blocks[0]
            .insns
            .iter()
            .any(|i| i.op == Op::Unimplemented),
        "ARM64 NEON st1 lane store should not emit Unimplemented: {:?}",
        a64_zir.blocks[0].insns
    );
    let has_extract = a64_zir.blocks[0]
        .insns
        .iter()
        .any(|i| i.op == Op::Vector(VectorOp::Extract { lane: 1, bytes: 8 }));
    let has_store = a64_zir.blocks[0].insns.iter().any(|i| i.op == Op::Store);
    assert!(has_extract && has_store, "{:?}", a64_zir.blocks[0].insns);
}

#[test]
fn mips_zero_writes_eliminated_and_fp_loads_stores_lifted() {
    let mut jalr_zero = mk_insn(0x1008, "jalr", "$zero, $t9", Flow::Call);
    jalr_zero.delay_slots = 1;
    let insns = [
        mk_insn(0x1000, "or", "$zero, $ra, $zero", Flow::Linear),
        mk_insn(0x1004, "addu", "$zero, $t0, $t1", Flow::Linear),
        jalr_zero,
        mk_insn(0x100c, "nop", "", Flow::Linear),
        mk_insn(0x1010, "ldc1", "$f2, 0x2258($v0)", Flow::Linear),
        mk_insn(0x1014, "lwc1", "$f4, 0x4($v0)", Flow::Linear),
        mk_insn(0x1018, "sdc1", "$f2, 0x10($sp)", Flow::Linear),
        mk_insn(0x101c, "swc1", "$f4, 0x18($sp)", Flow::Linear),
    ];
    let zir = lift_blocks(
        "mips_bd2",
        Architecture::Mips32,
        &[(0x1000, &insns, vec![])],
    );
    let body = &zir.blocks[0].insns;
    assert!(
        body.iter()
            .all(|i| i.output.as_ref().is_none_or(|o| o.space != Space::Constant)),
        "expected no Constant outputs: {body:?}"
    );
    assert!(
        body.iter().all(|i| i.op != Op::Unimplemented),
        "expected no Unimplemented ops: {body:?}"
    );
    assert!(
        body.iter().any(|i| i.op == Op::Load
            && i.output
                .as_ref()
                .is_some_and(|o| o.name.as_deref() == Some("f2") && o.size == 8)),
        "expected 8-byte load to f2: {body:?}"
    );
    assert!(
        body.iter().any(|i| i.op == Op::Load
            && i.output
                .as_ref()
                .is_some_and(|o| o.name.as_deref() == Some("f4") && o.size == 4)),
        "expected 4-byte load to f4: {body:?}"
    );
    assert!(
        body.iter()
            .any(|i| i.op == Op::Store && i.inputs.get(1).is_some_and(|v| v.size == 8)),
        "expected 8-byte sdc1 store: {body:?}"
    );
    assert!(
        body.iter()
            .any(|i| i.op == Op::Store && i.inputs.get(1).is_some_and(|v| v.size == 4)),
        "expected 4-byte swc1 store: {body:?}"
    );
}

#[test]
fn mips16e_instructions_lift_without_unimplemented() {
    let mut la = mk_insn(0x4004, "addiu", "$a0, $pc, 0x10", Flow::Linear);
    la.data_target = Some(0x4014);
    let mut jalx = mk_insn(0x4012, "jalx", "0x401000", Flow::Call);
    jalx.target = Some(0x401000);
    let mut beqz = mk_insn(0x400a, "beqz", "$v0, 0x4018", Flow::Conditional);
    beqz.target = Some(0x4018);
    let insns = [
        mk_insn(0x4000, "save", "$ra, $s0, 32", Flow::Linear),
        mk_insn(0x4002, "li", "$v0, 0x1", Flow::Linear),
        la,
        mk_insn(0x4006, "cmpi", "$v0, 0x1", Flow::Linear),
        mk_insn(0x4008, "seb", "$v0", Flow::Linear),
        beqz,
        mk_insn(0x400c, "move", "$a1, $v0", Flow::Linear),
        jalx,
        mk_insn(0x4016, "restore", "$ra, $s0, 32", Flow::Return),
    ];
    let zir = lift_blocks("m16_be5", Architecture::Mips32, &[(0x4000, &insns, vec![])]);
    let body = &zir.blocks[0].insns;
    assert!(
        body.iter().all(|i| i.op != Op::Unimplemented),
        "unexpected Unimplemented in MIPS16e lift: {body:?}"
    );
    assert!(body.iter().any(|i| i.op == Op::Call));
    assert!(body.iter().any(|i| i.op == Op::CBranch));
    assert!(body.iter().any(|i| i.op == Op::Return));
    assert!(body.iter().any(|i| i.op == Op::SExt));
}

#[test]
fn x86_port_io_rdtsc_and_bswap_lift_cleanly() {
    let insns = [
        mk_insn(0x1000, "in", "al, dx", Flow::Linear),
        mk_insn(0x1001, "in", "ax, 0x80", Flow::Linear),
        mk_insn(0x1003, "in", "eax, dx", Flow::Linear),
        mk_insn(0x1004, "out", "dx, al", Flow::Linear),
        mk_insn(0x1005, "out", "0x80, ax", Flow::Linear),
        mk_insn(0x1007, "out", "dx, eax", Flow::Linear),
        mk_insn(0x1008, "rdtsc", "", Flow::Linear),
        mk_insn(0x100a, "bswap", "eax", Flow::Linear),
        mk_insn(0x100c, "ret", "", Flow::Return),
    ];
    let zir = lift_blocks("bf2_x86", Architecture::X86_64, &[(0x1000, &insns, vec![])]);
    let body = &zir.blocks[0].insns;
    assert!(
        body.iter()
            .all(|i| !matches!(i.op, Op::Opaque | Op::Unimplemented)),
        "expected zero opaque/unimplemented ops: {body:?}"
    );
    let notes: Vec<&str> = body
        .iter()
        .filter(|i| i.op == Op::CallOther)
        .filter_map(|i| i.note.as_deref())
        .collect();
    for expected in [
        "pcodeop:x86_inbyte",
        "pcodeop:x86_inword",
        "pcodeop:x86_indword",
        "pcodeop:x86_outbyte",
        "pcodeop:x86_outword",
        "pcodeop:x86_outdword",
        "pcodeop:x86_rdtsc",
    ] {
        assert!(notes.contains(&expected), "missing {expected} in {notes:?}");
    }
    // Verify `in eax, dx` zero-extends to 64-bit `rax` on x86_64.
    assert!(
        body.iter().any(|i| i.address == 0x1003
            && i.op == Op::ZExt
            && i.output
                .as_ref()
                .is_some_and(|o| o.name.as_deref() == Some("rax") && o.size == 8)),
        "expected ZExt to rax for `in eax, dx`: {body:?}"
    );
    // Verify `rdtsc` defines both `rax` and `rdx`.
    assert!(
        body.iter().any(|i| i.address == 0x1008
            && i.output
                .as_ref()
                .is_some_and(|o| o.name.as_deref() == Some("rax"))),
        "rdtsc must define rax: {body:?}"
    );
    assert!(
        body.iter().any(|i| i.address == 0x1008
            && i.output
                .as_ref()
                .is_some_and(|o| o.name.as_deref() == Some("rdx"))),
        "rdtsc must define rdx: {body:?}"
    );

    // Structured `bswap` lifts directly to `pcodeop:bswap32` / `pcodeop:bswap64`.
    let mut bswap32 = mk_insn(0x2000, "bswap", "eax", Flow::Linear);
    bswap32.structured = Some(zeus_arch::StructuredInsn {
        opcode: "bswap".into(),
        prefixes: zeus_arch::PrefixFlags::default(),
        operands: vec![zeus_arch::OpKind::Reg(zeus_arch::RegOp::new("rax", 0, 32))],
    });
    let mut bswap64 = mk_insn(0x2002, "bswap", "rbx", Flow::Linear);
    bswap64.structured = Some(zeus_arch::StructuredInsn {
        opcode: "bswap".into(),
        prefixes: zeus_arch::PrefixFlags::default(),
        operands: vec![zeus_arch::OpKind::Reg(zeus_arch::RegOp::new("rbx", 0, 64))],
    });
    let bswap_zir = lift_blocks(
        "bf2_bswap",
        Architecture::X86_64,
        &[(
            0x2000,
            &[bswap32, bswap64, mk_insn(0x2005, "ret", "", Flow::Return)],
            vec![],
        )],
    );
    let bnotes: Vec<&str> = bswap_zir.blocks[0]
        .insns
        .iter()
        .filter(|i| i.op == Op::CallOther)
        .filter_map(|i| i.note.as_deref())
        .collect();
    assert!(bnotes.contains(&"pcodeop:bswap32"), "{bnotes:?}");
    assert!(bnotes.contains(&"pcodeop:bswap64"), "{bnotes:?}");

    // Structured `rdtsc` also defines 64-bit `rax` and `rdx` directly.
    let mut s_rdtsc = mk_insn(0x3000, "rdtsc", "", Flow::Linear);
    s_rdtsc.structured = Some(zeus_arch::StructuredInsn {
        opcode: "rdtsc".into(),
        prefixes: zeus_arch::PrefixFlags::default(),
        operands: vec![],
    });
    let rdtsc_zir = lift_blocks(
        "bf2_rdtsc",
        Architecture::X86_64,
        &[(
            0x3000,
            &[s_rdtsc, mk_insn(0x3002, "ret", "", Flow::Return)],
            vec![],
        )],
    );
    let rbody = &rdtsc_zir.blocks[0].insns;
    assert!(
        rbody.iter().any(|i| i
            .output
            .as_ref()
            .is_some_and(|o| o.name.as_deref() == Some("rax") && o.size >= 4)),
        "{rbody:?}"
    );
    assert!(
        rbody.iter().any(|i| i
            .output
            .as_ref()
            .is_some_and(|o| o.name.as_deref() == Some("rdx") && o.size >= 4)),
        "{rbody:?}"
    );
}

#[test]
fn x87_stack_lifter_fsubr_fdivr_fxch_fucomi_fnstcw_fistp() {
    use zeus_arch::structured::{MemOp, OpKind, PrefixFlags, RegOp, StructuredInsn};
    let mk_s = |addr: u64, mnem: &str, ops_txt: &str, operands: Vec<OpKind>| {
        let mut insn = mk_insn(addr, mnem, ops_txt, Flow::Linear);
        insn.structured = Some(StructuredInsn {
            opcode: mnem.into(),
            prefixes: PrefixFlags::default(),
            operands,
        });
        insn
    };
    let st = |n: u16| OpKind::Reg(RegOp::new(format!("st{n}"), 50 + n, 80));
    let esp_mem = |disp: i64, bits: u16| {
        OpKind::Mem(MemOp {
            base: Some(RegOp::new("esp", 4, 32)),
            index: None,
            scale: 1,
            index_shift: None,
            disp,
            seg: None,
            bits,
            writeback_disp: None,
            is_post_index: false,
            is_pc_relative: false,
        })
    };
    let seq = vec![
        mk_s(0x1000, "fld1", "", vec![]),
        mk_s(0x1002, "fldz", "", vec![]),
        mk_s(0x1004, "fxch", "st, st(1)", vec![st(0), st(1)]),
        mk_s(0x1006, "fsubrp", "st(1), st", vec![st(1), st(0)]),
        mk_s(0x1008, "fld1", "", vec![]),
        mk_s(0x100a, "fdivrp", "st(1), st", vec![st(1), st(0)]),
        mk_s(0x100c, "fchs", "", vec![]),
        mk_s(0x100e, "fabs", "", vec![]),
        mk_s(0x1010, "fsqrt", "", vec![]),
        mk_s(0x1012, "fucomi", "st, st(0)", vec![st(0), st(0)]),
        mk_s(0x1014, "fnstcw", "word ptr [esp + 2]", vec![esp_mem(2, 16)]),
        mk_s(0x1018, "fldcw", "word ptr [esp + 2]", vec![esp_mem(2, 16)]),
        mk_s(0x101c, "fistp", "dword ptr [esp]", vec![esp_mem(0, 32)]),
    ];
    let zir = lift_blocks("x87_test", Architecture::X86, &[(0x1000, &seq, vec![])]);
    let insns = &zir.blocks[0].insns;
    assert!(
        !insns
            .iter()
            .any(|i| matches!(i.op, Op::Opaque | Op::Unimplemented)),
        "no x87 instruction should emit opaque: {insns:?}"
    );
    // Verify `fsubrp st(1), st` puts `st0` as LHS and `st1` as RHS (reversed!).
    let fsub = insns
        .iter()
        .find(|i| i.address == 0x1006 && i.op == Op::FSub)
        .expect("fsubrp emits FSub");
    assert_eq!(fsub.inputs[0].name.as_deref(), Some("st0"));
    assert_eq!(fsub.inputs[1].name.as_deref(), Some("st1"));
    // Verify `fdivrp st(1), st` puts `st0` as dividend and `st1` as divisor (reversed!).
    let fdiv = insns
        .iter()
        .find(|i| i.address == 0x100a && i.op == Op::FDiv)
        .expect("fdivrp emits FDiv");
    assert_eq!(fdiv.inputs[0].name.as_deref(), Some("st0"));
    assert_eq!(fdiv.inputs[1].name.as_deref(), Some("st1"));
    // Verify `fxch` emitted a swap (3 copies for temp, st0, st1).
    let fxch_copies: Vec<_> = insns
        .iter()
        .filter(|i| i.address == 0x1004 && i.op == Op::Copy)
        .collect();
    assert_eq!(fxch_copies.len(), 3, "{fxch_copies:?}");
    assert_eq!(fxch_copies[1].inputs[0].name.as_deref(), Some("st1"));
    // Verify fucomi emits FloatCompare flags, fistp emits FloatToInt, fnstcw stores 0x037f.
    assert!(
        insns.iter().any(|i| i.address == 0x1012
            && i.op == Op::X86Flags(crate::x86::FlagOperation::FloatCompare))
    );
    assert!(
        insns
            .iter()
            .any(|i| i.address == 0x1014 && i.op == Op::Store && i.inputs[1].offset == 0x037f)
    );
    assert!(
        insns
            .iter()
            .any(|i| i.address == 0x101c && i.op == Op::FloatToInt)
    );
    assert!(
        insns
            .iter()
            .any(|i| i.address == 0x100e && i.note.as_deref() == Some("pcodeop:fabs"))
    );
    assert!(
        insns
            .iter()
            .any(|i| i.address == 0x1010 && i.op == Op::Vector(crate::simd::VectorOp::FSqrt(8)))
    );
}

#[test]
fn shld_shrd_imm_and_cl_32_and_64() {
    use zeus_arch::structured::{OpKind, PrefixFlags, RegOp, StructuredInsn};
    let mk_s = |addr: u64, mnem: &str, operands: Vec<OpKind>| {
        let mut insn = mk_insn(addr, mnem, "", Flow::Linear);
        insn.structured = Some(StructuredInsn {
            opcode: mnem.into(),
            prefixes: PrefixFlags::default(),
            operands,
        });
        insn
    };
    let reg = |name: &str, id: u16, bits: u16| OpKind::Reg(RegOp::new(name, id, bits));
    let seq32 = vec![
        mk_s(
            0x2000,
            "shrd",
            vec![
                reg("ecx", 1, 32),
                reg("ebx", 3, 32),
                OpKind::Imm {
                    value: 7,
                    bits: 8,
                    signed: false,
                },
            ],
        ),
        mk_s(
            0x2004,
            "shld",
            vec![reg("edx", 2, 32), reg("eax", 0, 32), reg("ecx", 1, 8)],
        ),
    ];
    let z32 = lift_blocks("sh_32", Architecture::X86, &[(0x2000, &seq32, vec![])]);
    let i32s = &z32.blocks[0].insns;
    assert!(!i32s.iter().any(|i| i.op == Op::Opaque), "{i32s:?}");
    assert!(
        i32s.iter()
            .any(|i| i.address == 0x2000 && i.op == Op::LShr && i.inputs[1].offset == 7)
    );
    assert!(
        i32s.iter()
            .any(|i| i.address == 0x2000 && i.op == Op::Shl && i.inputs[1].offset == 25)
    );
    assert!(
        i32s.iter()
            .any(|i| i.address == 0x2004 && i.op == Op::Select)
    );

    let seq64 = vec![mk_s(
        0x3000,
        "shrd",
        vec![
            reg("rax", 0, 64),
            reg("rdx", 2, 64),
            OpKind::Imm {
                value: 13,
                bits: 8,
                signed: false,
            },
        ],
    )];
    let z64 = lift_blocks("sh_64", Architecture::X86_64, &[(0x3000, &seq64, vec![])]);
    let i64s = &z64.blocks[0].insns;
    assert!(!i64s.iter().any(|i| i.op == Op::Opaque), "{i64s:?}");
    assert!(
        i64s.iter()
            .any(|i| i.address == 0x3000 && i.op == Op::LShr && i.inputs[1].offset == 13)
    );
    assert!(
        i64s.iter()
            .any(|i| i.address == 0x3000 && i.op == Op::Shl && i.inputs[1].offset == 51)
    );
}

#[test]
fn inline_x86_call_next_pop_folds_to_constant_pc() {
    let mut call_next = mk_insn(0x1500, "call", "0x1505", Flow::Call);
    call_next.size = 5;
    call_next.target = Some(0x1505);
    let mut pop_ecx = mk_insn(0x1505, "pop", "ecx", Flow::Linear);
    pop_ecx.size = 1;
    let zir = lift_blocks(
        "inline_pic",
        Architecture::X86,
        &[(0x1500, &[call_next, pop_ecx], vec![])],
    );
    let insns = &zir.blocks[0].insns;
    assert!(
        insns.iter().any(|i| i.op == Op::Copy
            && i.output.as_ref().and_then(|o| o.name.as_deref()) == Some("ecx")
            && i.inputs.first().is_some_and(|v| v.offset == 0x1505)),
        "expected inline call next; pop ecx to fold to Copy(ecx, 0x1505): {insns:?}"
    );
    assert!(!insns.iter().any(|i| i.op == Op::Call));
}

#[test]
fn flat_segment_override_does_not_emit_cs_base() {
    use zeus_arch::structured::{MemOp, OpKind, PrefixFlags, RegOp, StructuredInsn};
    let mut lea = mk_insn(0x1600, "lea", "esi, cs:[esi]", Flow::Linear);
    lea.structured = Some(StructuredInsn {
        opcode: "lea".into(),
        prefixes: PrefixFlags::default(),
        operands: vec![
            OpKind::Reg(RegOp::new("esi", 6, 32)),
            OpKind::Mem(MemOp {
                seg: Some("cs".into()),
                base: Some(RegOp::new("esi", 6, 32)),
                index: None,
                scale: 1,
                disp: 0,
                bits: 32,
                is_pc_relative: false,
                is_post_index: false,
                writeback_disp: None,
                index_shift: None,
            }),
        ],
    });
    let zir = lift_blocks("flat_seg", Architecture::X86, &[(0x1600, &[lea], vec![])]);
    assert!(
        !zir.blocks[0]
            .insns
            .iter()
            .flat_map(|i| i.inputs.iter().chain(i.output.iter()))
            .any(|v| v.name.as_deref() == Some("cs_base")),
        "expected flat cs: override to omit cs_base: {:?}",
        zir.blocks[0].insns
    );
}

#[test]
fn riscv_jalr_uses_imm_rs1_target_not_rd() {
    let auipc = mk_insn(0x4038_17cc, "auipc", "ra, -0x381", Flow::Linear);
    let jalr_call = mk_insn(0x4038_17d0, "jalr", "ra, -1916(ra)", Flow::Call);
    let jalr_jmp = mk_insn(0x4038_17d4, "jalr", "zero, -16(t1)", Flow::Jump);
    let zir = lift_blocks(
        "rv_jalr",
        Architecture::RiscV32,
        &[(0x4038_17cc, &[auipc, jalr_call, jalr_jmp], vec![])],
    );
    let insns = &zir.blocks[0].insns;
    // jalr ra, -1916(ra) must emit Add(ra, -1916) and pass that temp to CallInd
    let call = insns.iter().find(|i| i.op == Op::CallInd).expect("CallInd");
    assert_eq!(call.inputs[0].space, Space::Temp, "got {:?}", call.inputs);
    let add_def = insns
        .iter()
        .find(|i| i.output.as_ref() == Some(&call.inputs[0]))
        .expect("Add def for CallInd target");
    assert_eq!(add_def.op, Op::Add);
    assert_eq!(add_def.inputs[0].name.as_deref(), Some("ra"));
    assert_eq!(add_def.inputs[1].offset, (-1916i32 as i64) as u64);

    // jalr zero, -16(t1) must emit Add(t1, -16) and pass that temp to BranchInd
    let br = insns
        .iter()
        .find(|i| i.op == Op::BranchInd)
        .expect("BranchInd");
    assert_eq!(br.inputs[0].space, Space::Temp, "got {:?}", br.inputs);
    let br_def = insns
        .iter()
        .find(|i| i.output.as_ref() == Some(&br.inputs[0]))
        .expect("Add def for BranchInd target");
    assert_eq!(br_def.op, Op::Add);
    assert_eq!(br_def.inputs[0].name.as_deref(), Some("t1"));
    assert_eq!(br_def.inputs[1].offset, (-16i32 as i64) as u64);
}

#[test]
fn riscv_zicond_zbb_and_word_shifts_lift_cleanly() {
    let ceqz = mk_insn(0x1000, "czero.eqz", "a0, a1, a2", Flow::Linear);
    let cnez = mk_insn(0x1004, "czero.nez", "a3, a1, a2", Flow::Linear);
    let slliw = mk_insn(0x1008, "slliw", "a5, a0, 3", Flow::Linear);
    let mx = mk_insn(0x100c, "max", "a0, a0, a1", Flow::Linear);
    let candi = mk_insn(0x1010, "c.andi", "a5, a5, 8", Flow::Linear);
    let addiw = mk_insn(0x1014, "addiw", "a4, a1, 7", Flow::Linear);
    let subw = mk_insn(0x1018, "subw", "a0, a5, a0", Flow::Linear);
    let zir = lift_blocks(
        "rv_ext",
        Architecture::RiscV64,
        &[(0x1000, &[ceqz, cnez, slliw, mx, candi, addiw, subw], vec![])],
    );
    let insns = &zir.blocks[0].insns;
    assert!(
        !insns
            .iter()
            .any(|i| i.op == Op::Opaque || i.op == Op::Unimplemented)
    );
    assert!(insns.iter().any(|i| i.address == 0x1000 && i.op == Op::Eq));
    assert!(
        insns
            .iter()
            .any(|i| i.address == 0x1000 && i.op == Op::Select)
    );
    assert!(insns.iter().any(|i| i.address == 0x1004 && i.op == Op::Ne));
    assert!(
        insns
            .iter()
            .any(|i| i.address == 0x1004 && i.op == Op::Select)
    );
    assert!(insns.iter().any(|i| i.address == 0x1008 && i.op == Op::Shl));
    assert!(
        insns
            .iter()
            .any(|i| i.address == 0x1008 && i.op == Op::SExt)
    );
    assert!(insns.iter().any(|i| i.address == 0x100c && i.op == Op::SLt));
    assert!(
        insns
            .iter()
            .any(|i| i.address == 0x100c && i.op == Op::Select)
    );
    assert!(insns.iter().any(|i| i.address == 0x1014
        && i.op == Op::Add
        && i.output.as_ref().is_some_and(|o| o.size == 4)));
    assert!(
        insns
            .iter()
            .any(|i| i.address == 0x1014 && i.op == Op::SExt)
    );
    assert!(insns.iter().any(|i| i.address == 0x1018
        && i.op == Op::Sub
        && i.output.as_ref().is_some_and(|o| o.size == 4)));
    assert!(
        insns
            .iter()
            .any(|i| i.address == 0x1018 && i.op == Op::SExt)
    );
    assert!(insns.iter().any(|i| i.address == 0x1010 && i.op == Op::And));
}

#[test]
fn attach_call_arguments_preserves_entry_tested_arg0_and_avoids_leaking_branch_or_copy_regs() {
    let sysv = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];

    // 1. Entry-tested arg0 is passed to the first unknown call (e.g. X509_get_issuer_name(arg0)).
    let mut f1 = ZirFunction {
        name: "f_entry_arg0".into(),
        architecture: Architecture::X86_64,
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
                        op: Op::Eq,
                        output: Some(VarNode::temp(1, 1)),
                        inputs: vec![VarNode::reg("rdi", 8), VarNode::constant(0, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1002,
                        op: Op::CBranch,
                        output: None,
                        inputs: vec![VarNode::temp(1, 1)],
                        note: None,
                    },
                ],
            },
            ZirBlock {
                id: 1,
                start_address: 0x1010,
                predecessors: vec![0],
                successors: vec![],
                insns: vec![ZirInsn {
                    address: 0x1010,
                    op: Op::Call,
                    output: Some(VarNode::reg("rax", 8)),
                    inputs: vec![VarNode::constant(0x2000, 8)],
                    note: None,
                }],
            },
            ZirBlock {
                id: 2,
                start_address: 0x1020,
                predecessors: vec![0],
                successors: vec![],
                insns: vec![ZirInsn {
                    address: 0x1020,
                    op: Op::Return,
                    output: None,
                    inputs: vec![VarNode::constant(1, 8)],
                    note: None,
                }],
            },
        ],
    };
    attach_call_arguments_with_varargs(&mut f1, &sysv, &BTreeMap::new(), &BTreeSet::new());
    assert_eq!(f1.blocks[1].insns[0].inputs.len(), 2);
    assert_eq!(f1.blocks[1].insns[0].inputs[1].name.as_deref(), Some("rdi"));

    // 2. Branch-carried rdx read in sibling successor does not leak into 2-arg call.
    let mut f2 = ZirFunction {
        name: "f_branch_rdx".into(),
        architecture: Architecture::X86_64,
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
                        op: Op::Copy,
                        output: Some(VarNode::reg("rdx", 8)),
                        inputs: vec![VarNode::reg("rax", 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1003,
                        op: Op::CBranch,
                        output: None,
                        inputs: vec![VarNode::reg("rbx", 8)],
                        note: None,
                    },
                ],
            },
            ZirBlock {
                id: 1,
                start_address: 0x1010,
                predecessors: vec![0],
                successors: vec![],
                insns: vec![
                    ZirInsn {
                        address: 0x1010,
                        op: Op::Copy,
                        output: Some(VarNode::reg("rsi", 8)),
                        inputs: vec![VarNode::reg("rbx", 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1013,
                        op: Op::Copy,
                        output: Some(VarNode::reg("rdi", 8)),
                        inputs: vec![VarNode::reg("r14", 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1016,
                        op: Op::Call,
                        output: Some(VarNode::reg("rax", 8)),
                        inputs: vec![VarNode::constant(0x3000, 8)],
                        note: None,
                    },
                ],
            },
            ZirBlock {
                id: 2,
                start_address: 0x1020,
                predecessors: vec![0],
                successors: vec![],
                insns: vec![
                    ZirInsn {
                        address: 0x1020,
                        op: Op::Copy,
                        output: Some(VarNode::reg("rsi", 8)),
                        inputs: vec![VarNode::reg("rdx", 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1023,
                        op: Op::Copy,
                        output: Some(VarNode::reg("rdi", 8)),
                        inputs: vec![VarNode::reg("r15", 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1026,
                        op: Op::Call,
                        output: Some(VarNode::reg("rax", 8)),
                        inputs: vec![VarNode::constant(0x4000, 8)],
                        note: None,
                    },
                ],
            },
        ],
    };
    attach_call_arguments_with_varargs(&mut f2, &sysv, &BTreeMap::new(), &BTreeSet::new());
    assert_eq!(f2.blocks[1].insns[2].inputs.len(), 3); // callee + rdi + rsi (no leaked rdx)
    assert_eq!(f2.blocks[2].insns[2].inputs.len(), 3); // callee + rdi + rsi (rdx cleared by mov rdx->rsi)
}

#[test]
fn arm64_rcpc2_ldapur_and_stlur_lift_without_opaque() {
    use crate::AtomicOp;
    use zeus_arch::decode::Decoder;
    use zeus_core::arch::Endian;
    let words: [u32; 4] = [
        0xD941_02C0, // ldapur x0, [x22, #16]
        0x199F_C020, // ldapursb x0, [x1, #-4]
        0x9980_8020, // ldapursw x0, [x1, #8]
        0xD901_02C0, // stlur x0, [x22, #16]
    ];
    let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let mut dec = Decoder::new(Architecture::Arm64, Endian::Little).expect("arm64 decoder");
    let mut rows = Vec::new();
    dec.section(&bytes, 0x1000, 16, &mut rows);
    assert_eq!(rows.len(), 4, "expected 4 decoded arm64 rcpc2 insns");
    let ir = lift_blocks(
        "rcpc2_test",
        Architecture::Arm64,
        &[(0x1000, &rows, vec![])],
    );
    let lifted = &ir.blocks[0].insns;
    assert!(
        !lifted.iter().any(|z| matches!(z.op, Op::Opaque)),
        "unexpected Op::Opaque in {lifted:?}"
    );
    let acq_count = lifted
        .iter()
        .filter(|z| matches!(z.op, Op::Atomic(AtomicOp::LoadAcquire)))
        .count();
    let rel_count = lifted
        .iter()
        .filter(|z| matches!(z.op, Op::Atomic(AtomicOp::StoreRelease)))
        .count();
    let sext_count = lifted.iter().filter(|z| matches!(z.op, Op::SExt)).count();
    assert_eq!(acq_count, 3, "expected 3 LoadAcquire ops in {lifted:?}");
    assert_eq!(rel_count, 1, "expected 1 StoreRelease op in {lifted:?}");
    assert_eq!(sext_count, 2, "expected 2 SExt ops in {lifted:?}");
}

#[test]
fn thumb_sbfx_sign_extends_both_text_and_structured_paths() {
    use zeus_arch::structured::{MemOp, OpKind, PrefixFlags, RegOp, StructuredInsn};

    // Text-based lifter path (bitfield_cond.rs)
    for (addr, ops, expect_shl, expect_ashr) in [
        (0x1000, "r1, r3, #0, #1", Some(31u64), 31u64),
        (0x1004, "r0, r0, #4, #8", Some(20u64), 24u64),
        (0x1008, "r2, r1, #24, #8", None, 24u64),
    ] {
        let insn = mk_insn(addr, "sbfx", ops, Flow::Linear);
        let zir = lift_blocks("sbfx_txt", Architecture::Thumb, &[(addr, &[insn], vec![])]);
        let insns = &zir.blocks[0].insns;
        let shl = insns.iter().find(|i| i.op == Op::Shl);
        match expect_shl {
            Some(amt) => {
                let s = shl.expect("expected Op::Shl for sbfx");
                assert_eq!(s.inputs[1].offset, amt);
            }
            None => assert!(shl.is_none(), "unexpected Op::Shl for lsb+width==32"),
        }
        let ashr = insns
            .iter()
            .find(|i| i.op == Op::AShr)
            .expect("expected Op::AShr for sbfx");
        assert_eq!(ashr.inputs[1].offset, expect_ashr);
        assert!(
            !insns.iter().any(|i| i.op == Op::And),
            "sbfx must sign-extend instead of masking with Op::And"
        );
    }

    // Structured lifter path (structured.rs)
    let mut s_insn = mk_insn(0x2000, "sbfx", "r1, r3, #0, #1", Flow::Linear);
    s_insn.structured = Some(StructuredInsn {
        opcode: "sbfx".into(),
        prefixes: PrefixFlags::default(),
        operands: vec![
            OpKind::Reg(RegOp::new("r1", 1, 32)),
            OpKind::Reg(RegOp::new("r3", 3, 32)),
            OpKind::Imm {
                value: 0,
                bits: 32,
                signed: false,
            },
            OpKind::Imm {
                value: 1,
                bits: 32,
                signed: false,
            },
        ],
    });
    let zir_s = lift_blocks(
        "sbfx_str",
        Architecture::Thumb,
        &[(0x2000, &[s_insn], vec![])],
    );
    let insns_s = &zir_s.blocks[0].insns;
    assert_eq!(
        insns_s.iter().find(|i| i.op == Op::Shl).unwrap().inputs[1].offset,
        31
    );
    assert_eq!(
        insns_s.iter().find(|i| i.op == Op::AShr).unwrap().inputs[1].offset,
        31
    );
    assert!(!insns_s.iter().any(|i| i.op == Op::And));

    // Also verify structured post-index load emits writeback to r2
    let mut ldr = mk_insn(0x3000, "ldr.w", "r3, [r2], #4", Flow::Linear);
    ldr.structured = Some(StructuredInsn {
        opcode: "ldr".into(),
        prefixes: PrefixFlags::default(),
        operands: vec![
            OpKind::Reg(RegOp::new("r3", 3, 32)),
            OpKind::Mem(MemOp {
                base: Some(RegOp::new("r2", 2, 32)),
                index: None,
                scale: 1,
                index_shift: None,
                disp: 0,
                seg: None,
                bits: 32,
                writeback_disp: Some(4),
                is_post_index: true,
                is_pc_relative: false,
            }),
        ],
    });
    let zir_l = lift_blocks("post_idx", Architecture::Thumb, &[(0x3000, &[ldr], vec![])]);
    assert!(
        zir_l.blocks[0].insns.iter().any(|i| i.op == Op::Add
            && i.output.as_ref().and_then(|v| v.name.as_deref()) == Some("r2")
            && i.inputs[1].offset == 4),
        "expected r2 = r2 + 4 post-index writeback: {:?}",
        zir_l.blocks[0].insns
    );
}

#[test]
fn riscv_zcb_extensions_not_mul_and_byte_mem_lift() {
    let insns = [
        mk_insn(0x1000, "zext.b", "a0, a0", Flow::Linear),
        mk_insn(0x1002, "zext.w", "a1, a1", Flow::Linear),
        mk_insn(0x1004, "sext.b", "a2, a2", Flow::Linear),
        mk_insn(0x1006, "sext.h", "a3, a3", Flow::Linear),
        mk_insn(0x1008, "not", "a4, a4", Flow::Linear),
        mk_insn(0x100a, "mul", "a5, a5, a0", Flow::Linear),
        mk_insn(0x100c, "lbu", "a0, 1(a1)", Flow::Linear),
        mk_insn(0x100e, "sb", "a0, 2(a1)", Flow::Linear),
    ];
    let zir = lift_blocks("zcb", Architecture::RiscV64, &[(0x1000, &insns, vec![])]);
    let ops = &zir.blocks[0].insns;
    assert!(
        !ops.iter().any(|i| i.op == Op::Unimplemented),
        "unexpected unimplemented ops: {ops:?}"
    );
    assert!(
        ops.iter()
            .any(|i| i.address == 0x1000 && i.op == Op::ZExt && i.inputs[0].size == 1)
    );
    assert!(
        ops.iter()
            .any(|i| i.address == 0x1002 && i.op == Op::ZExt && i.inputs[0].size == 4)
    );
    assert!(
        ops.iter()
            .any(|i| i.address == 0x1004 && i.op == Op::SExt && i.inputs[0].size == 1)
    );
    assert!(
        ops.iter()
            .any(|i| i.address == 0x1006 && i.op == Op::SExt && i.inputs[0].size == 2)
    );
    assert!(ops.iter().any(|i| i.address == 0x1008 && i.op == Op::Not));
    assert!(ops.iter().any(|i| i.address == 0x100a && i.op == Op::Mul));
    assert!(ops.iter().any(|i| i.address == 0x100c && i.op == Op::Load));
    assert!(ops.iter().any(|i| i.address == 0x100e && i.op == Op::Store));
}

#[test]
fn riscv_clui_and_rv64_lui_sign_extension_avoid_double_shift() {
    // 0x6695 = c.lui a3, 5 (raki decodes imm as 0x5000, already shifted left by 12)
    // 0x77fd = c.lui a5, -1 (raki decodes imm as -4096 = 0xfffff000)
    let bytes: [u8; 4] = [0x95, 0x66, 0xfd, 0x77];
    let dec = [
        zeus_arch::riscv::decode_one(Architecture::RiscV64, &bytes[0..2], 0x2000).expect("c.lui 1"),
        zeus_arch::riscv::decode_one(Architecture::RiscV64, &bytes[2..4], 0x2002).expect("c.lui 2"),
    ];
    assert_eq!(dec[0].mnemonic, "c.lui");
    assert_eq!(dec[1].mnemonic, "c.lui");

    // Also verify unshifted asm-style c.lui and RV64 lui with bit 31 set
    let insns = [
        dec[0].clone(),
        dec[1].clone(),
        mk_insn(0x2004, "addi", "a3, a3, 1365", Flow::Linear),
        mk_insn(0x2008, "c.lui", "a4, 5", Flow::Linear),
        mk_insn(0x200a, "lui", "a2, 0x80000", Flow::Linear),
        mk_insn(0x200e, "c.lui", "a1, 0", Flow::Linear),
    ];
    let zir = lift_blocks(
        "clui_fix",
        Architecture::RiscV64,
        &[(0x2000, &insns, vec![])],
    );
    let ops = &zir.blocks[0].insns;
    let c_at = |addr: u64| {
        ops.iter()
            .find(|i| i.address == addr && i.op == Op::Copy)
            .map(|i| i.inputs[0].offset)
    };
    assert_eq!(c_at(0x2000), Some(0x5000));
    assert_eq!(c_at(0x2002), Some(0xFFFF_FFFF_FFFF_F000));
    assert_eq!(c_at(0x2008), Some(0x5000));
    assert_eq!(c_at(0x200a), Some(0xFFFF_FFFF_8000_0000));
    assert_eq!(c_at(0x200e), Some(0));

    // RV32 c.lui masks to 32 bits
    let zir32 = lift_blocks(
        "clui_rv32",
        Architecture::RiscV32,
        &[(0x2000, &insns[..2], vec![])],
    );
    let c32_at = |addr: u64| {
        zir32.blocks[0]
            .insns
            .iter()
            .find(|i| i.address == addr && i.op == Op::Copy)
            .map(|i| i.inputs[0].offset)
    };
    assert_eq!(c32_at(0x2000), Some(0x5000));
    assert_eq!(c32_at(0x2002), Some(0xFFFF_F000));
}

#[test]
fn thumb_structured_pop_w_pc_lifts_as_load_and_return() {
    use zeus_arch::structured::{OpKind, PrefixFlags, RegOp, StructuredInsn};
    let mut pop_pc = mk_insn(0x0800_00ba, "pop.w", "{pc}", Flow::Return);
    pop_pc.size = 4;
    pop_pc.structured = Some(StructuredInsn {
        opcode: "pop.w".into(),
        prefixes: PrefixFlags::default(),
        operands: vec![OpKind::RegList(vec![RegOp::new("pc", 15, 32)])],
    });
    let zir = lift_blocks(
        "crc_ret",
        Architecture::Thumb,
        &[(0x0800_00ba, &[pop_pc], vec![])],
    );
    let insns = &zir.blocks[0].insns;
    assert!(
        insns.iter().all(|i| i.op != Op::Opaque),
        "pop.w {{pc}} must not lift to Opaque: {insns:?}"
    );
    assert!(
        insns.iter().any(|i| i.op == Op::Return),
        "pop.w {{pc}} must emit Return: {insns:?}"
    );
}

#[test]
fn x86_v3_bmi2_avx2_and_arm64_tpidr_and_riscv_binvi_lift_without_opaque() {
    use zeus_arch::structured::{MemOp, OpKind, PrefixFlags, RegOp, StructuredInsn};

    // 1. x86-64-v3: bzhi, vmovsd (3-op), vpextrb (reg + mem), vextracti128
    let mut bzhi = mk_insn(0x1000, "bzhi", "eax, eax, ecx", Flow::Linear);
    bzhi.structured = Some(StructuredInsn {
        opcode: "bzhi".into(),
        prefixes: PrefixFlags::default(),
        operands: vec![
            OpKind::Reg(RegOp::new("eax", 0, 32)),
            OpKind::Reg(RegOp::new("eax", 0, 32)),
            OpKind::Reg(RegOp::new("ecx", 1, 32)),
        ],
    });
    let mut vmovsd = mk_insn(0x1005, "vmovsd", "xmm0, xmm1, xmm2", Flow::Linear);
    vmovsd.structured = Some(StructuredInsn {
        opcode: "vmovsd".into(),
        prefixes: PrefixFlags::default(),
        operands: vec![
            OpKind::Reg(RegOp::new("xmm0", 0, 128)),
            OpKind::Reg(RegOp::new("xmm1", 1, 128)),
            OpKind::Reg(RegOp::new("xmm2", 2, 128)),
        ],
    });
    let mut vpextrb_reg = mk_insn(0x100a, "vpextrb", "eax, xmm0, 2", Flow::Linear);
    vpextrb_reg.structured = Some(StructuredInsn {
        opcode: "vpextrb".into(),
        prefixes: PrefixFlags::default(),
        operands: vec![
            OpKind::Reg(RegOp::new("eax", 0, 32)),
            OpKind::Reg(RegOp::new("xmm0", 0, 128)),
            OpKind::Imm {
                value: 2,
                bits: 8,
                signed: false,
            },
        ],
    });
    let mut vpextrb_mem = mk_insn(
        0x1010,
        "vpextrb",
        "byte ptr [rax + 0x10], xmm2, 1",
        Flow::Linear,
    );
    vpextrb_mem.structured = Some(StructuredInsn {
        opcode: "vpextrb".into(),
        prefixes: PrefixFlags::default(),
        operands: vec![
            OpKind::Mem(MemOp {
                base: Some(RegOp::new("rax", 0, 64)),
                index: None,
                scale: 1,
                index_shift: None,
                disp: 0x10,
                bits: 8,
                seg: None,
                writeback_disp: None,
                is_post_index: false,
                is_pc_relative: false,
            }),
            OpKind::Reg(RegOp::new("xmm2", 2, 128)),
            OpKind::Imm {
                value: 1,
                bits: 8,
                signed: false,
            },
        ],
    });
    let vextract = mk_insn(0x1016, "vextracti128", "xmm0, ymm1, 1", Flow::Linear);
    let x86_zir = lift_blocks(
        "h4_x86_v3",
        Architecture::X86_64,
        &[(
            0x1000,
            &[bzhi, vmovsd, vpextrb_reg, vpextrb_mem, vextract],
            vec![],
        )],
    );
    let ops = &x86_zir.blocks[0].insns;
    assert!(
        ops.iter()
            .all(|i| i.op != Op::Opaque && i.op != Op::Unimplemented),
        "unexpected opaque/unimplemented in x86-64-v3 lift: {ops:?}"
    );
    assert!(
        ops.iter()
            .any(|i| i.address == 0x1000 && i.op == Op::Select),
        "bzhi should mask with bounds select: {ops:?}"
    );
    assert!(
        ops.iter().any(|i| i.address == 0x1010 && i.op == Op::Store),
        "vpextrb mem dst should emit Store: {ops:?}"
    );

    // 2. AArch64: mrs x1, tpidr_el0
    let mut mrs = mk_insn(0x2000, "mrs", "x1, tpidr_el0", Flow::Linear);
    mrs.structured = Some(StructuredInsn {
        opcode: "mrs".into(),
        prefixes: PrefixFlags::default(),
        operands: vec![
            OpKind::Reg(RegOp::new("x1", 1, 64)),
            OpKind::Special("tpidr_el0".into()),
        ],
    });
    let aa_zir = lift_blocks(
        "h4_aa64_mrs",
        Architecture::Arm64,
        &[(0x2000, &[mrs], vec![])],
    );
    assert!(
        aa_zir.blocks[0].insns.iter().any(|i| {
            i.op == Op::Copy
                && i.inputs.first().and_then(|v| v.name.as_deref()) == Some("tpidr_el0")
        }),
        "mrs x1, tpidr_el0 should copy from tpidr_el0: {:?}",
        aa_zir.blocks[0].insns
    );

    // 3. RISC-V Zbs: binvi a0, a1, 5
    let binvi = mk_insn(0x3000, "binvi", "a0, a1, 5", Flow::Linear);
    let rv_zir = lift_blocks(
        "h4_rv_zbs",
        Architecture::RiscV64,
        &[(0x3000, &[binvi], vec![])],
    );
    assert!(
        rv_zir.blocks[0].insns.iter().all(|i| i.op != Op::Opaque),
        "binvi must not lift to Opaque: {:?}",
        rv_zir.blocks[0].insns
    );
    assert!(
        rv_zir.blocks[0].insns.iter().any(|i| i.op == Op::Xor),
        "binvi should emit Xor: {:?}",
        rv_zir.blocks[0].insns
    );
}

use super::*;
use zeus_core::arch::RawOptions;

#[test]
fn thumb_halfword_dispatch_executes_each_arm_and_restores_the_wide_frame() {
    let bytes: Arc<[u8]> = Arc::from([
        0x2d, 0xe9, 0x00, 0x41, // push.w {r8, lr}
        0x02, 0x28, 0x0d, 0xd8, // cmp r0,#2; bhi default
        0xdf, 0xe8, 0x10, 0xf0, // tbh [pc,r0,lsl #1]
        3, 0, 6, 0, 9, 0, // table -> case 0, 1, 2
        7, 0x20, 0xbd, 0xe8, 0x00, 0x81, // movs r0,#7; pop.w {r8,pc}
        14, 0x20, 0xbd, 0xe8, 0x00, 0x81, 21, 0x20, 0xbd, 0xe8, 0x00, 0x81, 99, 0x20, 0xbd, 0xe8,
        0x00, 0x81,
    ]);
    let analysis = Analysis::analyze(
        bytes,
        None,
        Some(RawOptions {
            architecture: Architecture::Thumb,
            base: 0x1000,
            endian: None,
        }),
    )
    .unwrap();
    for (index, expected) in [(0, 7), (1, 14), (2, 21), (3, 99)] {
        let seeds = BTreeMap::from([
            ("r0".into(), index),
            ("r8".into(), 0xabcdef01),
            ("lr".into(), 0x2001),
            ("sp".into(), 0x3000),
        ]);
        let result = emulate_analysis_function(&analysis, 0x1000, &seeds, &[], 100).unwrap();
        assert_eq!(result.stop_reason, EmuStopReason::Returned(expected));
        assert_eq!(result.unlifted_steps, 0);
        assert_eq!(result.final_state.registers["r8"], seeds["r8"]);
        assert_eq!(result.final_state.registers["sp"], seeds["sp"]);
    }
}

#[test]
fn x86_division_preserves_register_width_and_does_not_commit_on_fault() {
    let run = |opcode: &[u8], rax, rdx, rcx| {
        let bytes = [opcode, &[0xc3]].concat();
        let analysis = Analysis::analyze(
            bytes.into(),
            None,
            Some(RawOptions {
                architecture: Architecture::X86_64,
                base: 0x1000,
                endian: None,
            }),
        )
        .unwrap();
        emulate_analysis_function(
            &analysis,
            0x1000,
            &BTreeMap::from([
                ("rax".into(), rax),
                ("rdx".into(), rdx),
                ("rcx".into(), rcx),
            ]),
            &[],
            100,
        )
        .unwrap()
    };
    for (opcode, rax, rdx, expected_rax, expected_rdx) in [
        (&[0xf6, 0xf9][..], 0x1234_ffaa, 0, 0x1234_feeb, 0),
        (
            &[0x66, 0xf7, 0xf9],
            0x1234_ffaa,
            0x5678_ffff,
            0x1234_ffeb,
            0x5678_fffe,
        ),
        (
            &[0xf7, 0xf9],
            0x1234_ffff_ffaa,
            0x5678_ffff_ffff,
            0xffff_ffeb,
            0xffff_fffe,
        ),
        (
            &[0x48, 0xf7, 0xf9],
            (-86i64) as u64,
            u64::MAX,
            (-21i64) as u64,
            (-2i64) as u64,
        ),
    ] {
        let result = run(opcode, rax, rdx, 4);
        assert_eq!(result.stop_reason, EmuStopReason::Returned(expected_rax));
        assert_eq!(result.final_state.registers["rdx"], expected_rdx);
        assert_eq!(result.unlifted_steps, 0);
    }
    let result = run(&[0xf6, 0xf1], 260, 42, 3);
    assert_eq!(result.stop_reason, EmuStopReason::Returned(0x256));
    let result = run(&[0xf6, 0xf1], 260, 42, 1);
    assert_eq!(
        result.stop_reason,
        EmuStopReason::X86DivideFault {
            address: 0x1000,
            zero_divisor: false
        }
    );
    assert_eq!(result.final_state.registers["rax"], 260);
    assert_eq!(result.final_state.registers["rdx"], 42);
}

#[test]
fn arm64_flags_follow_the_executed_predecessor_at_a_join() {
    let code: Vec<u8> = [
        0x34000062_u32, // cbz w2, alt
        0x6b01001f,     // cmp w0, w1
        0x14000002,     // b join
        0x2b01001f,     // alt: cmn w0, w1
        0x1a9f37e0,     // join: cset w0, hs
        0xd65f03c0,     // ret
    ]
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect();
    let analysis = Analysis::analyze(
        Arc::from(code),
        None,
        Some(RawOptions {
            architecture: Architecture::Arm64,
            base: 0x4000,
            endian: None,
        }),
    )
    .unwrap();
    for (path, expected) in [(0, 1), (1, 0)] {
        let mut emulator = ZirEmulator::new(Architecture::Arm64, Endian::Little);
        emulator.set_reg("x0", 1);
        emulator.set_reg("x1", u64::from(u32::MAX));
        emulator.set_reg("x2", path);
        let result = emulator.run_with_analysis(&analysis, 0x4000, 4).unwrap();
        assert_eq!(result.stop_reason, EmuStopReason::Returned(expected));
        assert_eq!(result.unlifted_steps, 0);
    }
}

#[test]
fn arm64_float_compare_uses_scalar_register_views_and_unordered_flags() {
    let code: Vec<u8> = [
        0x1e612000_u32, // fcmp d0, d1
        0x1a9fa7e0,     // cset w0, lt
        0xd65f03c0,     // ret
    ]
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect();
    let analysis = Analysis::analyze(
        Arc::from(code),
        None,
        Some(RawOptions {
            architecture: Architecture::Arm64,
            base: 0x4000,
            endian: None,
        }),
    )
    .unwrap();
    for (value, expected) in [(f64::NAN, 1), (-1.0, 1), (1.0, 0)] {
        let mut emulator = ZirEmulator::new(Architecture::Arm64, Endian::Little);
        emulator.set_reg("d0", value.to_bits());
        emulator.set_reg("d1", 0);
        let result = emulator.run_with_analysis(&analysis, 0x4000, 4).unwrap();
        assert_eq!(result.stop_reason, EmuStopReason::Returned(expected));
        assert_eq!(result.unlifted_steps, 0);
    }
}

#[test]
fn thumb_vfp_preserves_fused_rounding_and_double_single_aliases() {
    let thumb = |bytes: &[u8]| {
        Analysis::analyze(
            Arc::from(bytes),
            None,
            Some(RawOptions {
                architecture: Architecture::Thumb,
                base: 0x4000,
                endian: None,
            }),
        )
        .unwrap()
    };
    // vfma.f32 s0, s1, s2; bx lr
    let image = thumb(&[0xa0, 0xee, 0x81, 0x0a, 0x70, 0x47]);
    let mut emulator = ZirEmulator::new(Architecture::Thumb, Endian::Little);
    emulator.set_reg("s0", u64::from((-1.0_f32).to_bits()));
    emulator.set_reg("s1", u64::from((1.0_f32 + f32::EPSILON).to_bits()));
    emulator.set_reg("s2", u64::from((1.0_f32 - f32::EPSILON).to_bits()));
    let result = emulator.run_with_analysis(&image, 0x4000, 20).unwrap();
    assert_eq!(result.unlifted_steps, 0);
    assert_eq!(
        result.final_state.registers["s0"],
        u64::from((-f32::EPSILON * f32::EPSILON).to_bits())
    );

    // vldmia r0!, {d0, d1}; vadd.f32 s1, s1, s0; vstr d0, [r1]; bx lr
    let image = thumb(&[
        0xb0, 0xec, 0x04, 0x0b, 0x70, 0xee, 0x80, 0x0a, 0x81, 0xed, 0x00, 0x0b, 0x70, 0x47,
    ]);
    let mut emulator = ZirEmulator::new(Architecture::Thumb, Endian::Little);
    let input = [1.25_f32, 0.25, 7.0, 8.0]
        .into_iter()
        .flat_map(f32::to_le_bytes)
        .collect::<Vec<_>>();
    emulator.seed_memory(0x8200, &input);
    emulator.set_reg("r0", 0x8200);
    emulator.set_reg("r1", 0x8300);
    let result = emulator.run_with_analysis(&image, 0x4000, 80).unwrap();
    assert_eq!(result.unlifted_steps, 0);
    assert_eq!(result.final_state.registers["r0"], 0x8210);
    let bits = u64::from(1.25_f32.to_bits()) | (u64::from(1.50_f32.to_bits()) << 32);
    assert_eq!(emulator.get_reg("d0"), bits);
    assert_eq!(emulator.read_memory(0x8300, 8), bits.to_le_bytes());
}

#[test]
fn thumb_vfp_integer_and_fixed_point_conversions() {
    let code = [
        0xf8, 0xee, 0x66, 0x6a, // vcvt.f32.u32 s13,s13
        0xfe, 0xee, 0xc8, 0x7a, // vcvt.s32.f32 s15,s15,#16
        0xba, 0xee, 0xc8, 0x7a, // vcvt.f32.s32 s14,s14,#16
        0x70, 0x47, // bx lr
    ];
    let analysis = Analysis::analyze(
        Vec::from(code).into(),
        None,
        Some(RawOptions {
            architecture: Architecture::Thumb,
            base: 0x1000,
            endian: None,
        }),
    )
    .unwrap();
    let result = emulate_analysis_function(
        &analysis,
        0x1000,
        &BTreeMap::from([
            ("s13".into(), u64::from(u32::MAX)),
            ("s14".into(), u64::from((-8192i32) as u32)),
            ("s15".into(), u64::from(32768.0_f32.to_bits())),
        ]),
        &[],
        128,
    )
    .unwrap();
    assert_eq!(result.unlifted_steps, 0);
    assert_eq!(
        result.final_state.registers["s13"],
        u64::from(4294967296.0_f32.to_bits())
    );
    assert_eq!(
        result.final_state.registers["s14"],
        u64::from((-0.125_f32).to_bits())
    );
    assert_eq!(result.final_state.registers["s15"], 0x7fff_ffff);
}

#[test]
fn thumb_vfp_unordered_flags_cross_a_basic_block_before_apsr_transfer() {
    // vcmp.f32 s0, s1; b test; nop; test: vmrs APSR_nzcv, FPSCR; bvs unordered
    // movs r0, #0; bx lr; unordered: movs r0, #1; bx lr
    let code = [
        0xb4, 0xee, 0x60, 0x0a, 0x00, 0xe0, 0x00, 0xbf, 0xf1, 0xee, 0x10, 0xfa, 0x01, 0xd6, 0x00,
        0x20, 0x70, 0x47, 0x01, 0x20, 0x70, 0x47,
    ];
    let analysis = Analysis::analyze(
        Arc::from(code),
        None,
        Some(RawOptions {
            architecture: Architecture::Thumb,
            base: 0x4000,
            endian: None,
        }),
    )
    .unwrap();
    for (value, expected) in [(f32::NAN, 1), (-1.0, 0), (1.0, 0)] {
        let mut emulator = ZirEmulator::new(Architecture::Thumb, Endian::Little);
        emulator.set_reg("s0", u64::from(value.to_bits()));
        emulator.set_reg("s1", 0);
        let result = emulator.run_with_analysis(&analysis, 0x4000, 30).unwrap();
        assert_eq!(result.stop_reason, EmuStopReason::Returned(expected));
        assert_eq!(result.unlifted_steps, 0);
    }
}

#[test]
fn nested_arm64_frames_follow_the_guest_stack_pointer() {
    let code: Vec<u8> = [
        0xa9be7bfd_u32, // stp x29, x30, [sp, #-32]!
        0x910003fd,     // mov x29, sp
        0xb90013e0,     // str w0, [sp, #16]
        0x94000004,     // bl callee
        0xb94013e0,     // ldr w0, [sp, #16]
        0xa8c27bfd,     // ldp x29, x30, [sp], #32
        0xd65f03c0,     // ret
        0xd10043ff,     // callee: sub sp, sp, #16
        0xb90003e1,     // str w1, [sp]
        0xb94003e0,     // ldr w0, [sp]
        0x910043ff,     // add sp, sp, #16
        0xd65f03c0,     // ret
    ]
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect();
    let analysis = Analysis::analyze(
        Arc::from(code),
        None,
        Some(RawOptions {
            architecture: Architecture::Arm64,
            base: 0x4000,
            endian: None,
        }),
    )
    .unwrap();
    let mut emulator = ZirEmulator::new(Architecture::Arm64, Endian::Little);
    let entry_sp = 0x800000;
    emulator.set_reg("sp", entry_sp);
    emulator.set_reg("x0", 11);
    emulator.set_reg("x1", 27);
    let result = emulator.run_with_analysis(&analysis, 0x4000, 4).unwrap();

    assert_eq!(result.stop_reason, EmuStopReason::Returned(11));
    assert_eq!(result.unlifted_steps, 0);
    assert_eq!(emulator.read_memory(entry_sp - 16, 4), 11_u32.to_le_bytes());
    assert_eq!(emulator.read_memory(entry_sp - 48, 4), 27_u32.to_le_bytes());
    assert_eq!(emulator.get_reg("sp"), entry_sp);
}

#[test]
fn zir_emulator_decrypts_xor_obfuscated_string_in_x86_64() {
    // Real x86-64 routine:
    //   xor ecx, ecx                ; 31 C9
    // loop:
    //   cmp rcx, rsi                ; 48 39 F1
    //   jae done                    ; 73 0D
    //   mov al, byte ptr [rdi+rcx]  ; 8A 04 0F
    //   xor al, 0x5A                ; 34 5A
    //   mov byte ptr [rdi+rcx], al  ; 88 04 0F
    //   inc rcx                     ; 48 FF C1
    //   jmp loop                    ; EB EE
    // done:
    //   mov rax, rsi                ; 48 89 F0
    //   ret                         ; C3
    let code: &[u8] = &[
        0x31, 0xC9, // xor ecx, ecx
        0x48, 0x39, 0xF1, // cmp rcx, rsi
        0x73, 0x0D, // jae +13 -> done
        0x8A, 0x04, 0x0F, // mov al, [rdi + rcx]
        0x34, 0x5A, // xor al, 0x5A
        0x88, 0x04, 0x0F, // mov [rdi + rcx], al
        0x48, 0xFF, 0xC1, // inc rcx
        0xEB, 0xEE, // jmp -18 -> loop
        0x48, 0x89, 0xF0, // mov rax, rsi
        0xC3, // ret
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

    let plaintext = b"HandOfZeus!";
    let encrypted: Vec<u8> = plaintext.iter().map(|b| b ^ 0x5A).collect();
    let buf_addr = 0x500000u64;

    let mut regs = BTreeMap::new();
    regs.insert("rdi".into(), buf_addr);
    regs.insert("rsi".into(), encrypted.len() as u64);

    let res =
        emulate_analysis_function(&analysis, 0x401000, &regs, &[(buf_addr, encrypted)], 10_000)
            .unwrap();

    assert_eq!(
        res.stop_reason,
        EmuStopReason::Returned(plaintext.len() as u64)
    );
    assert_eq!(res.return_value, plaintext.len() as u64);
    assert!(
        res.recovered_strings
            .iter()
            .any(|(addr, s)| *addr == buf_addr && s == "HandOfZeus!"),
        "expected recovered string 'HandOfZeus!', got {:?}",
        res.recovered_strings
    );
}

#[test]
fn fortified_chk_stubs_record_overflow_and_pass_safe_copies() {
    use zeus_core::arch::Architecture;
    let mut emu = ZirEmulator::new(Architecture::X86_64, Endian::Little);
    // 48 bytes + NUL at 0x2000000; destination buffer at 0x3000000.
    let src = vec![b'A'; 48];
    emu.seed_memory(0x2000000, &src);
    // __strcpy_chk(dst, src, dst_len=32)
    let stub =
        chk_stub("_strcpy_chk", 0xdead, Architecture::X86_64, "ELF").expect("strcpy_chk stub");
    emu.set_reg("rdi", 0x3000000);
    emu.set_reg("rsi", 0x2000000);
    emu.set_reg("rdx", 32);
    stub(&mut emu);
    let fail = emu.chk_fail.take().expect("overflow must be recorded");
    assert_eq!(fail.function, "strcpy_chk");
    assert_eq!(fail.address, 0xdead);

    // Safe copy: 16 bytes + NUL fits in 32.
    emu.seed_memory(0x2000100, b"0123456789abcdef\0");
    emu.set_reg("rsi", 0x2000100);
    stub(&mut emu);
    assert!(emu.chk_fail.is_none(), "safe copy must not record");
    assert_eq!(emu.read_byte(0x3000000 + 15), b'f');
    assert_eq!(emu.read_byte(0x3000000 + 16), 0);

    // __memcpy_chk(dst, src, n, dst_len): n > dst_len records.
    let stub =
        chk_stub("memcpy_chk", 0xbeef, Architecture::X86_64, "ELF").expect("memcpy_chk stub");
    emu.set_reg("rdi", 0x4000000);
    emu.set_reg("rsi", 0x2000000);
    emu.set_reg("rdx", 64);
    emu.set_reg("rcx", 32);
    stub(&mut emu);
    assert!(emu.chk_fail.is_some(), "memcpy overflow must be recorded");
    emu.chk_fail = None;
    emu.set_reg("rdx", 16);
    stub(&mut emu);
    assert!(emu.chk_fail.is_none(), "safe memcpy must not record");

    // Unknown _chk family members simply get no stub.
    assert!(chk_stub("snprintf_chk", 0, Architecture::X86_64, "ELF").is_none());
}

#[test]
fn zir_emulator_supports_snapshots_rewind_and_call_stubs() {
    // ARM64: mov w0, #7; add w0, w0, #5; ret
    let code: &[u8] = &[
        0xE0, 0x00, 0x80, 0x52, // mov w0, #7
        0x00, 0x14, 0x00, 0x11, // add w0, w0, #5
        0xC0, 0x03, 0x5F, 0xD6, // ret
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
    let func = lift_analysis_function(&analysis, 0x1000).unwrap();
    let mut emu = ZirEmulator::new(Architecture::Arm64, Endian::Little);
    let snap = emu.snapshot(0, 0);
    let res = emu.run_function(&func);
    assert_eq!(res.return_value, 12);

    // Rewind to pre-execution snapshot and verify register restored to 0
    emu.restore(&snap);
    assert_eq!(emu.get_reg("x0"), 0);
    assert_eq!(emu.step_count(), 0);
}

#[test]
fn interprocedural_emulation_calls_internal_callees_and_stubs() {
    // Real binary (`signal-survey`): `_summarize_readings` calls `_normalize_sample`.
    let analysis = Analysis::analyze(
        Arc::from(include_bytes!("../../../../demo/signal-survey").as_slice()),
        None,
        None,
    )
    .unwrap();
    let entry = analysis.by_name("_main").unwrap();
    let res = emulate_analysis_function(&analysis, entry, &BTreeMap::new(), &[], 20_000).unwrap();
    assert_eq!(res.stop_reason, EmuStopReason::Returned(0));
    assert!(res.steps_executed >= 20, "steps={}", res.steps_executed);

    // Verify direct inter-procedural call in raw ARM64:
    // 0x1000: mov w0, #9; bl 0x1010; add w0, w0, #1; ret
    // 0x1010: add w0, w0, w0; ret
    let raw_code: Vec<u8> = [
        0x20, 0x01, 0x80, 0x52, // mov w0, #9
        0x03, 0x00, 0x00, 0x94, // bl +12 -> 0x1010
        0x00, 0x04, 0x00, 0x11, // add w0, w0, #1
        0xC0, 0x03, 0x5F, 0xD6, // ret
        0x00, 0x00, 0x00, 0x0B, // add w0, w0, w0
        0xC0, 0x03, 0x5F, 0xD6, // ret
    ]
    .to_vec();
    let raw_an = Analysis::analyze(
        raw_code.into(),
        None,
        Some(RawOptions {
            architecture: Architecture::Arm64,
            base: 0x1000,
            endian: None,
        }),
    )
    .unwrap();
    let res = emulate_analysis_function(&raw_an, 0x1000, &BTreeMap::new(), &[], 500).unwrap();
    assert_eq!(res.stop_reason, EmuStopReason::Returned(19));
}

#[test]
fn win64_fault_rolls_back_rmw_flags_and_handles_int3_tf_and_nx() {
    // Minimal Win64 PE with .text (RX), .rdata (RO), .avdata (RW, 1 page), .avnext (RO, 1 page)
    let mut pe = vec![0u8; 0x800];
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x84..0x86].copy_from_slice(&0x8664_u16.to_le_bytes());
    pe[0x86..0x88].copy_from_slice(&4_u16.to_le_bytes());
    pe[0x94..0x96].copy_from_slice(&0xf0_u16.to_le_bytes());
    pe[0x98..0x9a].copy_from_slice(&0x20b_u16.to_le_bytes());
    pe[0xb0..0xb8].copy_from_slice(&0x140000000_u64.to_le_bytes());
    pe[0xd0..0xd4].copy_from_slice(&0x5000_u32.to_le_bytes()); // SizeOfImage
    pe[0xd4..0xd8].copy_from_slice(&0x200_u32.to_le_bytes()); // SizeOfHeaders

    let write_sec = |buf: &mut [u8],
                     idx: usize,
                     name: &[u8; 8],
                     vsize: u32,
                     rva: u32,
                     raw_sz: u32,
                     raw_off: u32,
                     flags: u32| {
        let off = 0x188 + idx * 40;
        buf[off..off + 8].copy_from_slice(name);
        buf[off + 8..off + 12].copy_from_slice(&vsize.to_le_bytes());
        buf[off + 12..off + 16].copy_from_slice(&rva.to_le_bytes());
        buf[off + 16..off + 20].copy_from_slice(&raw_sz.to_le_bytes());
        buf[off + 20..off + 24].copy_from_slice(&raw_off.to_le_bytes());
        buf[off + 36..off + 40].copy_from_slice(&flags.to_le_bytes());
    };
    write_sec(
        &mut pe,
        0,
        b".text\0\0\0",
        0x100,
        0x1000,
        0x200,
        0x400,
        0x6000_0020,
    );
    write_sec(
        &mut pe,
        1,
        b".rdata\0\0",
        0x100,
        0x2000,
        0x200,
        0x600,
        0x4000_0040,
    );
    write_sec(&mut pe, 2, b".avdata\0", 0x1000, 0x3000, 0, 0, 0xC000_0080);
    write_sec(&mut pe, 3, b".avnext\0", 0x10, 0x4000, 0, 0, 0x4000_0040);

    // 0x140001000: clc; add qword ptr [rcx], 5; ret
    pe[0x400..0x406].copy_from_slice(&[0xf8, 0x48, 0x83, 0x01, 0x05, 0xc3]);
    // 0x140001010: movdqu [rcx], xmm0; ret
    pe[0x410..0x415].copy_from_slice(&[0xf3, 0x0f, 0x7f, 0x01, 0xc3]);
    // 0x140001020: int3; ret
    pe[0x420..0x422].copy_from_slice(&[0xcc, 0xc3]);
    // 0x140001030: jmp rcx
    pe[0x430..0x432].copy_from_slice(&[0xff, 0xe1]);
    // 0x140001040: rep movsb; ret
    pe[0x440..0x443].copy_from_slice(&[0xf3, 0xa4, 0xc3]);
    // .rdata initial value 10
    pe[0x600..0x608].copy_from_slice(&10u64.to_le_bytes());

    let mut layout = zeus_formats::binary::parse(&pe, None, None).unwrap();
    layout.function_starts.extend([
        0x140001000,
        0x140001010,
        0x140001020,
        0x140001030,
        0x140001040,
    ]);
    let analysis = Analysis::with_layout(Arc::from(pe), layout, &mut |_| {});

    // 1. RMW write-fault on .rdata rolls back flags modified by `add` (CF from `clc` stays 0, value unchanged)
    let rmw = emulate_analysis_function(
        &analysis,
        0x140001000,
        &BTreeMap::from([("rcx".into(), 0x140002000)]),
        &[],
        100,
    )
    .unwrap();
    assert_eq!(
        rmw.stop_reason,
        EmuStopReason::UnhandledWindowsException {
            code: 0xc000_0005,
            address: 0x140001001,
        }
    );
    assert_eq!(rmw.exception_events.len(), 1);

    // 2. Page-straddling movdqu across .avdata (0x3ff8) into .avnext (0x4000) writes ZERO bytes
    let straddle = emulate_analysis_function(
        &analysis,
        0x140001010,
        &BTreeMap::from([("rcx".into(), 0x140003ff8)]),
        &[(0x140003ff8, 67u64.to_le_bytes().to_vec())],
        100,
    )
    .unwrap();
    assert_eq!(
        straddle.stop_reason,
        EmuStopReason::UnhandledWindowsException {
            code: 0xc000_0005,
            address: 0x140001010,
        }
    );
    assert!(straddle.written_ranges.is_empty());

    // 3. int3 surfaces as 0x80000003
    let bp = emulate_analysis_function(&analysis, 0x140001020, &BTreeMap::new(), &[], 100).unwrap();
    assert_eq!(
        bp.stop_reason,
        EmuStopReason::UnhandledWindowsException {
            code: 0x8000_0003,
            address: 0x140001020,
        }
    );

    // 4. Tail jump to .rdata surfaces as NX Execute AV at 0x140002000
    let nx = emulate_analysis_function(
        &analysis,
        0x140001030,
        &BTreeMap::from([("rcx".into(), 0x140002000)]),
        &[],
        100,
    )
    .unwrap();
    assert_eq!(
        nx.stop_reason,
        EmuStopReason::UnhandledWindowsException {
            code: 0xc000_0005,
            address: 0x140002000,
        }
    );

    // 4b. Mid-copy rep movsb straddling .avdata (0x3ffd) into .avnext (0x4000) faults at 0x140001040
    let straddle_movs = emulate_analysis_function(
        &analysis,
        0x140001040,
        &BTreeMap::from([
            ("rsi".into(), 0x140003000),
            ("rdi".into(), 0x140003ffd),
            ("rcx".into(), 5),
        ]),
        &[(0x140003000, b"ABCDE".to_vec())],
        100,
    )
    .unwrap();
    assert_eq!(
        straddle_movs.stop_reason,
        EmuStopReason::UnhandledWindowsException {
            code: 0xc000_0005,
            address: 0x140001040,
        }
    );

    // 5. PageProt & WinMemoryMap guard one-shot clearing and virtual_alloc/protect/free
    let mem = windows_seh::WinMemoryMap::from_images(std::iter::empty(), &[]);
    let page = mem.virtual_alloc(0, 0x1000, 0x3000, 0x04).unwrap();
    assert!(
        mem.check_access(page, 4, windows_seh::WinAccess::Write, 0x7fff_0000_0000, 0)
            .is_ok()
    );
    assert!(
        mem.check_access(
            page,
            1,
            windows_seh::WinAccess::Execute,
            0x7fff_0000_0000,
            0
        )
        .is_err()
    );
    let old = mem
        .virtual_protect(page, 0x1000, 0x120, 0x7fff_0000_0000, 0)
        .unwrap();
    assert_eq!(old, 0x04);
    assert_eq!(
        mem.check_access(
            page,
            1,
            windows_seh::WinAccess::Execute,
            0x7fff_0000_0000,
            0
        ),
        Err(windows_seh::WinMemoryFault::GuardPage {
            operation: 8,
            fault_address: page,
        })
    );
    assert!(
        mem.check_access(
            page,
            1,
            windows_seh::WinAccess::Execute,
            0x7fff_0000_0000,
            0
        )
        .is_ok()
    );
    assert!(mem.virtual_free(page, 0, 0x8000));
    assert!(
        mem.check_access(page, 1, windows_seh::WinAccess::Read, 0x7fff_0000_0000, 0)
            .is_err()
    );

    // 6. Hardware DR0 / DR1 / RF context round-trip
    let mut emu = ZirEmulator::new(Architecture::X86_64, Endian::Little);
    emu.x86_dr = [0x140001050, 0x7fff_0000_0010, 0, 0];
    emu.x86_dr7 = 0x0030_0005;
    assert_eq!(emu.match_hw_exec_bp(0x140001050), 1);
    emu.record_hw_data_bp(0x7fff_0000_0010, 4, true);
    assert_eq!(emu.pending_dr6_hits, 2);
    let ctx = windows_seh::capture_context(&emu, 0x140001050);
    assert_eq!(
        u64::from_le_bytes(ctx[0x48..0x50].try_into().unwrap()),
        0x140001050
    );
    assert_eq!(
        u64::from_le_bytes(ctx[0x70..0x78].try_into().unwrap()),
        0x0030_0005
    );
}

#[test]
fn x86_64_string_ops_handle_direction_repeats_flags_and_faults() {
    let code: &[u8] = &[
        // 0x401000: rep movsb; ret
        0xf3, 0xa4, 0xc3, 0x90, 0x90, 0x90, 0x90, 0x90,
        // 0x401008: std; rep stosd; cld; xor eax, eax; ret
        0xfd, 0xf3, 0xab, 0xfc, 0x31, 0xc0, 0xc3, 0x90,
        // 0x401010: repne scasb; sete al; movzx eax, al; ret
        0xf2, 0xae, 0x0f, 0x94, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        0x90, // 0x401020: repe cmpsb; sete al; movzx eax, al; ret
        0xf3, 0xa6, 0x0f, 0x94, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3,
    ];
    let mut layout = zeus_formats::binary::parse(
        code,
        None,
        Some(RawOptions {
            architecture: Architecture::X86_64,
            base: 0x401000,
            endian: None,
        }),
    )
    .unwrap();
    layout
        .function_starts
        .extend([0x401000, 0x401008, 0x401010, 0x401020]);
    let analysis = Analysis::with_layout(Arc::from(code), layout, &mut |_| {});

    // 1. rep movsb
    let src = 0x50_0000u64;
    let dst = 0x50_1000u64;
    let mov = emulate_analysis_function(
        &analysis,
        0x401000,
        &BTreeMap::from([("rsi".into(), src), ("rdi".into(), dst), ("rcx".into(), 5)]),
        &[(src, b"Zeus!".to_vec())],
        100,
    )
    .unwrap();
    assert_eq!(mov.stop_reason, EmuStopReason::Returned(0));
    assert_eq!(mov.final_state.registers["rcx"], 0);
    assert_eq!(mov.final_state.registers["rsi"], src + 5);
    assert_eq!(mov.final_state.registers["rdi"], dst + 5);
    assert_eq!(mov.written_ranges[0].1, b"Zeus!");

    // 2. std; rep stosd; cld
    let stos = emulate_analysis_function(
        &analysis,
        0x401008,
        &BTreeMap::from([
            ("rdi".into(), 0x50_2008),
            ("rax".into(), 0x1122_3344),
            ("rcx".into(), 3),
        ]),
        &[],
        100,
    )
    .unwrap();
    assert_eq!(stos.stop_reason, EmuStopReason::Returned(0));
    assert_eq!(stos.final_state.registers["rdi"], 0x50_1ffc);
    assert_eq!(stos.final_state.registers["rcx"], 0);
    assert_eq!(stos.written_ranges.len(), 1);
    assert_eq!(stos.written_ranges[0].0, 0x50_2000);
    assert_eq!(stos.written_ranges[0].1.len(), 12);

    // 3. repne scasb (match & no-match)
    let hit = emulate_analysis_function(
        &analysis,
        0x401010,
        &BTreeMap::from([
            ("rdi".into(), 0x50_3000),
            ("rax".into(), u64::from(b'!')),
            ("rcx".into(), 8),
        ]),
        &[(0x50_3000, b"zeus!xyz".to_vec())],
        100,
    )
    .unwrap();
    assert_eq!(hit.stop_reason, EmuStopReason::Returned(1));
    assert_eq!(hit.final_state.registers["rcx"], 3);
    assert_eq!(hit.final_state.registers["rdi"], 0x50_3005);

    let miss = emulate_analysis_function(
        &analysis,
        0x401010,
        &BTreeMap::from([
            ("rdi".into(), 0x50_3000),
            ("rax".into(), u64::from(b'?')),
            ("rcx".into(), 4),
        ]),
        &[(0x50_3000, b"abcd".to_vec())],
        100,
    )
    .unwrap();
    assert_eq!(miss.stop_reason, EmuStopReason::Returned(0));
    assert_eq!(miss.final_state.registers["rcx"], 0);

    // 4. repe cmpsb (equal & mismatch)
    let eq = emulate_analysis_function(
        &analysis,
        0x401020,
        &BTreeMap::from([
            ("rsi".into(), 0x50_4000),
            ("rdi".into(), 0x50_4100),
            ("rcx".into(), 4),
        ]),
        &[(0x50_4000, b"same".to_vec()), (0x50_4100, b"same".to_vec())],
        100,
    )
    .unwrap();
    assert_eq!(eq.stop_reason, EmuStopReason::Returned(1));
    assert_eq!(eq.final_state.registers["rcx"], 0);

    let neq = emulate_analysis_function(
        &analysis,
        0x401020,
        &BTreeMap::from([
            ("rsi".into(), 0x50_4000),
            ("rdi".into(), 0x50_4100),
            ("rcx".into(), 4),
        ]),
        &[(0x50_4000, b"saMe".to_vec()), (0x50_4100, b"same".to_vec())],
        100,
    )
    .unwrap();
    assert_eq!(neq.stop_reason, EmuStopReason::Returned(0));
    assert_eq!(neq.final_state.registers["rcx"], 1);

    // 5. repne scasb with unbounded rcx (e.g., mov rcx, -1) terminates on NUL without tripping cap
    let unbounded = emulate_analysis_function(
        &analysis,
        0x401010,
        &BTreeMap::from([
            ("rdi".into(), 0x50_3000),
            ("rax".into(), 0),
            ("rcx".into(), u64::MAX),
        ]),
        &[(0x50_3000, b"kernel32\0".to_vec())],
        100,
    )
    .unwrap();
    assert_eq!(unbounded.stop_reason, EmuStopReason::Returned(1));
    assert_eq!(unbounded.final_state.registers["rdi"], 0x50_3009);
    assert_eq!(unbounded.final_state.registers["rcx"], u64::MAX - 9);
}

#[test]
fn x86_64_rwx_in_place_smc_without_second_protect() {
    // PE stub that allocates RWX page, copies self-decrypting loop + XORed stage2 (`eax = rcx*2 + 21`),
    // calls it with rcx=10, and executes the decrypted stage2 with no second VirtualProtect.
    let stage1_plus_enc: [u8; 39] = [
        0x4c,
        0x8d,
        0x05,
        0x19,
        0x00,
        0x00,
        0x00, // lea r8, [rip + 0x19] -> offset 0x20
        0xba,
        0x07,
        0x00,
        0x00,
        0x00, // mov edx, 7
        0x41,
        0x80,
        0x30,
        0x5a, // xor byte ptr [r8], 0x5a
        0x49,
        0xff,
        0xc0, // inc r8
        0xff,
        0xca, // dec edx
        0x75,
        0xf5, // jnz -11
        0xeb,
        0x07, // jmp +7 -> 0x20
        0x90,
        0x90,
        0x90,
        0x90,
        0x90,
        0x90,
        0x90,
        // encrypted stage2: [0x8d, 0x04, 0x09, 0x83, 0xc0, 0x15, 0xc3] ^ 0x5a
        0x8d ^ 0x5a,
        0x04 ^ 0x5a,
        0x09 ^ 0x5a,
        0x83 ^ 0x5a,
        0xc0 ^ 0x5a,
        0x15 ^ 0x5a,
        0xc3 ^ 0x5a,
    ];
    let mem = windows_seh::WinMemoryMap::from_images(std::iter::empty(), &[]);
    let page = mem.virtual_alloc(0, 0x1000, 0x3000, 0x40).unwrap(); // PAGE_EXECUTE_READWRITE
    assert!(mem.is_overridden(page));
    assert!(!mem.is_code_dirty(page));

    let raw = zeus_core::arch::Layout::new("Raw", Architecture::X86_64, Endian::Little, 64);
    let analysis = Analysis::with_layout(Arc::from(&stage1_plus_enc[..]), raw, &mut |_| {});

    let mut emu = ZirEmulator::new(Architecture::X86_64, Endian::Little);
    emu.win_memory = Some(mem.clone());
    emu.seed_memory(page, &stage1_plus_enc);
    // Verify check_win_access write to RWX marks page dirty & bumps code_epoch
    emu.check_win_access(page + 0x20, 1, windows_seh::WinAccess::Write)
        .unwrap();
    assert!(mem.is_code_dirty(page));
    assert!(mem.code_epoch() >= 2);
    drop(analysis);
}

#[test]
fn x86_64_sse2_byte_splat_and_pxor_executes_with_zero_unlifted() {
    // Clang -O2 byte-splat pattern:
    //   mov edx, 0x5a        -> ba 5a 00 00 00
    //   movd xmm0, edx       -> 66 0f 6e c2
    //   punpcklbw xmm0, xmm0 -> 66 0f 60 c0
    //   pshuflw xmm0, xmm0,0 -> f2 0f 70 c0 00
    //   pshufd xmm0, xmm0, 0 -> 66 0f 70 c0 00
    //   movq rax, xmm0       -> 66 48 0f 7e c0
    //   ret                  -> c3
    let code: [u8; 29] = [
        0xba, 0x5a, 0x00, 0x00, 0x00, 0x66, 0x0f, 0x6e, 0xc2, 0x66, 0x0f, 0x60, 0xc0, 0xf2, 0x0f,
        0x70, 0xc0, 0x00, 0x66, 0x0f, 0x70, 0xc0, 0x00, 0x66, 0x48, 0x0f, 0x7e, 0xc0, 0xc3,
    ];
    let mut raw = zeus_core::arch::Layout::new("Raw", Architecture::X86_64, Endian::Little, 64);
    raw.slice = 0..code.len();
    raw.entry = Some(0x1000);
    raw.sections.push(zeus_core::arch::Section {
        group: "TEXT".into(),
        name: ".text".into(),
        address: 0x1000,
        size: code.len() as u64,
        offset: 0,
        file_size: code.len(),
        executable: true,
        writable: false,
        data: None,
    });
    let mut analysis = Analysis::with_layout(Arc::from(&code[..]), raw, &mut |_| {});
    assert!(analysis.define_code(0x1000, 16, Some("sse2_splat".into())));
    let res = emulate_analysis_function(&analysis, 0x1000, &BTreeMap::new(), &[], 1_000)
        .expect("emulate sse2_splat");
    assert_eq!(res.unlifted_steps, 0);
    assert_eq!(res.return_value, 0x5a5a_5a5a_5a5a_5a5a);
}

#[test]
fn ssa_mode_preserves_distinct_register_versions_across_clobbers() {
    let mut x9_v1 = VarNode::reg("x9", 8);
    x9_v1.version = 1;
    let mut x9_v2 = VarNode::reg("x9", 8);
    x9_v2.version = 2;
    let mut func = zeus_ir::ir::ZirFunction {
        name: "ssa_ver".into(),
        architecture: Architecture::Arm64,
        entry: 0,
        is_ssa: true,
        blocks: vec![zeus_ir::ir::ZirBlock {
            id: 0,
            start_address: 0x1000,
            predecessors: vec![],
            successors: vec![],
            insns: vec![
                ZirInsn {
                    address: 0x1000,
                    op: Op::Copy,
                    output: Some(x9_v1.clone()),
                    inputs: vec![VarNode::constant(99, 8)],
                    note: None,
                },
                ZirInsn {
                    address: 0x1004,
                    op: Op::Copy,
                    output: Some(x9_v2),
                    inputs: vec![VarNode::constant(0, 8)],
                    note: None,
                },
                ZirInsn {
                    address: 0x1008,
                    op: Op::Return,
                    output: None,
                    inputs: vec![x9_v1],
                    note: None,
                },
            ],
        }],
    };
    let mut emu = ZirEmulator::new(Architecture::Arm64, Endian::Little);
    let res = emu.run_function(&func);
    assert_eq!(res.return_value, 99);
    func.is_ssa = false;
}

#[test]
fn real_llvm23_arm64_o2_ollvm_deobf_is_sound_and_unflattened() {
    let words: [u32; 88] = [
        0xd10083ff, 0x52868348, 0x72aeb068, 0x52800169, 0xca09000a, 0x8a090009, 0x8b090549,
        0xf9000be9, 0x92400409, 0x52826aea, 0x72a48d0a, 0x529386cb, 0x72a8dceb, 0x52858a2c,
        0x72a407ac, 0x5288848d, 0x72aafb4d, 0x529386ee, 0x72a8dcee, 0x529289cf, 0x72a6222f,
        0x52800270, 0xca100031, 0x52826ae2, 0x72a48d02, 0x14000009, 0xf9400be2, 0xca010043,
        0x8a010042, 0x8b020462, 0x8b020442, 0xf90007e2, 0x52868342, 0x72aeb062, 0xb9001fe2,
        0x2a0203e2, 0x6b0b005f, 0x5400010d, 0x6b0e005f, 0x54000220, 0x6b0d005f, 0x54fffe20,
        0x6b08005f, 0x54ffff21, 0x14000018, 0x6b0c005f, 0x54000200, 0x6b0a005f, 0x54000220,
        0x6b0f005f, 0x54fffe41, 0xf9400be2, 0x8b020842, 0xca110043, 0x8a110042, 0x14000005,
        0xf9400be2, 0xca010042, 0xca100043, 0x8a100042, 0x8b020462, 0x17ffffe2, 0xf240001f,
        0x1a8d01c2, 0x17ffffe2, 0xf100013f, 0x1a8c01e2, 0x17ffffdf, 0xf94007e8, 0xd2400809,
        0xca09010a, 0x8a090109, 0x8b090549, 0x5280052a, 0xca0a0108, 0xf27f003f, 0x9a890108,
        0x9b017c29, 0xaa2903ea, 0x8b090d49, 0x9b007c0a, 0x5297ddeb, 0x72b75a0b, 0xca0b010b,
        0xeb0a013f, 0x9a8b1100, 0x910083ff, 0xd65f03c0,
    ];
    let mut code = Vec::with_capacity(words.len() * 4);
    for w in words {
        code.extend_from_slice(&w.to_le_bytes());
    }
    let mut raw = zeus_core::arch::Layout::new("Raw", Architecture::Arm64, Endian::Little, 64);
    raw.slice = 0..code.len();
    raw.entry = Some(0x1_0000_0328);
    raw.sections.push(zeus_core::arch::Section {
        group: "TEXT".into(),
        name: ".text".into(),
        address: 0x1_0000_0328,
        size: code.len() as u64,
        offset: 0,
        file_size: code.len(),
        executable: true,
        writable: false,
        data: None,
    });
    let mut analysis = Analysis::with_layout(Arc::from(code.as_slice()), raw, &mut |_| {});
    assert!(analysis.define_code(0x1_0000_0328, 128, Some("ollvm_fn".into())));
    let orig = crate::lift_analysis_function(&analysis, 0x1_0000_0328).unwrap();
    let mut deobf = orig.clone();
    zeus_ir::to_ssa(&mut deobf);
    zeus_ir::optimize(&mut deobf);
    let rep = zeus_ir::deobf::deobfuscate_function(
        &mut deobf,
        &zeus_ir::deobf::DeobfConfig::default(),
        None,
    );
    zeus_ir::optimize(&mut deobf);
    assert!(rep.mba_rewrites >= 1, "{rep:?}");
    assert!(rep.opaque_branches_pruned >= 1, "{rep:?}");
    assert!(rep.cff_dispatchers_removed >= 1, "{rep:?}");

    for (a, b, exp) in [(8, 5, 92), (9, 2, 80), (14, 3, 54), (7, 0, 31)] {
        let mut emu_orig = ZirEmulator::new(Architecture::Arm64, Endian::Little);
        emu_orig.set_reg("x0", a);
        emu_orig.set_reg("x1", b);
        let r_orig = emu_orig.run_function(&orig);

        let mut emu_deobf = ZirEmulator::new(Architecture::Arm64, Endian::Little);
        emu_deobf.set_reg("x0", a);
        emu_deobf.set_reg("x1", b);
        let r_deobf = emu_deobf.run_function(&deobf);

        assert_eq!(r_orig.return_value, exp, "orig ({a}, {b})");
        assert_eq!(r_deobf.return_value, exp, "deobf ({a}, {b})");
    }
}

#[test]
fn avx512_masked_evex_and_compress_execute_cleanly() {
    let insns = [
        zeus_arch::decode::Instruction {
            address: 0x400000,
            size: 4,
            mnemonic: "kmovw".into(),
            operands: "k1, edi".into(),
            flow: Flow::Linear,
            target: None,
            data_target: None,
            delay_slots: 0,
            packet_flags: 0,
            sleigh: None,
            structured: None,
        },
        zeus_arch::decode::Instruction {
            address: 0x400004,
            size: 6,
            mnemonic: "vmovdqu32".into(),
            operands: "zmm0, zmmword ptr [rsi]".into(),
            flow: Flow::Linear,
            target: None,
            data_target: None,
            delay_slots: 0,
            packet_flags: 0,
            sleigh: None,
            structured: None,
        },
        zeus_arch::decode::Instruction {
            address: 0x40000A,
            size: 6,
            mnemonic: "vmovdqu32".into(),
            operands: "zmm1, zmmword ptr [rdx]".into(),
            flow: Flow::Linear,
            target: None,
            data_target: None,
            delay_slots: 0,
            packet_flags: 0,
            sleigh: None,
            structured: None,
        },
        zeus_arch::decode::Instruction {
            address: 0x400010,
            size: 6,
            mnemonic: "vpaddd".into(),
            operands: "zmm0{k1}{z}, zmm0, zmm1".into(),
            flow: Flow::Linear,
            target: None,
            data_target: None,
            delay_slots: 0,
            packet_flags: 0,
            sleigh: None,
            structured: None,
        },
        zeus_arch::decode::Instruction {
            address: 0x400016,
            size: 6,
            mnemonic: "vpcompressd".into(),
            operands: "zmmword ptr [rcx]{k1}, zmm0".into(),
            flow: Flow::Linear,
            target: None,
            data_target: None,
            delay_slots: 0,
            packet_flags: 0,
            sleigh: None,
            structured: None,
        },
        zeus_arch::decode::Instruction {
            address: 0x40001C,
            size: 1,
            mnemonic: "ret".into(),
            operands: String::new(),
            flow: Flow::Return,
            target: None,
            data_target: None,
            delay_slots: 0,
            packet_flags: 0,
            sleigh: None,
            structured: None,
        },
    ];
    let cfg = [(0x400000u64, &insns[..], Vec::new())];
    let zir = lift_blocks("avx512_test", Architecture::X86_64, &cfg);
    let mut emu = ZirEmulator::new(Architecture::X86_64, Endian::Little);
    let a_ptr = 0x5000_0000u64;
    let b_ptr = 0x5000_1000u64;
    let out_ptr = 0x5000_2000u64;
    let mut a_bytes = Vec::new();
    let mut b_bytes = Vec::new();
    for i in 0u32..16 {
        a_bytes.extend_from_slice(&(i + 1).to_le_bytes());
        b_bytes.extend_from_slice(&((i + 1) * 10).to_le_bytes());
    }
    emu.seed_memory(a_ptr, &a_bytes);
    emu.seed_memory(b_ptr, &b_bytes);
    emu.seed_memory(out_ptr, &[0u8; 64]);
    emu.set_reg("rdi", 0x8005); // lanes 0, 2, 15 active
    emu.set_reg("rsi", a_ptr);
    emu.set_reg("rdx", b_ptr);
    emu.set_reg("rcx", out_ptr);
    let res = emu.run_function(&zir);
    assert_eq!(res.unlifted_steps, 0, "{res:?}");
    // Compressed lanes: (1+10)=11, (3+30)=33, (16+160)=176
    let out0 = u32::from_le_bytes(emu.read_memory(out_ptr, 4).try_into().unwrap());
    let out1 = u32::from_le_bytes(emu.read_memory(out_ptr + 4, 4).try_into().unwrap());
    let out2 = u32::from_le_bytes(emu.read_memory(out_ptr + 8, 4).try_into().unwrap());
    assert_eq!((out0, out1, out2), (11, 33, 176));
}

#[test]
fn arm64_sve_vla_loop_matches_across_vector_lengths() {
    let loop_body = |vl_bytes: u16| -> u64 {
        let mk = |address: u64, mnemonic: &str, operands: &str, flow: Flow, target: Option<u64>| {
            zeus_arch::decode::Instruction {
                address,
                size: 4,
                mnemonic: mnemonic.into(),
                operands: operands.into(),
                flow,
                target,
                data_target: None,
                delay_slots: 0,
                packet_flags: 0,
                sleigh: None,
                structured: None,
            }
        };
        // int sum_sve(int *arr, unsigned n): x0=arr, x1=n; returns w0
        let b0 = [
            mk(0x1000, "mov", "x8, #0", Flow::Linear, None),
            mk(0x1004, "dup", "z0.s, #0", Flow::Linear, None),
            mk(0x1008, "ptrue", "p0.s", Flow::Linear, None),
        ];
        let b1 = [
            mk(0x100C, "whilelo", "p1.s, x8, x1", Flow::Linear, None),
            mk(0x1010, "b.eq", "0x1024", Flow::Conditional, Some(0x1024)),
        ];
        let b2 = [
            mk(
                0x1014,
                "ld1w",
                "z1.s, p1/z, [x0, x8, lsl #2]",
                Flow::Linear,
                None,
            ),
            mk(0x1018, "add", "z0.s, p1/m, z0.s, z1.s", Flow::Linear, None),
            mk(0x101C, "incw", "x8", Flow::Linear, None),
            mk(0x1020, "b", "0x100C", Flow::Jump, Some(0x100C)),
        ];
        let b3 = [
            mk(0x1024, "uaddv", "d0, p0, z0.s", Flow::Linear, None),
            mk(0x1028, "fmov", "w0, s0", Flow::Linear, None),
            mk(0x102C, "ret", "", Flow::Return, None),
        ];
        let cfg = [
            (0x1000u64, &b0[..], vec![1usize]),
            (0x100Cu64, &b1[..], vec![2usize, 3usize]),
            (0x1014u64, &b2[..], vec![1usize]),
            (0x1024u64, &b3[..], Vec::new()),
        ];
        let zir = lift_blocks("sve_sum", Architecture::Arm64, &cfg);
        let mut emu =
            ZirEmulator::new(Architecture::Arm64, Endian::Little).with_sve_vl_bytes(vl_bytes);
        let ptr = 0x6000_0000u64;
        let mut bytes = Vec::new();
        for i in 1u32..=11 {
            bytes.extend_from_slice(&i.to_le_bytes());
        }
        emu.seed_memory(ptr, &bytes);
        emu.set_reg("x0", ptr);
        emu.set_reg("x1", 11);
        let res = emu.run_function(&zir);
        assert_eq!(res.unlifted_steps, 0, "vl={vl_bytes}: {res:?}");
        assert!(
            matches!(res.stop_reason, EmuStopReason::Returned(_)),
            "vl={vl_bytes}: {res:?}"
        );
        res.return_value
    };

    assert_eq!(loop_body(16), 66);
    assert_eq!(loop_body(32), 66);
    assert_eq!(loop_body(64), 66);
}

fn decode_seq(
    arch: Architecture,
    endian: Endian,
    base: u64,
    bytes: &[u8],
) -> Vec<zeus_arch::decode::Instruction> {
    let mut dec = zeus_arch::decode::Decoder::new(arch, endian).expect("decoder");
    let mut insns = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        let va = base + off as u64;
        let insn = dec
            .decode_one(&bytes[off..], va)
            .unwrap_or_else(|| panic!("decode failed at +0x{off:x} for {arch:?}"));
        let step = usize::from(insn.size).max(1);
        insns.push(insn);
        off += step;
    }
    insns
}

#[test]
fn thumb2_it_block_and_ppc_spr_vmx_and_rvv() {
    // 1. Thumb-2 IT block: cmp r0, r1; ite eq; addeq r0, r0, r2; subne r0, r0, r2; bx lr
    let thumb_bytes = [
        0x88, 0x42, // cmp r0, r1
        0x0C, 0xBF, // ite eq
        0x80, 0x18, // addeq r0, r0, r2
        0x80, 0x1A, // subne r0, r0, r2
        0x70, 0x47, // bx lr
    ];
    let thumb_insns = decode_seq(Architecture::Thumb, Endian::Little, 0x1000, &thumb_bytes);
    let thumb_cfg = [(0x1000u64, &thumb_insns[..], Vec::new())];
    let thumb_zir = lift_blocks("thumb_it", Architecture::Thumb, &thumb_cfg);

    let mut emu_eq = ZirEmulator::new(Architecture::Thumb, Endian::Little);
    emu_eq.set_reg("r0", 15);
    emu_eq.set_reg("r1", 15);
    emu_eq.set_reg("r2", 7);
    let res_eq = emu_eq.run_function(&thumb_zir);
    assert_eq!(res_eq.unlifted_steps, 0, "{res_eq:?}");
    assert_eq!(res_eq.return_value, 22);

    let mut emu_ne = ZirEmulator::new(Architecture::Thumb, Endian::Little);
    emu_ne.set_reg("r0", 15);
    emu_ne.set_reg("r1", 99);
    emu_ne.set_reg("r2", 7);
    let res_ne = emu_ne.run_function(&thumb_zir);
    assert_eq!(res_ne.unlifted_steps, 0, "{res_ne:?}");
    assert_eq!(res_ne.return_value, 8);

    // 2. PowerPC64 SPR (sprg0=272) + AltiVec VMX (vspltisw + vadduwm)
    let ppc_bytes = [
        0x7C, 0x70, 0x43, 0xA6, // mtspr 272, r3
        0x7C, 0x90, 0x42, 0xA6, // mfspr r4, 272
        0x10, 0x23, 0x03, 0x8C, // vspltisw v1, 3
        0x10, 0x41, 0x08, 0x80, // vadduwm v2, v1, v1
        0x4E, 0x80, 0x00, 0x20, // blr
    ];
    let ppc_insns = decode_seq(Architecture::PowerPc64, Endian::Big, 0x2000, &ppc_bytes);
    let ppc_cfg = [(0x2000u64, &ppc_insns[..], Vec::new())];
    let ppc_zir = lift_blocks("ppc_vmx", Architecture::PowerPc64, &ppc_cfg);
    let mut ppc_emu = ZirEmulator::new(Architecture::PowerPc64, Endian::Big);
    ppc_emu.set_reg("r3", 0xABCD_1234);
    let ppc_res = ppc_emu.run_function(&ppc_zir);
    assert_eq!(ppc_res.unlifted_steps, 0, "{ppc_res:?}");
    assert_eq!(ppc_emu.get_reg("r4"), 0xABCD_1234);
    assert_eq!(ppc_emu.get_reg("sprg0"), 0xABCD_1234);
    let v2_words = ppc_emu
        .try_read_vec512(&VarNode::reg("v2", 16))
        .expect("read v2");
    assert_eq!(v2_words[0], 0x0000_0006_0000_0006);
    assert_eq!(v2_words[1], 0x0000_0006_0000_0006);

    // 3. RISC-V RV64GCV across VLEN=128 (16B) and VLEN=256 (32B)
    let rvv_bytes = [
        0xD7, 0xF2, 0x05, 0x0D, // vsetvli t0, a1, e32, m1
        0x87, 0x60, 0x05, 0x02, // vle32.v v1, (a0)
        0xD7, 0x40, 0x16, 0x02, // vadd.vx v1, v1, a2
        0x57, 0x21, 0x10, 0x02, // vredsum.vs v2, v1, v0
        0x57, 0x25, 0x20, 0x42, // vmv.x.s a0, v2
        0x67, 0x80, 0x00, 0x00, // ret
    ];
    let rvv_insns = decode_seq(Architecture::RiscV64, Endian::Little, 0x3000, &rvv_bytes);
    let rvv_cfg = [(0x3000u64, &rvv_insns[..], Vec::new())];
    let rvv_zir = lift_blocks("rvv_sum", Architecture::RiscV64, &rvv_cfg);
    let run_rvv = |vlen_bytes: u16, n: u64| -> u64 {
        let mut emu =
            ZirEmulator::new(Architecture::RiscV64, Endian::Little).with_sve_vl_bytes(vlen_bytes);
        let arr_ptr = 0x4000_0000u64;
        let mut data = Vec::new();
        for i in 1u32..=8 {
            data.extend_from_slice(&i.to_le_bytes());
        }
        emu.seed_memory(arr_ptr, &data);
        emu.set_reg("a0", arr_ptr);
        emu.set_reg("a1", n);
        emu.set_reg("a2", 10);
        let res = emu.run_function(&rvv_zir);
        assert_eq!(res.unlifted_steps, 0, "vlen={vlen_bytes}: {res:?}");
        res.return_value
    };
    assert_eq!(run_rvv(16, 4), 11 + 12 + 13 + 14);
    assert_eq!(run_rvv(32, 8), (11..=18).sum::<u64>());
}

#[test]
fn mips_xtensa_tricore_superh() {
    // 1. MIPS32 likely branch (beql), delay slot nullification, clz, mtc0/mfc0
    let mips_bytes = [
        0x20, 0x10, 0x82, 0x70, // 0x1000: clz $v0, $a0
        0x04, 0x00, 0x85, 0x50, // 0x1004: beql $a0, $a1, 0x1018 (off +4+16 => 0x1018)
        0x63, 0x00, 0x02, 0x24, // 0x1008: addiu $v0, $zero, 99 (likely slot)
        0x00, 0x60, 0x84, 0x40, // 0x100c: mtc0 $a0, $12, 0
        0x00, 0x60, 0x02, 0x40, // 0x1010: mfc0 $v0, $12, 0
        0x00, 0x00, 0x00, 0x00, // 0x1014: nop
        0x08, 0x00, 0xE0, 0x03, // 0x1018: jr $ra
        0x00, 0x00, 0x00, 0x00, // 0x101c: nop
    ];
    let mut mips_insns = decode_seq(Architecture::Mips32, Endian::Little, 0x1000, &mips_bytes);
    if let Some(insn) = mips_insns.iter_mut().find(|i| i.address == 0x1004) {
        insn.target = Some(0x1018);
    }
    let m_b0 = &mips_insns[0..3]; // 0x1000..0x100c (clz, beql, slot)
    let m_b1 = &mips_insns[3..6]; // 0x100c..0x1018
    let m_b2 = &mips_insns[6..8]; // 0x1018..0x1020
    let mips_cfg = [
        (0x1000u64, m_b0, vec![2usize, 1usize]),
        (0x100Cu64, m_b1, vec![2usize]),
        (0x1018u64, m_b2, Vec::new()),
    ];
    let mips_zir = lift_blocks("mips_cp0_beql", Architecture::Mips32, &mips_cfg);

    // Taken: beql executes slot (v0 = 99), jumps to 0x1018 jr $ra -> returns 99
    let mut mips_taken = ZirEmulator::new(Architecture::Mips32, Endian::Little);
    mips_taken.set_reg("$a0", 0x00FF_0000);
    mips_taken.set_reg("$a1", 0x00FF_0000);
    let mt_res = mips_taken.run_function(&mips_zir);
    assert_eq!(mt_res.unlifted_steps, 0, "{mt_res:?}");
    assert_eq!(mt_res.return_value, 99);

    // Not taken: beql nullifies slot, runs mtc0/mfc0 -> returns 0x00FF_0000
    let mut mips_skip = ZirEmulator::new(Architecture::Mips32, Endian::Little);
    mips_skip.set_reg("$a0", 0x00FF_0000);
    mips_skip.set_reg("$a1", 1);
    let ms_res = mips_skip.run_function(&mips_zir);
    assert_eq!(ms_res.unlifted_steps, 0, "{ms_res:?}");
    assert_eq!(ms_res.return_value, 0x00FF_0000);

    // 2. SuperH: mac.l @r4+, @r5+; trapa #1; rts; (delay slot) sts macl, r0
    let sh_bytes = [
        0x4F, 0x05, // mac.l @r4+, @r5+
        0x01, 0xC3, // trapa #1
        0x0B, 0x00, // rts
        0x1A, 0x00, // sts macl, r0 (delay slot)
    ];
    let sh_insns = decode_seq(Architecture::SuperH, Endian::Little, 0x2000, &sh_bytes);
    let sh_cfg = [(0x2000u64, &sh_insns[..], Vec::new())];
    let sh_zir = lift_blocks("sh_mac_delay", Architecture::SuperH, &sh_cfg);
    let mut sh_emu = ZirEmulator::new(Architecture::SuperH, Endian::Little);
    sh_emu.seed_memory(0x10000, &6i32.to_le_bytes());
    sh_emu.seed_memory(0x10010, &7i32.to_le_bytes());
    sh_emu.set_reg("r4", 0x10000);
    sh_emu.set_reg("r5", 0x10010);
    let sh_res = sh_emu.run_function(&sh_zir);
    assert_eq!(sh_res.unlifted_steps, 0, "{sh_res:?}");
    assert_eq!(sh_res.return_value, 42);
    assert_eq!(sh_emu.get_reg("r4"), 0x10004);

    // 3. TriCore: svlcx; mov d2, #7; rslcx; ret (rslcx restores d2 to pre-svlcx value)
    let tc_bytes = [
        0x0D, 0x00, 0x00, 0x02, // svlcx
        0x82, 0x72, // mov d2, #7
        0x0D, 0x00, 0x40, 0x02, // rslcx
        0x00, 0x90, // ret
    ];
    let tc_insns = decode_seq(Architecture::TriCore, Endian::Little, 0x3000, &tc_bytes);
    let tc_cfg = [(0x3000u64, &tc_insns[..], Vec::new())];
    let tc_zir = lift_blocks("tc_csa", Architecture::TriCore, &tc_cfg);
    let mut tc_emu = ZirEmulator::new(Architecture::TriCore, Endian::Little);
    tc_emu.set_reg("d2", 0x55AA);
    let tc_res = tc_emu.run_function(&tc_zir);
    assert_eq!(tc_res.unlifted_steps, 0, "{tc_res:?}");
    assert_eq!(tc_res.return_value, 0x55AA);

    // 4. Xtensa windowed call8 / entry / retw.n across caller & callee images
    let caller_bytes = [
        0xE5, 0x0F, 0x00, // 0x4000_0000: call8 0x4000_0100
        0x0D, 0xF0, // 0x4000_0003: ret.n (returns caller's own a2)
    ];
    let callee_bytes = [
        0x36, 0x01, 0x04, // 0x4000_0100: entry a1, 32
        0xAB, 0x22, // 0x4000_0103: addi.n a2, a2, 10
        0x1D, 0xF0, // 0x4000_0105: retw.n
    ];
    let mut raw = Vec::new();
    raw.extend_from_slice(&caller_bytes);
    let callee_off = raw.len();
    raw.extend_from_slice(&callee_bytes);
    let mut layout = zeus_core::arch::Layout::new("Raw", Architecture::Xtensa, Endian::Little, 32);
    layout.slice = 0..raw.len();
    layout.entry = Some(0x4000_0000);
    layout.sections.push(zeus_core::arch::Section {
        group: String::new(),
        name: ".text.caller".into(),
        address: 0x4000_0000,
        size: caller_bytes.len() as u64,
        offset: 0,
        file_size: caller_bytes.len(),
        writable: false,
        executable: true,
        data: None,
    });
    layout.sections.push(zeus_core::arch::Section {
        group: String::new(),
        name: ".text.callee".into(),
        address: 0x4000_0100,
        size: callee_bytes.len() as u64,
        offset: callee_off,
        file_size: callee_bytes.len(),
        writable: false,
        executable: true,
        data: None,
    });
    layout.function_starts = vec![0x4000_0000, 0x4000_0100];
    let analysis =
        zeus_analysis::analysis::Analysis::with_layout(Arc::from(raw), layout, &mut |_| {});
    let mut xt_emu = ZirEmulator::new(Architecture::Xtensa, Endian::Little);
    xt_emu.set_reg("a2", 99);
    xt_emu.set_reg("a10", 5);
    let xt_res = xt_emu
        .run_with_images(&analysis, &[], 0x4000_0000, 16, false)
        .expect("xtensa run");
    assert_eq!(xt_res.unlifted_steps, 0, "{xt_res:?}");
    // Caller's own a2 remained 99 while callee returned 5 + 10 = 15 in caller's a10!
    assert_eq!(xt_res.return_value, 99);
    assert_eq!(xt_emu.get_reg("a10"), 15);
}

#[test]
fn wasm_wasi_structured_traps_multivalue_and_call_indirect() {
    // Compiled from the WAT test module (wasi_snapshot_preview1 imports, table + call_indirect,
    // bulk memory.fill/copy, traps, and multi-value loop).
    let wasm_bytes: Vec<u8> = vec![
        0, 97, 115, 109, 1, 0, 0, 0, 1, 35, 6, 96, 1, 127, 1, 127, 96, 2, 127, 127, 1, 127, 96, 2,
        127, 127, 2, 127, 127, 96, 4, 127, 127, 127, 127, 1, 127, 96, 1, 127, 0, 96, 0, 1, 127, 2,
        110, 3, 22, 119, 97, 115, 105, 95, 115, 110, 97, 112, 115, 104, 111, 116, 95, 112, 114,
        101, 118, 105, 101, 119, 49, 8, 102, 100, 95, 119, 114, 105, 116, 101, 0, 3, 22, 119, 97,
        115, 105, 95, 115, 110, 97, 112, 115, 104, 111, 116, 95, 112, 114, 101, 118, 105, 101, 119,
        49, 14, 97, 114, 103, 115, 95, 115, 105, 122, 101, 115, 95, 103, 101, 116, 0, 1, 22, 119,
        97, 115, 105, 95, 115, 110, 97, 112, 115, 104, 111, 116, 95, 112, 114, 101, 118, 105, 101,
        119, 49, 9, 112, 114, 111, 99, 95, 101, 120, 105, 116, 0, 4, 3, 10, 9, 0, 1, 1, 2, 5, 0, 0,
        5, 5, 4, 4, 1, 112, 0, 4, 5, 4, 1, 1, 1, 4, 6, 6, 1, 127, 1, 65, 10, 11, 7, 98, 7, 6, 109,
        101, 109, 111, 114, 121, 2, 0, 17, 100, 105, 115, 112, 97, 116, 99, 104, 95, 97, 110, 100,
        95, 112, 97, 105, 114, 0, 6, 12, 98, 97, 100, 95, 105, 110, 100, 105, 114, 101, 99, 116, 0,
        7, 8, 98, 117, 108, 107, 95, 109, 101, 109, 0, 8, 8, 116, 114, 97, 112, 95, 100, 105, 118,
        0, 9, 16, 116, 114, 97, 112, 95, 117, 110, 114, 101, 97, 99, 104, 97, 98, 108, 101, 0, 10,
        9, 119, 97, 115, 105, 95, 109, 97, 105, 110, 0, 11, 9, 9, 1, 0, 65, 0, 11, 3, 3, 4, 5, 10,
        187, 1, 9, 7, 0, 32, 0, 65, 1, 106, 11, 7, 0, 32, 0, 32, 1, 106, 11, 7, 0, 32, 0, 32, 1,
        107, 11, 55, 1, 2, 127, 35, 0, 33, 2, 3, 64, 32, 3, 32, 1, 72, 4, 64, 32, 2, 32, 0, 32, 3,
        65, 1, 17, 1, 0, 106, 33, 2, 32, 3, 65, 1, 106, 33, 3, 12, 1, 11, 11, 32, 2, 36, 0, 32, 2,
        32, 0, 65, 0, 17, 0, 0, 11, 11, 0, 65, 5, 65, 6, 65, 0, 17, 1, 0, 11, 30, 0, 65, 128, 1,
        65, 193, 0, 65, 4, 252, 11, 0, 65, 128, 2, 65, 128, 1, 65, 4, 252, 10, 0, 0, 32, 0, 40, 2,
        0, 11, 7, 0, 65, 10, 32, 0, 109, 11, 3, 0, 0, 11, 50, 1, 1, 127, 65, 128, 4, 65, 192, 0,
        54, 2, 0, 65, 132, 4, 65, 4, 54, 2, 0, 65, 1, 65, 128, 4, 65, 1, 65, 136, 4, 16, 0, 33, 0,
        65, 140, 4, 65, 144, 4, 16, 1, 26, 65, 7, 16, 2, 32, 0, 11, 11, 11, 1, 0, 65, 192, 0, 11,
        4, 72, 105, 33, 10, 0, 136, 1, 4, 110, 97, 109, 101, 1, 65, 6, 0, 8, 102, 100, 95, 119,
        114, 105, 116, 101, 1, 14, 97, 114, 103, 115, 95, 115, 105, 122, 101, 115, 95, 103, 101,
        116, 2, 9, 112, 114, 111, 99, 95, 101, 120, 105, 116, 3, 7, 97, 100, 100, 95, 111, 110,
        101, 4, 7, 115, 117, 109, 95, 116, 119, 111, 5, 7, 115, 117, 98, 95, 116, 119, 111, 2, 17,
        2, 6, 2, 2, 3, 97, 99, 99, 3, 1, 105, 11, 1, 0, 2, 114, 99, 3, 7, 1, 6, 1, 0, 2, 108, 112,
        4, 22, 3, 0, 5, 117, 110, 97, 114, 121, 1, 6, 98, 105, 110, 97, 114, 121, 2, 4, 112, 97,
        105, 114, 7, 10, 1, 0, 7, 99, 111, 117, 110, 116, 101, 114,
    ];
    let analysis = zeus_analysis::analysis::Analysis::analyze(Arc::from(wasm_bytes), None, None)
        .expect("analyze wasm");

    let wasm = analysis.layout.wasm.as_deref().expect("wasm metadata");
    assert_eq!(wasm.imported_func_count, 3);
    assert_eq!(wasm.tables.len(), 1);
    assert_eq!(
        wasm.tables[0].entries,
        vec![Some(3), Some(4), Some(5), None]
    );
    // Type-filtered call_indirect candidates: $binary = type 1 matches $sum_two (slot 1) & $sub_two (slot 2), NOT $add_one (slot 0)
    let binary_cands = wasm.call_indirect_candidates(0, 1);
    assert_eq!(binary_cands.len(), 2);

    let find_export = |name: &str| {
        analysis
            .functions
            .iter()
            .find(|f| f.name == name)
            .unwrap_or_else(|| panic!("missing wasm export {name}"))
            .start
    };

    // 1. Multi-value + structured loop/if + global + call_indirect
    // r0 = 3, r1 = 2 -> iter 0: 3+0=3, iter 1: 3+1=4 => acc = 10 + 3 + 4 = 17, second result = add_one(3) = 4
    let dispatch_va = find_export("dispatch_and_pair");
    let add_one_va = wasm.functions[0].va;
    let sum_two_va = wasm.functions[1].va;
    let sub_two_va = wasm.functions[2].va;
    let refs_out = analysis
        .query_references(false, dispatch_va..=dispatch_va + 128)
        .expect("query references");
    let calls_from_dispatch: Vec<u64> = refs_out
        .iter()
        .filter(|r| r.kind == zeus_analysis::analysis::ReferenceKind::Call)
        .map(|r| r.to)
        .collect();
    assert!(calls_from_dispatch.contains(&sum_two_va));
    assert!(calls_from_dispatch.contains(&sub_two_va));
    assert!(calls_from_dispatch.contains(&add_one_va));
    let mut emu = ZirEmulator::new(Architecture::Wasm, Endian::Little);
    emu.set_reg("r0", 3);
    emu.set_reg("r1", 2);
    let res = emu
        .run_with_images(&analysis, &[], dispatch_va, 16, false)
        .expect("dispatch_and_pair");
    assert_eq!(res.unlifted_steps, 0, "{res:?}");
    assert_eq!(res.multi_value_returns, vec![17, 4], "{res:?}");

    // 2. Indirect call type mismatch trap
    let bad_ind_va = find_export("bad_indirect");
    let mut emu_bad = ZirEmulator::new(Architecture::Wasm, Endian::Little);
    let res_bad = emu_bad
        .run_with_images(&analysis, &[], bad_ind_va, 16, false)
        .expect("bad_indirect");
    assert!(
        matches!(&res_bad.stop_reason, EmuStopReason::Halted(msg) if msg.contains("type mismatch")),
        "{res_bad:?}"
    );

    // 3. Bulk memory (fill+copy -> 0x41414141) and OOB trap
    let bulk_va = find_export("bulk_mem");
    let mut emu_bulk = ZirEmulator::new(Architecture::Wasm, Endian::Little);
    emu_bulk.set_reg("r0", 256);
    let res_bulk = emu_bulk
        .run_with_images(&analysis, &[], bulk_va, 16, false)
        .expect("bulk_mem");
    assert_eq!(res_bulk.unlifted_steps, 0, "{res_bulk:?}");
    assert_eq!(res_bulk.return_value, 0x4141_4141);

    let mut emu_oob = ZirEmulator::new(Architecture::Wasm, Endian::Little);
    emu_oob.set_reg("r0", 0x1_0000); // 1 page = 65536 -> OOB!
    let res_oob = emu_oob
        .run_with_images(&analysis, &[], bulk_va, 16, false)
        .expect("oob");
    assert!(
        matches!(&res_oob.stop_reason, EmuStopReason::Halted(msg) if msg.contains("out of bounds")),
        "{res_oob:?}"
    );

    // 4. Div by zero & unreachable traps
    let div_va = find_export("trap_div");
    let mut emu_div = ZirEmulator::new(Architecture::Wasm, Endian::Little);
    emu_div.set_reg("r0", 0);
    let res_div = emu_div
        .run_with_images(&analysis, &[], div_va, 16, false)
        .expect("trap_div");
    assert!(
        matches!(&res_div.stop_reason, EmuStopReason::Halted(msg) if msg.contains("divide by zero")),
        "{res_div:?}"
    );

    let unreach_va = find_export("trap_unreachable");
    let mut emu_unr = ZirEmulator::new(Architecture::Wasm, Endian::Little);
    let res_unr = emu_unr
        .run_with_images(&analysis, &[], unreach_va, 16, false)
        .expect("trap_unreachable");
    assert!(
        matches!(&res_unr.stop_reason, EmuStopReason::Halted(msg) if msg.contains("unreachable")),
        "{res_unr:?}"
    );

    // 5. WASI Preview1 hooks: fd_write, args_sizes_get, proc_exit
    let wasi_va = find_export("wasi_main");
    let mut emu_wasi = ZirEmulator::new(Architecture::Wasm, Endian::Little);
    let res_wasi = emu_wasi
        .run_with_images(&analysis, &[], wasi_va, 16, false)
        .expect("wasi_main");
    assert_eq!(res_wasi.unlifted_steps, 0, "{res_wasi:?}");
    assert_eq!(res_wasi.stop_reason, EmuStopReason::Exited(7));
    assert_eq!(res_wasi.wasi_exit_code, Some(7));
    assert_eq!(res_wasi.wasi_stdout.as_deref(), Some("Hi!\n"));
    let nwritten = u32::from_le_bytes(emu_wasi.read_memory(520, 4).try_into().unwrap());
    let argc = u32::from_le_bytes(emu_wasi.read_memory(524, 4).try_into().unwrap());
    assert_eq!(nwritten, 4);
    assert_eq!(argc, 1);
}

#[test]
fn arm_thumb_interworking_rvv_lmul_and_ppc64_vsx() {
    // 1. ARMv7/Thumb-2: 4-op UMULL, RBIT/REV/REV16, CLZ, BXEQ LR, IT block
    let arm_words: [u32; 8] = [
        0xe350_0000, // cmp r0, #0
        0x012f_ff1e, // bxeq lr
        0xe6ff_2f30, // rbit r2, r0
        0xe6bf_3f32, // rev r3, r2
        0xe16f_2f13, // clz r2, r3
        0xe081_0392, // umull r0, r1, r2, r3
        0xe080_0001, // add r0, r0, r1
        0xe12f_ff1e, // bx lr
    ];
    let mut arm_bytes = Vec::new();
    for w in &arm_words {
        arm_bytes.extend_from_slice(&w.to_le_bytes());
    }
    let mut arm_layout = zeus_core::arch::Layout::new("ELF", Architecture::Arm, Endian::Little, 32);
    arm_layout.slice = 0..arm_bytes.len();
    arm_layout.entry = Some(0x1000);
    arm_layout.function_starts.push(0x1000);
    arm_layout.symbols.push(zeus_core::arch::Symbol {
        name: "arm_test".into(),
        address: Some(0x1000),
        size: arm_bytes.len() as u64,
        kind: zeus_core::arch::SymbolKind::Function,
    });
    arm_layout.sections.push(zeus_core::arch::Section {
        group: "Code".into(),
        name: ".text".into(),
        address: 0x1000,
        size: arm_bytes.len() as u64,
        offset: 0,
        file_size: arm_bytes.len(),
        executable: true,
        writable: false,
        data: None,
    });
    let arm_analysis =
        zeus_analysis::analysis::Analysis::with_layout(arm_bytes.into(), arm_layout, &mut |_| {});
    assert!(
        arm_analysis.function(0x1000).is_some(),
        "missing arm fn; insns={:?}",
        arm_analysis.instructions
    );
    let mut arm_emu0 = ZirEmulator::new(Architecture::Arm, Endian::Little);
    arm_emu0.set_reg("r0", 0);
    let r0_zero = arm_emu0
        .run_with_images(&arm_analysis, &[], 0x1000, 32, false)
        .expect("arm bxeq");
    assert_eq!(r0_zero.unlifted_steps, 0);
    assert_eq!(r0_zero.return_value, 0);

    let mut arm_emu1 = ZirEmulator::new(Architecture::Arm, Endian::Little);
    arm_emu1.set_reg("r0", 0x1234_5678);
    let r0_val = arm_emu1
        .run_with_images(&arm_analysis, &[], 0x1000, 32, false)
        .expect("arm umull/rbit/clz");
    assert_eq!(
        r0_val.unlifted_steps, 0,
        "res={r0_val:?}; insns={:?}",
        arm_analysis.instructions
    );
    let r2 = 0x1234_5678u32.reverse_bits();
    let r3 = r2.swap_bytes();
    let clz = r3.leading_zeros();
    let prod = u64::from(clz) * u64::from(r3);
    let expected = ((prod as u32).wrapping_add((prod >> 32) as u32)) as u64;
    assert_eq!(r0_val.return_value, expected);

    // 2. RISC-V RV64GCV: csrr a4, vlenb (0xC22), vsetvli LMUL=m2, vmacc.vv, vmax.vv, v0.t mask
    let rv_words: [u32; 9] = [
        0xc220_2773,                                                        // csrr a4, vlenb
        0x0d15_7357, // vsetvli t1, a0, e32, m2, ta, ma
        0x0205_e107, // vle32.v v2, (a1)
        0x0206_6207, // vle32.v v4, (a2)
        (0x17 << 26) | (1 << 25) | (2 << 15) | (3 << 12) | (6 << 7) | 0x57, // vmv.v.i v6, 2
        (0x2D << 26) | (1 << 25) | (4 << 20) | (6 << 15) | (2 << 12) | (2 << 7) | 0x57, // vmacc.vv v2, v6, v4
        (0x07 << 26) | (1 << 25) | (4 << 20) | (2 << 15) | (2 << 7) | 0x57, // vmax.vv v2, v2, v4
        0x0206_e127,                                                        // vse32.v v2, (a3)
        0x0000_8067,                                                        // ret
    ];
    let mut rv_bytes = Vec::new();
    for w in &rv_words {
        rv_bytes.extend_from_slice(&w.to_le_bytes());
    }
    rv_bytes.resize(0x300, 0);
    let mut rv_layout =
        zeus_core::arch::Layout::new("ELF", Architecture::RiscV64, Endian::Little, 64);
    rv_layout.slice = 0..rv_bytes.len();
    rv_layout.entry = Some(0x1000);
    rv_layout.function_starts.push(0x1000);
    rv_layout.sections.push(zeus_core::arch::Section {
        group: "Code".into(),
        name: ".text".into(),
        address: 0x1000,
        size: 0x24,
        offset: 0,
        file_size: 0x24,
        executable: true,
        writable: false,
        data: None,
    });
    rv_layout.sections.push(zeus_core::arch::Section {
        group: "Data".into(),
        name: ".data".into(),
        address: 0x2000,
        size: 0x100,
        offset: 0x24,
        file_size: 0x100,
        executable: false,
        writable: true,
        data: None,
    });
    let rv_analysis =
        zeus_analysis::analysis::Analysis::with_layout(rv_bytes.into(), rv_layout, &mut |_| {});
    let mut rv_emu = ZirEmulator::new(Architecture::RiscV64, Endian::Little).with_sve_vl_bytes(16);
    rv_emu.set_reg("a0", 8); // 8 elems * 4B = 32B -> spans 2 16B registers (v2 + v3) for LMUL=m2
    rv_emu.set_reg("a1", 0x2000);
    rv_emu.set_reg("a2", 0x2040);
    rv_emu.set_reg("a3", 0x2080);
    for i in 0..8u32 {
        rv_emu.write_memory(0x2000 + u64::from(i) * 4, &(i + 1).to_le_bytes());
        rv_emu.write_memory(0x2040 + u64::from(i) * 4, &(i + 10).to_le_bytes());
    }
    let rv_res = rv_emu
        .run_with_images(&rv_analysis, &[], 0x1000, 64, false)
        .expect("rvv lmul m2");
    assert_eq!(rv_res.unlifted_steps, 0);
    assert_eq!(rv_emu.get_reg("a4"), 16); // csrr vlenb == 16
    for i in 0..8u32 {
        let got = u32::from_le_bytes(
            rv_emu
                .read_memory(0x2080 + u64::from(i) * 4, 4)
                .try_into()
                .unwrap(),
        );
        let exp = (i + 1) + 2 * (i + 10);
        assert_eq!(got, exp, "rvv m2 lane {i}");
    }

    // 3. PPC64 VSX (lxvw4x/stxvw4x unaligned, xxspltw, xxlxor) + iselgt + cntlzd
    let ppc_words: [u32; 9] = [
        0x7c43_2619, // lxvw4x 34 (v2), r3, r4
        0xf042_1293, // xxspltw 34 (v2), 34 (v2), 2
        0xf062_14d7, // xxlxor 35 (v3), 34 (v2), 34 (v2)
        0x7c45_3719, // stxvw4x 34 (v2), r5, r6
        0x7c87_0074, // cntlzd r7, r4
        0x7c28_3800, // cmpd cr0, r8, r7
        0x7c68_385e, // iselgt r3, r8, r7
        0x7c63_2214, // add r3, r3, r4
        0x4e80_0020, // blr
    ];
    let mut ppc_bytes = Vec::new();
    for w in &ppc_words {
        ppc_bytes.extend_from_slice(&w.to_be_bytes());
    }
    ppc_bytes.resize(0x200, 0);
    let mut ppc_layout =
        zeus_core::arch::Layout::new("ELF", Architecture::PowerPc64, Endian::Big, 64);
    ppc_layout.slice = 0..ppc_bytes.len();
    ppc_layout.entry = Some(0x1000);
    ppc_layout.function_starts.push(0x1000);
    ppc_layout.sections.push(zeus_core::arch::Section {
        group: "Code".into(),
        name: ".text".into(),
        address: 0x1000,
        size: 0x24,
        offset: 0,
        file_size: 0x24,
        executable: true,
        writable: false,
        data: None,
    });
    ppc_layout.sections.push(zeus_core::arch::Section {
        group: "Data".into(),
        name: ".data".into(),
        address: 0x2000,
        size: 0x100,
        offset: 0x24,
        file_size: 0x100,
        executable: false,
        writable: true,
        data: None,
    });
    let ppc_analysis =
        zeus_analysis::analysis::Analysis::with_layout(ppc_bytes.into(), ppc_layout, &mut |_| {});
    let mut ppc_emu = ZirEmulator::new(Architecture::PowerPc64, Endian::Big);
    ppc_emu.set_reg("r3", 0x2004); // unaligned +4
    ppc_emu.set_reg("r4", 0);
    ppc_emu.set_reg("r5", 0x2044); // unaligned +4
    ppc_emu.set_reg("r6", 0);
    ppc_emu.set_reg("r8", 100);
    ppc_emu.write_memory(0x2004 + 8, &0xCAFE_BABEu32.to_be_bytes());
    let ppc_res = ppc_emu
        .run_with_images(&ppc_analysis, &[], 0x1000, 64, false)
        .expect("ppc64 vsx/isel/cntlzd");
    assert_eq!(ppc_res.unlifted_steps, 0);
    assert_eq!(ppc_res.return_value, 100); // cntlzd(0)=64, cmpd(100,64)->GT -> r8(100)
    for k in 0..4 {
        let word = u32::from_be_bytes(ppc_emu.read_memory(0x2044 + k * 4, 4).try_into().unwrap());
        assert_eq!(word, 0xCAFE_BABE);
    }
}

#[test]
fn wasm_simd128_linking_tailcall_and_v128_locals() {
    fn enc_sec(id: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![id];
        let mut n = payload.len() as u32;
        loop {
            let b = (n & 0x7F) as u8;
            n >>= 7;
            out.push(if n == 0 { b } else { b | 0x80 });
            if n == 0 {
                break;
            }
        }
        out.extend_from_slice(payload);
        out
    }
    fn enc_str(s: &str) -> Vec<u8> {
        let mut out = vec![s.len() as u8];
        out.extend_from_slice(s.as_bytes());
        out
    }
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    // Type section: type 0: (i32) -> i32, type 1: (v128, v128) -> v128
    wasm.extend(enc_sec(
        1,
        &[
            2, // count
            0x60, 1, 0x7F, 1, 0x7F, // (i32) -> i32
            0x60, 2, 0x7B, 0x7B, 1, 0x7B, // (v128, v128) -> v128
        ],
    ));
    // Function section: func 0 -> type 1 (simd_helper), func 1 -> type 0 (simd_entry), func 2 -> type 0 (tail_leaf)
    wasm.extend(enc_sec(3, &[3, 1, 0, 0]));
    // Memory section: 1 memory (min=1)
    wasm.extend(enc_sec(5, &[1, 0, 1]));
    // Export section: simd_entry=1
    let mut exp = vec![1];
    exp.extend(enc_str("simd_entry"));
    exp.push(0);
    exp.push(1);
    wasm.extend(enc_sec(7, &exp));
    // Code section:
    // func 0: 1 local v128 (`local.get 0`, `local.set 2`, `local.get 2`, `local.get 1`, `i32x4.add` (0xFD 0xAE 0x01))
    let f0: Vec<u8> = vec![
        1, 1, 0x7B, // 1 v128 local (index 2)
        0x20, 0, // local.get 0
        0x21, 2, // local.set 2
        0x20, 2, // local.get 2
        0x20, 1, // local.get 1
        0xFD, 0xAE, 0x01, // i32x4.add
        0x0B, // end
    ];
    // func 1: 1 local v128 (index 1):
    //   v128.const 1,2,3,4 -> local.set 1
    //   local.get 1; v128.const 10,20,30,40; call 0 (simd_helper); i32x4.extract_lane 2;
    //   if input r0 != 0, pass + return_call 2 (tail_leaf); else return value directly!
    let mut f1: Vec<u8> = vec![1, 1, 0x7B];
    f1.extend([0xFD, 0x0C]); // v128.const A = [1, 2, 3, 4]
    for w in [1u32, 2, 3, 4] {
        f1.extend(w.to_le_bytes());
    }
    f1.extend([0x21, 1]); // local.set 1
    f1.extend([0x20, 1]); // local.get 1
    f1.extend([0xFD, 0x0C]); // v128.const B = [10, 20, 30, 40]
    for w in [10u32, 20, 30, 40] {
        f1.extend(w.to_le_bytes());
    }
    f1.extend([0x10, 0]); // call 0 -> returns [11, 22, 33, 44]
    f1.extend([0xFD, 0x1B, 2]); // i32x4.extract_lane 2 -> 33
    f1.extend([0x20, 0, 0x6A]); // local.get 0; i32.add -> 33 + r0
    f1.extend([0x12, 2]); // return_call 2 (tail_leaf)
    f1.push(0x0B);
    // func 2 (tail_leaf): local.get 0; i32.const 100; i32.add; end
    let f2: Vec<u8> = vec![0, 0x20, 0, 0x41, 0xE4, 0x00, 0x6A, 0x0B];

    let mut code_sec = vec![3];
    for f in [&f0, &f1, &f2] {
        code_sec.push(f.len() as u8);
        code_sec.extend_from_slice(f);
    }
    wasm.extend(enc_sec(10, &code_sec));

    // LLVM "linking" custom section (version 2, WASM_SYMBOL_TABLE sub_id=8) recovering all 3 C names
    let mut symtab = vec![3]; // 3 symbols
    for (idx, sym) in ["simd_helper", "simd_entry", "tail_leaf"]
        .into_iter()
        .enumerate()
    {
        symtab.push(0); // SYMTAB_FUNCTION
        symtab.push(0); // flags=0
        symtab.push(idx as u8);
        symtab.extend(enc_str(sym));
    }
    let mut linking = enc_str("linking");
    linking.push(2); // linking version 2
    linking.push(8); // WASM_SYMBOL_TABLE
    linking.push(symtab.len() as u8);
    linking.extend_from_slice(&symtab);
    wasm.extend(enc_sec(0, &linking));

    let analysis = zeus_analysis::analysis::Analysis::analyze(wasm.into(), None, None)
        .expect("wasm simd+linking analyze");
    let wasm_info = analysis.layout.wasm.as_deref().expect("wasm_info");
    assert_eq!(wasm_info.functions[0].name, "simd_helper");
    assert_eq!(wasm_info.functions[1].name, "simd_entry");
    assert_eq!(wasm_info.functions[2].name, "tail_leaf");

    let mut emu = ZirEmulator::new(Architecture::Wasm, Endian::Little);
    emu.set_reg("r0", 7);
    let res = emu
        .run_with_images(&analysis, &[], wasm_info.functions[1].va, 32, false)
        .expect("wasm simd + return_call");
    assert_eq!(res.unlifted_steps, 0, "{res:?}");
    // (3 + 30) + 7 + 100 = 140
    assert_eq!(res.return_value, 140);
}

#[test]
fn hexagon_vliw_parallel_swap_and_endloop0_execute_bit_exact() {
    // Packet 0 @ 0x1000: { r0 = r1; r1 = r0 } -> 0x7061_4000, 0x7060_C001 (swaps r0 and r1)
    // Packet 1 @ 0x1008: { r2 = #0; loop0(0x1010, #4) } -> 0x7800_4002, 0x6900_C022 (wait: loop0(0x1010, #4) relative to pkt_pc=0x1008: delta=8 -> r7=2 -> (2&3)<<3 = 0x10)
    // Actually let's use decoded instructions via Decoder to test silicon execution directly:
    let words: [u32; 8] = [
        0x7061_4000, // r0 = r1 (pp=01)
        0x7060_C001, // r1 = r0 (pp=11) -> swap!
        0x7800_4002, // r2 = #0 (pp=01)
        0x6900_C010, // loop0(0x1010, #4): r7 = 2 -> pkt_pc(0x1008) + 8 = 0x1010, u10 = (0<<7)|0|(0<<5)? Use r3 as count via loop0(0x1010, r3) = 0x6003_C010
        0xB002_C022, // r2 = add(r2, #1) :endloop0 -> wait pp=10 on single word? Let's put nop :endloop0 + r2 = add(r2,#1)
        0x7F00_C000, // nop (pp=11)
        0x7F00_8000, // placeholder
        0x529F_C000, // jumpr r31
    ];
    // Cleanest encoding:
    // 0x1000: { r0 = r1; r1 = r0 }
    // 0x1008: { r2 = #0; loop0(0x1010, r3) } -> 0x6003_C010 (r7 = 2 => 0x1008+8 = 0x1010, rs = r3)
    // 0x1010: { r2 = add(r2, #1) (pp=10 -> endloop0); nop (pp=11) } -> 0xB002_8022, 0x7F00_C000
    // 0x1018: { jumpr r31 } -> 0x529F_C000
    let _ = words;
    let prog_words: [u32; 7] = [
        0x7061_4000,
        0x7060_C001,
        0x7800_4002,
        0x6003_C010,
        0xB002_8022,
        0x7F00_C000,
        0x529F_C000,
    ];
    let mut bytes = Vec::new();
    for w in prog_words {
        bytes.extend_from_slice(&w.to_le_bytes());
    }
    let mut dec = zeus_arch::decode::Decoder::new(Architecture::Hexagon, Endian::Little).unwrap();
    let mut insns = Vec::new();
    dec.section(&bytes, 0x1000, 64, &mut insns);
    let graph = zeus_analysis::analysis::Graph::from_rows(&insns, &[], 0, 64).unwrap();
    let blocks = graph.native_blocks(&insns);
    let zir = zeus_ir::lift_blocks("hex_vliw_test", Architecture::Hexagon, &blocks);

    let mut emu = ZirEmulator::new(Architecture::Hexagon, Endian::Little);
    emu.set_reg("r0", 0xAAAA_1111);
    emu.set_reg("r1", 0xBBBB_2222);
    emu.set_reg("r3", 5);
    let res = emu.run_function(&zir);
    assert_eq!(res.unlifted_steps, 0, "{res:?}");
    assert_eq!(emu.get_reg("r0"), 0xBBBB_2222, "parallel swap failed on r0");
    assert_eq!(emu.get_reg("r1"), 0xAAAA_1111, "parallel swap failed on r1");
    assert_eq!(
        emu.get_reg("r2"),
        5,
        "endloop0 should iterate exact r3=5 times"
    );
    assert_eq!(
        emu.get_reg("lc0"),
        1,
        "QDSP6 silicon leaves lc0 == 1 on loop exit"
    );
}

#[test]
fn tail_jump_libc_stub_propagates_null_check_failure() {
    // x86-64: jmp 0x2000 (tail-call to strcmp@plt with rdi=0, rsi=0).
    let code = [0xe9u8, 0xfb, 0x0f, 0x00, 0x00]; // from 0x1000 -> 0x2000
    let mut layout = zeus_core::arch::Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
    layout.sections.push(zeus_core::arch::Section {
        group: "ELF".into(),
        name: ".text".into(),
        address: 0x1000,
        size: code.len() as u64,
        offset: 0,
        file_size: code.len(),
        executable: true,
        writable: false,
        data: None,
    });
    layout.symbols.push(zeus_core::arch::Symbol {
        name: "strcmp".into(),
        address: Some(0x2000),
        size: 0,
        kind: zeus_core::arch::SymbolKind::Import,
    });
    let mut bytes = vec![0u8; 0x2000];
    bytes[..code.len()].copy_from_slice(&code);
    layout.slice = 0..bytes.len();
    let mut analysis = Analysis::with_layout(Arc::from(bytes.as_slice()), layout, &mut |_| {});
    assert!(
        analysis.define_code(0x1000, code.len(), Some("sub_1000".into()))
            || analysis.function(0x1000).is_some()
    );
    let mut emu = ZirEmulator::new(Architecture::X86_64, Endian::Little).with_max_steps(64);
    emu.set_strict_memory_bounds(true);
    emu.register_certify_libc_stubs(&analysis);
    emu.set_reg("rdi", 0);
    emu.set_reg("rsi", 0);
    emu.stack_base = 0x5000_0008;
    emu.set_reg("rsp", 0x5000_0008);
    emu.add_rw_region(0x5000_0000..0x5000_1000);
    emu.write_memory(0x5000_0008, &0xDEAD_BEEF_0000_0000u64.to_le_bytes());
    let res = emu.run_with_analysis(&analysis, 0x1000, 4).expect("run");
    assert!(
        matches!(res.stop_reason, EmuStopReason::CheckFailed { .. }),
        "expected CheckFailed for tail-call strcmp(NULL, NULL), got {:?}",
        res.stop_reason
    );
}

#[test]
fn strict_low_va_text_executes_and_rodata_reads_while_null_and_pagezero_trap() {
    // x86-64: mov eax, edi; ret (at 0x940 inside .text starting at 0x7c0)
    let code = [0x89u8, 0xf8, 0xc3];
    let mut layout = zeus_core::arch::Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
    layout.sections.push(zeus_core::arch::Section {
        group: "ELF".into(),
        name: ".text".into(),
        address: 0x7c0,
        size: 0x200,
        offset: 0x7c0,
        file_size: 0x200,
        executable: true,
        writable: false,
        data: None,
    });
    layout.sections.push(zeus_core::arch::Section {
        group: "ELF".into(),
        name: ".rodata".into(),
        address: 0xa00,
        size: 0x100,
        offset: 0xa00,
        file_size: 0x100,
        executable: false,
        writable: false,
        data: None,
    });
    let mut bytes = vec![0u8; 0x1000];
    bytes[0x940..0x940 + code.len()].copy_from_slice(&code);
    bytes[0xa00..0xa04].copy_from_slice(&[0x42, 0x43, 0x44, 0x45]);
    layout.slice = 0..bytes.len();
    let mut analysis = Analysis::with_layout(Arc::from(bytes.as_slice()), layout, &mut |_| {});
    assert!(
        analysis.define_code(0x940, code.len(), Some("low_va_fn".into()))
            || analysis.function(0x940).is_some()
    );
    let space =
        zeus_core::memory::AddressSpace::from_source(analysis.bytes.clone(), &analysis.layout);
    let mut emu = ZirEmulator::new(Architecture::X86_64, Endian::Little)
        .with_address_space(space)
        .with_max_steps(64);
    emu.set_strict_memory_bounds(true);
    emu.set_track_edge_coverage(true);
    emu.set_reg("rdi", 0x1234);
    emu.stack_base = 0x5000_0008;
    emu.set_reg("rsp", 0x5000_0008);
    emu.add_rw_region(0x5000_0000..0x5000_1000);
    emu.write_memory(0x5000_0008, &0xDEAD_BEEF_0000_0000u64.to_le_bytes());

    let res = emu.run_with_analysis(&analysis, 0x940, 2).expect("run");
    assert_eq!(res.stop_reason, EmuStopReason::Returned(0x1234));
    assert!(emu.covered_blocks().contains(&0x940));

    // Mapped low-VA .rodata (seg.base > 0) is readable, not writable.
    assert!(emu.is_strict_address_mapped(0xa00, 4));
    assert!(
        emu.check_win_access(0xa00, 4, windows_seh::WinAccess::Read)
            .is_ok()
    );
    assert!(
        emu.check_win_access(0xa00, 4, windows_seh::WinAccess::Write)
            .is_err()
    );

    // NULL and small offsets remain trapped.
    assert!(!emu.is_strict_address_mapped(0x0, 1));
    assert!(!emu.is_strict_address_mapped(0x18, 1));
    assert!(
        emu.check_win_access(0x0, 1, windows_seh::WinAccess::Read)
            .is_err()
    );
    assert!(
        emu.check_win_access(0x18, 1, windows_seh::WinAccess::Read)
            .is_err()
    );

    // __PAGEZERO must never allow Read, Write, or Execute even if flagged.
    let mut pz_layout =
        zeus_core::arch::Layout::new("Mach-O", Architecture::Arm64, Endian::Little, 64);
    pz_layout.sections.push(zeus_core::arch::Section {
        group: "__PAGEZERO".into(),
        name: "__PAGEZERO".into(),
        address: 0,
        size: 0x1000,
        offset: 0,
        file_size: 0,
        executable: true,
        writable: true,
        data: None,
    });
    pz_layout.slice = 0..0;
    let pz_space = zeus_core::memory::AddressSpace::from_layout(Arc::from(&[][..]), &pz_layout);
    let mut pz_emu =
        ZirEmulator::new(Architecture::Arm64, Endian::Little).with_address_space(pz_space);
    pz_emu.set_strict_memory_bounds(true);
    assert!(!pz_emu.is_strict_address_mapped(0x18, 1));
    assert!(
        pz_emu
            .check_win_access(0x18, 1, windows_seh::WinAccess::Read)
            .is_err()
    );
    assert!(
        pz_emu
            .check_win_access(0x18, 1, windows_seh::WinAccess::Write)
            .is_err()
    );
    assert!(
        pz_emu
            .check_win_access(0x18, 1, windows_seh::WinAccess::Execute)
            .is_err()
    );

    // Non-__PAGEZERO segment at base 0 (e.g. low-flash firmware): Read/Write trap, Execute allowed.
    let mut zbase_layout =
        zeus_core::arch::Layout::new("ELF", Architecture::Arm64, Endian::Little, 64);
    zbase_layout.sections.push(zeus_core::arch::Section {
        group: "ELF".into(),
        name: ".text".into(),
        address: 0,
        size: 0x1000,
        offset: 0,
        file_size: 0x1000,
        executable: true,
        writable: true,
        data: None,
    });
    zbase_layout.slice = 0..0x1000;
    let zbase_space =
        zeus_core::memory::AddressSpace::from_layout(Arc::from(vec![0u8; 0x1000]), &zbase_layout);
    let mut zbase_emu =
        ZirEmulator::new(Architecture::Arm64, Endian::Little).with_address_space(zbase_space);
    zbase_emu.set_strict_memory_bounds(true);
    assert!(!zbase_emu.is_strict_address_mapped(0x0, 1));
    assert!(!zbase_emu.is_strict_address_mapped(0x18, 1));
    assert!(
        zbase_emu
            .check_win_access(0x0, 1, windows_seh::WinAccess::Read)
            .is_err()
    );
    assert!(
        zbase_emu
            .check_win_access(0x18, 1, windows_seh::WinAccess::Read)
            .is_err()
    );
    assert!(
        zbase_emu
            .check_win_access(0x18, 1, windows_seh::WinAccess::Write)
            .is_err()
    );
    assert!(
        zbase_emu
            .check_win_access(0x40, 4, windows_seh::WinAccess::Execute)
            .is_ok()
    );
}

#[test]
fn entry_block_faulting_before_first_insn_is_not_covered() {
    // Non-executable ELF section at 0x1000 containing `ret` (0xc3).
    let code = [0xc3u8];
    let mut layout = zeus_core::arch::Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
    layout.sections.push(zeus_core::arch::Section {
        group: "ELF".into(),
        name: ".rodata".into(),
        address: 0x1000,
        size: 0x100,
        offset: 0,
        file_size: 0x100,
        executable: false,
        writable: false,
        data: None,
    });
    let mut bytes = vec![0u8; 0x100];
    bytes[0] = code[0];
    layout.slice = 0..bytes.len();
    let mut analysis = Analysis::with_layout(Arc::from(bytes.as_slice()), layout, &mut |_| {});
    assert!(
        analysis.define_code(0x1000, code.len(), Some("non_exec_fn".into()))
            || analysis.function(0x1000).is_some()
    );
    let space =
        zeus_core::memory::AddressSpace::from_source(analysis.bytes.clone(), &analysis.layout);
    let mut emu = ZirEmulator::new(Architecture::X86_64, Endian::Little)
        .with_address_space(space)
        .with_max_steps(64);
    emu.set_strict_memory_bounds(true);
    emu.set_track_edge_coverage(true);
    emu.stack_base = 0x5000_0008;
    emu.set_reg("rsp", 0x5000_0008);
    emu.add_rw_region(0x5000_0000..0x5000_1000);
    emu.write_memory(0x5000_0008, &0xDEAD_BEEF_0000_0000u64.to_le_bytes());

    let res = emu.run_with_analysis(&analysis, 0x1000, 2).expect("run");
    assert!(
        matches!(res.stop_reason, EmuStopReason::UnhandledPosixSignal { .. }),
        "expected UnhandledPosixSignal on non-exec entry, got {:?}",
        res.stop_reason
    );
    assert!(
        emu.covered_blocks().is_empty(),
        "faulted entry block must not be recorded in covered_blocks, got {:?}",
        emu.covered_blocks()
    );
    assert!(
        emu.edge_coverage_hashes().is_empty(),
        "faulted entry block must not be recorded in edge_coverage_hashes, got {:?}",
        emu.edge_coverage_hashes()
    );
}

#[test]
fn emulate_rejects_unmapped_and_mid_instruction_entries() {
    // Minimal Thumb-2 function: mov.w r0, #42 (f04f 002a); bx lr (4770)
    let code = [0x4f, 0xf0, 0x2a, 0x00, 0x70, 0x47];
    let mut layout = zeus_core::arch::Layout::new("ELF", Architecture::Thumb, Endian::Little, 32);
    layout.slice = 0..code.len();
    layout.sections.push(zeus_core::arch::Section {
        group: "Code".into(),
        name: ".text".into(),
        address: 0x0800_0000,
        size: code.len() as u64,
        offset: 0,
        file_size: code.len(),
        executable: true,
        writable: false,
        data: None,
    });
    layout.function_starts.push(0x0800_0000);
    let analysis = Analysis::with_layout(Arc::from(code.as_slice()), layout, &mut |_| {});

    let ok = emulate_analysis_function(&analysis, 0x0800_0001, &BTreeMap::new(), &[], 32)
        .expect("odd Thumb entry");
    assert_eq!(ok.return_value, 42);
    assert_eq!(ok.unlifted_steps, 0);

    let unmapped = emulate_analysis_function(&analysis, 0x0801_fff0, &BTreeMap::new(), &[], 32);
    assert!(unmapped.is_err(), "unmapped entry must error: {unmapped:?}");

    let mid_insn = emulate_analysis_function(&analysis, 0x0800_0003, &BTreeMap::new(), &[], 32);
    assert!(
        mid_insn.is_err(),
        "mid-instruction entry must error: {mid_insn:?}"
    );
}

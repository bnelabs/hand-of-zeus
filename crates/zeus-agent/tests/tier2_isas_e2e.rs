use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use zeus_analysis::{Document, index};
use zeus_core::arch::{Architecture, Endian, RawOptions};
use zeus_decompiler::decompile_ssa;
use zeus_dynamic::emulate_analysis_function;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "{prefix}_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_direct_and_indexed(
    name: &str,
    bytes: &[u8],
    raw: RawOptions,
    entry: u64,
    initial_regs: &BTreeMap<String, u64>,
    initial_mem: &[(u64, Vec<u8>)],
    ret_reg: &str,
    expected_ret: u64,
) {
    let dir = TempDir::new(name);
    let bin_path = dir.path().join(format!("{name}.bin"));
    std::fs::write(&bin_path, bytes).expect("write test binary");

    let doc = Document::open(bin_path, None, Some(raw), None).expect("open raw binary");
    assert_eq!(doc.analysis.layout.architecture, raw.architecture);

    let ssa = decompile_ssa(&doc.analysis, entry, None).expect("direct decompile_ssa");
    let direct_text = ssa.pseudocode.text(name);
    assert!(
        !direct_text.contains("unlifted("),
        "{name} direct decompile_ssa had unlifted op:\n{direct_text}"
    );

    let direct_emu =
        emulate_analysis_function(&doc.analysis, entry, initial_regs, initial_mem, 2000)
            .expect("direct emulate");
    assert_eq!(
        direct_emu.unlifted_steps, 0,
        "{name} direct unlifted_steps != 0"
    );
    assert_eq!(
        direct_emu.final_state.registers.get(ret_reg).copied(),
        Some(expected_ret),
        "{name} direct {ret_reg} mismatch (regs: {:?})",
        direct_emu.final_state.registers
    );

    let zdb_path = dir.path().join(format!("{name}.zeusdb"));
    let project = doc.project(entry, BTreeMap::new());
    index::build_project_index(&doc, &project, None, &zdb_path, &mut |_| {})
        .expect("build zeusdb index");

    let (mut indexed_doc, _) =
        Document::open_project(&zdb_path, &mut |_| {}).expect("reopen zeusdb");
    assert!(indexed_doc.analysis.project_index().is_some());
    assert!(indexed_doc.analysis.ensure_function_decoded(entry));

    let indexed_ssa =
        decompile_ssa(&indexed_doc.analysis, entry, None).expect("indexed decompile_ssa");
    let indexed_text = indexed_ssa.pseudocode.text(name);
    assert_eq!(
        direct_text, indexed_text,
        "{name} direct vs indexed pseudocode parity mismatch"
    );

    let indexed_emu = emulate_analysis_function(
        &indexed_doc.analysis,
        entry,
        initial_regs,
        initial_mem,
        2000,
    )
    .expect("indexed emulate");
    assert_eq!(indexed_emu.unlifted_steps, 0);
    assert_eq!(
        indexed_emu.final_state.registers.get(ret_reg).copied(),
        Some(expected_ret),
        "{name} indexed {ret_reg} mismatch (regs: {:?})",
        indexed_emu.final_state.registers
    );
}

#[test]
fn xtensa_e2e_narrow_24bit_loop_and_literal_pool() {
    // 0x4000_0000 (entry):
    //   06 01 00   j 0x4000_0008
    //   00         (alignment pad)
    // 0x4000_0004:
    //   0A 00 00 00 (LE literal pool = 10)
    // 0x4000_0008:
    //   31 FF FF   l32r a3, 0x4000_0004
    //   0C 02      movi.n a2, 0
    //   0C 34      movi.n a4, 3
    // 0x4000_000F (loop):
    //   3A 22      add.n a2, a2, a3
    //   0B 44      addi.n a4, a4, -1
    //   16 14 F8   bnez a4, 0x4000_000F
    //   0D F0      ret.n
    let bytes: Vec<u8> = vec![
        0x06, 0x01, 0x00, 0x00, 0x0A, 0x00, 0x00, 0x00, 0x31, 0xFF, 0xFF, 0x0C, 0x02, 0x0C, 0x34,
        0x3A, 0x22, 0x0B, 0x44, 0x16, 0x14, 0xF8, 0x0D, 0xF0,
    ];
    verify_direct_and_indexed(
        "xtensa_esp32",
        &bytes,
        RawOptions {
            architecture: Architecture::Xtensa,
            base: 0x4000_0000,
            endian: Some(Endian::Little),
        },
        0x4000_0000,
        &BTreeMap::new(),
        &[],
        "a2",
        30,
    );
}

#[test]
fn tricore_e2e_16bit_32bit_split_regs_and_loop() {
    // Ghidra TC29x encodings, also exercised by the O2 n11_short_loop oracle.
    // 0x8000_0000:
    //   82 02          mov d2, #0
    //   BB A0 00 30    mov.u d3, #10
    //   82 24          mov d4, #2
    //   60 42          mov.a a2, d4
    // 0x8000_000A (loop):
    //   42 32          add d2, d3
    //   FC 2F          loop a2, 0x8000_000A
    //   00 90          ret
    let bytes: Vec<u8> = vec![
        0x82, 0x02, 0xBB, 0xA0, 0x00, 0x30, 0x82, 0x24, 0x60, 0x42, 0x42, 0x32, 0xFC, 0x2F, 0x00,
        0x90,
    ];
    verify_direct_and_indexed(
        "tricore_ecu",
        &bytes,
        RawOptions {
            architecture: Architecture::TriCore,
            base: 0x8000_0000,
            endian: Some(Endian::Little),
        },
        0x8000_0000,
        &BTreeMap::new(),
        &[],
        "d2",
        30,
    );
}

#[test]
fn mcs51_e2e_djnz_mul_and_lcall() {
    // 0x0000:
    //   74 00       mov a, #0
    //   78 05       mov r0, #5
    // 0x0004:
    //   28          add a, r0
    //   D8 FD       djnz r0, 0x0004  ; a = 15
    //   12 00 0B    lcall 0x000B     ; *3 = 45
    //   22          ret
    // 0x000B:
    //   75 F0 03    mov b, #3
    //   A4          mul ab
    //   22          ret
    let bytes: Vec<u8> = vec![
        0x74, 0x00, 0x78, 0x05, 0x28, 0xD8, 0xFD, 0x12, 0x00, 0x0B, 0x22, 0x75, 0xF0, 0x03, 0xA4,
        0x22,
    ];
    verify_direct_and_indexed(
        "mcs51_8051",
        &bytes,
        RawOptions {
            architecture: Architecture::Mcs51,
            base: 0x0000,
            endian: Some(Endian::Little),
        },
        0x0000,
        &BTreeMap::new(),
        &[],
        "a",
        45,
    );
}

#[test]
fn sparc32_e2e_be_sethi_save_restore_delay_slot() {
    // 0x1000:
    //   9D E3 BF A0   save %sp, -96, %sp
    //   21 00 00 04   sethi 4, %l0
    //   B0 10 20 00   mov 0, %i0
    //   A2 10 20 04   mov 4, %l1
    // 0x1010:
    //   A2 A4 60 01   subcc %l1, 1, %l1
    //   12 BF FF FF   bne 0x1010
    //   B0 06 20 0A   add %i0, 10, %i0   (delay slot)
    //   81 C7 E0 08   ret
    //   81 E8 00 00   restore            (delay slot: %i0 -> %o0)
    let words: [u32; 9] = [
        0x9DE3_BFA0,
        0x2100_0004,
        0xB010_2000,
        0xA210_2004,
        0xA2A4_6001,
        0x12BF_FFFF,
        0xB006_200A,
        0x81C7_E008,
        0x81E8_0000,
    ];
    let mut bytes = Vec::with_capacity(words.len() * 4);
    for w in words {
        bytes.extend(w.to_be_bytes());
    }
    verify_direct_and_indexed(
        "sparc32_be",
        &bytes,
        RawOptions {
            architecture: Architecture::Sparc32,
            base: 0x1000,
            endian: Some(Endian::Big),
        },
        0x1000,
        &BTreeMap::new(),
        &[],
        "o0",
        40,
    );
}

#[test]
fn sparc64_e2e_be_64bit_shift_and_delay_slot() {
    // 0x1000:
    //   90 10 20 01   mov 1, %o0
    //   91 2A 30 20   sllx %o0, 32, %o0
    //   D0 73 BF F8   stx %o0, [%sp - 8]
    //   90 10 20 00   mov 0, %o0
    //   D0 5B BF F8   ldx [%sp - 8], %o0
    //   81 C3 E0 08   retl
    //   90 02 20 2A   add %o0, 42, %o0
    let words: [u32; 7] = [
        0x9010_2001,
        0x912A_3020,
        0xD073_BFF8,
        0x9010_2000,
        0xD05B_BFF8,
        0x81C3_E008,
        0x9002_202A,
    ];
    let mut bytes = Vec::with_capacity(words.len() * 4);
    for w in words {
        bytes.extend(w.to_be_bytes());
    }
    verify_direct_and_indexed(
        "sparc64_be",
        &bytes,
        RawOptions {
            architecture: Architecture::Sparc64,
            base: 0x1000,
            endian: Some(Endian::Big),
        },
        0x1000,
        &BTreeMap::new(),
        &[],
        "o0",
        0x0000_0001_0000_002A,
    );
}

#[test]
fn s390x_e2e_be_2_4_6_byte_brctg_and_stack() {
    // 0x1000:
    //   A7 29 00 00         lghi r2, 0
    //   A7 39 00 04         lghi r3, 4
    //   A7 49 00 01         lghi r4, 1
    //   EB 44 00 20 00 0D   sllg r4, r4, 32(0)
    // 0x1012:
    //   A7 2B 00 0A         aghi r2, 10
    //   A7 37 FF FE         brctg r3, 0x1012
    //   E3 20 F0 00 00 24   stg r2, 0(r15)
    //   A7 29 00 00         lghi r2, 0
    //   E3 20 F0 00 00 04   lg r2, 0(r15)
    //   B9 08 00 24         agr r2, r4
    //   07 FE               br r14
    let bytes: Vec<u8> = vec![
        0xA7, 0x29, 0x00, 0x00, 0xA7, 0x39, 0x00, 0x04, 0xA7, 0x49, 0x00, 0x01, 0xEB, 0x44, 0x00,
        0x20, 0x00, 0x0D, 0xA7, 0x2B, 0x00, 0x0A, 0xA7, 0x37, 0xFF, 0xFE, 0xE3, 0x20, 0xF0, 0x00,
        0x00, 0x24, 0xA7, 0x29, 0x00, 0x00, 0xE3, 0x20, 0xF0, 0x00, 0x00, 0x04, 0xB9, 0x08, 0x00,
        0x24, 0x07, 0xFE,
    ];
    verify_direct_and_indexed(
        "s390x_be",
        &bytes,
        RawOptions {
            architecture: Architecture::S390x,
            base: 0x1000,
            endian: Some(Endian::Big),
        },
        0x1000,
        &BTreeMap::new(),
        &[],
        "r2",
        0x0000_0001_0000_0028,
    );
}

#[test]
fn hexagon_e2e_predicates_loop_and_dealloc_return() {
    // 0x1000:
    //   allocframe(#0)        0xA09DC000
    //   r0 = #0               0x7800C000
    //   r1 = #4               0x7800C081
    // 0x100C:
    //   r0 = add(r0, #5)      0xB000C0A0
    //   r1 = add(r1, #-1)     0xBFE1FFE1
    //   p0 = cmp.gt(r1, #0)   0x7541C000
    //   if (p0) jump -3       0x5C3FC3FA
    //   memw(r29 + #0) = r0   0xA19DC000
    //   r0 = #0               0x7800C000
    //   r0 = memw(r29 + #0)   0x919DC000
    //   dealloc_return        0x961EC01E
    let words: [u32; 11] = [
        0xA09D_C000,
        0x7800_C000,
        0x7800_C081,
        0xB000_C0A0,
        0xBFE1_FFE1,
        0x7541_C000,
        0x5CDF_E0FA,
        0xA19D_C000,
        0x7800_C000,
        0x919D_C000,
        0x961E_C01E,
    ];
    let mut bytes = Vec::with_capacity(words.len() * 4);
    for w in words {
        bytes.extend(w.to_le_bytes());
    }
    verify_direct_and_indexed(
        "hexagon_qdsp6",
        &bytes,
        RawOptions {
            architecture: Architecture::Hexagon,
            base: 0x1000,
            endian: Some(Endian::Little),
        },
        0x1000,
        &BTreeMap::new(),
        &[],
        "r0",
        20,
    );
}

#[test]
fn wasm_e2e_leb128_stack_locals_memory_and_arith() {
    // 0x1000:
    //   41 80 02   i32.const 256 (multi-byte SLEB128)
    //   21 00      local.set l0
    //   41 06      i32.const 6
    //   41 07      i32.const 7
    //   6C         i32.mul         ; 42
    //   22 01      local.tee l1    ; 42
    //   20 00      local.get l0    ; 256
    //   20 01      local.get l1    ; 42
    //   36 02 04   i32.store align=4, off=4
    //   20 00      local.get l0    ; 256
    //   28 02 04   i32.load align=4, off=4 ; 42
    //   6A         i32.add         ; 84
    //   0F         return
    let bytes: Vec<u8> = vec![
        0x41, 0x80, 0x02, 0x21, 0x00, 0x41, 0x06, 0x41, 0x07, 0x6C, 0x22, 0x01, 0x20, 0x00, 0x20,
        0x01, 0x36, 0x02, 0x04, 0x20, 0x00, 0x28, 0x02, 0x04, 0x6A, 0x0F,
    ];
    verify_direct_and_indexed(
        "wasm_bytecode",
        &bytes,
        RawOptions {
            architecture: Architecture::Wasm,
            base: 0x1000,
            endian: Some(Endian::Little),
        },
        0x1000,
        &BTreeMap::new(),
        &[],
        "r0",
        84,
    );
}

#[test]
fn cellspu_e2e_local_store_loop_and_bi_return() {
    // Big-Endian Cell SPU:
    // 0x1000: il r3, 0        (0x4080_0003)
    // 0x1004: il r4, 4        (0x4080_0204)
    // 0x1008: il r5, 0x200    (0x4081_0005)
    // 0x100C: ai r3, r3, 7    (0x1C01_C183)
    // 0x1010: ai r4, r4, -1   (0x1CFF_C204)
    // 0x1014: cgti r6, r4, 0  (0x4C00_0206)
    // 0x1018: brnz r6, -3     (0x217F_FE86 -> 0x100C)
    // 0x101C: stqd r3, 0(r5)  (0x2400_0283)
    // 0x1020: il r3, 0        (0x4080_0003)
    // 0x1024: lqd r7, 0(r5)   (0x3400_0287)
    // 0x1028: ai r3, r7, 14   (0x1C03_8383 -> 28 + 14 = 42)
    // 0x102C: bi r0           (0x3500_0000)
    let words: [u32; 12] = [
        0x4080_0003,
        0x4080_0204,
        0x4081_0005,
        0x1C01_C183,
        0x1CFF_C204,
        0x4C00_0206,
        0x217F_FE86,
        0x2400_0283,
        0x4080_0003,
        0x3400_0287,
        0x1C03_8383,
        0x3500_0000,
    ];
    let mut bytes = Vec::with_capacity(words.len() * 4);
    for w in words {
        bytes.extend(w.to_be_bytes());
    }
    verify_direct_and_indexed(
        "cellspu_be",
        &bytes,
        RawOptions {
            architecture: Architecture::CellSpu,
            base: 0x1000,
            endian: Some(Endian::Big),
        },
        0x1000,
        &BTreeMap::new(),
        &[],
        "r3",
        42,
    );
}

#[test]
fn n11_ecu_isas_ppc_vle_rh850_and_expanded_tricore() {
    // 1. PowerPcVle: mixed 32-bit e_* (SDA r13) and 16-bit se_*
    let vle_words: [u32; 5] = [
        0x71A0_E001, // e_lis r13, 1
        0x71A4_8800, // e_or2i r13, 0x2000 -> r13 = 0x0001_2000
        0x48A3_546D, // se_li r3, 10; top half of e_stw r3, 0x10(r13)
        0x0010_506D, // low half of e_stw; top half of e_lwz r3, 0x10(r13)
        0x0010_1863, // low half of e_lwz; top half of e_addi r3, r3, 32
    ];
    let mut vle_bytes = Vec::new();
    for w in vle_words {
        vle_bytes.extend(w.to_be_bytes());
    }
    vle_bytes.extend(0x8020u16.to_be_bytes()); // low half of e_addi
    vle_bytes.extend(0x0004u16.to_be_bytes()); // se_blr
    verify_direct_and_indexed(
        "ppc_vle_ecu",
        &vle_bytes,
        RawOptions {
            architecture: Architecture::PowerPcVle,
            base: 0x1000,
            endian: Some(Endian::Big),
        },
        0x1000,
        &BTreeMap::new(),
        &[(0x0001_2000u64, vec![0u8; 0x40])],
        "r3",
        42,
    );

    // 2. Renesas RH850: prepare, movhi/movea gp, shl, st.w/ld.w, add, dispose
    let rh_words: [u16; 16] = [
        0x0784, 0x0861, // prepare {r20,r29,lp}, 2 (Ghidra V850E3V5)
        0x2640, 0x0001, // movhi 0x0001, r0, r4
        0x2624, 0x1000, // movea 0x1000, r4, r4 -> r4 = 0x0001_1000
        0x520F, // mov 15, r10
        0x52C1, // shl 1, r10 -> 30
        0x5764, 0x0009, // st.w r10, 8[r4]
        0x3724, 0x0009, // ld.w 8[r4], r6
        0x324C, // add 12, r6 -> 42
        0x5006, // mov r6, r10
        0x0644, 0x087F, // dispose 2, {r20,r29,lp}, [lp] (Ghidra V850E3V5)
    ];
    let mut rh_bytes = Vec::new();
    for hw in rh_words {
        rh_bytes.extend(hw.to_le_bytes());
    }
    verify_direct_and_indexed(
        "rh850_ecu",
        &rh_bytes,
        RawOptions {
            architecture: Architecture::Rh850,
            base: 0x2000,
            endian: Some(Endian::Little),
        },
        0x2000,
        &BTreeMap::new(),
        &[(0x0001_1000u64, vec![0u8; 0x40])],
        "r10",
        42,
    );

    // 3. Expanded TriCore: mov.u, extr.u, hardware crc32, ret
    let mut tc_bytes = Vec::new();
    tc_bytes.extend(0x4123_40BBu32.to_le_bytes()); // mov.u d4, #0x1234
    tc_bytes.extend(0x5268_0437u32.to_le_bytes()); // extr.u d5, d4, #4, #8 -> 0x23
    tc_bytes.extend(0x2030_544Bu32.to_le_bytes()); // crc32 d2, d5, d4
    tc_bytes.extend(0x9000u16.to_le_bytes()); // ret

    let mut expected_crc = !0x23u32;
    for byte in 0x1234u32.to_be_bytes() {
        expected_crc ^= u32::from(byte);
        for _ in 0..8 {
            expected_crc = if expected_crc & 1 != 0 {
                (expected_crc >> 1) ^ 0xEDB8_8320
            } else {
                expected_crc >> 1
            };
        }
    }
    verify_direct_and_indexed(
        "tricore_crc32_ecu",
        &tc_bytes,
        RawOptions {
            architecture: Architecture::TriCore,
            base: 0x8000_0000,
            endian: Some(Endian::Little),
        },
        0x8000_0000,
        &BTreeMap::new(),
        &[],
        "d2",
        u64::from(!expected_crc),
    );
}

#[test]
fn o2_legacy_isa_packs_emulate_and_reopen_with_their_default_abis() {
    // Ghidra HCS12 and the C166 and RX vendor MOV and return encodings.
    let hcs12 = [0xcc, 0x12, 0x34, 0x3d];
    let c166 = [0xe6, 0xf4, 0x34, 0x12, 0xcb, 0];
    let rx = [0xfb, 0x12, 0x78, 0x56, 0x34, 0x12, 0x02];
    for (arch, bytes, register, expected) in [
        (Architecture::Hcs12, hcs12.as_slice(), "d", 0x1234),
        (Architecture::C166, c166.as_slice(), "r4", 0x1234),
        (Architecture::Rx, rx.as_slice(), "r1", 0x1234_5678),
    ] {
        verify_direct_and_indexed(
            arch.label(),
            bytes,
            RawOptions {
                architecture: arch,
                base: 0x1000,
                endian: None,
            },
            0x1000,
            &BTreeMap::new(),
            &[],
            register,
            expected,
        );
    }
}

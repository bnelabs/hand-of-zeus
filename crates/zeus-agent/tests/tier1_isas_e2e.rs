use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use zeus_analysis::analysis::{Graph, Reference, ReferenceKind};
use zeus_analysis::{Document, index};
use zeus_arch::decode::{Decoder, Flow};
use zeus_core::arch::{Architecture, Endian, RawOptions};
use zeus_decompiler::decompile_ssa;
use zeus_dynamic::{ZirEmulator, emulate_analysis_function};
use zeus_ir::lift_blocks_with_sleigh;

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
) -> (zeus_dynamic::EmuResult, zeus_dynamic::EmuResult) {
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

    (direct_emu, indexed_emu)
}

#[test]
fn mos6502_e2e_zp_indirect_bcd_and_subroutine() {
    // Base 0x0200:
    // 0x0200: A0 02       ldy #$02
    // 0x0202: A9 00       lda #$00
    // 0x0204: 18          clc
    // 0x0205: 71 10       adc ($10),Y
    // 0x0207: 88          dey
    // 0x0208: 10 FB       bpl $0205
    // 0x020A: 85 00       sta $00
    // 0x020C: 20 14 02    jsr $0214
    // 0x020F: 18          clc
    // 0x0210: 65 00       adc $00
    // 0x0212: 60          rts
    // 0x0213: EA          nop
    // 0x0214 (bcd_sub):
    // 0x0214: F8          sed
    // 0x0215: 18          clc
    // 0x0216: A9 28       lda #$28
    // 0x0218: 69 17       adc #$17      ; BCD 0x28 + 0x17 = 0x45
    // 0x021A: D8          cld
    // 0x021B: 60          rts
    let bytes: Vec<u8> = vec![
        0xA0, 0x02, 0xA9, 0x00, 0x18, 0x71, 0x10, 0x88, 0x10, 0xFB, 0x85, 0x00, 0x20, 0x14, 0x02,
        0x18, 0x65, 0x00, 0x60, 0xEA, 0xF8, 0x18, 0xA9, 0x28, 0x69, 0x17, 0xD8, 0x60,
    ];
    let mem = vec![
        (0x0010, vec![0x00, 0x30]),       // ZP ptr $10 -> 0x3000
        (0x3000, vec![0x03, 0x05, 0x07]), // array[0..3] sum = 0x0F
    ];
    // 0x45 + 0x0F = 0x54 (84)
    verify_direct_and_indexed(
        "mos6502_bcd",
        &bytes,
        RawOptions {
            architecture: Architecture::Mos6502,
            base: 0x0200,
            endian: Some(Endian::Little),
        },
        0x0200,
        &BTreeMap::new(),
        &mem,
        "a",
        0x54,
    );
}

#[test]
fn wdc65816_e2e_context_switch_16bit_to_8bit_acc() {
    // 0x8000: C2 30       rep #$30   (16-bit M/X)
    // 0x8002: 18          clc
    // 0x8003: A9 34 12    lda #$1234
    // 0x8006: 69 67 05    adc #$0567 ; C = 0x179B
    // 0x8009: E2 20       sep #$20   (8-bit A, preserves B=0x17)
    // 0x800B: A9 AA       lda #$AA   ; C = 0x17AA
    // 0x800D: 6B          rtl
    let bytes: Vec<u8> = vec![
        0xC2, 0x30, 0x18, 0xA9, 0x34, 0x12, 0x69, 0x67, 0x05, 0xE2, 0x20, 0xA9, 0xAA, 0x6B,
    ];
    verify_direct_and_indexed(
        "wdc65816_ctx",
        &bytes,
        RawOptions {
            architecture: Architecture::Wdc65816,
            base: 0x8000,
            endian: Some(Endian::Little),
        },
        0x8000,
        &BTreeMap::new(),
        &[],
        "c",
        0x17AA,
    );
}

#[test]
fn z80_e2e_cb_dd_ed_ldir_and_djnz() {
    // 0x4000:
    // 21 00 50    ld hl, 0x5000
    // 11 00 60    ld de, 0x6000
    // 01 03 00    ld bc, 0x0003
    // ED B0       ldir
    // DD 21 00 60 ld ix, 0x6000
    // DD CB 02 DE set 3, (ix+2)    ; 0x03 | 0x08 = 0x0B
    // 06 03       ld b, 3
    // 3E 00       ld a, 0
    // DD 86 02    add a, (ix+2)    ; loop body at 0x4017
    // 10 FB       djnz -5          ; back to 0x4017 -> 3 * 0x0B = 33
    // C9          ret
    let bytes: Vec<u8> = vec![
        0x21, 0x00, 0x50, 0x11, 0x00, 0x60, 0x01, 0x03, 0x00, 0xED, 0xB0, 0xDD, 0x21, 0x00, 0x60,
        0xDD, 0xCB, 0x02, 0xDE, 0x06, 0x03, 0x3E, 0x00, 0xDD, 0x86, 0x02, 0x10, 0xFB, 0xC9,
    ];
    let mem = vec![(0x5000, vec![0x01, 0x02, 0x03])];
    verify_direct_and_indexed(
        "z80_prefixes",
        &bytes,
        RawOptions {
            architecture: Architecture::Z80,
            base: 0x4000,
            endian: Some(Endian::Little),
        },
        0x4000,
        &BTreeMap::new(),
        &mem,
        "a",
        33,
    );
}

#[test]
fn sm83_e2e_hram_ldi_swap_and_ret() {
    // 0x0150:
    // 21 00 C0    ld hl, 0xC000
    // 2A          ld a, (hl+)     ; 0x12
    // E0 80       ldh (0xFF80), a
    // 2A          ld a, (hl+)     ; 0x34
    // CB 37       swap a          ; 0x43
    // 47          ld b, a
    // F0 80       ldh a, (0xFF80) ; 0x12
    // 80          add a, b        ; 0x55
    // C9          ret
    let bytes: Vec<u8> = vec![
        0x21, 0x00, 0xC0, 0x2A, 0xE0, 0x80, 0x2A, 0xCB, 0x37, 0x47, 0xF0, 0x80, 0x80, 0xC9,
    ];
    let mem = vec![(0xC000, vec![0x12, 0x34])];
    verify_direct_and_indexed(
        "sm83_gb",
        &bytes,
        RawOptions {
            architecture: Architecture::Sm83,
            base: 0x0150,
            endian: Some(Endian::Little),
        },
        0x0150,
        &BTreeMap::new(),
        &mem,
        "a",
        0x55,
    );
}

#[test]
fn m68k_e2e_be_link_movem_mulu_dbra_unlk() {
    // 0x1000:
    // 4E 56 FF F8   link.w a6, #-8
    // 48 E7 30 00   movem.l d2-d3, -(a7)
    // 70 00         moveq #0, d0
    // 74 03         moveq #3, d2          ; 4 iterations (3,2,1,0)
    // 76 05         moveq #5, d3
    // D0 83         add.l d3, d0          ; d0 = 20
    // 51 CA FF FC   dbra d2, -4
    // C0 FC 00 03   mulu.w #3, d0         ; d0 = 60
    // 4C DF 00 0C   movem.l (a7)+, d2-d3
    // 4E 5E         unlk a6
    // 4E 75         rts
    let bytes: Vec<u8> = vec![
        0x4E, 0x56, 0xFF, 0xF8, 0x48, 0xE7, 0x30, 0x00, 0x70, 0x00, 0x74, 0x03, 0x76, 0x05, 0xD0,
        0x83, 0x51, 0xCA, 0xFF, 0xFC, 0xC0, 0xFC, 0x00, 0x03, 0x4C, 0xDF, 0x00, 0x0C, 0x4E, 0x5E,
        0x4E, 0x75,
    ];
    let mut regs = BTreeMap::new();
    regs.insert("d2".into(), 0xAAAA_1111);
    regs.insert("d3".into(), 0xBBBB_2222);

    let (direct_emu, indexed_emu) = verify_direct_and_indexed(
        "m68k_be",
        &bytes,
        RawOptions {
            architecture: Architecture::M68k,
            base: 0x1000,
            endian: Some(Endian::Big),
        },
        0x1000,
        &regs,
        &[],
        "d0",
        60,
    );
    assert_eq!(
        direct_emu.final_state.registers.get("d2").copied(),
        Some(0xAAAA_1111)
    );
    assert_eq!(
        direct_emu.final_state.registers.get("d3").copied(),
        Some(0xBBBB_2222)
    );
    assert_eq!(
        indexed_emu.final_state.registers.get("d2").copied(),
        Some(0xAAAA_1111)
    );
    assert_eq!(
        indexed_emu.final_state.registers.get("d3").copied(),
        Some(0xBBBB_2222)
    );
}

#[test]
fn ppc32_e2e_be_rlwinm_loop_paired_singles_and_vle() {
    // Classic PPC32 BE at 0x1000:
    // 38 60 00 00   li r3, 0
    // 3C 80 12 34   lis r4, 0x1234
    // 54 84 84 3E   rlwinm r4, r4, 16, 16, 31  ; r4 = 0x00001234
    // 38 A0 00 04   li r5, 4
    // 7C A9 03 A6   mtctr r5
    // 38 63 00 0A   addi r3, r3, 10            ; loop *4 => r3 = 40
    // 42 00 FF FC   bdnz -4
    // 7C 63 22 14   add r3, r3, r4             ; r3 = 0x125C
    // 38 C0 40 00   li r6, 0x4000
    // E0 26 00 00   psq_l f1, 0(r6), 0, 0      ; (2.0f32, 3.0f32)
    // 10 41 08 2A   ps_add f2, f1, f1          ; (4.0f32, 6.0f32)
    // F0 46 00 08   psq_st f2, 8(r6), 0, 0
    // 80 E6 00 0C   lwz r7, 12(r6)             ; 6.0f32 bits = 0x40C00000
    // 7C 63 3A 14   add r3, r3, r7             ; 0x40C0125C
    // 4E 80 00 20   blr
    let words: [u32; 15] = [
        0x3860_0000,
        0x3C80_1234,
        0x5484_843E,
        0x38A0_0004,
        0x7CA9_03A6,
        0x3863_000A,
        0x4200_FFFC,
        0x7C63_2214,
        0x38C0_4000,
        0xE026_0000,
        0x1041_082A,
        0xF046_0008,
        0x80E6_000C,
        0x7C63_3A14,
        0x4E80_0020,
    ];
    let mut bytes = Vec::with_capacity(words.len() * 4);
    for w in words {
        bytes.extend(w.to_be_bytes());
    }
    let ps_mem = vec![(
        0x4000u64,
        vec![0x40, 0x00, 0x00, 0x00, 0x40, 0x40, 0x00, 0x00],
    )];
    verify_direct_and_indexed(
        "ppc32_ps",
        &bytes,
        RawOptions {
            architecture: Architecture::PowerPc32,
            base: 0x1000,
            endian: Some(Endian::Big),
        },
        0x1000,
        &BTreeMap::new(),
        &ps_mem,
        "r3",
        0x40C0_125C,
    );

    // PPC32 VLE mode (context vle=1):
    // 0x2000: 48 53  se_li r3, 5
    // 0x2002: 48 44  se_li r4, 4
    // 0x2004: 04 43  se_add r3, r4
    // 0x2006: 22 04  se_subi r4, 1
    // 0x2008: 2A 04  se_cmpi r4, 0
    // 0x200A: E2 FD  se_bc 0, 2, -6   (0x200A - 6 = 0x2004)
    // 0x200C: 00 04  se_blr
    let vle_words: [u16; 7] = [0x4853, 0x4844, 0x0443, 0x2204, 0x2A04, 0xE2FD, 0x0004];
    let mut vle_bytes = Vec::new();
    for hw in vle_words {
        vle_bytes.extend(hw.to_be_bytes());
    }
    let mut dec = Decoder::new(Architecture::PowerPc32, Endian::Big).expect("ppc32 decoder");
    dec.set_context(1);
    let mut rows = Vec::new();
    let mut refs = Vec::new();
    let mut off = 0usize;
    while off < vle_bytes.len() {
        let addr = 0x2000 + off as u64;
        let d = dec.decode_one(&vle_bytes[off..], addr).expect("decode vle");
        if let Some(target) = d.target {
            refs.push(Reference {
                from: addr,
                to: target,
                kind: match d.flow {
                    Flow::Call => ReferenceKind::Call,
                    _ => ReferenceKind::Branch,
                },
            });
        }
        let sz = usize::from(d.size);
        rows.push(d);
        off += sz;
    }
    let graph = Graph::from_rows(&rows, &refs, 0, 128).expect("vle cfg");
    let native_blocks = graph.native_blocks(&rows);
    let engine = zeus_arch::sleigh_registry::engine_for(Architecture::PowerPc32).expect("ppc32");
    let zir_fn =
        lift_blocks_with_sleigh("vle_sum", Architecture::PowerPc32, &native_blocks, engine);
    let mut emu = ZirEmulator::new(Architecture::PowerPc32, Endian::Big).with_max_steps(200);
    let res = emu.run_function(&zir_fn);
    assert_eq!(res.unlifted_steps, 0);
    // 5 + 4 + 3 + 2 + 1 = 15
    assert_eq!(res.final_state.registers.get("r3").copied(), Some(15));
}

#[test]
fn ppc64_e2e_be_64bit_shift_load_store_and_loop() {
    // 0x1000:
    // 38 60 00 01   li r3, 1
    // 78 63 05 E6   rldicr r3, r3, 32, 31  ; r3 = 0x0000_0001_0000_0000
    // 38 63 00 2A   addi r3, r3, 42         ; r3 = 0x0000_0001_0000_002A
    // F8 61 FF F8   std r3, -8(r1)
    // 38 60 00 00   li r3, 0
    // E8 61 FF F8   ld r3, -8(r1)
    // 4E 80 00 20   blr
    let words: [u32; 7] = [
        0x3860_0001,
        0x7863_05E6,
        0x3863_002A,
        0xF861_FFF8,
        0x3860_0000,
        0xE861_FFF8,
        0x4E80_0020,
    ];
    let mut bytes = Vec::with_capacity(words.len() * 4);
    for w in words {
        bytes.extend(w.to_be_bytes());
    }
    verify_direct_and_indexed(
        "ppc64_be",
        &bytes,
        RawOptions {
            architecture: Architecture::PowerPc64,
            base: 0x1000,
            endian: Some(Endian::Big),
        },
        0x1000,
        &BTreeMap::new(),
        &[],
        "r3",
        0x0000_0001_0000_002A,
    );
}

#[test]
fn superh_e2e_delay_slot_literal_pool_be_and_le_fpu() {
    // SH-2 Big-Endian at 0x1000:
    // 0x1000: D1 03   mov.l @(0x1010), r1   ; literal pool 10
    // 0x1002: E0 00   mov #0, r0
    // 0x1004: E2 03   mov #3, r2
    // 0x1006: 42 10   dt r2
    // 0x1008: 8F FD   bf/s 0x1006           ; delay slot add r1, r0 runs 3x -> 30
    // 0x100A: 30 1C   add r1, r0
    // 0x100C: 00 0B   rts
    // 0x100E: 70 05   add #5, r0            ; rts delay slot -> 35
    // 0x1010: 0000000A (BE u32)
    let sh2_be: Vec<u8> = vec![
        0xD1, 0x03, 0xE0, 0x00, 0xE2, 0x03, 0x42, 0x10, 0x8F, 0xFD, 0x30, 0x1C, 0x00, 0x0B, 0x70,
        0x05, 0x00, 0x00, 0x00, 0x0A,
    ];
    verify_direct_and_indexed(
        "superh_be_ds",
        &sh2_be,
        RawOptions {
            architecture: Architecture::SuperH,
            base: 0x1000,
            endian: Some(Endian::Big),
        },
        0x1000,
        &BTreeMap::new(),
        &[],
        "r0",
        35,
    );

    // SH-4 Little-Endian (Dreamcast FPU) at 0x2000:
    // 0x2000: E103  mov #3, r1
    // 0x2002: 415A  lds r1, fpul
    // 0x2004: F02D  float fpul, fr0
    // 0x2006: F19D  fldi1 fr1
    // 0x2008: F010  fadd fr1, fr0   ; 4.0
    // 0x200A: F002  fmul fr0, fr0   ; 16.0
    // 0x200C: F03D  ftrc fr0, fpul  ; 16
    // 0x200E: 005A  sts fpul, r0
    // 0x2010: 000B  rts
    // 0x2012: 0009  nop
    let sh4_words: [u16; 10] = [
        0xE103, 0x415A, 0xF02D, 0xF19D, 0xF010, 0xF002, 0xF03D, 0x005A, 0x000B, 0x0009,
    ];
    let mut sh4_le = Vec::with_capacity(sh4_words.len() * 2);
    for w in sh4_words {
        sh4_le.extend(w.to_le_bytes());
    }
    verify_direct_and_indexed(
        "superh_le_fpu",
        &sh4_le,
        RawOptions {
            architecture: Architecture::SuperH,
            base: 0x2000,
            endian: Some(Endian::Little),
        },
        0x2000,
        &BTreeMap::new(),
        &[],
        "r0",
        16,
    );
}

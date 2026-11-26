use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use zeus_analysis::{Document, index};
use zeus_core::arch::{Architecture, Endian, RawOptions};
use zeus_core::mapping::BankController;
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
fn verify_auto_open_direct_and_indexed(
    name: &str,
    ext: &str,
    bytes: &[u8],
    raw: Option<RawOptions>,
    expected_arch: Architecture,
    expected_endian: Endian,
    entry_override: Option<u64>,
    initial_regs: &BTreeMap<String, u64>,
    initial_mem: &[(u64, Vec<u8>)],
    ret_reg: &str,
    expected_ret: u64,
) -> Document {
    let dir = TempDir::new(name);
    let bin_path = dir.path().join(format!("{name}.{ext}"));
    std::fs::write(&bin_path, bytes).expect("write test image");

    let doc = Document::open(bin_path, None, raw, None).expect("open image");
    assert_eq!(
        doc.analysis.layout.architecture, expected_arch,
        "{name} arch"
    );
    assert_eq!(doc.analysis.layout.endian, expected_endian, "{name} endian");

    let entry = entry_override.or(doc.analysis.layout.entry).expect("entry");
    let ssa = decompile_ssa(&doc.analysis, entry, None).expect("direct decompile_ssa");
    let direct_text = ssa.pseudocode.text(name);
    assert!(
        !direct_text.contains("unlifted("),
        "{name} direct decompile_ssa had unlifted op:\n{direct_text}"
    );

    let direct_emu =
        emulate_analysis_function(&doc.analysis, entry, initial_regs, initial_mem, 4000)
            .expect("direct emulate");
    assert_eq!(direct_emu.unlifted_steps, 0, "{name} direct unlifted_steps");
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
        4000,
    )
    .expect("indexed emulate");
    assert_eq!(indexed_emu.unlifted_steps, 0);
    assert_eq!(
        indexed_emu.final_state.registers.get(ret_reg).copied(),
        Some(expected_ret),
        "{name} indexed {ret_reg} mismatch (regs: {:?})",
        indexed_emu.final_state.registers
    );
    doc
}

fn arm64_branch(delta_bytes: i32) -> [u8; 4] {
    let imm26 = ((delta_bytes >> 2) as u32) & 0x03FF_FFFF;
    (0x1400_0000_u32 | imm26).to_le_bytes()
}

#[test]
fn switch_nso0_lz4_mod0_and_nro0_e2e() {
    // Build `.text` with MOD0 header at +0x10 and entry branch jumping to `add x0, x0, x1; ret`
    // Layout inside `.text` (VA = 0x7100_0000_00):
    //   0x00: b 0x28          (jump over MOD0)
    //   0x04: u32 0x10        (mod0_offset)
    //   0x10: "MOD0"
    //   0x14: i32 (0x80 - 0x10) -> .dynamic in .rodata at mem_off 0x80
    //   0x28: mov w0, #19; mov w1, #23; add w0, w0, w1; ret (super_fn)
    let mut text = vec![0u8; 0x40];
    text[0x00..0x04].copy_from_slice(&arm64_branch(0x28));
    text[0x04..0x08].copy_from_slice(&0x10_u32.to_le_bytes());
    text[0x10..0x14].copy_from_slice(b"MOD0");
    text[0x14..0x18].copy_from_slice(&0x70_i32.to_le_bytes()); // 0x10 + 0x70 = 0x80
    let code: [u32; 4] = [
        0x5280_0260, // mov w0, #19
        0x5280_02E1, // mov w1, #23
        0x0B01_0000, // add w0, w0, w1
        0xD65F_03C0, // ret
    ];
    for (i, w) in code.iter().enumerate() {
        text[0x28 + i * 4..0x2C + i * 4].copy_from_slice(&w.to_le_bytes());
    }

    // `.rodata` mapped at mem_off 0x80: `.dynamic` + `.dynstr` + `.dynsym` + DT_HASH
    let mut rodata = vec![0u8; 0x120];
    // `.dynamic` at rodata+0x00 (mem_off 0x80):
    // DT_STRTAB(5)=0xE0, DT_SYMTAB(6)=0x100, DT_HASH(4)=0x160, DT_STRSZ(10)=0x20, DT_SYMENT(11)=24, DT_NULL(0)
    let dyn_entries: [(u64, u64); 6] = [
        (5, 0x0E0),
        (6, 0x100),
        (4, 0x160),
        (10, 0x20),
        (11, 24),
        (0, 0),
    ];
    for (i, (tag, val)) in dyn_entries.iter().enumerate() {
        rodata[i * 16..i * 16 + 8].copy_from_slice(&tag.to_le_bytes());
        rodata[i * 16 + 8..i * 16 + 16].copy_from_slice(&val.to_le_bytes());
    }
    // `.dynstr` at rodata+0x60 (mem_off 0xE0): "\0nso_calc\0"
    rodata[0x60..0x6A].copy_from_slice(b"\0nso_calc\0");
    // `.dynsym` at rodata+0x80 (mem_off 0x100), sym 1: name=1, info=(1<<4)|2 (GLOBAL FUNC), shndx=1, value=0x28, size=16
    let sym1 = 0x80 + 24;
    rodata[sym1..sym1 + 4].copy_from_slice(&1_u32.to_le_bytes());
    rodata[sym1 + 4] = 0x12; // STB_GLOBAL | STT_FUNC
    rodata[sym1 + 6..sym1 + 8].copy_from_slice(&1_u16.to_le_bytes());
    rodata[sym1 + 8..sym1 + 16].copy_from_slice(&0x28_u64.to_le_bytes());
    rodata[sym1 + 16..sym1 + 24].copy_from_slice(&16_u64.to_le_bytes());
    // `DT_HASH` at rodata+0xE0 (mem_off 0x160): nbucket=1, nchain=2
    rodata[0xE0..0xE4].copy_from_slice(&1_u32.to_le_bytes());
    rodata[0xE4..0xE8].copy_from_slice(&2_u32.to_le_bytes());

    let comp_text = lz4_flex::block::compress(&text);
    let comp_ro = lz4_flex::block::compress(&rodata);

    let text_off = 0x100usize;
    let ro_off = text_off + comp_text.len();
    let mut nso = vec![0u8; ro_off + comp_ro.len()];
    nso[0x00..0x04].copy_from_slice(b"NSO0");
    nso[0x0C..0x10].copy_from_slice(&0x03_u32.to_le_bytes()); // flags: .text + .rodata compressed
    // .text seg desc
    nso[0x10..0x14].copy_from_slice(&(text_off as u32).to_le_bytes());
    nso[0x14..0x18].copy_from_slice(&0_u32.to_le_bytes());
    nso[0x18..0x1C].copy_from_slice(&(text.len() as u32).to_le_bytes());
    // .rodata seg desc
    nso[0x20..0x24].copy_from_slice(&(ro_off as u32).to_le_bytes());
    nso[0x24..0x28].copy_from_slice(&0x80_u32.to_le_bytes());
    nso[0x28..0x2C].copy_from_slice(&(rodata.len() as u32).to_le_bytes());
    // bss_size = 0x40
    nso[0x3C..0x40].copy_from_slice(&0x40_u32.to_le_bytes());
    // compressed sizes
    nso[0x60..0x64].copy_from_slice(&(comp_text.len() as u32).to_le_bytes());
    nso[0x64..0x68].copy_from_slice(&(comp_ro.len() as u32).to_le_bytes());
    nso[text_off..ro_off].copy_from_slice(&comp_text);
    nso[ro_off..].copy_from_slice(&comp_ro);

    let nso_doc = verify_auto_open_direct_and_indexed(
        "switch_nso0",
        "nso",
        &nso,
        None,
        Architecture::Arm64,
        Endian::Little,
        None,
        &BTreeMap::new(),
        &[],
        "x0",
        42,
    );
    assert_eq!(nso_doc.analysis.layout.format, "Switch NSO0");
    assert_eq!(
        nso_doc.analysis.by_name("nso_calc"),
        Some(0x0071_0000_0028),
        "MOD0 dynamic symbol should recover nso_calc"
    );

    // Also verify uncompressed NRO0 (magic at 0x10)
    let mut nro = vec![0u8; 0x200];
    nro[0x10..0x14].copy_from_slice(b"NRO0");
    nro[0x18..0x1C].copy_from_slice(&0x200_u32.to_le_bytes());
    // .text mem_off=0x80, size=0x40
    nro[0x20..0x24].copy_from_slice(&0x80_u32.to_le_bytes());
    nro[0x24..0x28].copy_from_slice(&0x40_u32.to_le_bytes());
    for (i, w) in code.iter().enumerate() {
        nro[0x80 + i * 4..0x84 + i * 4].copy_from_slice(&w.to_le_bytes());
    }
    let nro_doc = verify_auto_open_direct_and_indexed(
        "switch_nro0",
        "nro",
        &nro,
        None,
        Architecture::Arm64,
        Endian::Little,
        None,
        &BTreeMap::new(),
        &[],
        "x0",
        42,
    );
    assert_eq!(nro_doc.analysis.layout.format, "Switch NRO0");
}

#[test]
fn gamecube_dol_and_rel_e2e() {
    // DOL (BE PPC32): .text0 at file 0x100, VA 0x8000_3100, entry 0x8000_3100
    // lis r4, 0x8000; addi r4, r4, 0x4000; lwz r3, 0(r4); addi r3, r3, 5; blr
    let ppc_words: [u32; 5] = [
        0x3C80_8000, // lis r4, 0x8000
        0x3884_4000, // addi r4, r4, 0x4000
        0x8064_0000, // lwz r3, 0(r4)
        0x3863_0005, // addi r3, r3, 5
        0x4E80_0020, // blr
    ];
    let mut dol = vec![0u8; 0x140];
    dol[0x00..0x04].copy_from_slice(&0x100_u32.to_be_bytes()); // text0 offset
    dol[0x48..0x4C].copy_from_slice(&0x8000_3100_u32.to_be_bytes()); // text0 VA
    dol[0x90..0x94].copy_from_slice(&0x20_u32.to_be_bytes()); // text0 size
    dol[0x1C..0x20].copy_from_slice(&0x120_u32.to_be_bytes()); // data0 offset
    dol[0x64..0x68].copy_from_slice(&0x8000_4000_u32.to_be_bytes()); // data0 VA
    dol[0xAC..0xB0].copy_from_slice(&0x20_u32.to_be_bytes()); // data0 size
    dol[0xD8..0xDC].copy_from_slice(&0x8000_5000_u32.to_be_bytes()); // bss
    dol[0xDC..0xE0].copy_from_slice(&0x40_u32.to_be_bytes());
    dol[0xE0..0xE4].copy_from_slice(&0x8000_3100_u32.to_be_bytes()); // entry
    for (i, w) in ppc_words.iter().enumerate() {
        dol[0x100 + i * 4..0x104 + i * 4].copy_from_slice(&w.to_be_bytes());
    }
    dol[0x120..0x124].copy_from_slice(&37_u32.to_be_bytes());

    let dol_doc = verify_auto_open_direct_and_indexed(
        "gc_dol",
        "dol",
        &dol,
        None,
        Architecture::PowerPc32,
        Endian::Big,
        None,
        &BTreeMap::new(),
        &[],
        "r3",
        42,
    );
    assert_eq!(dol_doc.analysis.layout.format, "GameCube/Wii DOL");

    // REL (BE PPC32) with `_prolog` in section 1
    let mut rel = vec![0u8; 0x80];
    rel[0x00..0x04].copy_from_slice(&1_u32.to_be_bytes()); // id = 1
    rel[0x0C..0x10].copy_from_slice(&2_u32.to_be_bytes()); // num_sections = 2
    rel[0x10..0x14].copy_from_slice(&0x48_u32.to_be_bytes()); // sectionInfoOffset = 0x48
    rel[0x1C..0x20].copy_from_slice(&2_u32.to_be_bytes()); // version = 2
    rel[0x30] = 1; // prologSection = 1
    rel[0x34..0x38].copy_from_slice(&0_u32.to_be_bytes()); // prologOffset = 0
    // section 1 entry at 0x50: raw_off = 0x60 | 1 (exec), size = 0x10
    rel[0x50..0x54].copy_from_slice(&(0x60_u32 | 1).to_be_bytes());
    rel[0x54..0x58].copy_from_slice(&0x10_u32.to_be_bytes());
    // code at 0x60: li r3, 77; blr
    rel[0x60..0x64].copy_from_slice(&0x3860_004D_u32.to_be_bytes());
    rel[0x64..0x68].copy_from_slice(&0x4E80_0020_u32.to_be_bytes());

    let rel_doc = verify_auto_open_direct_and_indexed(
        "gc_rel",
        "rel",
        &rel,
        None,
        Architecture::PowerPc32,
        Endian::Big,
        None,
        &BTreeMap::new(),
        &[],
        "r3",
        77,
    );
    assert_eq!(rel_doc.analysis.layout.format, "GameCube/Wii REL");
    assert!(rel_doc.analysis.by_name("_prolog").is_some());
}

#[test]
fn n64_v64_byteswapped_rom_e2e() {
    let mut rom = vec![0u8; 0x1020];
    // Canonical z64 header first
    rom[0..4].copy_from_slice(&[0x80, 0x37, 0x12, 0x40]);
    rom[0x08..0x0C].copy_from_slice(&0x8000_0400_u32.to_be_bytes());
    rom[0x20..0x28].copy_from_slice(b"HOZ_N64 ");
    // MIPS32 BE code at 0x1000:
    //   addiu $v0, $zero, 19   0x24020013
    //   addiu $v0, $v0, 23     0x24420017
    //   jr $ra                 0x03E00008
    //   nop                    0x00000000
    rom[0x1000..0x1004].copy_from_slice(&0x2402_0013_u32.to_be_bytes());
    rom[0x1004..0x1008].copy_from_slice(&0x2442_0017_u32.to_be_bytes());
    rom[0x1008..0x100C].copy_from_slice(&0x03E0_0008_u32.to_be_bytes());
    rom[0x100C..0x1010].copy_from_slice(&0_u32.to_be_bytes());
    // Byte-swap into .v64 (doctor v64 format!)
    for pair in rom.as_chunks_mut::<2>().0 {
        pair.swap(0, 1);
    }

    let doc = verify_auto_open_direct_and_indexed(
        "n64_v64",
        "v64",
        &rom,
        None,
        Architecture::Mips32,
        Endian::Big,
        None,
        &BTreeMap::new(),
        &[],
        "$v0",
        42,
    );
    assert_eq!(doc.analysis.layout.format, "N64 ROM");
    assert!(
        doc.analysis
            .layout
            .subtype
            .as_deref()
            .is_some_and(|s| s.contains("v64 byte-swapped"))
    );
}

#[test]
fn gba_nds_and_3dsx_arm_loaders_e2e() {
    // 1. GBA ROM: entry b 0x0800_00C0 -> mov r0, #42; bx lr
    let mut gba = vec![0u8; 0x100];
    gba[0x00..0x04].copy_from_slice(&0xEA00_002E_u32.to_le_bytes()); // b 0x0800_0008 + 0x2E*4 = 0x0800_00C0
    gba[0x04..0x0C].copy_from_slice(&[0x24, 0xFF, 0xAE, 0x51, 0x69, 0x9A, 0xA2, 0x21]);
    gba[0xA0..0xAC].copy_from_slice(b"HOZ_GBA_TEST");
    gba[0xAC..0xB0].copy_from_slice(b"BHOE");
    gba[0xB2] = 0x96;
    let sum = gba[0xA0..0xBD].iter().fold(0u8, |a, &b| a.wrapping_add(b));
    gba[0xBD] = 0u8.wrapping_sub(sum.wrapping_add(0x19));
    gba[0xC0..0xC4].copy_from_slice(&0xE3A0_002A_u32.to_le_bytes()); // mov r0, #42
    gba[0xC4..0xC8].copy_from_slice(&0xE12F_FF1E_u32.to_le_bytes()); // bx lr

    let gba_doc = verify_auto_open_direct_and_indexed(
        "gba_rom",
        "gba",
        &gba,
        None,
        Architecture::Arm,
        Endian::Little,
        None,
        &BTreeMap::new(),
        &[],
        "r0",
        42,
    );
    assert_eq!(gba_doc.analysis.by_name("gba_main"), Some(0x0800_00C0));

    // 2. NDS ROM
    let mut nds = vec![0u8; 0x220];
    nds[0x20..0x24].copy_from_slice(&0x200_u32.to_le_bytes()); // arm9_rom_off
    nds[0x24..0x28].copy_from_slice(&0x0200_0000_u32.to_le_bytes()); // arm9_entry
    nds[0x28..0x2C].copy_from_slice(&0x0200_0000_u32.to_le_bytes()); // arm9_ram
    nds[0x2C..0x30].copy_from_slice(&0x20_u32.to_le_bytes()); // arm9_size
    nds[0xC0..0xC8].copy_from_slice(&[0x24, 0xFF, 0xAE, 0x51, 0x69, 0x9A, 0xA2, 0x21]);
    nds[0x200..0x204].copy_from_slice(&0xE3A0_0058_u32.to_le_bytes()); // mov r0, #88
    nds[0x204..0x208].copy_from_slice(&0xE12F_FF1E_u32.to_le_bytes()); // bx lr
    let nds_doc = verify_auto_open_direct_and_indexed(
        "nds_rom",
        "nds",
        &nds,
        None,
        Architecture::Arm,
        Endian::Little,
        None,
        &BTreeMap::new(),
        &[],
        "r0",
        88,
    );
    assert_eq!(nds_doc.analysis.layout.format, "NDS ROM");

    // 3. 3DSX
    let mut h3dsx = vec![0u8; 0x60];
    h3dsx[0x00..0x04].copy_from_slice(b"3DSX");
    h3dsx[0x04..0x06].copy_from_slice(&32_u16.to_le_bytes());
    h3dsx[0x06..0x08].copy_from_slice(&8_u16.to_le_bytes());
    h3dsx[0x10..0x14].copy_from_slice(&8_u32.to_le_bytes()); // code_size
    // payload starts at 32 + 3*8 = 56 = 0x38
    h3dsx[0x38..0x3C].copy_from_slice(&0xE3A0_0063_u32.to_le_bytes()); // mov r0, #99
    h3dsx[0x3C..0x40].copy_from_slice(&0xE12F_FF1E_u32.to_le_bytes()); // bx lr
    let t3_doc = verify_auto_open_direct_and_indexed(
        "n3ds_3dsx",
        "3dsx",
        &h3dsx,
        None,
        Architecture::Arm,
        Endian::Little,
        None,
        &BTreeMap::new(),
        &[],
        "r0",
        99,
    );
    assert_eq!(t3_doc.analysis.layout.format, "Nintendo 3DS 3DSX");
}

#[test]
fn nes_ines_and_snes_lorom_and_gameboy_mbc1_e2e() {
    // 1. NES iNES (mapper 2 UxROM, 2 x 16KiB PRG banks)
    let mut nes = vec![0xEA_u8; 16 + 2 * 0x4000];
    nes[0..16].fill(0);
    nes[0..4].copy_from_slice(b"NES\x1a");
    nes[4] = 2; // 2x 16 KiB PRG banks
    nes[5] = 0;
    nes[6] = 0x20; // mapper 2
    // Reset vector at top of last bank (0xC000..0xFFFF -> file 16 + 0x4000 + 0x3FFC) -> 0xC000
    let last_bank = 16 + 0x4000;
    nes[last_bank + 0x3FFC..last_bank + 0x3FFE].copy_from_slice(&0xC000_u16.to_le_bytes());
    // Code at 0xC000: lda #$14; clc; adc $8000 (bank 0[0] = 22); rts
    nes[16] = 22; // bank 0 byte at 0x8000
    nes[last_bank..last_bank + 7].copy_from_slice(&[
        0xA9, 0x14, // lda #20
        0x18, // clc
        0x6D, 0x00, 0x80, // adc $8000 -> 42
        0x60, // rts
    ]);
    let nes_doc = verify_auto_open_direct_and_indexed(
        "nes_uxrom",
        "nes",
        &nes,
        None,
        Architecture::Mos6502,
        Endian::Little,
        None,
        &BTreeMap::new(),
        &[],
        "a",
        42,
    );
    assert_eq!(nes_doc.analysis.layout.banks.len(), 2);
    assert_eq!(
        nes_doc.analysis.layout.banks[0].controller,
        BankController::NesUxRom
    );

    // 2. SNES LoROM `.smc` with 512-byte copier header
    let mut smc = vec![0u8; 512 + 0x8000];
    let hdr = 512 + 0x7FC0;
    smc[hdr..hdr + 8].copy_from_slice(b"HOZ_SNES");
    smc[hdr + 0x15] = 0x20; // LoROM
    smc[hdr + 0x17] = 0x05; // 32 KiB
    smc[hdr + 0x1C..hdr + 0x1E].copy_from_slice(&0xEDCA_u16.to_le_bytes());
    smc[hdr + 0x1E..hdr + 0x20].copy_from_slice(&(0xEDCA_u16 ^ 0xFFFF).to_le_bytes());
    smc[hdr + 0x3C..hdr + 0x3E].copy_from_slice(&0x8000_u16.to_le_bytes()); // RESET -> 0x8000
    // 65C816 code at 0x8000 (file 512): sep #$30; lda #$20; clc; adc #$0A; rts
    smc[512..520].copy_from_slice(&[0xE2, 0x30, 0xA9, 0x20, 0x18, 0x69, 0x0A, 0x60]);
    let snes_doc = verify_auto_open_direct_and_indexed(
        "snes_lorom",
        "smc",
        &smc,
        None,
        Architecture::Wdc65816,
        Endian::Little,
        None,
        &BTreeMap::new(),
        &[],
        "c",
        0x2A,
    );
    assert_eq!(snes_doc.analysis.layout.format, "SNES ROM");

    // 3. Game Boy `.gb` (MBC1, 3 banks = 48 KiB) switching Bank 1 -> Bank 2 via MMIO write to 0x2000!
    let mut gb = vec![0u8; 3 * 0x4000];
    gb[0x104..0x10C].copy_from_slice(&[0xCE, 0xED, 0x66, 0x66, 0xCC, 0x0D, 0x00, 0x0B]);
    gb[0x134..0x13A].copy_from_slice(b"HOZGB\0");
    gb[0x147] = 0x01; // MBC1
    let mut sum = 0u8;
    for &b in &gb[0x134..=0x14C] {
        sum = sum.wrapping_sub(b).wrapping_sub(1);
    }
    gb[0x14D] = sum;
    // 0x0100: nop; jp 0x0150
    gb[0x0100..0x0104].copy_from_slice(&[0x00, 0xC3, 0x50, 0x01]);
    // 0x0150 (Bank 0):
    //   ld hl, 0x2000 (21 00 20)
    //   ld a, 2       (3E 02)
    //   ld (hl), a    (77)        ; switches ROMX 0x4000..0x7FFF from Bank 1 -> Bank 2!
    //   ld a, (0x4000)(FA 00 40)  ; reads 55 from Bank 2!
    //   ret           (C9)
    gb[0x0150..0x015A]
        .copy_from_slice(&[0x21, 0x00, 0x20, 0x3E, 0x02, 0x77, 0xFA, 0x00, 0x40, 0xC9]);
    gb[0x4000] = 11; // Bank 1[0]
    gb[0x8000] = 55; // Bank 2[0]

    let gb_doc = verify_auto_open_direct_and_indexed(
        "gb_mbc1",
        "gb",
        &gb,
        None,
        Architecture::Sm83,
        Endian::Little,
        Some(0x0150),
        &BTreeMap::new(),
        &[],
        "a",
        55,
    );
    assert_eq!(gb_doc.analysis.layout.banks.len(), 2);
    assert_eq!(gb_doc.analysis.by_name("gb_main"), Some(0x0150));
}

#[test]
fn psx_exe_and_ps2_elf_overlay_e2e() {
    // 1. Sony PSX-EXE (MIPS32 LE): addiu $v0, $zero, 30; addiu $v0, $v0, 12; jr $ra; nop
    let mut psx = vec![0u8; 0x840];
    psx[0..8].copy_from_slice(b"PS-X EXE");
    psx[0x10..0x14].copy_from_slice(&0x8001_0000_u32.to_le_bytes()); // initial_pc
    psx[0x18..0x1C].copy_from_slice(&0x8001_0000_u32.to_le_bytes()); // load_addr
    psx[0x1C..0x20].copy_from_slice(&0x40_u32.to_le_bytes()); // text_size
    psx[0x800..0x804].copy_from_slice(&0x2402_001E_u32.to_le_bytes());
    psx[0x804..0x808].copy_from_slice(&0x2442_000C_u32.to_le_bytes());
    psx[0x808..0x80C].copy_from_slice(&0x03E0_0008_u32.to_le_bytes());
    psx[0x80C..0x810].copy_from_slice(&0_u32.to_le_bytes());

    let psx_doc = verify_auto_open_direct_and_indexed(
        "psx_exe",
        "exe",
        &psx,
        None,
        Architecture::Mips32,
        Endian::Little,
        None,
        &BTreeMap::new(),
        &[],
        "$v0",
        42,
    );
    assert_eq!(psx_doc.analysis.layout.format, "PSX-EXE");

    // 2. PS2/PSP ELF with two overlapping executable sections `.ovl0` & `.ovl1` at 0x0020_0000
    let mut elf = vec![0u8; 0x400];
    elf[0..7].copy_from_slice(b"\x7fELF\x01\x01\x01"); // ELF32 LE
    elf[16..18].copy_from_slice(&2_u16.to_le_bytes()); // ET_EXEC
    elf[18..20].copy_from_slice(&8_u16.to_le_bytes()); // EM_MIPS
    elf[20..24].copy_from_slice(&1_u32.to_le_bytes());
    elf[24..28].copy_from_slice(&0x0020_0000_u32.to_le_bytes());
    let shoff = 0x200usize;
    elf[32..36].copy_from_slice(&(shoff as u32).to_le_bytes());
    elf[42..44].copy_from_slice(&32_u16.to_le_bytes());
    elf[46..48].copy_from_slice(&40_u16.to_le_bytes());
    elf[48..50].copy_from_slice(&4_u16.to_le_bytes()); // 4 sections
    elf[50..52].copy_from_slice(&1_u16.to_le_bytes()); // .shstrtab

    let shstr = b"\0.shstrtab\0.ovl0\0.ovl1\0";
    elf[0x80..0x80 + shstr.len()].copy_from_slice(shstr);
    // .ovl0 at 0x100: addiu $v0, $zero, 11; jr $ra; nop
    elf[0x100..0x104].copy_from_slice(&0x2402_000B_u32.to_le_bytes());
    elf[0x104..0x108].copy_from_slice(&0x03E0_0008_u32.to_le_bytes());
    // .ovl1 at 0x140: addiu $v0, $zero, 99; jr $ra; nop
    elf[0x140..0x144].copy_from_slice(&0x2402_0063_u32.to_le_bytes());
    elf[0x144..0x148].copy_from_slice(&0x03E0_0008_u32.to_le_bytes());

    let write_sh32 = |buf: &mut [u8],
                      idx: usize,
                      noff: u32,
                      ty: u32,
                      flags: u32,
                      addr: u32,
                      off: u32,
                      sz: u32| {
        let b = shoff + idx * 40;
        buf[b..b + 4].copy_from_slice(&noff.to_le_bytes());
        buf[b + 4..b + 8].copy_from_slice(&ty.to_le_bytes());
        buf[b + 8..b + 12].copy_from_slice(&flags.to_le_bytes());
        buf[b + 12..b + 16].copy_from_slice(&addr.to_le_bytes());
        buf[b + 16..b + 20].copy_from_slice(&off.to_le_bytes());
        buf[b + 20..b + 24].copy_from_slice(&sz.to_le_bytes());
    };
    write_sh32(&mut elf, 1, 1, 3, 0, 0, 0x80, shstr.len() as u32);
    write_sh32(&mut elf, 2, 11, 1, 6, 0x0020_0000, 0x100, 0x20);
    write_sh32(&mut elf, 3, 17, 1, 6, 0x0020_0000, 0x140, 0x20);

    let ovl_doc = verify_auto_open_direct_and_indexed(
        "ps2_overlay",
        "elf",
        &elf,
        None,
        Architecture::Mips32,
        Endian::Little,
        None,
        &BTreeMap::new(),
        &[],
        "$v0",
        11,
    );
    assert_eq!(ovl_doc.analysis.layout.banks.len(), 2);
    assert!(ovl_doc.analysis.layout.banks[0].overlay);
    assert_eq!(
        ovl_doc.analysis.layout.banks[0].controller,
        BankController::PsxOverlay
    );
}

#[test]
fn standalone_wasm_and_ihex_and_srec_e2e() {
    // 1. Standalone executable `.wasm` with Data segment [offset 0x100: u32 35] + exported `compute` adding 7
    let mut wasm = Vec::new();
    wasm.extend_from_slice(b"\0asm\x01\0\0\0");
    // Type section (id 1): 1 func () -> i32
    wasm.extend_from_slice(&[1, 5, 1, 0x60, 0, 1, 0x7F]);
    // Function section (id 3): 1 func using type 0
    wasm.extend_from_slice(&[3, 2, 1, 0]);
    // Export section (id 7): export "compute" func 0
    wasm.extend_from_slice(&[7, 11, 1, 7]);
    wasm.extend_from_slice(b"compute");
    wasm.extend_from_slice(&[0, 0]);
    // Code section (id 10): 1 body: 0 locals, i32.const 0x80(256); i32.load 2,0; i32.const 7; i32.add; end
    let body = vec![
        0x00, // 0 local decls
        0x41, 0x80, 0x02, // i32.const 256 (0x100)
        0x28, 0x02, 0x00, // i32.load align=2, off=0
        0x41, 0x07, // i32.const 7
        0x6A, // i32.add
        0x0B, // end
    ];
    wasm.push(10);
    wasm.push((body.len() + 2) as u8);
    wasm.push(1);
    wasm.push(body.len() as u8);
    wasm.extend_from_slice(&body);
    // Data section (id 11): 1 active segment at 0x100 with LE u32 35
    let data_seg = vec![
        1, // count
        0, // active mem 0
        0x41, 0x80, 0x02, 0x0B, // i32.const 256; end
        4,    // len
        35, 0, 0, 0,
    ];
    wasm.push(11);
    wasm.push(data_seg.len() as u8);
    wasm.extend_from_slice(&data_seg);

    let wasm_doc = verify_auto_open_direct_and_indexed(
        "wasm_exec",
        "wasm",
        &wasm,
        None,
        Architecture::Wasm,
        Endian::Little,
        None,
        &BTreeMap::new(),
        &[],
        "r0",
        42,
    );
    assert!(wasm_doc.analysis.by_name("compute").is_some());

    // 2. Intel HEX (auto-detected MCS-51 + RawOptions override check):
    //   0x0000: mov a, #19 (74 13); add a, #23 (24 17); ret (22)
    let ihex_rec = |addr: u16, rec_type: u8, payload: &[u8]| -> String {
        let mut bytes = vec![payload.len() as u8, (addr >> 8) as u8, addr as u8, rec_type];
        bytes.extend_from_slice(payload);
        let sum = bytes.iter().fold(0u8, |a, &b| a.wrapping_add(b));
        let csum = (!sum).wrapping_add(1);
        bytes.push(csum);
        let hex: String = bytes.iter().map(|b| format!("{b:02X}")).collect();
        format!(":{hex}\n")
    };
    let mut ihex = String::new();
    ihex.push_str(&ihex_rec(0x0000, 0x00, &[0x74, 0x13, 0x24, 0x17, 0x22]));
    ihex.push_str(&ihex_rec(0x0000, 0x01, &[]));
    verify_auto_open_direct_and_indexed(
        "ihex_mcs51",
        "hex",
        ihex.as_bytes(),
        None,
        Architecture::Mcs51,
        Endian::Little,
        None,
        &BTreeMap::new(),
        &[],
        "a",
        42,
    );
    // Test RawOptions override on Intel HEX (`--raw 6502:0`): lda #20 (A9 14); clc (18); adc #22 (69 16); rts (60)
    let mut ihex_6502 = String::new();
    ihex_6502.push_str(&ihex_rec(
        0x8000,
        0x00,
        &[0xA9, 0x14, 0x18, 0x69, 0x16, 0x60],
    ));
    ihex_6502.push_str(&ihex_rec(0x0000, 0x01, &[]));
    verify_auto_open_direct_and_indexed(
        "ihex_6502_raw",
        "hex",
        ihex_6502.as_bytes(),
        Some(RawOptions {
            architecture: Architecture::Mos6502,
            base: 0,
            endian: Some(Endian::Little),
        }),
        Architecture::Mos6502,
        Endian::Little,
        None,
        &BTreeMap::new(),
        &[],
        "a",
        42,
    );

    // 3. Motorola S-Record (`S0`/`S1`/`S9` auto-opens as m68k BE):
    //   0x1000: moveq #12, d0 (70 0C); addi.l #30, d0 (06 80 00 00 00 1E); rts (4E 75)
    let srec_line = |kind: char, addr: u16, payload: &[u8]| -> String {
        let count = (2 + payload.len() + 1) as u8;
        let mut inner = vec![count, (addr >> 8) as u8, addr as u8];
        inner.extend_from_slice(payload);
        let sum = inner.iter().fold(0u8, |a, &b| a.wrapping_add(b));
        let csum = !sum;
        inner.push(csum);
        let hex: String = inner.iter().map(|b| format!("{b:02X}")).collect();
        format!("S{kind}{hex}\n")
    };
    let mut srec = String::new();
    srec.push_str(&srec_line('0', 0x0000, b"HOZ"));
    srec.push_str(&srec_line(
        '1',
        0x1000,
        &[0x70, 0x0C, 0x06, 0x80, 0x00, 0x00, 0x00, 0x1E, 0x4E, 0x75],
    ));
    srec.push_str(&srec_line('9', 0x1000, &[]));
    verify_auto_open_direct_and_indexed(
        "srec_m68k",
        "srec",
        srec.as_bytes(),
        None,
        Architecture::M68k,
        Endian::Big,
        None,
        &BTreeMap::new(),
        &[],
        "d0",
        42,
    );
}

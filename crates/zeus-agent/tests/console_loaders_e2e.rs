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

fn zlib_stored_block(raw: &[u8]) -> Vec<u8> {
    assert!(raw.len() <= u16::MAX as usize);
    let len = raw.len() as u16;
    let nlen = !len;
    let mut s1 = 1u32;
    let mut s2 = 0u32;
    for &b in raw {
        s1 = (s1 + u32::from(b)) % 65521;
        s2 = (s2 + s1) % 65521;
    }
    let adler = (s2 << 16) | s1;
    let mut out = Vec::with_capacity(raw.len() + 11);
    out.extend_from_slice(&[0x78, 0x01, 0x01]);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&nlen.to_le_bytes());
    out.extend_from_slice(raw);
    out.extend_from_slice(&adler.to_be_bytes());
    out
}

#[test]
fn mips_architectural_delay_slot_hazard_e2e() {
    // PSX-EXE (MIPS32 LE):
    //   0x8001_0000: addiu $t0, $zero, 0     ; $t0 = 0
    //   0x8001_0004: beq   $t0, $zero, +3    ; tests OLD $t0 (0 == 0 -> taken to 0x8001_0014!)
    //   0x8001_0008: addiu $t0, $t0, 5       ; delay slot ALWAYS updates $t0 = 5
    //   0x8001_000C: addiu $v0, $zero, 99    ; wrong fallthrough
    //   0x8001_0010: jr    $ra; nop
    //   0x8001_0014: jr    $ra               ; returns after slot!
    //   0x8001_0018: addiu $v0, $t0, 37      ; slot sets $v0 = 5 + 37 = 42 BEFORE return!
    let words: [u32; 8] = [
        0x2408_0000,
        0x1100_0003,
        0x2508_0005,
        0x2402_0063,
        0x03E0_0008,
        0x0000_0000,
        0x03E0_0008,
        0x2502_0025,
    ];
    let mut psx = vec![0u8; 0x840];
    psx[0..8].copy_from_slice(b"PS-X EXE");
    psx[0x10..0x14].copy_from_slice(&0x8001_0000_u32.to_le_bytes());
    psx[0x18..0x1C].copy_from_slice(&0x8001_0000_u32.to_le_bytes());
    psx[0x1C..0x20].copy_from_slice(&0x40_u32.to_le_bytes());
    for (i, w) in words.iter().enumerate() {
        psx[0x800 + i * 4..0x804 + i * 4].copy_from_slice(&w.to_le_bytes());
    }

    verify_auto_open_direct_and_indexed(
        "mips_delay_hazard",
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
}

#[test]
fn ps3_self_opd_cellspu_and_ps4_ps5_self_e2e() {
    // 1. Cell SPU ELF (`EM_SPU = 23`, BE)
    let mut spu_elf = vec![0u8; 0x200];
    spu_elf[0..4].copy_from_slice(b"\x7fELF");
    spu_elf[4] = 1; // ELF32
    spu_elf[5] = 2; // Big Endian
    spu_elf[6] = 1;
    spu_elf[16..18].copy_from_slice(&2_u16.to_be_bytes());
    spu_elf[18..20].copy_from_slice(&23_u16.to_be_bytes()); // EM_SPU
    spu_elf[20..24].copy_from_slice(&1_u32.to_be_bytes());
    spu_elf[24..28].copy_from_slice(&0x1000_u32.to_be_bytes()); // e_entry
    spu_elf[28..32].copy_from_slice(&52_u32.to_be_bytes()); // e_phoff
    spu_elf[42..44].copy_from_slice(&32_u16.to_be_bytes());
    spu_elf[44..46].copy_from_slice(&1_u16.to_be_bytes());
    spu_elf[52..56].copy_from_slice(&1_u32.to_be_bytes()); // PT_LOAD
    spu_elf[56..60].copy_from_slice(&0x100_u32.to_be_bytes());
    spu_elf[60..64].copy_from_slice(&0x1000_u32.to_be_bytes());
    spu_elf[64..68].copy_from_slice(&0x1000_u32.to_be_bytes());
    spu_elf[68..72].copy_from_slice(&0x20_u32.to_be_bytes());
    spu_elf[72..76].copy_from_slice(&0x20_u32.to_be_bytes());
    spu_elf[76..80].copy_from_slice(&5_u32.to_be_bytes()); // PF_R | PF_X
    for (i, w) in [0x4080_0A03_u32, 0x1C05_8183, 0x3500_0000]
        .iter()
        .enumerate()
    {
        // il r3, 20; ai r3, r3, 22; bi r0
        spu_elf[0x100 + i * 4..0x104 + i * 4].copy_from_slice(&w.to_be_bytes());
    }
    verify_auto_open_direct_and_indexed(
        "cellspu_elf",
        "elf",
        &spu_elf,
        None,
        Architecture::CellSpu,
        Endian::Big,
        None,
        &BTreeMap::new(),
        &[],
        "r3",
        42,
    );

    // 2. PS3 SELF (`SCE\0`, zlib-compressed PPC64 BE ELF + `.opd` descriptor)
    let mut shstrtab = Vec::new();
    let put_str = |buf: &mut Vec<u8>, s: &str| -> u32 {
        let off = buf.len() as u32;
        buf.extend_from_slice(s.as_bytes());
        buf.push(0);
        off
    };
    put_str(&mut shstrtab, "");
    let s_text = put_str(&mut shstrtab, ".text");
    let s_opd = put_str(&mut shstrtab, ".opd");
    let s_shstr = put_str(&mut shstrtab, ".shstrtab");
    let s_symtab = put_str(&mut shstrtab, ".symtab");
    let s_strtab = put_str(&mut shstrtab, ".strtab");

    let mut strtab = vec![0u8];
    let sym_name = put_str(&mut strtab, "ps3_opd_main");

    // 1 segment containing code @ 0x10000 (file 0x100), .opd @ 0x10020 (file 0x120)
    let mut seg = vec![0u8; 0x30];
    for (i, w) in [0x3860_001E_u32, 0x3863_000C, 0x4E80_0020]
        .iter()
        .enumerate()
    {
        // li r3, 30; addi r3, r3, 12; blr
        seg[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
    }
    seg[0x20..0x28].copy_from_slice(&0x0001_0000_u64.to_be_bytes()); // .opd func ptr -> 0x10000
    seg[0x28..0x30].copy_from_slice(&0x0002_0000_u64.to_be_bytes()); // TOC r2

    let sym_off = 0x140usize;
    let sym_sz = 48usize; // null + ps3_opd_main
    let str_off = sym_off + sym_sz;
    let shstr_off = str_off + strtab.len();
    let shdr_off = (shstr_off + shstrtab.len() + 7) & !7;
    let elf_hdr_len = 64 + 56;
    let mut inner_ehdr = vec![0u8; elf_hdr_len];
    inner_ehdr[0..4].copy_from_slice(b"\x7fELF");
    inner_ehdr[4] = 2; // ELF64
    inner_ehdr[5] = 2; // Big Endian
    inner_ehdr[6] = 1;
    inner_ehdr[16..18].copy_from_slice(&2_u16.to_be_bytes());
    inner_ehdr[18..20].copy_from_slice(&21_u16.to_be_bytes()); // EM_PPC64
    inner_ehdr[20..24].copy_from_slice(&1_u32.to_be_bytes());
    inner_ehdr[24..32].copy_from_slice(&0x0001_0020_u64.to_be_bytes()); // e_entry -> .opd!
    inner_ehdr[32..40].copy_from_slice(&64_u64.to_be_bytes());
    inner_ehdr[40..48].copy_from_slice(&(shdr_off as u64).to_be_bytes());
    inner_ehdr[52..54].copy_from_slice(&64_u16.to_be_bytes());
    inner_ehdr[54..56].copy_from_slice(&56_u16.to_be_bytes());
    inner_ehdr[56..58].copy_from_slice(&1_u16.to_be_bytes());
    inner_ehdr[58..60].copy_from_slice(&64_u16.to_be_bytes());
    inner_ehdr[60..62].copy_from_slice(&6_u16.to_be_bytes());
    inner_ehdr[62..64].copy_from_slice(&3_u16.to_be_bytes()); // e_shstrndx
    // PHDR
    inner_ehdr[64..68].copy_from_slice(&1_u32.to_be_bytes()); // PT_LOAD
    inner_ehdr[68..72].copy_from_slice(&7_u32.to_be_bytes());
    inner_ehdr[72..80].copy_from_slice(&0x100_u64.to_be_bytes());
    inner_ehdr[80..88].copy_from_slice(&0x10000_u64.to_be_bytes());
    inner_ehdr[88..96].copy_from_slice(&0x10000_u64.to_be_bytes());
    inner_ehdr[96..104].copy_from_slice(&0x30_u64.to_be_bytes());
    inner_ehdr[104..112].copy_from_slice(&0x30_u64.to_be_bytes());

    let mut shdrs = vec![0u8; 6 * 64];
    let write_sh = |buf: &mut [u8],
                    idx: usize,
                    name: u32,
                    kind: u32,
                    flags: u64,
                    addr: u64,
                    off: u64,
                    sz: u64,
                    link: u32,
                    esz: u64| {
        let s = &mut buf[idx * 64..(idx + 1) * 64];
        s[0..4].copy_from_slice(&name.to_be_bytes());
        s[4..8].copy_from_slice(&kind.to_be_bytes());
        s[8..16].copy_from_slice(&flags.to_be_bytes());
        s[16..24].copy_from_slice(&addr.to_be_bytes());
        s[24..32].copy_from_slice(&off.to_be_bytes());
        s[32..40].copy_from_slice(&sz.to_be_bytes());
        s[40..44].copy_from_slice(&link.to_be_bytes());
        s[56..64].copy_from_slice(&esz.to_be_bytes());
    };
    write_sh(&mut shdrs, 1, s_text, 1, 6, 0x10000, 0x100, 0x20, 0, 0);
    write_sh(&mut shdrs, 2, s_opd, 1, 3, 0x10020, 0x120, 0x10, 0, 0);
    write_sh(
        &mut shdrs,
        3,
        s_shstr,
        3,
        0,
        0,
        shstr_off as u64,
        shstrtab.len() as u64,
        0,
        0,
    );
    write_sh(
        &mut shdrs,
        4,
        s_symtab,
        2,
        0,
        0,
        sym_off as u64,
        sym_sz as u64,
        5,
        24,
    );
    write_sh(
        &mut shdrs,
        5,
        s_strtab,
        3,
        0,
        0,
        str_off as u64,
        strtab.len() as u64,
        0,
        0,
    );

    // Note: SELF embeds shdrs & compressed PT_LOAD; metadata tables (.symtab/.strtab) sit in PT_LOAD or raw ELF.
    // Put .symtab/.strtab/.shstrtab inside PT_LOAD for single-segment SELF reconstruction!
    let mut full_seg = vec![0u8; (shstr_off - 0x100) + shstrtab.len()];
    full_seg[0..seg.len()].copy_from_slice(&seg);
    // Symbol 1: STT_FUNC (0x12), st_shndx=2, st_value=0x10020 (.opd!)
    let sym_base = sym_off - 0x100 + 24;
    full_seg[sym_base..sym_base + 4].copy_from_slice(&sym_name.to_be_bytes());
    full_seg[sym_base + 4] = 0x12; // STB_GLOBAL | STT_FUNC
    full_seg[sym_base + 6..sym_base + 8].copy_from_slice(&2_u16.to_be_bytes());
    full_seg[sym_base + 8..sym_base + 16].copy_from_slice(&0x10020_u64.to_be_bytes());
    full_seg[sym_base + 16..sym_base + 24].copy_from_slice(&12_u64.to_be_bytes());
    full_seg[str_off - 0x100..str_off - 0x100 + strtab.len()].copy_from_slice(&strtab);
    full_seg[shstr_off - 0x100..shstr_off - 0x100 + shstrtab.len()].copy_from_slice(&shstrtab);
    let full_seg_len = full_seg.len() as u64;
    inner_ehdr[96..104].copy_from_slice(&full_seg_len.to_be_bytes());
    inner_ehdr[104..112].copy_from_slice(&full_seg_len.to_be_bytes());

    let zseg = zlib_stored_block(&full_seg);
    let self_elf_off = 0x60usize;
    let self_ph_off = self_elf_off + 64;
    let self_sec_info_off = self_elf_off + elf_hdr_len;
    let self_shdr_off = self_sec_info_off + 32;
    let self_seg_off = self_shdr_off + shdrs.len();
    let mut ps3_self = vec![0u8; self_seg_off + zseg.len()];
    ps3_self[0..4].copy_from_slice(b"SCE\0");
    ps3_self[4..8].copy_from_slice(&2_u32.to_be_bytes());
    ps3_self[8..12].copy_from_slice(&4_u32.to_be_bytes());
    ps3_self[0x18..0x20].copy_from_slice(&((shdr_off + shdrs.len()) as u64).to_be_bytes());
    ps3_self[0x30..0x38].copy_from_slice(&(self_elf_off as u64).to_be_bytes());
    ps3_self[0x38..0x40].copy_from_slice(&(self_ph_off as u64).to_be_bytes());
    ps3_self[0x40..0x48].copy_from_slice(&(self_shdr_off as u64).to_be_bytes());
    ps3_self[0x48..0x50].copy_from_slice(&(self_sec_info_off as u64).to_be_bytes());
    ps3_self[self_elf_off..self_elf_off + elf_hdr_len].copy_from_slice(&inner_ehdr);
    ps3_self[self_sec_info_off..self_sec_info_off + 8]
        .copy_from_slice(&(self_seg_off as u64).to_be_bytes());
    ps3_self[self_sec_info_off + 8..self_sec_info_off + 16]
        .copy_from_slice(&(zseg.len() as u64).to_be_bytes());
    ps3_self[self_sec_info_off + 16..self_sec_info_off + 20].copy_from_slice(&2_u32.to_be_bytes()); // zlib
    ps3_self[self_shdr_off..self_seg_off].copy_from_slice(&shdrs);
    ps3_self[self_seg_off..].copy_from_slice(&zseg);

    let ps3_doc = verify_auto_open_direct_and_indexed(
        "ps3_self_opd",
        "self",
        &ps3_self,
        None,
        Architecture::PowerPc64,
        Endian::Big,
        None,
        &BTreeMap::new(),
        &[],
        "r3",
        42,
    );
    assert_eq!(ps3_doc.analysis.layout.format, "PS3 SELF");
    assert_eq!(ps3_doc.analysis.layout.entry, Some(0x10000));
    assert_eq!(ps3_doc.analysis.by_name("ps3_opd_main"), Some(0x10000));

    // Encrypted PS3 SELF must be rejected cleanly
    let mut enc_ps3 = ps3_self.clone();
    enc_ps3[self_sec_info_off + 16..self_sec_info_off + 20].copy_from_slice(&1_u32.to_be_bytes());
    enc_ps3[self_sec_info_off + 28..self_sec_info_off + 32].copy_from_slice(&1_u32.to_be_bytes());
    assert!(zeus_formats::binary::parse(&enc_ps3, None, None).is_err());

    // 3. PS4 & PS5 SELF (`PT_SCE_DYNLIBDATA` NIDs + `PS4 Orbis` / `PS5 Prospero`)
    let build_ps45_self = |magic: [u8; 4], tag: &[u8; 4]| -> Vec<u8> {
        let code = [0xB8u8, 0x13, 0, 0, 0, 0x83, 0xC0, 0x17, 0xC3]; // mov eax, 19; add eax, 23; ret
        let dyn_pairs = [
            (0x6100_000F_u64, 1_u64), // DT_SCE_NEEDED_MODULE -> "libSceLibcInternal.prx"
            (0x6100_0035_u64, 0_u64), // DT_SCE_STRTAB
            (0x6100_0037_u64, 0x50),  // DT_SCE_STRSZ
            (0x6100_0039_u64, 0x50),  // DT_SCE_SYMTAB
            (0x6100_003F_u64, 0x48),  // DT_SCE_SYMTABSZ (3 syms)
            (0x6100_0029_u64, 0x98),  // DT_SCE_JMPREL
            (0x6100_002D_u64, 0x30),  // DT_SCE_PLTRELSZ (2 relocs)
            (0, 0),
        ];
        let mut dyn_sec = vec![0u8; dyn_pairs.len() * 16];
        for (i, (k, v)) in dyn_pairs.iter().enumerate() {
            dyn_sec[i * 16..i * 16 + 8].copy_from_slice(&k.to_le_bytes());
            dyn_sec[i * 16 + 8..i * 16 + 16].copy_from_slice(&v.to_le_bytes());
        }
        let mut dynlib = vec![0u8; 0xC8];
        let s1 = b"\0libSceLibcInternal.prx\0";
        let s2 = b"1jfXLRVzisc#A#B\0"; // sceKernelUsleep
        let s3 = b"gQX-4GDQjpM#A#B\0"; // malloc
        dynlib[..s1.len()].copy_from_slice(s1);
        dynlib[s1.len()..s1.len() + s2.len()].copy_from_slice(s2);
        let s3_off = s1.len() + s2.len();
        dynlib[s3_off..s3_off + s3.len()].copy_from_slice(s3);
        // Sym 1 (sceKernelUsleep) & Sym 2 (malloc)
        dynlib[0x50 + 24..0x50 + 28].copy_from_slice(&(s1.len() as u32).to_le_bytes());
        dynlib[0x50 + 28] = 0x12;
        dynlib[0x50 + 48..0x50 + 52].copy_from_slice(&(s3_off as u32).to_le_bytes());
        dynlib[0x50 + 52] = 0x12;
        // DT_SCE_JMPREL entries at 0x98 -> GOT slots 0x402000 & 0x402008
        dynlib[0x98..0xA0].copy_from_slice(&0x40_2000_u64.to_le_bytes());
        dynlib[0xA0..0xA8].copy_from_slice(&(1_u64 << 32).to_le_bytes());
        dynlib[0xB0..0xB8].copy_from_slice(&0x40_2008_u64.to_le_bytes());
        dynlib[0xB8..0xC0].copy_from_slice(&(2_u64 << 32).to_le_bytes());

        let mut proc_param = vec![0u8; 16];
        proc_param[0..4].copy_from_slice(&16_u32.to_le_bytes());
        proc_param[8..12].copy_from_slice(tag);

        let ph_cnt = 4usize;
        let elf_hdr_len = 64 + ph_cnt * 56;
        let mut inner = vec![0u8; elf_hdr_len];
        inner[0..4].copy_from_slice(b"\x7fELF");
        inner[4] = 2;
        inner[5] = 1;
        inner[6] = 1;
        inner[16..18].copy_from_slice(&0xFE00_u16.to_le_bytes());
        inner[18..20].copy_from_slice(&62_u16.to_le_bytes()); // x86_64
        inner[20..24].copy_from_slice(&1_u32.to_le_bytes());
        inner[24..32].copy_from_slice(&0x40_0000_u64.to_le_bytes());
        inner[32..40].copy_from_slice(&64_u64.to_be_bytes().map(|b| b));
        inner[32..40].copy_from_slice(&64_u64.to_le_bytes());
        inner[52..54].copy_from_slice(&64_u16.to_le_bytes());
        inner[54..56].copy_from_slice(&56_u16.to_le_bytes());
        inner[56..58].copy_from_slice(&(ph_cnt as u16).to_le_bytes());

        let write_ph = |buf: &mut [u8],
                        idx: usize,
                        ptype: u32,
                        pflags: u32,
                        off: u64,
                        va: u64,
                        filesz: u64| {
            let p = &mut buf[64 + idx * 56..64 + (idx + 1) * 56];
            p[0..4].copy_from_slice(&ptype.to_le_bytes());
            p[4..8].copy_from_slice(&pflags.to_le_bytes());
            p[8..16].copy_from_slice(&off.to_le_bytes());
            p[16..24].copy_from_slice(&va.to_le_bytes());
            p[24..32].copy_from_slice(&va.to_le_bytes());
            p[32..40].copy_from_slice(&filesz.to_le_bytes());
            p[40..48].copy_from_slice(&filesz.to_le_bytes());
        };
        write_ph(&mut inner, 0, 1, 5, 0x200, 0x40_0000, code.len() as u64);
        write_ph(&mut inner, 1, 2, 4, 0x240, 0x40_1000, dyn_sec.len() as u64);
        write_ph(&mut inner, 2, 0x6100_0000, 4, 0x2A0, 0, dynlib.len() as u64);
        write_ph(
            &mut inner,
            3,
            0x6100_0001,
            4,
            0x310,
            0,
            proc_param.len() as u64,
        );

        let seg0 = zlib_stored_block(&code);
        let segs: [(usize, Vec<u8>, u64); 4] = [
            (0, seg0, 0x808), // blocked + compressed
            (1, dyn_sec, 0x800),
            (2, dynlib, 0x800),
            (3, proc_param, 0x800),
        ];
        let elf_off = 0x20 + 4 * 32;
        let mut cursor = elf_off + inner.len();
        let mut out = vec![0u8; cursor];
        out[0..4].copy_from_slice(&magic);
        out[4..8].copy_from_slice(&[0x00, 0x01, 0x01, 0x07]);
        out[0x0C..0x0E].copy_from_slice(&((elf_off + inner.len()) as u16).to_le_bytes());
        out[0x18..0x1A].copy_from_slice(&4_u16.to_le_bytes());
        out[elf_off..elf_off + inner.len()].copy_from_slice(&inner);
        for (idx, payload, flags) in segs {
            let props = flags | ((idx as u64) << 20);
            let e = 0x20 + idx * 32;
            out[e..e + 8].copy_from_slice(&props.to_le_bytes());
            out[e + 8..e + 16].copy_from_slice(&(cursor as u64).to_le_bytes());
            out[e + 16..e + 24].copy_from_slice(&(payload.len() as u64).to_le_bytes());
            out[e + 24..e + 32].copy_from_slice(&(payload.len() as u64).to_le_bytes());
            out.extend_from_slice(&payload);
            cursor += payload.len();
        }
        out
    };

    let ps4 = build_ps45_self([0x4F, 0x15, 0x3D, 0x1D], b"ORBI");
    let ps4_doc = verify_auto_open_direct_and_indexed(
        "ps4_self",
        "self",
        &ps4,
        None,
        Architecture::X86_64,
        Endian::Little,
        None,
        &BTreeMap::new(),
        &[],
        "rax",
        42,
    );
    assert_eq!(ps4_doc.analysis.layout.format, "PS4 SELF");
    assert_eq!(
        ps4_doc.analysis.layout.subtype.as_deref(),
        Some("PS4 Orbis")
    );
    assert!(
        ps4_doc
            .analysis
            .layout
            .libraries
            .iter()
            .any(|l| l == "libSceLibcInternal.prx")
    );
    assert!(
        ps4_doc
            .analysis
            .layout
            .symbols
            .iter()
            .any(|s| s.name == "sceKernelUsleep" && s.address == Some(0x40_2000))
    );
    assert!(
        ps4_doc
            .analysis
            .layout
            .symbols
            .iter()
            .any(|s| s.name == "malloc" && s.address == Some(0x40_2008))
    );

    let ps5 = build_ps45_self([0x54, 0x14, 0xF5, 0xEE], b"PROS");
    let ps5_doc = verify_auto_open_direct_and_indexed(
        "ps5_self",
        "self",
        &ps5,
        None,
        Architecture::X86_64,
        Endian::Little,
        None,
        &BTreeMap::new(),
        &[],
        "rax",
        42,
    );
    assert_eq!(ps5_doc.analysis.layout.format, "PS5 SELF");
    assert_eq!(
        ps5_doc.analysis.layout.subtype.as_deref(),
        Some("PS5 Prospero")
    );
}

#[test]
fn xbox_xbe_and_xbox360_xex2_e2e() {
    // 1. Original Xbox `.xbe` (Retail XOR keys)
    let base = 0x0001_0000_u32;
    let mut xbe = vec![0u8; 0x600];
    xbe[0..4].copy_from_slice(b"XBEH");
    xbe[0x104..0x108].copy_from_slice(&base.to_le_bytes());
    xbe[0x108..0x10C].copy_from_slice(&0x400_u32.to_le_bytes());
    xbe[0x10C..0x110].copy_from_slice(&0x3000_u32.to_le_bytes());
    xbe[0x11C..0x120].copy_from_slice(&2_u32.to_le_bytes());
    xbe[0x120..0x124].copy_from_slice(&(base + 0x200).to_le_bytes()); // section headers VA
    xbe[0x128..0x12C].copy_from_slice(&(0x0001_1000_u32 ^ 0xA8FC_57AB).to_le_bytes()); // Retail entry
    xbe[0x158..0x15C].copy_from_slice(&(0x0001_2000_u32 ^ 0x5B6D_40B6).to_le_bytes()); // Retail thunk
    xbe[0x300..0x306].copy_from_slice(b".text\0");
    xbe[0x310..0x317].copy_from_slice(b".rdata\0");
    // Section 0: .text @ 0x0001_1000 (raw 0x400)
    xbe[0x200..0x204].copy_from_slice(&0x04_u32.to_le_bytes());
    xbe[0x204..0x208].copy_from_slice(&0x0001_1000_u32.to_le_bytes());
    xbe[0x208..0x20C].copy_from_slice(&0x100_u32.to_le_bytes());
    xbe[0x20C..0x210].copy_from_slice(&0x400_u32.to_le_bytes());
    xbe[0x210..0x214].copy_from_slice(&0x100_u32.to_le_bytes());
    xbe[0x214..0x218].copy_from_slice(&(base + 0x300).to_le_bytes());
    // Section 1: .rdata @ 0x0001_2000 (raw 0x500)
    let s1 = 0x200 + 56;
    xbe[s1..s1 + 4].copy_from_slice(&0x01_u32.to_le_bytes());
    xbe[s1 + 4..s1 + 8].copy_from_slice(&0x0001_2000_u32.to_le_bytes());
    xbe[s1 + 8..s1 + 12].copy_from_slice(&0x100_u32.to_le_bytes());
    xbe[s1 + 12..s1 + 16].copy_from_slice(&0x500_u32.to_le_bytes());
    xbe[s1 + 16..s1 + 20].copy_from_slice(&0x100_u32.to_le_bytes());
    xbe[s1 + 20..s1 + 24].copy_from_slice(&(base + 0x310).to_le_bytes());
    // Code & Thunks
    xbe[0x400..0x409].copy_from_slice(&[0xB8, 0x13, 0, 0, 0, 0x83, 0xC0, 0x17, 0xC3]);
    xbe[0x500..0x504].copy_from_slice(&0x8000_0001_u32.to_le_bytes());
    xbe[0x504..0x508].copy_from_slice(&0x8000_0031_u32.to_le_bytes());

    let xbe_doc = verify_auto_open_direct_and_indexed(
        "xbox_xbe",
        "xbe",
        &xbe,
        None,
        Architecture::X86,
        Endian::Little,
        None,
        &BTreeMap::new(),
        &[],
        "eax",
        42,
    );
    assert_eq!(xbe_doc.analysis.layout.format, "Xbox XBE");
    assert_eq!(xbe_doc.analysis.layout.subtype.as_deref(), Some("Retail"));
    assert!(
        xbe_doc
            .analysis
            .layout
            .libraries
            .iter()
            .any(|l| l == "xboxkrnl.exe")
    );
    assert!(
        xbe_doc
            .analysis
            .layout
            .symbols
            .iter()
            .any(|s| s.name == "xboxkrnl_49")
    );

    // 2. Xbox 360 `XEX2` (Basic compression, Xenon PPC64 BE)
    let mut inner_pe = vec![0u8; 0x20C];
    inner_pe[0..2].copy_from_slice(b"MZ");
    inner_pe[0x3C..0x40].copy_from_slice(&0x40_u32.to_le_bytes());
    inner_pe[0x40..0x44].copy_from_slice(b"PE\0\0");
    inner_pe[0x44..0x46].copy_from_slice(&0x01F2_u16.to_le_bytes()); // PPC BE / Xbox 360
    inner_pe[0x46..0x48].copy_from_slice(&1_u16.to_le_bytes());
    inner_pe[0x54..0x56].copy_from_slice(&0xE0_u16.to_le_bytes()); // opt header size
    let opt = 0x58usize;
    inner_pe[opt..opt + 2].copy_from_slice(&0x010B_u16.to_le_bytes()); // PE32
    inner_pe[opt + 16..opt + 20].copy_from_slice(&0x1000_u32.to_le_bytes());
    inner_pe[opt + 28..opt + 32].copy_from_slice(&0x8200_0000_u32.to_le_bytes());
    inner_pe[opt + 56..opt + 60].copy_from_slice(&0x2000_u32.to_le_bytes());
    let sec = opt + 0xE0; // 0x138
    inner_pe[sec..sec + 8].copy_from_slice(b".text\0\0\0");
    inner_pe[sec + 8..sec + 12].copy_from_slice(&0x100_u32.to_le_bytes());
    inner_pe[sec + 12..sec + 16].copy_from_slice(&0x1000_u32.to_le_bytes());
    inner_pe[sec + 16..sec + 20].copy_from_slice(&0x100_u32.to_le_bytes());
    inner_pe[sec + 20..sec + 24].copy_from_slice(&0x200_u32.to_le_bytes());
    inner_pe[sec + 36..sec + 40].copy_from_slice(&0x6000_0020_u32.to_le_bytes());
    for (i, w) in [0x3860_0013_u32, 0x3863_0017, 0x4E80_0020]
        .iter()
        .enumerate()
    {
        inner_pe[0x200 + i * 4..0x204 + i * 4].copy_from_slice(&w.to_be_bytes());
    }

    // XEX2 header + 4 optional headers + format info (basic compression) + imports + compressed PE
    let hdr_base = 0x18 + 4 * 8; // 0x38
    let fmt_off = hdr_base;
    let imp_off = fmt_off + 16;
    let lib_names = b"xboxkrnl.exe\0\0\0\0xam.xex\0";
    let pe_off = (imp_off + 12 + lib_names.len() + 3) & !3;
    let mut xex = vec![0u8; pe_off + inner_pe.len()];
    xex[0..4].copy_from_slice(b"XEX2");
    xex[0x08..0x0C].copy_from_slice(&(pe_off as u32).to_be_bytes());
    xex[0x14..0x18].copy_from_slice(&4_u32.to_be_bytes());
    let opts = [
        (0x0000_03FF_u32, fmt_off as u32),
        (0x0001_0100_u32, 0x8200_1000_u32),
        (0x0001_0201_u32, 0x8200_0000_u32),
        (0x0001_03FF_u32, imp_off as u32),
    ];
    for (i, (k, v)) in opts.iter().enumerate() {
        xex[0x18 + i * 8..0x1C + i * 8].copy_from_slice(&k.to_be_bytes());
        xex[0x1C + i * 8..0x20 + i * 8].copy_from_slice(&v.to_be_bytes());
    }
    xex[fmt_off..fmt_off + 4].copy_from_slice(&16_u32.to_be_bytes());
    xex[fmt_off + 4..fmt_off + 6].copy_from_slice(&0_u16.to_be_bytes()); // enc = None
    xex[fmt_off + 6..fmt_off + 8].copy_from_slice(&1_u16.to_be_bytes()); // comp = Basic
    xex[fmt_off + 8..fmt_off + 12].copy_from_slice(&(inner_pe.len() as u32).to_be_bytes());
    xex[fmt_off + 12..fmt_off + 16].copy_from_slice(&0xF4_u32.to_be_bytes()); // expand .text tail zeros
    xex[imp_off + 4..imp_off + 8].copy_from_slice(&(lib_names.len() as u32).to_be_bytes());
    xex[imp_off + 8..imp_off + 12].copy_from_slice(&2_u32.to_be_bytes());
    xex[imp_off + 12..imp_off + 12 + lib_names.len()].copy_from_slice(lib_names);
    xex[pe_off..].copy_from_slice(&inner_pe);

    let xex_doc = verify_auto_open_direct_and_indexed(
        "xbox360_xex2",
        "xex",
        &xex,
        None,
        Architecture::PowerPc64,
        Endian::Big,
        None,
        &BTreeMap::new(),
        &[],
        "r3",
        42,
    );
    assert_eq!(xex_doc.analysis.layout.format, "Xbox 360 XEX2");
    assert_eq!(
        xex_doc.analysis.layout.subtype.as_deref(),
        Some("Xenon Basic")
    );
    assert!(
        xex_doc
            .analysis
            .layout
            .libraries
            .iter()
            .any(|l| l == "xboxkrnl.exe")
    );
    assert!(
        xex_doc
            .analysis
            .layout
            .libraries
            .iter()
            .any(|l| l == "xam.xex")
    );

    // Encrypted XEX2 must be rejected cleanly
    let mut enc_xex = xex.clone();
    enc_xex[fmt_off + 4..fmt_off + 6].copy_from_slice(&1_u16.to_be_bytes());
    assert!(zeus_formats::binary::parse(&enc_xex, None, None).is_err());

    // 3. Xbox 360 `XEX2` Normal MS-LZX (`compression_type = 2`) + import thunks
    let full_pe = {
        let mut pe = inner_pe.clone();
        pe.resize(0x300, 0);
        pe
    };
    // Encode uncompressed LZX block (block_type=3, len=0x300): 3 bits (3), 24 bits (0x300), align 16, R0/R1/R2, payload
    let hdr_bits: u32 = (3 << 29) | ((full_pe.len() as u32) << 5);
    let mut lzx_stream = Vec::new();
    lzx_stream.extend_from_slice(&((hdr_bits >> 16) as u16).to_le_bytes());
    lzx_stream.extend_from_slice(&(hdr_bits as u16).to_le_bytes());
    for &r in &[1u32, 1, 1] {
        lzx_stream.extend_from_slice(&r.to_le_bytes());
    }
    lzx_stream.extend_from_slice(&full_pe);
    let mut blk_data = Vec::new();
    blk_data.extend_from_slice(&0u32.to_be_bytes()); // next_block_size
    blk_data.extend_from_slice(&[0u8; 20]); // SHA1
    blk_data.extend_from_slice(&(lzx_stream.len() as u16).to_be_bytes());
    blk_data.extend_from_slice(&lzx_stream);
    blk_data.extend_from_slice(&0u16.to_be_bytes());

    let fmt2_sz = 36usize;
    let imp2_off = fmt_off + fmt2_sz;
    let imp_rec_sz = 44usize;
    let pe2_off = (imp2_off + 12 + lib_names.len() + imp_rec_sz + 3) & !3;
    let mut xex_lzx = vec![0u8; pe2_off + blk_data.len()];
    xex_lzx[0..4].copy_from_slice(b"XEX2");
    xex_lzx[0x08..0x0C].copy_from_slice(&(pe2_off as u32).to_be_bytes());
    xex_lzx[0x14..0x18].copy_from_slice(&4_u32.to_be_bytes());
    for (i, (k, v)) in [
        (0x0000_03FF_u32, fmt_off as u32),
        (0x0001_0100_u32, 0x8200_1000_u32),
        (0x0001_0201_u32, 0x8200_0000_u32),
        (0x0001_03FF_u32, imp2_off as u32),
    ]
    .iter()
    .enumerate()
    {
        xex_lzx[0x18 + i * 8..0x1C + i * 8].copy_from_slice(&k.to_be_bytes());
        xex_lzx[0x1C + i * 8..0x20 + i * 8].copy_from_slice(&v.to_be_bytes());
    }
    xex_lzx[fmt_off..fmt_off + 4].copy_from_slice(&(fmt2_sz as u32).to_be_bytes());
    xex_lzx[fmt_off + 4..fmt_off + 6].copy_from_slice(&0_u16.to_be_bytes()); // enc = None
    xex_lzx[fmt_off + 6..fmt_off + 8].copy_from_slice(&2_u16.to_be_bytes()); // comp = Normal (LZX)
    xex_lzx[fmt_off + 8..fmt_off + 12].copy_from_slice(&0x8000_u32.to_be_bytes());
    xex_lzx[fmt_off + 12..fmt_off + 16].copy_from_slice(&(blk_data.len() as u32).to_be_bytes());
    xex_lzx[imp2_off + 4..imp2_off + 8].copy_from_slice(&(lib_names.len() as u32).to_be_bytes());
    xex_lzx[imp2_off + 8..imp2_off + 12].copy_from_slice(&1_u32.to_be_bytes());
    xex_lzx[imp2_off + 12..imp2_off + 12 + lib_names.len()].copy_from_slice(lib_names);
    let rec_off = imp2_off + 12 + lib_names.len();
    xex_lzx[rec_off..rec_off + 4].copy_from_slice(&(imp_rec_sz as u32).to_be_bytes());
    xex_lzx[rec_off + 36..rec_off + 38].copy_from_slice(&0_u16.to_be_bytes()); // name_idx 0 = xboxkrnl.exe
    xex_lzx[rec_off + 38..rec_off + 40].copy_from_slice(&1_u16.to_be_bytes()); // record_count 1
    xex_lzx[rec_off + 40..rec_off + 44].copy_from_slice(&0x8200_2000_u32.to_be_bytes());
    xex_lzx[pe2_off..].copy_from_slice(&blk_data);

    let lzx_doc = verify_auto_open_direct_and_indexed(
        "xbox360_xex2_lzx",
        "xex",
        &xex_lzx,
        None,
        Architecture::PowerPc64,
        Endian::Big,
        None,
        &BTreeMap::new(),
        &[],
        "r3",
        42,
    );
    assert_eq!(
        lzx_doc.analysis.layout.subtype.as_deref(),
        Some("Xenon LZX")
    );
    assert!(
        lzx_doc
            .analysis
            .layout
            .symbols
            .iter()
            .any(|s| s.name == "xboxkrnl.exe_imp_0" && s.address == Some(0x8200_2000))
    );
}

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use zeus_analysis::analysis::{Graph, Reference, ReferenceKind};
use zeus_analysis::{Document, index};
use zeus_arch::decode::{Decoder, Flow};
use zeus_core::arch::{Architecture, Endian, RawOptions};
use zeus_core::mapping::{BankController, MemoryBank};
use zeus_core::memory::AddressSpace;
use zeus_decompiler::decompile_ssa;
use zeus_dynamic::{ZirEmulator, emulate_analysis_function};
use zeus_formats::binary;
use zeus_ir::lift_blocks_with_sleigh;
use zeus_sleigh::SleighEngine;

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

fn ebpf_insn(op: u8, dst: u8, src: u8, off: i16, imm: i32) -> [u8; 8] {
    let regs = (dst & 0x0f) | ((src & 0x0f) << 4);
    let off_b = off.to_le_bytes();
    let imm_b = imm.to_le_bytes();
    [
        op, regs, off_b[0], off_b[1], imm_b[0], imm_b[1], imm_b[2], imm_b[3],
    ]
}

fn build_ebpf_sum_program() -> Vec<u8> {
    // Sum 5 + 4 + 3 + 2 + 1 = 15, spill/reload via stack [r10-4], then exit.
    let mut code = Vec::new();
    // +0x00: mov64 r0, 0
    code.extend(ebpf_insn(0xb7, 0, 0, 0, 0));
    // +0x08: mov64 r1, 5
    code.extend(ebpf_insn(0xb7, 1, 0, 0, 5));
    // +0x10: add64 r0, r1
    code.extend(ebpf_insn(0x0f, 0, 1, 0, 0));
    // +0x18: sub64 r1, 1
    code.extend(ebpf_insn(0x17, 1, 0, 0, 1));
    // +0x20: jne r1, 0, -3 -> PC_next (0x28) + (-3 * 8) = 0x10
    code.extend(ebpf_insn(0x55, 1, 0, -3, 0));
    // +0x28: stxw [r10 - 4], r0
    code.extend(ebpf_insn(0x63, 10, 0, -4, 0));
    // +0x30: mov64 r0, 0
    code.extend(ebpf_insn(0xb7, 0, 0, 0, 0));
    // +0x38: ldxw r0, [r10 - 4]
    code.extend(ebpf_insn(0x61, 0, 10, -4, 0));
    // +0x40: exit
    code.extend(ebpf_insn(0x95, 0, 0, 0, 0));
    code
}

fn build_minimal_ebpf_elf64(code: &[u8], entry: u64) -> Vec<u8> {
    let ehdr_size = 64usize;
    let phdr_size = 56usize;
    let code_off = (ehdr_size + phdr_size) as u64;
    let mut elf = vec![0u8; code_off as usize + code.len()];
    // e_ident: ELF64 LSB v1
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // ELFCLASS64
    elf[5] = 1; // ELFDATA2LSB
    elf[6] = 1; // EV_CURRENT
    // e_type = ET_EXEC (2), e_machine = EM_BPF (247), e_version = 1
    elf[16..18].copy_from_slice(&2u16.to_le_bytes());
    elf[18..20].copy_from_slice(&247u16.to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    // e_entry, e_phoff
    elf[24..32].copy_from_slice(&entry.to_le_bytes());
    elf[32..40].copy_from_slice(&(ehdr_size as u64).to_le_bytes());
    // e_ehsize, e_phentsize, e_phnum
    elf[52..54].copy_from_slice(&(ehdr_size as u16).to_le_bytes());
    elf[54..56].copy_from_slice(&(phdr_size as u16).to_le_bytes());
    elf[56..58].copy_from_slice(&1u16.to_le_bytes());

    // PT_LOAD: p_type=1, p_flags=PF_R|PF_X (5)
    let ph = ehdr_size;
    elf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes());
    elf[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes());
    elf[ph + 8..ph + 16].copy_from_slice(&code_off.to_le_bytes()); // p_offset
    elf[ph + 16..ph + 24].copy_from_slice(&entry.to_le_bytes()); // p_vaddr
    elf[ph + 24..ph + 32].copy_from_slice(&entry.to_le_bytes()); // p_paddr
    let sz = code.len() as u64;
    elf[ph + 32..ph + 40].copy_from_slice(&sz.to_le_bytes()); // p_filesz
    elf[ph + 40..ph + 48].copy_from_slice(&sz.to_le_bytes()); // p_memsz
    elf[ph + 48..ph + 56].copy_from_slice(&8u64.to_le_bytes()); // p_align

    elf[code_off as usize..].copy_from_slice(code);
    elf
}

#[test]
fn ebpf_slaspec_end_to_end_direct_and_indexed() {
    let dir = TempDir::new("zeus_ebpf_e2e");
    let entry = 0x1000u64;
    let code = build_ebpf_sum_program();
    let elf_bytes = build_minimal_ebpf_elf64(&code, entry);
    let elf_path = dir.path().join("prog.elf");
    std::fs::write(&elf_path, &elf_bytes).expect("write elf");

    // 1. Direct ELF64 (e_machine=247) load + analyze + decompile + emulate.
    let doc = Document::open(elf_path, None, None, None).expect("open eBPF ELF64");
    assert_eq!(doc.analysis.layout.architecture, Architecture::Ebpf);
    assert_eq!(doc.analysis.layout.endian, Endian::Little);

    let ssa = decompile_ssa(&doc.analysis, entry, None).expect("direct decompile_ssa");
    let direct_text = ssa.pseudocode.text("ebpf_sum");
    assert!(
        !direct_text.contains("unlifted("),
        "unexpected unlifted op in direct eBPF SSA:\n{direct_text}"
    );

    let emu = emulate_analysis_function(&doc.analysis, entry, &BTreeMap::new(), &[], 500)
        .expect("direct emulate");
    assert_eq!(emu.unlifted_steps, 0, "expected zero unlifted steps");
    assert_eq!(
        emu.final_state.registers.get("r0").copied(),
        Some(15),
        "expected sum 5+4+3+2+1 == 15, got {:?}",
        emu.final_state.registers
    );

    // 2. Build .zeusdb index and reopen indexed.
    let zdb_path = dir.path().join("prog.zeusdb");
    let project = doc.project(entry, BTreeMap::new());
    index::build_project_index(&doc, &project, None, &zdb_path, &mut |_| {})
        .expect("build zeusdb index");

    let (mut indexed_doc, _) = Document::open_project(&zdb_path, &mut |_| {}).expect("open zeusdb");
    assert!(indexed_doc.analysis.project_index().is_some());
    assert!(indexed_doc.analysis.ensure_function_decoded(entry));
    let indexed_ssa =
        decompile_ssa(&indexed_doc.analysis, entry, None).expect("indexed decompile_ssa");
    let indexed_text = indexed_ssa.pseudocode.text("ebpf_sum");
    assert!(
        !indexed_text.contains("unlifted("),
        "unexpected unlifted op in indexed eBPF SSA:\n{indexed_text}"
    );
    assert_eq!(direct_text, indexed_text);

    let indexed_emu =
        emulate_analysis_function(&indexed_doc.analysis, entry, &BTreeMap::new(), &[], 500)
            .expect("indexed emulate");
    assert_eq!(indexed_emu.unlifted_steps, 0);
    assert_eq!(
        indexed_emu.final_state.registers.get("r0").copied(),
        Some(15)
    );
}

#[test]
fn custom_delay_slot_slaspec_preserves_pre_slot_condition_and_executes_slot() {
    let spec = r#"
define endian=big;
define alignment=2;
define space ram type=ram_space size=4 default;
define space register type=register_space size=4;
define register offset=0x0 size=4 [ r1 r2 r3 z ];
define token op16(16) opc=(8,15) imm=(0,7);

:setr2 imm is opc=0x10 & imm {
    r2 = r2 + imm;
}
:clrz is opc=0x20 & imm=0 {
    z = 0;
}
:setr3 imm is opc=0x30 & imm {
    r3 = imm;
}
:beq_ds rel is opc=0x40 & imm [ rel = inst_next + (imm * 2); ] {
    local taken:1 = (z != 0);
    delayslot(1);
    if (taken) goto rel;
}
:ret is opc=0x50 & imm=0 {
    return [r2];
}
"#;
    let engine = Arc::new(SleighEngine::from_slaspec(spec).expect("compile delay-slot slaspec"));
    let mut decoder =
        Decoder::with_custom_sleigh(Architecture::Mips32, Endian::Big, engine.clone());

    // Program at 0x1000:
    // 0x1000: beq_ds +2 -> target 0x1002 + 4 = 0x1006 (skip 0x1004 setr3 99)
    // 0x1002: clrz       (delay slot clears z AFTER beq_ds evaluates z!)
    // 0x1004: setr3 99   (skipped if z != 0!)
    // 0x1006: setr2 7    (executed in both paths)
    // 0x1008: ret
    let bytes: Vec<u8> = vec![
        0x40, 0x02, // 0x1000: beq_ds 2
        0x20, 0x00, // 0x1002: clrz (delay slot)
        0x30, 0x63, // 0x1004: setr3 99
        0x10, 0x07, // 0x1006: setr2 7
        0x50, 0x00, // 0x1008: ret
    ];

    let mut rows = Vec::new();
    let mut refs = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        let addr = 0x1000 + off as u64;
        let d = decoder
            .decode_one(&bytes[off..], addr)
            .expect("decode insn");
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

    assert_eq!(rows[0].delay_slots(), 1);
    assert_eq!(rows[0].target, Some(0x1006));

    let graph = Graph::from_rows(&rows, &refs, 0, 128).expect("build CFG");
    // Entry node 0 MUST start at 0x1000 and end at 0x1002 (delay slot inside same block, range 0..2).
    assert_eq!(graph.nodes[0].address, 0x1000);
    assert_eq!(
        graph.nodes[0].instructions,
        0..2,
        "delay slot at 0x1002 must stay inside the branch basic block"
    );

    let native_blocks = graph.native_blocks(&rows);
    let zir_fn = lift_blocks_with_sleigh("test_ds", Architecture::Mips32, &native_blocks, &engine);

    // Path 1: taken (z = 1 before delay slot clears z) -> skip 0x1004, r3 remains 0, r2 becomes 17.
    let mut emu = ZirEmulator::new(Architecture::Mips32, Endian::Big).with_max_steps(100);
    emu.set_reg("z", 1);
    emu.set_reg("r2", 10);
    emu.set_reg("r3", 0);
    let result = emu.run_function(&zir_fn);
    assert_eq!(result.unlifted_steps, 0);
    assert_eq!(result.final_state.registers.get("z").copied(), Some(0));
    assert_eq!(result.final_state.registers.get("r3").copied(), Some(0));
    assert_eq!(result.final_state.registers.get("r2").copied(), Some(17));

    // Path 2: not taken (z = 0) -> delay slot still runs, fallthrough 0x1004 sets r3 = 99, 0x1006 adds 7.
    let mut emu_fallthrough =
        ZirEmulator::new(Architecture::Mips32, Endian::Big).with_max_steps(100);
    emu_fallthrough.set_reg("z", 0);
    emu_fallthrough.set_reg("r2", 10);
    emu_fallthrough.set_reg("r3", 0);
    let result_ft = emu_fallthrough.run_function(&zir_fn);
    assert_eq!(result_ft.unlifted_steps, 0);
    assert_eq!(result_ft.final_state.registers.get("z").copied(), Some(0));
    assert_eq!(result_ft.final_state.registers.get("r3").copied(), Some(99));
    assert_eq!(result_ft.final_state.registers.get("r2").copied(), Some(17));
}

#[test]
fn memory_bank_mmio_switch_and_zeusdb_persistence() {
    let dir = TempDir::new("zeus_bank_persist");
    let mut rom = vec![0x95u8; 64];
    rom[0..8].copy_from_slice(&ebpf_insn(0x95, 0, 0, 0, 0));
    rom[16] = 0x11; // Bank 1 marker
    rom[32] = 0x22; // Bank 2 marker

    let bank1 = MemoryBank {
        id: 1,
        name: "rom_bank1".into(),
        group: "ROM".into(),
        virtual_base: 0x4000,
        size: 16,
        file_offset: 16,
        file_size: 16,
        executable: true,
        writable: false,
        active: true,
        overlay: false,
        linear_base: Some(0x4000),
        controller: BankController::GbMbc1,
    };
    let bank2 = MemoryBank {
        id: 2,
        name: "rom_bank2".into(),
        group: "ROM".into(),
        virtual_base: 0x4000,
        size: 16,
        file_offset: 32,
        file_size: 16,
        executable: true,
        writable: false,
        active: false,
        overlay: false,
        linear_base: Some(0x8000),
        controller: BankController::GbMbc1,
    };

    let mut layout = binary::parse(
        &rom,
        None,
        Some(RawOptions {
            architecture: Architecture::Ebpf,
            base: 0x1000,
            endian: Some(Endian::Little),
        }),
    )
    .expect("parse raw");
    layout.banks = vec![bank1.clone(), bank2.clone()];

    let space = AddressSpace::from_layout(Arc::from(rom.as_slice()), &layout);
    let mut emu = ZirEmulator::new(Architecture::Ebpf, Endian::Little).with_address_space(space);
    assert_eq!(emu.read_byte(0x4000), 0x11);
    // GbMbc1 ROM bank register sits at 0x2000..=0x3FFF; writing 2 selects bank 2.
    emu.write_memory(0x2000, &[2]);
    assert_eq!(emu.read_byte(0x4000), 0x22);

    // Also verify Project/.zeusdb persistence of banks through Document + build_project_index.
    let bin_path = dir.path().join("cart.bin");
    std::fs::write(&bin_path, &rom).expect("write cart");
    let mut doc = Document::open(
        bin_path,
        None,
        Some(RawOptions {
            architecture: Architecture::Ebpf,
            base: 0x1000,
            endian: Some(Endian::Little),
        }),
        None,
    )
    .expect("open cart");
    doc.analysis.layout.banks = vec![bank1, bank2];
    let project = doc.project(0x1000, BTreeMap::new());
    let zdb_path = dir.path().join("cart.zeusdb");
    index::build_project_index(&doc, &project, None, &zdb_path, &mut |_| {})
        .expect("build banked zeusdb");

    let (reopened, reopened_proj) =
        Document::open_project(&zdb_path, &mut |_| {}).expect("reopen banked zeusdb");
    assert_eq!(reopened_proj.banks.len(), 2);
    assert_eq!(reopened.analysis.layout.banks.len(), 2);
    assert_eq!(
        reopened.analysis.layout.banks[0].controller,
        BankController::GbMbc1
    );
    assert_eq!(reopened.analysis.layout.banks[1].linear_base, Some(0x8000));
}

#[test]
fn raw_options_endian_controls_layout_memory_and_zeusdb_project() {
    let dir = TempDir::new("zeus_raw_endian");
    let bytes: [u8; 8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let raw_be = RawOptions {
        architecture: Architecture::Arm64,
        base: 0x1000,
        endian: Some(Endian::Big),
    };
    let raw_le = RawOptions {
        architecture: Architecture::Arm64,
        base: 0x1000,
        endian: Some(Endian::Little),
    };

    let layout_be = binary::parse(&bytes, None, Some(raw_be)).expect("parse BE raw");
    let layout_le = binary::parse(&bytes, None, Some(raw_le)).expect("parse LE raw");
    assert_eq!(layout_be.endian, Endian::Big);
    assert_eq!(layout_le.endian, Endian::Little);

    let space_be = AddressSpace::from_layout(Arc::from(bytes.as_slice()), &layout_be);
    assert_eq!(
        space_be.read_u32(0x1000, layout_be.endian),
        Some(0x1122_3344)
    );
    assert_eq!(
        space_be.read_u32(0x1000, layout_le.endian),
        Some(0x4433_2211)
    );

    let bin_path = dir.path().join("raw.bin");
    std::fs::write(&bin_path, bytes).expect("write raw");
    let doc_be = Document::open(bin_path, None, Some(raw_be), None).expect("open BE raw");
    assert_eq!(doc_be.analysis.layout.endian, Endian::Big);
    let project_be = doc_be.project(0x1000, BTreeMap::new());
    let zdb_be = dir.path().join("raw_be.zeusdb");
    index::build_project_index(&doc_be, &project_be, None, &zdb_be, &mut |_| {})
        .expect("build BE zeusdb");
    let (reopened_be, _) = Document::open_project(&zdb_be, &mut |_| {}).expect("reopen BE zeusdb");
    assert_eq!(reopened_be.analysis.layout.endian, Endian::Big);
}

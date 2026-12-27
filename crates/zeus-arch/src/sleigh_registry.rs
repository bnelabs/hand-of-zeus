use std::sync::OnceLock;
use zeus_core::arch::Architecture;
use zeus_sleigh::SleighEngine;

const EBPF_SLASPEC: &str = include_str!("../specs/ebpf.slaspec");
const MOS6502_SLASPEC: &str = include_str!("../specs/mos6502.slaspec");
const WDC65816_SLASPEC: &str = include_str!("../specs/wdc65816.slaspec");
const Z80_SLASPEC: &str = include_str!("../specs/z80.slaspec");
const SM83_SLASPEC: &str = include_str!("../specs/sm83.slaspec");
const M68K_SLASPEC: &str = include_str!("../specs/m68k.slaspec");
const PPC32_SLASPEC: &str = include_str!("../specs/ppc32.slaspec");
const PPC64_SLASPEC: &str = include_str!("../specs/ppc64.slaspec");
const SUPERH_SLASPEC: &str = include_str!("../specs/superh.slaspec");
const XTENSA_SLASPEC: &str = include_str!("../specs/xtensa.slaspec");
const TRICORE_SLASPEC: &str = include_str!("../specs/tricore.slaspec");
const MCS51_SLASPEC: &str = include_str!("../specs/mcs51.slaspec");
const SPARC32_SLASPEC: &str = include_str!("../specs/sparc32.slaspec");
const SPARC64_SLASPEC: &str = include_str!("../specs/sparc64.slaspec");
const S390X_SLASPEC: &str = include_str!("../specs/s390x.slaspec");
const HEXAGON_SLASPEC: &str = include_str!("../specs/hexagon.slaspec");
const WASM_SLASPEC: &str = include_str!("../specs/wasm.slaspec");
const CELLSPU_SLASPEC: &str = include_str!("../specs/cellspu.slaspec");
const RH850_SLASPEC: &str = include_str!("../specs/rh850.slaspec");
const HCS12_SLASPEC: &str = include_str!("../specs/hcs12.slaspec");
const C166_SLASPEC: &str = include_str!("../specs/c166.slaspec");
const RX_SLASPEC: &str = include_str!("../specs/rx.slaspec");
const C28X_SLASPEC: &str = include_str!("../specs/c28x.slaspec");
const GTM_MCS_SLASPEC: &str = include_str!("../specs/gtm_mcs.slaspec");
const RL78_SLASPEC: &str = include_str!("../specs/rl78.slaspec");

fn compile_builtin(name: &str, src: &str) -> SleighEngine {
    SleighEngine::from_slaspec(src)
        .unwrap_or_else(|err| panic!("valid built-in {name} .slaspec: {err}"))
}

pub fn engine_for(arch: Architecture) -> Option<&'static SleighEngine> {
    static EBPF: OnceLock<SleighEngine> = OnceLock::new();
    static MOS6502: OnceLock<SleighEngine> = OnceLock::new();
    static WDC65816: OnceLock<SleighEngine> = OnceLock::new();
    static Z80: OnceLock<SleighEngine> = OnceLock::new();
    static SM83: OnceLock<SleighEngine> = OnceLock::new();
    static M68K: OnceLock<SleighEngine> = OnceLock::new();
    static PPC32: OnceLock<SleighEngine> = OnceLock::new();
    static PPC64: OnceLock<SleighEngine> = OnceLock::new();
    static SUPERH: OnceLock<SleighEngine> = OnceLock::new();
    static XTENSA: OnceLock<SleighEngine> = OnceLock::new();
    static TRICORE: OnceLock<SleighEngine> = OnceLock::new();
    static MCS51: OnceLock<SleighEngine> = OnceLock::new();
    static SPARC32: OnceLock<SleighEngine> = OnceLock::new();
    static SPARC64: OnceLock<SleighEngine> = OnceLock::new();
    static S390X: OnceLock<SleighEngine> = OnceLock::new();
    static HEXAGON: OnceLock<SleighEngine> = OnceLock::new();
    static WASM: OnceLock<SleighEngine> = OnceLock::new();
    static CELLSPU: OnceLock<SleighEngine> = OnceLock::new();
    static RH850: OnceLock<SleighEngine> = OnceLock::new();
    static HCS12: OnceLock<SleighEngine> = OnceLock::new();
    static C166: OnceLock<SleighEngine> = OnceLock::new();
    static RX: OnceLock<SleighEngine> = OnceLock::new();
    static C28X: OnceLock<SleighEngine> = OnceLock::new();
    static GTM_MCS: OnceLock<SleighEngine> = OnceLock::new();
    static RL78: OnceLock<SleighEngine> = OnceLock::new();
    match arch {
        Architecture::Ebpf => Some(EBPF.get_or_init(|| compile_builtin("eBPF", EBPF_SLASPEC))),
        Architecture::Mos6502 => {
            Some(MOS6502.get_or_init(|| compile_builtin("6502", MOS6502_SLASPEC)))
        }
        Architecture::Wdc65816 => {
            Some(WDC65816.get_or_init(|| compile_builtin("65C816", WDC65816_SLASPEC)))
        }
        Architecture::Z80 => Some(Z80.get_or_init(|| compile_builtin("Z80", Z80_SLASPEC))),
        Architecture::Sm83 => Some(SM83.get_or_init(|| compile_builtin("SM83", SM83_SLASPEC))),
        Architecture::M68k => Some(M68K.get_or_init(|| compile_builtin("m68k", M68K_SLASPEC))),
        Architecture::PowerPc32 | Architecture::PowerPcVle => {
            Some(PPC32.get_or_init(|| compile_builtin("PPC32", PPC32_SLASPEC)))
        }
        Architecture::PowerPc64 => {
            Some(PPC64.get_or_init(|| compile_builtin("PPC64", PPC64_SLASPEC)))
        }
        Architecture::SuperH => {
            Some(SUPERH.get_or_init(|| compile_builtin("SuperH", SUPERH_SLASPEC)))
        }
        Architecture::Xtensa => {
            Some(XTENSA.get_or_init(|| compile_builtin("Xtensa", XTENSA_SLASPEC)))
        }
        Architecture::TriCore => {
            Some(TRICORE.get_or_init(|| compile_builtin("TriCore", TRICORE_SLASPEC)))
        }
        Architecture::Mcs51 => Some(MCS51.get_or_init(|| compile_builtin("8051", MCS51_SLASPEC))),
        Architecture::Sparc32 => {
            Some(SPARC32.get_or_init(|| compile_builtin("SPARC32", SPARC32_SLASPEC)))
        }
        Architecture::Sparc64 => {
            Some(SPARC64.get_or_init(|| compile_builtin("SPARC64", SPARC64_SLASPEC)))
        }
        Architecture::S390x => Some(S390X.get_or_init(|| compile_builtin("s390x", S390X_SLASPEC))),
        Architecture::Hexagon => {
            Some(HEXAGON.get_or_init(|| compile_builtin("Hexagon", HEXAGON_SLASPEC)))
        }
        Architecture::Wasm => Some(WASM.get_or_init(|| compile_builtin("Wasm", WASM_SLASPEC))),
        Architecture::CellSpu => {
            Some(CELLSPU.get_or_init(|| compile_builtin("CellSpu", CELLSPU_SLASPEC)))
        }
        Architecture::Rh850 => Some(RH850.get_or_init(|| compile_builtin("RH850", RH850_SLASPEC))),
        Architecture::Hcs12 => Some(HCS12.get_or_init(|| compile_builtin("HCS12", HCS12_SLASPEC))),
        Architecture::C166 => Some(C166.get_or_init(|| compile_builtin("C166", C166_SLASPEC))),
        Architecture::Rx => Some(RX.get_or_init(|| compile_builtin("RX", RX_SLASPEC))),
        Architecture::TiC28x => Some(C28X.get_or_init(|| compile_builtin("C28x", C28X_SLASPEC))),
        Architecture::GtmMcs => {
            Some(GTM_MCS.get_or_init(|| compile_builtin("GTM MCS", GTM_MCS_SLASPEC)))
        }
        Architecture::Rl78 => Some(RL78.get_or_init(|| compile_builtin("RL78", RL78_SLASPEC))),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_builtin_slaspec_packs_compile_and_decode_no_panic() {
        let archs = [
            Architecture::Ebpf,
            Architecture::Mos6502,
            Architecture::Wdc65816,
            Architecture::Z80,
            Architecture::Sm83,
            Architecture::M68k,
            Architecture::PowerPc32,
            Architecture::PowerPc64,
            Architecture::SuperH,
            Architecture::Xtensa,
            Architecture::TriCore,
            Architecture::Mcs51,
            Architecture::Sparc32,
            Architecture::Sparc64,
            Architecture::S390x,
            Architecture::Hexagon,
            Architecture::Wasm,
            Architecture::CellSpu,
            Architecture::PowerPcVle,
            Architecture::Rh850,
            Architecture::Hcs12,
            Architecture::C166,
            Architecture::Rx,
            Architecture::TiC28x,
            Architecture::GtmMcs,
            Architecture::Rl78,
        ];
        for arch in archs {
            let eng = engine_for(arch).expect("registered SLEIGH engine");
            assert!(
                !eng.spec.tables.is_empty(),
                "{arch:?} has empty SLEIGH tables"
            );
        }
    }

    #[test]
    fn automotive_widths_stop_at_the_next_instruction() {
        // RH850 and HCS12 encodings from SLEIGH reference definitions. C166 and RX from the vendor manuals.
        type Vector<'a> = (Architecture, &'a [u8], &'a [(usize, &'a str)]);
        let vectors: &[Vector<'_>] = &[
            (
                Architecture::Rh850,
                &[0x26, 0x06, 0x00, 0x40, 0, 0, 0x06, 0x50],
                &[(6, "mov"), (2, "mov")],
            ),
            (
                Architecture::Hcs12,
                &[0xcc, 0x12, 0x34, 0x18, 0x10, 0x3d],
                &[(3, "ldd"), (2, "idiv"), (1, "rts")],
            ),
            (
                Architecture::C166,
                &[0xe6, 0xf4, 0x34, 0x12, 0xcb, 0x00],
                &[(4, "mov"), (2, "ret")],
            ),
            (
                Architecture::Rx,
                &[
                    0x66, 0x31, 0x75, 0x42, 0x7f, 0xfb, 0x32, 0x78, 0x56, 0x34, 0x12, 0x02,
                ],
                &[(2, "mov.l"), (3, "mov.l"), (6, "mov.l"), (1, "rts")],
            ),
            (
                Architecture::TiC28x,
                // rpt #4 (0xF604), nop (0x7700), lretr (0x0006)
                &[0x04, 0xf6, 0x00, 0x77, 0x06, 0x00],
                &[(2, "rpt"), (2, "nop"), (2, "lretr")],
            ),
            (
                Architecture::GtmMcs,
                // MOVL R0, #0x1234 (0x10001234); NOP (0x00000000); RET (0x03000000)
                &[
                    0x34, 0x12, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03,
                ],
                &[(4, "MOVL"), (4, "NOP"), (4, "RET")],
            ),
            (
                Architecture::Rl78,
                // MOVW AX, #0x1234 (0x30 0x34 0x12); NOP (0x00); RET (0xD7)
                &[0x30, 0x34, 0x12, 0x00, 0xd7],
                &[(3, "MOVW"), (1, "NOP"), (1, "RET")],
            ),
        ];
        for &(arch, bytes, expected) in vectors {
            let engine = engine_for(arch).unwrap();
            let mut offset = 0;
            for &(size, mnemonic) in expected {
                let decoded = engine
                    .decode(&bytes[offset..], 0x1000 + offset as u64, None, 0)
                    .unwrap_or_else(|| panic!("{arch:?} failed at offset {offset}"));
                assert_eq!(
                    (usize::from(decoded.size), decoded.mnemonic.as_str()),
                    (size, mnemonic),
                    "{arch:?}"
                );
                offset += size;
            }
            assert_eq!(offset, bytes.len());
        }
    }
}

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
        ];
        for arch in archs {
            let eng = engine_for(arch).expect("registered SLEIGH engine");
            assert!(
                !eng.spec.tables.is_empty(),
                "{arch:?} has empty SLEIGH tables"
            );
        }
    }
}

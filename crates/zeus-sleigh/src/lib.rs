#![forbid(unsafe_code)]

pub mod ast;
pub mod cache;
mod decision;
mod engine;
mod parser;
mod sla_xml;

pub use ast::{
    AttachKind, BinOp, BranchTarget, CmpOp, ConstructorDef, ContextAction, ContextExpr,
    DisplayPiece, FieldDef, MacroDef, PatternExpr, PcodeExpr, PcodeLhs, PcodeStmt, RegisterDef,
    SleighDecoded, SleighFlow, SleighLifted, SleighPcodeOp, SleighSourceBundle, SleighSpace,
    SleighSpec, SleighVar, SpaceDef, SpaceKind, TokenDef, UnaryOp,
};
pub use cache::{ZslaMeta, compute_source_digest, digest_hex};
pub use engine::SleighEngine;

impl SleighEngine {
    pub fn from_slaspec(source: &str) -> Result<Self, String> {
        let spec = parser::parse_slaspec(source, None)?;
        Ok(Self::from_spec(spec))
    }

    pub fn from_slaspec_with_includes(
        source: &str,
        resolver: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Self, String> {
        let spec = parser::parse_slaspec(source, Some(resolver))?;
        Ok(Self::from_spec(spec))
    }

    pub fn from_slaspec_file(
        path: &std::path::Path,
        include_dirs: &[std::path::PathBuf],
    ) -> Result<(Self, SleighSourceBundle), String> {
        let (spec, bundle) = parser::parse_slaspec_file(path, include_dirs)?;
        Ok((Self::from_spec(spec), bundle))
    }

    pub fn to_zsla(&self, source_digest: [u8; 32]) -> Result<Vec<u8>, String> {
        cache::encode_zsla(&self.spec, source_digest)
    }

    pub fn from_zsla(
        bytes: &[u8],
        expected_digest: Option<[u8; 32]>,
    ) -> Result<(Self, ZslaMeta), String> {
        let (spec, meta) = cache::decode_zsla(bytes, expected_digest)?;
        Ok((Self::from_spec(spec), meta))
    }

    pub fn from_sla_xml(xml: &str) -> Result<Self, String> {
        let spec = sla_xml::parse_sla_xml(xml)?;
        Ok(Self::from_spec(spec))
    }

    pub fn from_sla_json(json: &str) -> Result<Self, String> {
        let spec: SleighSpec =
            serde_json::from_str(json).map_err(|e| format!("Invalid .sla JSON: {e}"))?;
        Ok(Self::from_spec(spec))
    }

    pub fn to_sla_json(&self) -> Result<String, String> {
        serde_json::to_string_pretty(&self.spec)
            .map_err(|e| format!("Could not serialize .sla JSON: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_core::arch::Endian;

    const TOY_SLASPEC: &str = r##"
@define WORD_SIZE 4
define endian=big;
define alignment=2;
define space ram type=ram_space size=$(WORD_SIZE) default;
define space register type=register_space size=4;
define register offset=0x00 size=4 [ r0 r1 r2 r3 sp lr ];
define register offset=0x40 size=1 [ Z N ];
define context regctx mode=(0,0) noflow;
define pcodeop halt;

define token op16(16)
    op = (12,15)
    rd = (8,11)
    rs = (4,7)
    imm4 = (0,3)
    imm8 = (0,7) signed hex
;
define token ext16(16)
    imm16 = (0,15) hex
;

attach variables [ rd rs ] [ r0 r1 r2 r3 sp lr _ _ ];

macro set_zn(val) {
    Z = (val == 0);
    N = (val s< 0);
}

:mov rd, "#"^imm8 is op=0x1 & rd & imm8 {
    local v:4 = sext(imm8:1);
    rd = v;
    set_zn(rd);
}

:add rd, rs is op=0x2 & rd & rs & imm4=0 {
    rd = rd + rs;
    set_zn(rd);
}

:ldi rd, "#"^imm16 is op=0x3 & rd & imm8=0 ; imm16 {
    rd = imm16;
}

:ld rd, [rs] is op=0x4 & rd & rs & imm4=0 {
    rd = *:4 rs;
}

:st [rd], rs is op=0x5 & rd & rs & imm4=0 {
    *:4 rd = rs;
}

rel8: target is imm8 [ target = inst_next + imm8 * 2; ] {
    export target;
}

:bra_ds rel8 is op=0x6 & rel8 {
    delayslot(1);
    goto rel8;
}

:beq inst_next + imm8 is op=0x7 & imm8 {
    if (Z == 1) goto (inst_next + (sext(imm8:1) * 2));
}

:ret is op=0xF & rd=0 & rs=0 & imm4=0 {
    return [lr];
}

:ctx_sw is op=0xE & imm8=1 [ mode = 1; ] {
    halt();
}

:ctx_only is op=0xD & imm8=0 & mode=1 {
    r0 = 99;
}
"##;

    #[test]
    fn compiles_decodes_and_lifts_variable_length_big_endian_and_delay_slot_slaspec() {
        let engine = SleighEngine::from_slaspec(TOY_SLASPEC).unwrap();

        // 1. mov r1, -4 (op=1, rd=1, imm8=0xFC) -> BE bytes 0x11, 0xFC
        let mov = engine.lift_result(&[0x11, 0xFC], 0x1000, None, 0).unwrap();
        assert_eq!(mov.decoded.size, 2);
        assert_eq!(mov.decoded.mnemonic, "mov");
        assert_eq!(mov.decoded.flow, SleighFlow::Linear);
        assert!(mov.ops.iter().any(|op| matches!(op, SleighPcodeOp::Copy { output, .. } if output.name.as_deref() == Some("r1"))));

        // 2. ldi r2, 0x1234 (op=3, rd=2, imm8=0, ext16=0x1234) -> 4 bytes
        let ldi = engine
            .lift_result(&[0x32, 0x00, 0x12, 0x34], 0x1002, None, 0)
            .unwrap();
        assert_eq!(ldi.decoded.size, 4);
        assert_eq!(ldi.decoded.mnemonic, "ldi");
        assert!(ldi.ops.iter().any(|op| matches!(op, SleighPcodeOp::Copy { output, input } if output.name.as_deref() == Some("r2") && input.offset == 0x1234)));

        // 3. delay slot branch
        let bra = engine
            .lift_result(&[0x60, 0x04, 0x20, 0x10], 0x2000, None, 0)
            .unwrap();
        assert_eq!(bra.decoded.delay_slots, 1);
        assert_eq!(bra.decoded.flow, SleighFlow::Jump);
        assert!(
            bra.ops
                .iter()
                .any(|op| matches!(op, SleighPcodeOp::DelaySlot(1)))
        );

        // 4. context switching
        let ctx_sw = engine.decode(&[0xE0, 0x01], 0x3000, None, 0).unwrap();
        assert_eq!(ctx_sw.context_out, 1);
        assert!(engine.decode(&[0xD0, 0x00], 0x3002, None, 0).is_none());
        let ctx_ok = engine.decode(&[0xD0, 0x00], 0x3002, None, 1).unwrap();
        assert_eq!(ctx_ok.mnemonic, "ctx_only");

        // 5. JSON round-trip
        let json = engine.to_sla_json().unwrap();
        let reloaded = SleighEngine::from_sla_json(&json).unwrap();
        let ldi2 = reloaded
            .lift(&[0x32, 0x00, 0x12, 0x34], 0x1002, Some(Endian::Big), 0)
            .unwrap();
        assert_eq!(ldi2.decoded.mnemonic, "ldi");
    }

    #[test]
    fn loads_sla_xml_and_preprocessor_conditionals() {
        let preproc = r##"
@define ARCH64
@ifdef ARCH64
define endian=little;
define space ram type=ram_space size=8 default;
@else
define endian=big;
define space ram type=ram_space size=4 default;
@endif
define space register type=register_space size=4;
define register offset=0 size=8 [ r0 ];
define token op8(8) opc=(0,7);
:nop is opc=0x90 { }
"##;
        let engine = SleighEngine::from_slaspec(preproc).unwrap();
        assert_eq!(engine.spec.endian, Endian::Little);
        assert_eq!(engine.spec.pointer_bytes, 8);
        assert_eq!(engine.decode(&[0x90], 0, None, 0).unwrap().mnemonic, "nop");

        let xml = r##"
<sleigh bigendian="false" align="1">
  <spaces defaultspace="ram">
    <space name="ram" size="4" wordsize="1"/>
  </spaces>
  <symbol_table>
    <token_field id="0x1" name="opc" bitstart="0" bitend="7" bigendian="false"/>
    <subtable_sym id="0x2" name="instruction">
      <constructor>
        <print piece="nop"/>
        <pat_block>
          <mask_value sym="0x1" val="0x90"/>
        </pat_block>
      </constructor>
    </subtable_sym>
  </symbol_table>
</table>
"##;
        let xml_fixed = xml.replace("</table>", "</sleigh>");
        let xml_engine = SleighEngine::from_sla_xml(&xml_fixed).unwrap();
        let decoded = xml_engine.decode(&[0x90], 0x10, None, 0).unwrap();
        assert_eq!(decoded.mnemonic, "nop");
        assert_eq!(decoded.size, 1);
    }

    #[test]
    fn supports_nested_and_table_scoped_with_blocks_pcodeops_and_alternation() {
        let spec = r##"
define endian=little;
define alignment=1;
define space ram type=ram_space size=4 default;
define space register type=register_space size=4;
define register offset=0x00 size=4 [ r0 ctxreg ];
define context ctxreg mode=(0,0);
define pcodeop [ custom_barrier sync_all ];
define token op8(8) opc=(0,7);
define token imm8(8) val=(0,7);

subop: val is (val=1 | val=2) { local x:4 = val; export x; }

with : mode=1 {
    with subop : val!=0 {
        subop: val is val=3 { local y:4 = val + 10; export y; }
    }
    :hit subop is opc=0xAA ; subop { r0 = subop; custom_barrier(r0); }
}
:miss is opc=0xBB { sync_all(); }
"##;
        let eng = SleighEngine::from_slaspec(spec).unwrap();
        assert!(eng.decode(&[0xAA, 0x02], 0, None, 0).is_none());
        let l1 = eng.lift_result(&[0xAA, 0x02], 0x100, None, 1).unwrap();
        assert_eq!(l1.decoded.size, 2);
        assert!(l1.ops.iter().any(
            |op| matches!(op, SleighPcodeOp::UserOp { name, .. } if name == "custom_barrier")
        ));
        // Table-scoped `with subop : val!=0` matches val=3 ONLY in subop under mode=1.
        let l2 = eng.lift_result(&[0xAA, 0x03], 0x102, None, 1).unwrap();
        assert_eq!(l2.decoded.size, 2);
        let l3 = eng.lift_result(&[0xBB], 0x104, None, 0).unwrap();
        assert!(
            l3.ops
                .iter()
                .any(|op| matches!(op, SleighPcodeOp::UserOp { name, .. } if name == "sync_all"))
        );
    }

    #[test]
    fn widens_zext_and_sext_for_64bit_locals_on_32bit_spec() {
        let spec = r##"
define endian=big;
define alignment=4;
define space ram type=ram_space size=4 default;
define space register type=register_space size=4;
define register offset=0x00 size=4 [ r1 r2 r3 ];
define token op32(32) w32=(0,31);

:mulhwu_like is w32=0x11223344 {
    local p:8 = zext(r1) * zext(r2);
    r3 = (p >> 32):4;
}
:mulhw_like is w32=0x55667788 {
    local p:8 = sext(r1) * sext(r2);
    r3 = (p >> 32):4;
}
"##;
        let eng = SleighEngine::from_slaspec(spec).unwrap();
        let unsigned = eng
            .lift_result(&[0x11, 0x22, 0x33, 0x44], 0x1000, None, 0)
            .unwrap();
        assert!(
            unsigned
                .ops
                .iter()
                .any(|op| matches!(op, SleighPcodeOp::ZExt { output, .. } if output.size == 8))
        );
        assert!(unsigned.ops.iter().any(|op| matches!(op, SleighPcodeOp::Mul { output, lhs, rhs } if output.size == 8 && lhs.size == 8 && rhs.size == 8)));

        let signed = eng
            .lift_result(&[0x55, 0x66, 0x77, 0x88], 0x1004, None, 0)
            .unwrap();
        assert!(
            signed
                .ops
                .iter()
                .any(|op| matches!(op, SleighPcodeOp::SExt { output, .. } if output.size == 8))
        );
        assert!(signed.ops.iter().any(|op| matches!(op, SleighPcodeOp::Mul { output, lhs, rhs } if output.size == 8 && lhs.size == 8 && rhs.size == 8)));
    }

    #[test]
    fn upstream_ghidra_syntax_and_zsla_cache_roundtrip_and_fail_closed() {
        let dir = std::env::temp_dir().join(format!("zeus_sleigh_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("inc")).unwrap();

        let inc_sinc = r##"
@define HAS_EXT 1
define register offset=0x00 size=4 [ r0, r1, r2, r3, sp, lr, flags ];
define register offset=0x40 size=4 [ ctxreg ];
define bitrange zf=flags[0,1], nf=flags[1,1];
define context ctxreg (
    tmode = (0,0) noflow,
    phase = (1,2)
);
define pcodeop [ sys_trap, custom_hash ];
define token op16(16)
    opc = (8,15)
    rd = (4,7)
    rs = (0,3)
;
attach variables [ rd, rs ] [ r0, r1, r2, r3, sp, lr, _, _ ];
macro set_flags(val) {
    local tmp:4 = val;
    if (tmp == 0) goto <zero>;
    zf = 0;
    goto <done>;
    <zero>
    zf = 1;
    <done>
    nf = (tmp s< 0);
}
"##;
        let root_slaspec = r##"
@define WORD_SZ 4
define endian=little;
define alignment=2;
define space ram type=ram_space size=$(WORD_SZ) default;
define space register type=register_space size=4;
@include "inc/defs.sinc"
@if defined(HAS_EXT) && (WORD_SZ == 4)
sub_imm: val is rs [ val = rs + 10; ] { export *[const]:4 val; }
@elif defined(OTHER)
sub_imm: val is rs [ val = rs; ] { export *[const]:4 val; }
@else
sub_imm: val is rs [ val = 0; ] { export *[const]:4 val; }
@endif

:add_twice rd, sub_imm is opc=0x10 & rd & sub_imm [ phase = (phase + 1) & 3; globalset(inst_next, phase); ] {
    rd = rd + sub_imm;
    set_flags(rd);
    set_flags(rd);
}
:trap_op rd is opc=0x20 & rd & rs=0 [ tmode = 1; ] {
    rd = custom_hash(rd);
    sys_trap(rd);
}
:tmode_only is opc=0x21 & rd=0 & rs=0 & tmode=1 {
    r0 = 42;
}
"##;
        std::fs::write(dir.join("inc/defs.sinc"), inc_sinc).unwrap();
        let root_path = dir.join("root.slaspec");
        std::fs::write(&root_path, root_slaspec).unwrap();

        let (eng, bundle) = SleighEngine::from_slaspec_file(&root_path, &[]).unwrap();
        assert_eq!(bundle.includes, vec!["inc/defs.sinc"]);
        assert!(eng.spec.bitranges.contains_key("zf"));

        // Cycle detection
        std::fs::write(dir.join("cyc_a.slaspec"), "@include \"cyc_b.sinc\"\n").unwrap();
        std::fs::write(dir.join("cyc_b.sinc"), "@include \"cyc_a.slaspec\"\n").unwrap();
        let cyc_err = SleighEngine::from_slaspec_file(&dir.join("cyc_a.slaspec"), &[])
            .err()
            .unwrap();
        assert!(cyc_err.contains("circular @include"), "{cyc_err}");

        // Two macro invocations in one constructor + const export + globalset
        let add = eng.lift_result(&[0x12, 0x10], 0x1000, None, 0).unwrap();
        assert_eq!(add.decoded.mnemonic, "add_twice");
        assert!(!add.decoded.global_context_sets.is_empty());
        assert_eq!(add.decoded.context_out, 2); // phase=1 at bits (1,2)

        // noflow: trap_op sets tmode=1 in context_out, tmode_only clears unmodified noflow bit
        let trap = eng.lift_result(&[0x00, 0x20], 0x2000, None, 0).unwrap();
        assert_eq!(trap.decoded.context_out & 1, 1);
        assert!(trap.ops.iter().any(|op| matches!(op, SleighPcodeOp::UserOp { name, output: Some(_), .. } if name == "custom_hash")));
        assert!(trap.ops.iter().any(|op| matches!(op, SleighPcodeOp::UserOp { name, output: None, .. } if name == "sys_trap")));
        let tm = eng.decode(&[0x00, 0x21], 0x2002, None, 1).unwrap();
        assert_eq!(tm.context_out & 1, 0);

        // .zsla round-trip & fail-closed checks
        let blob = eng.to_zsla(bundle.sha256).unwrap();
        let (reloaded, meta) = SleighEngine::from_zsla(&blob, Some(bundle.sha256)).unwrap();
        assert_eq!(meta.format_version, 2);
        let add2 = reloaded
            .lift_result(&[0x12, 0x10], 0x1000, None, 0)
            .unwrap();
        assert_eq!(add2.ops, add.ops);

        // Corrupted trailer must fail closed
        let mut bad = blob.clone();
        bad[10] ^= 0xFF;
        assert!(SleighEngine::from_zsla(&bad, None).is_err());

        // Digest mismatch must fail closed
        let mut wrong_digest = bundle.sha256;
        wrong_digest[0] ^= 1;
        assert!(SleighEngine::from_zsla(&blob, Some(wrong_digest)).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn decision_tree_matches_linear_across_1024_constructors_and_upstream_syntax() {
        let mut src = String::from(
            r#"
define endian=little;
define alignment=2;
define space ram type=ram_space size=4 default;
define space register type=register_space size=4;
define register offset=0 size=8 [ r0 r1 r2 r3 ];
define context ctf mode=(0,1);
define token op16(16) opc=(6,15) rd=(3,5) rs=(0,2);
define token op32(32) full=(0,31) ext_opc=(20,31);
attach variables [ rd rs ] [ r0 r1 r2 r3 r0 r1 r2 r3 ];
with : [ mode = 1; ] {
    :skip2 rd is opc=0x3FE & rd & rs=0 { r0 = inst_next2; }
}
:sub_op rd is ... opc=0x3FD & rd & rs=0 {
    local x:8 = r1;
    rd = zext(x(4):4) + lzcount(x) + popcount(x);
}
"#,
        );
        for k in 0..1024u32 {
            use std::fmt::Write;
            let _ = writeln!(
                src,
                ":op_{k:04} rd, rs is opc={k} & rd & rs {{ rd = rd + rs + {k}; }}"
            );
        }
        let eng = SleighEngine::from_slaspec(&src).unwrap();
        let (nodes, depth) = eng.decision_stats();
        assert!(nodes > 16 && depth <= 12, "nodes={nodes}, depth={depth}");

        for i in 0..1000u32 {
            let word = ((i.wrapping_mul(2654435761)) >> 16) as u16;
            let bytes = word.to_le_bytes();
            let got = eng
                .decode(&bytes, 0x1000, None, 0)
                .map(|d| (d.mnemonic, d.size));
            let expected = eng.match_table_linear_for_test(&bytes, 0);
            assert_eq!(got, expected, "mismatch at word 0x{word:04X}");
        }

        // Verify inst_next2 skips a 4-byte instruction cleanly, and ... + subpiece + lzcount + popcount lift cleanly.
        let mut code = Vec::new();
        code.extend_from_slice(&(0x3FEu16 << 6).to_le_bytes()); // 2 bytes
        code.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]); // 4-byte op_? or 2-byte
        let l1 = eng.lift_result(&code, 0x1000, None, 0).unwrap();
        assert!(l1.decoded.mnemonic == "skip2");
        assert!(
            l1.ops
                .iter()
                .any(|op| matches!(op, SleighPcodeOp::Copy { input, .. } if input.offset > 0x1002))
        );

        let mut ellip_bytes = vec![0u8, 0u8];
        ellip_bytes.extend_from_slice(&(0x3FDu16 << 6).to_le_bytes());
        let l2 = eng.lift_result(&ellip_bytes, 0x2000, None, 0).unwrap();
        assert_eq!(l2.decoded.mnemonic, "sub_op");
        assert!(l2.ops.iter().any(|op| matches!(
            op,
            SleighPcodeOp::ExtractBits {
                bit_offset: 32,
                bit_len: 32,
                ..
            }
        )));
        assert!(
            l2.ops
                .iter()
                .any(|op| matches!(op, SleighPcodeOp::UserOp { name, .. } if name == "lzcount"))
        );
        assert!(
            l2.ops
                .iter()
                .any(|op| matches!(op, SleighPcodeOp::UserOp { name, .. } if name == "popcount"))
        );
    }
}

use crate::ast::*;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use zeus_core::arch::Endian;

const ZSLA_MAGIC: [u8; 4] = *b"ZSLA";
const ZSLA_VERSION: u32 = 2;
const FLAG_LZ4: u32 = 1;
const HEADER_LEN: usize = 48; // 4 magic + 4 version + 4 flags + 32 digest + 4 uncompressed_len
const TRAILER_LEN: usize = 32; // SHA-256 over header || payload
const MAX_UNCOMPRESSED_BYTES: usize = 64 * 1024 * 1024;
const MAX_COLLECTION_COUNT: usize = 1_000_000;
const MAX_DEPTH: usize = 64;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ZslaMeta {
    pub format_version: u32,
    pub source_digest_hex: String,
    pub compressed_bytes: usize,
    pub uncompressed_bytes: usize,
}

pub fn compute_source_digest(
    root_name: &str,
    root_source: &str,
    includes: &[(String, String)],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ZEUS_SLEIGH_SRC_V1\0");
    hasher.update((root_name.len() as u64).to_le_bytes());
    hasher.update(root_name.as_bytes());
    hasher.update((root_source.len() as u64).to_le_bytes());
    hasher.update(root_source.as_bytes());
    let mut sorted: Vec<(&str, &str)> = includes
        .iter()
        .map(|(n, s)| (n.as_str(), s.as_str()))
        .collect();
    sorted.sort_by(|a, b| a.0.cmp(b.0));
    hasher.update((sorted.len() as u64).to_le_bytes());
    for (name, text) in sorted {
        hasher.update((name.len() as u64).to_le_bytes());
        hasher.update(name.as_bytes());
        hasher.update((text.len() as u64).to_le_bytes());
        hasher.update(text.as_bytes());
    }
    hasher.finalize().into()
}

pub fn digest_hex(digest: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn encode_zsla(spec: &SleighSpec, source_digest: [u8; 32]) -> Result<Vec<u8>, String> {
    let mut raw = Vec::with_capacity(16 * 1024);
    let mut w = Writer { buf: &mut raw };
    w.write_spec(spec);
    if raw.len() > MAX_UNCOMPRESSED_BYTES {
        return Err("Compiled SLEIGH spec exceeds 64 MiB .zsla limit.".into());
    }
    let uncompressed_len = raw.len() as u32;
    let compressed = lz4_flex::block::compress(&raw);

    let mut out = Vec::with_capacity(HEADER_LEN + compressed.len() + TRAILER_LEN);
    out.extend_from_slice(&ZSLA_MAGIC);
    out.extend_from_slice(&ZSLA_VERSION.to_le_bytes());
    out.extend_from_slice(&FLAG_LZ4.to_le_bytes());
    out.extend_from_slice(&source_digest);
    out.extend_from_slice(&uncompressed_len.to_le_bytes());
    out.extend_from_slice(&compressed);

    let trailer: [u8; 32] = Sha256::digest(&out).into();
    out.extend_from_slice(&trailer);
    Ok(out)
}

pub fn decode_zsla(
    bytes: &[u8],
    expected_digest: Option<[u8; 32]>,
) -> Result<(SleighSpec, ZslaMeta), String> {
    if bytes.len() < HEADER_LEN + TRAILER_LEN {
        return Err("Truncated .zsla cache blob.".into());
    }
    if bytes[..4] != ZSLA_MAGIC {
        return Err("Invalid .zsla magic header.".into());
    }
    let version = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
    if version != ZSLA_VERSION {
        return Err(format!("Unsupported .zsla format version {version}."));
    }
    let flags = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    if (flags & !FLAG_LZ4) != 0 {
        return Err(format!("Unsupported .zsla flags 0x{flags:X}."));
    }
    let mut source_digest = [0u8; 32];
    source_digest.copy_from_slice(&bytes[12..44]);
    let uncompressed_len = u32::from_le_bytes(bytes[44..48].try_into().unwrap()) as usize;
    if uncompressed_len == 0 || uncompressed_len > MAX_UNCOMPRESSED_BYTES {
        return Err(format!(
            "Invalid .zsla uncompressed size {uncompressed_len}."
        ));
    }

    let body_end = bytes.len() - TRAILER_LEN;
    let expected_trailer = &bytes[body_end..];
    let actual_trailer: [u8; 32] = Sha256::digest(&bytes[..body_end]).into();
    if actual_trailer.as_slice() != expected_trailer {
        return Err("Corrupted .zsla blob: SHA-256 integrity trailer mismatch.".into());
    }

    if let Some(exp) = expected_digest
        && source_digest != exp
    {
        return Err(format!(
            "Stale .zsla cache: source digest {} does not match expected {}.",
            digest_hex(&source_digest),
            digest_hex(&exp)
        ));
    }

    let compressed = &bytes[HEADER_LEN..body_end];
    let raw = if (flags & FLAG_LZ4) != 0 {
        lz4_flex::block::decompress(compressed, uncompressed_len)
            .map_err(|e| format!("Corrupted .zsla LZ4 payload: {e}"))?
    } else {
        if compressed.len() != uncompressed_len {
            return Err("Corrupted uncompressed .zsla payload length mismatch.".into());
        }
        compressed.to_vec()
    };
    if raw.len() != uncompressed_len {
        return Err("Decompressed .zsla payload size mismatch.".into());
    }

    let mut r = Reader { data: &raw, pos: 0 };
    let spec = r.read_spec()?;
    if r.pos != raw.len() {
        return Err("Corrupted .zsla payload: unexpected trailing bytes.".into());
    }

    let meta = ZslaMeta {
        format_version: version,
        source_digest_hex: digest_hex(&source_digest),
        compressed_bytes: compressed.len(),
        uncompressed_bytes: raw.len(),
    };
    Ok((spec, meta))
}

struct Writer<'a> {
    buf: &'a mut Vec<u8>,
}

impl<'a> Writer<'a> {
    fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }
    fn bool(&mut self, v: bool) {
        self.u8(u8::from(v));
    }
    fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    fn i64(&mut self, v: i64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    fn str(&mut self, s: &str) {
        self.u32(s.len() as u32);
        self.buf.extend_from_slice(s.as_bytes());
    }
    fn bytes(&mut self, b: &[u8]) {
        self.u32(b.len() as u32);
        self.buf.extend_from_slice(b);
    }
    fn opt_str(&mut self, s: Option<&str>) {
        match s {
            Some(v) => {
                self.u8(1);
                self.str(v);
            }
            None => self.u8(0),
        }
    }
    fn opt_u16(&mut self, v: Option<u16>) {
        match v {
            Some(x) => {
                self.u8(1);
                self.u16(x);
            }
            None => self.u8(0),
        }
    }
    fn endian(&mut self, e: Endian) {
        self.u8(match e {
            Endian::Little => 0,
            Endian::Big => 1,
        });
    }

    fn write_spec(&mut self, spec: &SleighSpec) {
        self.endian(spec.endian);
        self.u8(spec.alignment);
        self.str(&spec.default_space);
        self.u16(spec.pointer_bytes);

        self.u32(spec.spaces.len() as u32);
        for sp in &spec.spaces {
            self.str(&sp.name);
            self.u8(match sp.kind {
                SpaceKind::Ram => 0,
                SpaceKind::Register => 1,
                SpaceKind::Unique => 2,
                SpaceKind::Const => 3,
            });
            self.u16(sp.size);
            self.u16(sp.wordsize);
            self.bool(sp.is_default);
        }

        self.u32(spec.registers.len() as u32);
        for (k, r) in &spec.registers {
            self.str(k);
            self.str(&r.name);
            self.u64(r.offset);
            self.u16(r.size);
        }

        self.u32(spec.tokens.len() as u32);
        for (k, t) in &spec.tokens {
            self.str(k);
            self.str(&t.name);
            self.u16(t.bit_size);
            match t.endian {
                Some(e) => {
                    self.u8(1);
                    self.endian(e);
                }
                None => self.u8(0),
            }
            self.u32(t.fields.len() as u32);
            for f in &t.fields {
                self.write_field(f);
            }
        }

        self.u32(spec.field_tokens.len() as u32);
        for (k, v) in &spec.field_tokens {
            self.str(k);
            self.str(v);
        }

        self.u32(spec.context_fields.len() as u32);
        for (k, f) in &spec.context_fields {
            self.str(k);
            self.write_field(f);
        }

        self.u32(spec.context_noflow.len() as u32);
        for (k, &v) in &spec.context_noflow {
            self.str(k);
            self.bool(v);
        }

        self.u32(spec.attachments.len() as u32);
        for (k, a) in &spec.attachments {
            self.str(k);
            match a {
                AttachKind::Variables(v) => {
                    self.u8(0);
                    self.u32(v.len() as u32);
                    for item in v {
                        self.opt_str(item.as_deref());
                    }
                }
                AttachKind::Values(v) => {
                    self.u8(1);
                    self.u32(v.len() as u32);
                    for item in v {
                        match item {
                            Some(x) => {
                                self.u8(1);
                                self.i64(*x);
                            }
                            None => self.u8(0),
                        }
                    }
                }
                AttachKind::Names(v) => {
                    self.u8(2);
                    self.u32(v.len() as u32);
                    for item in v {
                        self.opt_str(item.as_deref());
                    }
                }
            }
        }

        self.u32(spec.pcode_ops.len() as u32);
        for op in &spec.pcode_ops {
            self.str(op);
        }

        self.u32(spec.bitranges.len() as u32);
        for (k, (reg, off, len)) in &spec.bitranges {
            self.str(k);
            self.str(reg);
            self.u16(*off);
            self.u16(*len);
        }

        self.u32(spec.macros.len() as u32);
        for (k, m) in &spec.macros {
            self.str(k);
            self.str(&m.name);
            self.u32(m.params.len() as u32);
            for p in &m.params {
                self.str(p);
            }
            self.u32(m.body.len() as u32);
            for s in &m.body {
                self.write_stmt(s);
            }
        }

        self.u32(spec.tables.len() as u32);
        for (k, ctors) in &spec.tables {
            self.str(k);
            self.u32(ctors.len() as u32);
            for c in ctors {
                self.write_ctor(c);
            }
        }
    }

    fn write_field(&mut self, f: &FieldDef) {
        self.str(&f.name);
        self.u16(f.bit_start);
        self.u16(f.bit_end);
        self.bool(f.signed);
        self.bool(f.hex);
        self.bool(f.is_context);
    }

    fn write_ctor(&mut self, c: &ConstructorDef) {
        self.str(&c.table);
        self.u32(c.display.len() as u32);
        for d in &c.display {
            match d {
                DisplayPiece::Literal(s) => {
                    self.u8(0);
                    self.str(s);
                }
                DisplayPiece::MnemonicSep => self.u8(1),
                DisplayPiece::Symbol(s) => {
                    self.u8(2);
                    self.str(s);
                }
            }
        }
        self.write_pattern(&c.pattern);
        self.u32(c.context_actions.len() as u32);
        for ca in &c.context_actions {
            match ca {
                ContextAction::Assign { field, expr } => {
                    self.u8(0);
                    self.str(field);
                    self.write_ctx_expr(expr);
                }
                ContextAction::GlobalSet { addr_sym, field } => {
                    self.u8(1);
                    self.str(addr_sym);
                    self.str(field);
                }
            }
        }
        self.u32(c.semantics.len() as u32);
        for s in &c.semantics {
            self.write_stmt(s);
        }
        self.bool(c.unimpl);
        self.u32(c.specificity);
        self.u32(c.ordinal as u32);
    }

    fn write_cmp_op(&mut self, op: CmpOp) {
        self.u8(match op {
            CmpOp::Eq => 0,
            CmpOp::Ne => 1,
            CmpOp::Lt => 2,
            CmpOp::Gt => 3,
            CmpOp::Le => 4,
            CmpOp::Ge => 5,
            CmpOp::Any => 6,
        });
    }

    fn write_pattern(&mut self, p: &PatternExpr) {
        match p {
            PatternExpr::BitConstraint {
                token,
                field,
                op,
                value,
            } => {
                self.u8(0);
                self.str(token);
                self.str(field);
                self.write_cmp_op(*op);
                self.i64(*value);
            }
            PatternExpr::ContextConstraint { field, op, value } => {
                self.u8(1);
                self.str(field);
                self.write_cmp_op(*op);
                self.i64(*value);
            }
            PatternExpr::SubtableRef {
                binding_name,
                table_name,
            } => {
                self.u8(2);
                self.str(binding_name);
                self.str(table_name);
            }
            PatternExpr::And(l, r) => {
                self.u8(3);
                self.write_pattern(l);
                self.write_pattern(r);
            }
            PatternExpr::Or(l, r) => {
                self.u8(4);
                self.write_pattern(l);
                self.write_pattern(r);
            }
            PatternExpr::Concat(l, r) => {
                self.u8(5);
                self.write_pattern(l);
                self.write_pattern(r);
            }
            PatternExpr::Any => self.u8(6),
            PatternExpr::EllipsisLeft(inner) => {
                self.u8(7);
                self.write_pattern(inner);
            }
            PatternExpr::EllipsisRight(inner) => {
                self.u8(8);
                self.write_pattern(inner);
            }
            PatternExpr::ByteMask {
                offset,
                mask,
                value,
            } => {
                self.u8(9);
                self.u16(*offset);
                self.bytes(mask);
                self.bytes(value);
            }
            PatternExpr::ContextMask { mask, value } => {
                self.u8(10);
                self.bytes(&mask.to_le_bytes());
                self.bytes(&value.to_le_bytes());
            }
            PatternExpr::SlaMatch {
                fixed_len,
                pat,
                operands,
            } => {
                self.u8(11);
                self.u8(*fixed_len);
                self.write_pattern(pat);
                self.u32(operands.len() as u32);
                for op in operands {
                    self.str(&op.binding_name);
                    self.u16(op.offset as u16);
                    self.u16(op.base_idx as u16);
                    self.u8(op.min_len);
                    self.opt_str(op.subtable.as_deref());
                    match &op.token_slice {
                        Some(ts) => {
                            self.u8(1);
                            self.u8(ts.start_byte);
                            self.u8(ts.end_byte);
                            self.u8(ts.start_bit);
                            self.u8(ts.end_bit);
                            self.u8(ts.shift);
                            self.bool(ts.big_endian);
                            self.bool(ts.signed);
                        }
                        None => self.u8(0),
                    }
                    self.opt_str(op.context_field.as_deref());
                }
            }
        }
    }

    fn write_unary_op(&mut self, op: UnaryOp) {
        self.u8(match op {
            UnaryOp::Not => 0,
            UnaryOp::Neg => 1,
            UnaryOp::BoolNot => 2,
        });
    }

    fn write_bin_op(&mut self, op: BinOp) {
        self.u8(match op {
            BinOp::Add => 0,
            BinOp::Sub => 1,
            BinOp::Mul => 2,
            BinOp::UDiv => 3,
            BinOp::SDiv => 4,
            BinOp::URem => 5,
            BinOp::SRem => 6,
            BinOp::And => 7,
            BinOp::Or => 8,
            BinOp::Xor => 9,
            BinOp::Shl => 10,
            BinOp::LShr => 11,
            BinOp::AShr => 12,
            BinOp::Eq => 13,
            BinOp::Ne => 14,
            BinOp::ULt => 15,
            BinOp::ULe => 16,
            BinOp::UGt => 17,
            BinOp::UGe => 18,
            BinOp::SLt => 19,
            BinOp::SLe => 20,
            BinOp::SGt => 21,
            BinOp::SGe => 22,
            BinOp::BoolAnd => 23,
            BinOp::BoolOr => 24,
            BinOp::BoolXor => 25,
            BinOp::FAdd => 26,
            BinOp::FSub => 27,
            BinOp::FMul => 28,
            BinOp::FDiv => 29,
            BinOp::FEq => 30,
            BinOp::FNe => 31,
            BinOp::FLt => 32,
            BinOp::FLe => 33,
            BinOp::FGt => 34,
            BinOp::FGe => 35,
        });
    }

    fn write_ctx_expr(&mut self, e: &ContextExpr) {
        match e {
            ContextExpr::Const(v) => {
                self.u8(0);
                self.i64(*v);
            }
            ContextExpr::Sym(s) => {
                self.u8(1);
                self.str(s);
            }
            ContextExpr::Unary(op, inner) => {
                self.u8(2);
                self.write_unary_op(*op);
                self.write_ctx_expr(inner);
            }
            ContextExpr::Binary(op, l, r) => {
                self.u8(3);
                self.write_bin_op(*op);
                self.write_ctx_expr(l);
                self.write_ctx_expr(r);
            }
        }
    }

    fn write_lhs(&mut self, lhs: &PcodeLhs) {
        match lhs {
            PcodeLhs::Sym { name, size } => {
                self.u8(0);
                self.str(name);
                self.opt_u16(*size);
            }
            PcodeLhs::BitSlice {
                name,
                bit_offset,
                bit_len,
            } => {
                self.u8(1);
                self.str(name);
                self.u16(*bit_offset);
                self.u16(*bit_len);
            }
        }
    }

    fn write_target(&mut self, t: &BranchTarget) {
        match t {
            BranchTarget::Direct(e) => {
                self.u8(0);
                self.write_expr(e);
            }
            BranchTarget::LocalLabel(l) => {
                self.u8(1);
                self.str(l);
            }
        }
    }

    fn write_expr(&mut self, e: &PcodeExpr) {
        match e {
            PcodeExpr::Const(v, sz) => {
                self.u8(0);
                self.u64(*v);
                self.opt_u16(*sz);
            }
            PcodeExpr::Sym(s) => {
                self.u8(1);
                self.str(s);
            }
            PcodeExpr::BitSlice {
                expr,
                bit_offset,
                bit_len,
            } => {
                self.u8(2);
                self.write_expr(expr);
                self.u16(*bit_offset);
                self.u16(*bit_len);
            }
            PcodeExpr::Trunc { expr, bytes } => {
                self.u8(3);
                self.write_expr(expr);
                self.u16(*bytes);
            }
            PcodeExpr::Load { space, size, addr } => {
                self.u8(4);
                self.str(space);
                self.u16(*size);
                self.write_expr(addr);
            }
            PcodeExpr::Unary(op, inner) => {
                self.u8(5);
                self.write_unary_op(*op);
                self.write_expr(inner);
            }
            PcodeExpr::Binary(op, l, r) => {
                self.u8(6);
                self.write_bin_op(*op);
                self.write_expr(l);
                self.write_expr(r);
            }
            PcodeExpr::CallIntrinsic { name, args } => {
                self.u8(7);
                self.str(name);
                self.u32(args.len() as u32);
                for a in args {
                    self.write_expr(a);
                }
            }
            PcodeExpr::AddrOf { sym, size } => {
                self.u8(8);
                self.str(sym);
                self.opt_u16(*size);
            }
            PcodeExpr::Subpiece {
                expr,
                byte_offset,
                size,
            } => {
                self.u8(9);
                self.write_expr(expr);
                self.u16(*byte_offset);
                self.opt_u16(*size);
            }
        }
    }

    fn write_stmt(&mut self, s: &PcodeStmt) {
        match s {
            PcodeStmt::LocalDecl { name, size } => {
                self.u8(0);
                self.str(name);
                self.u16(*size);
            }
            PcodeStmt::Assign { dst, expr } => {
                self.u8(1);
                self.write_lhs(dst);
                self.write_expr(expr);
            }
            PcodeStmt::Store {
                space,
                size,
                addr,
                val,
            } => {
                self.u8(2);
                self.str(space);
                self.u16(*size);
                self.write_expr(addr);
                self.write_expr(val);
            }
            PcodeStmt::Branch(t) => {
                self.u8(3);
                self.write_target(t);
            }
            PcodeStmt::CBranch { cond, target } => {
                self.u8(4);
                self.write_expr(cond);
                self.write_target(target);
            }
            PcodeStmt::BranchInd(e) => {
                self.u8(5);
                self.write_expr(e);
            }
            PcodeStmt::Call(t) => {
                self.u8(6);
                self.write_target(t);
            }
            PcodeStmt::CallInd(e) => {
                self.u8(7);
                self.write_expr(e);
            }
            PcodeStmt::Return(e) => {
                self.u8(8);
                match e {
                    Some(x) => {
                        self.u8(1);
                        self.write_expr(x);
                    }
                    None => self.u8(0),
                }
            }
            PcodeStmt::DelaySlot(n) => {
                self.u8(9);
                self.u8(*n);
            }
            PcodeStmt::Export(e) => {
                self.u8(10);
                self.write_expr(e);
            }
            PcodeStmt::Build(name) => {
                self.u8(11);
                self.str(name);
            }
            PcodeStmt::Label(name) => {
                self.u8(12);
                self.str(name);
            }
            PcodeStmt::UserOp { name, dst, args } => {
                self.u8(13);
                self.str(name);
                match dst {
                    Some(l) => {
                        self.u8(1);
                        self.write_lhs(l);
                    }
                    None => self.u8(0),
                }
                self.u32(args.len() as u32);
                for a in args {
                    self.write_expr(a);
                }
            }
            PcodeStmt::Nop => self.u8(14),
        }
    }
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| "Corrupted .zsla: offset overflow".to_string())?;
        let slice = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| "Corrupted .zsla: unexpected EOF".to_string())?;
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }
    fn bool(&mut self) -> Result<bool, String> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(format!("Corrupted .zsla bool tag {other}")),
        }
    }
    fn u16(&mut self) -> Result<u16, String> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn bytes(&mut self) -> Result<Vec<u8>, String> {
        let len = self.u32()? as usize;
        Ok(self.take(len)?.to_vec())
    }
    fn i64(&mut self) -> Result<i64, String> {
        Ok(i64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn count(&mut self) -> Result<usize, String> {
        let c = self.u32()? as usize;
        if c > MAX_COLLECTION_COUNT {
            return Err(format!("Corrupted .zsla collection count {c}"));
        }
        Ok(c)
    }
    fn str(&mut self) -> Result<String, String> {
        let len = self.u32()? as usize;
        let bytes = self.take(len)?;
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| "Corrupted .zsla UTF-8 string".to_string())
    }
    fn opt_str(&mut self) -> Result<Option<String>, String> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.str()?)),
            other => Err(format!("Corrupted .zsla Option tag {other}")),
        }
    }
    fn opt_u16(&mut self) -> Result<Option<u16>, String> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.u16()?)),
            other => Err(format!("Corrupted .zsla Option tag {other}")),
        }
    }
    fn endian(&mut self) -> Result<Endian, String> {
        match self.u8()? {
            0 => Ok(Endian::Little),
            1 => Ok(Endian::Big),
            other => Err(format!("Corrupted .zsla endian tag {other}")),
        }
    }

    fn read_spec(&mut self) -> Result<SleighSpec, String> {
        let endian = self.endian()?;
        let alignment = self.u8()?;
        let default_space = self.str()?;
        let pointer_bytes = self.u16()?;

        let n_spaces = self.count()?;
        let mut spaces = Vec::with_capacity(n_spaces);
        for _ in 0..n_spaces {
            let name = self.str()?;
            let kind = match self.u8()? {
                0 => SpaceKind::Ram,
                1 => SpaceKind::Register,
                2 => SpaceKind::Unique,
                3 => SpaceKind::Const,
                other => return Err(format!("Corrupted .zsla space kind {other}")),
            };
            let size = self.u16()?;
            let wordsize = self.u16()?;
            let is_default = self.bool()?;
            spaces.push(SpaceDef {
                name,
                kind,
                size,
                wordsize,
                is_default,
            });
        }

        let n_regs = self.count()?;
        let mut registers = BTreeMap::new();
        for _ in 0..n_regs {
            let k = self.str()?;
            let name = self.str()?;
            let offset = self.u64()?;
            let size = self.u16()?;
            registers.insert(k, RegisterDef { name, offset, size });
        }

        let n_toks = self.count()?;
        let mut tokens = BTreeMap::new();
        for _ in 0..n_toks {
            let k = self.str()?;
            let name = self.str()?;
            let bit_size = self.u16()?;
            let endian = match self.u8()? {
                0 => None,
                1 => Some(self.endian()?),
                other => return Err(format!("Corrupted .zsla token endian tag {other}")),
            };
            let n_fields = self.count()?;
            let mut fields = Vec::with_capacity(n_fields);
            for _ in 0..n_fields {
                fields.push(self.read_field()?);
            }
            tokens.insert(
                k,
                TokenDef {
                    name,
                    bit_size,
                    endian,
                    fields,
                },
            );
        }

        let n_ft = self.count()?;
        let mut field_tokens = BTreeMap::new();
        for _ in 0..n_ft {
            let k = self.str()?;
            let v = self.str()?;
            field_tokens.insert(k, v);
        }

        let n_cf = self.count()?;
        let mut context_fields = BTreeMap::new();
        for _ in 0..n_cf {
            let k = self.str()?;
            let f = self.read_field()?;
            context_fields.insert(k, f);
        }

        let n_cnf = self.count()?;
        let mut context_noflow = BTreeMap::new();
        for _ in 0..n_cnf {
            let k = self.str()?;
            let v = self.bool()?;
            context_noflow.insert(k, v);
        }

        let n_att = self.count()?;
        let mut attachments = BTreeMap::new();
        for _ in 0..n_att {
            let k = self.str()?;
            let att = match self.u8()? {
                0 => {
                    let n = self.count()?;
                    let mut v = Vec::with_capacity(n);
                    for _ in 0..n {
                        v.push(self.opt_str()?);
                    }
                    AttachKind::Variables(v)
                }
                1 => {
                    let n = self.count()?;
                    let mut v = Vec::with_capacity(n);
                    for _ in 0..n {
                        let item = match self.u8()? {
                            0 => None,
                            1 => Some(self.i64()?),
                            other => return Err(format!("Corrupted .zsla attach val tag {other}")),
                        };
                        v.push(item);
                    }
                    AttachKind::Values(v)
                }
                2 => {
                    let n = self.count()?;
                    let mut v = Vec::with_capacity(n);
                    for _ in 0..n {
                        v.push(self.opt_str()?);
                    }
                    AttachKind::Names(v)
                }
                other => return Err(format!("Corrupted .zsla attach tag {other}")),
            };
            attachments.insert(k, att);
        }

        let n_po = self.count()?;
        let mut pcode_ops = Vec::with_capacity(n_po);
        for _ in 0..n_po {
            pcode_ops.push(self.str()?);
        }

        let n_br = self.count()?;
        let mut bitranges = BTreeMap::new();
        for _ in 0..n_br {
            let k = self.str()?;
            let reg = self.str()?;
            let off = self.u16()?;
            let len = self.u16()?;
            bitranges.insert(k, (reg, off, len));
        }

        let n_mac = self.count()?;
        let mut macros = BTreeMap::new();
        for _ in 0..n_mac {
            let k = self.str()?;
            let name = self.str()?;
            let n_params = self.count()?;
            let mut params = Vec::with_capacity(n_params);
            for _ in 0..n_params {
                params.push(self.str()?);
            }
            let n_body = self.count()?;
            let mut body = Vec::with_capacity(n_body);
            for _ in 0..n_body {
                body.push(self.read_stmt(0)?);
            }
            macros.insert(k, MacroDef { name, params, body });
        }

        let n_tables = self.count()?;
        let mut tables = BTreeMap::new();
        for _ in 0..n_tables {
            let k = self.str()?;
            let n_ctors = self.count()?;
            let mut ctors = Vec::with_capacity(n_ctors);
            for _ in 0..n_ctors {
                ctors.push(self.read_ctor()?);
            }
            tables.insert(k, ctors);
        }

        Ok(SleighSpec {
            endian,
            alignment,
            default_space,
            pointer_bytes,
            spaces,
            registers,
            tokens,
            field_tokens,
            context_fields,
            context_noflow,
            attachments,
            pcode_ops,
            bitranges,
            macros,
            tables,
        })
    }

    fn read_field(&mut self) -> Result<FieldDef, String> {
        Ok(FieldDef {
            name: self.str()?,
            bit_start: self.u16()?,
            bit_end: self.u16()?,
            signed: self.bool()?,
            hex: self.bool()?,
            is_context: self.bool()?,
        })
    }

    fn read_ctor(&mut self) -> Result<ConstructorDef, String> {
        let table = self.str()?;
        let n_disp = self.count()?;
        let mut display = Vec::with_capacity(n_disp);
        for _ in 0..n_disp {
            display.push(match self.u8()? {
                0 => DisplayPiece::Literal(self.str()?),
                1 => DisplayPiece::MnemonicSep,
                2 => DisplayPiece::Symbol(self.str()?),
                other => return Err(format!("Corrupted .zsla display tag {other}")),
            });
        }
        let pattern = self.read_pattern(0)?;
        let n_ca = self.count()?;
        let mut context_actions = Vec::with_capacity(n_ca);
        for _ in 0..n_ca {
            context_actions.push(match self.u8()? {
                0 => ContextAction::Assign {
                    field: self.str()?,
                    expr: self.read_ctx_expr(0)?,
                },
                1 => ContextAction::GlobalSet {
                    addr_sym: self.str()?,
                    field: self.str()?,
                },
                other => return Err(format!("Corrupted .zsla ctx action tag {other}")),
            });
        }
        let n_sem = self.count()?;
        let mut semantics = Vec::with_capacity(n_sem);
        for _ in 0..n_sem {
            semantics.push(self.read_stmt(0)?);
        }
        let unimpl = self.bool()?;
        let specificity = self.u32()?;
        let ordinal = self.u32()? as usize;
        Ok(ConstructorDef {
            table,
            display,
            pattern,
            context_actions,
            semantics,
            unimpl,
            specificity,
            ordinal,
        })
    }

    fn read_cmp_op(&mut self) -> Result<CmpOp, String> {
        Ok(match self.u8()? {
            0 => CmpOp::Eq,
            1 => CmpOp::Ne,
            2 => CmpOp::Lt,
            3 => CmpOp::Gt,
            4 => CmpOp::Le,
            5 => CmpOp::Ge,
            6 => CmpOp::Any,
            other => return Err(format!("Corrupted .zsla cmp op {other}")),
        })
    }

    fn read_pattern(&mut self, depth: usize) -> Result<PatternExpr, String> {
        if depth > MAX_DEPTH {
            return Err("Corrupted .zsla pattern nesting overflow".into());
        }
        Ok(match self.u8()? {
            0 => PatternExpr::BitConstraint {
                token: self.str()?,
                field: self.str()?,
                op: self.read_cmp_op()?,
                value: self.i64()?,
            },
            1 => PatternExpr::ContextConstraint {
                field: self.str()?,
                op: self.read_cmp_op()?,
                value: self.i64()?,
            },
            2 => PatternExpr::SubtableRef {
                binding_name: self.str()?,
                table_name: self.str()?,
            },
            3 => PatternExpr::And(
                Box::new(self.read_pattern(depth + 1)?),
                Box::new(self.read_pattern(depth + 1)?),
            ),
            4 => PatternExpr::Or(
                Box::new(self.read_pattern(depth + 1)?),
                Box::new(self.read_pattern(depth + 1)?),
            ),
            5 => PatternExpr::Concat(
                Box::new(self.read_pattern(depth + 1)?),
                Box::new(self.read_pattern(depth + 1)?),
            ),
            6 => PatternExpr::Any,
            7 => PatternExpr::EllipsisLeft(Box::new(self.read_pattern(depth + 1)?)),
            8 => PatternExpr::EllipsisRight(Box::new(self.read_pattern(depth + 1)?)),
            9 => PatternExpr::ByteMask {
                offset: self.u16()?,
                mask: self.bytes()?,
                value: self.bytes()?,
            },
            10 => {
                let m = self.bytes()?;
                let v = self.bytes()?;
                if m.len() != 16 || v.len() != 16 {
                    return Err("Corrupted .zsla context mask".into());
                }
                PatternExpr::ContextMask {
                    mask: u128::from_le_bytes(m.try_into().unwrap()),
                    value: u128::from_le_bytes(v.try_into().unwrap()),
                }
            }
            11 => {
                let fixed_len = self.u8()?;
                let pat = Box::new(self.read_pattern(depth + 1)?);
                let count = self.u32()? as usize;
                let mut operands = Vec::with_capacity(count.min(256));
                for _ in 0..count {
                    let binding_name = self.str()?;
                    let offset = self.u16()? as i16;
                    let base_idx = self.u16()? as i16;
                    let min_len = self.u8()?;
                    let subtable = self.opt_str()?;
                    let token_slice = if self.u8()? != 0 {
                        Some(TokenSliceDef {
                            start_byte: self.u8()?,
                            end_byte: self.u8()?,
                            start_bit: self.u8()?,
                            end_bit: self.u8()?,
                            shift: self.u8()?,
                            big_endian: self.bool()?,
                            signed: self.bool()?,
                        })
                    } else {
                        None
                    };
                    let context_field = self.opt_str()?;
                    operands.push(SlaOperandDef {
                        binding_name,
                        offset,
                        base_idx,
                        min_len,
                        subtable,
                        token_slice,
                        context_field,
                    });
                }
                PatternExpr::SlaMatch {
                    fixed_len,
                    pat,
                    operands,
                }
            }
            other => return Err(format!("Corrupted .zsla pattern tag {other}")),
        })
    }

    fn read_unary_op(&mut self) -> Result<UnaryOp, String> {
        Ok(match self.u8()? {
            0 => UnaryOp::Not,
            1 => UnaryOp::Neg,
            2 => UnaryOp::BoolNot,
            other => return Err(format!("Corrupted .zsla unary op {other}")),
        })
    }

    fn read_bin_op(&mut self) -> Result<BinOp, String> {
        Ok(match self.u8()? {
            0 => BinOp::Add,
            1 => BinOp::Sub,
            2 => BinOp::Mul,
            3 => BinOp::UDiv,
            4 => BinOp::SDiv,
            5 => BinOp::URem,
            6 => BinOp::SRem,
            7 => BinOp::And,
            8 => BinOp::Or,
            9 => BinOp::Xor,
            10 => BinOp::Shl,
            11 => BinOp::LShr,
            12 => BinOp::AShr,
            13 => BinOp::Eq,
            14 => BinOp::Ne,
            15 => BinOp::ULt,
            16 => BinOp::ULe,
            17 => BinOp::UGt,
            18 => BinOp::UGe,
            19 => BinOp::SLt,
            20 => BinOp::SLe,
            21 => BinOp::SGt,
            22 => BinOp::SGe,
            23 => BinOp::BoolAnd,
            24 => BinOp::BoolOr,
            25 => BinOp::BoolXor,
            26 => BinOp::FAdd,
            27 => BinOp::FSub,
            28 => BinOp::FMul,
            29 => BinOp::FDiv,
            30 => BinOp::FEq,
            31 => BinOp::FNe,
            32 => BinOp::FLt,
            33 => BinOp::FLe,
            34 => BinOp::FGt,
            35 => BinOp::FGe,
            other => return Err(format!("Corrupted .zsla bin op {other}")),
        })
    }

    fn read_ctx_expr(&mut self, depth: usize) -> Result<ContextExpr, String> {
        if depth > MAX_DEPTH {
            return Err("Corrupted .zsla context expr nesting overflow".into());
        }
        Ok(match self.u8()? {
            0 => ContextExpr::Const(self.i64()?),
            1 => ContextExpr::Sym(self.str()?),
            2 => ContextExpr::Unary(
                self.read_unary_op()?,
                Box::new(self.read_ctx_expr(depth + 1)?),
            ),
            3 => ContextExpr::Binary(
                self.read_bin_op()?,
                Box::new(self.read_ctx_expr(depth + 1)?),
                Box::new(self.read_ctx_expr(depth + 1)?),
            ),
            other => return Err(format!("Corrupted .zsla ctx expr tag {other}")),
        })
    }

    fn read_lhs(&mut self) -> Result<PcodeLhs, String> {
        Ok(match self.u8()? {
            0 => PcodeLhs::Sym {
                name: self.str()?,
                size: self.opt_u16()?,
            },
            1 => PcodeLhs::BitSlice {
                name: self.str()?,
                bit_offset: self.u16()?,
                bit_len: self.u16()?,
            },
            other => return Err(format!("Corrupted .zsla lhs tag {other}")),
        })
    }

    fn read_target(&mut self, depth: usize) -> Result<BranchTarget, String> {
        Ok(match self.u8()? {
            0 => BranchTarget::Direct(self.read_expr(depth + 1)?),
            1 => BranchTarget::LocalLabel(self.str()?),
            other => return Err(format!("Corrupted .zsla target tag {other}")),
        })
    }

    fn read_expr(&mut self, depth: usize) -> Result<PcodeExpr, String> {
        if depth > MAX_DEPTH {
            return Err("Corrupted .zsla expr nesting overflow".into());
        }
        Ok(match self.u8()? {
            0 => PcodeExpr::Const(self.u64()?, self.opt_u16()?),
            1 => PcodeExpr::Sym(self.str()?),
            2 => PcodeExpr::BitSlice {
                expr: Box::new(self.read_expr(depth + 1)?),
                bit_offset: self.u16()?,
                bit_len: self.u16()?,
            },
            3 => PcodeExpr::Trunc {
                expr: Box::new(self.read_expr(depth + 1)?),
                bytes: self.u16()?,
            },
            4 => PcodeExpr::Load {
                space: self.str()?,
                size: self.u16()?,
                addr: Box::new(self.read_expr(depth + 1)?),
            },
            5 => PcodeExpr::Unary(self.read_unary_op()?, Box::new(self.read_expr(depth + 1)?)),
            6 => PcodeExpr::Binary(
                self.read_bin_op()?,
                Box::new(self.read_expr(depth + 1)?),
                Box::new(self.read_expr(depth + 1)?),
            ),
            7 => {
                let name = self.str()?;
                let n = self.count()?;
                let mut args = Vec::with_capacity(n);
                for _ in 0..n {
                    args.push(self.read_expr(depth + 1)?);
                }
                PcodeExpr::CallIntrinsic { name, args }
            }
            8 => PcodeExpr::AddrOf {
                sym: self.str()?,
                size: self.opt_u16()?,
            },
            9 => PcodeExpr::Subpiece {
                expr: Box::new(self.read_expr(depth + 1)?),
                byte_offset: self.u16()?,
                size: self.opt_u16()?,
            },
            other => return Err(format!("Corrupted .zsla expr tag {other}")),
        })
    }

    fn read_stmt(&mut self, depth: usize) -> Result<PcodeStmt, String> {
        if depth > MAX_DEPTH {
            return Err("Corrupted .zsla stmt nesting overflow".into());
        }
        Ok(match self.u8()? {
            0 => PcodeStmt::LocalDecl {
                name: self.str()?,
                size: self.u16()?,
            },
            1 => PcodeStmt::Assign {
                dst: self.read_lhs()?,
                expr: self.read_expr(depth + 1)?,
            },
            2 => PcodeStmt::Store {
                space: self.str()?,
                size: self.u16()?,
                addr: self.read_expr(depth + 1)?,
                val: self.read_expr(depth + 1)?,
            },
            3 => PcodeStmt::Branch(self.read_target(depth + 1)?),
            4 => PcodeStmt::CBranch {
                cond: self.read_expr(depth + 1)?,
                target: self.read_target(depth + 1)?,
            },
            5 => PcodeStmt::BranchInd(self.read_expr(depth + 1)?),
            6 => PcodeStmt::Call(self.read_target(depth + 1)?),
            7 => PcodeStmt::CallInd(self.read_expr(depth + 1)?),
            8 => PcodeStmt::Return(match self.u8()? {
                0 => None,
                1 => Some(self.read_expr(depth + 1)?),
                other => return Err(format!("Corrupted .zsla return tag {other}")),
            }),
            9 => PcodeStmt::DelaySlot(self.u8()?),
            10 => PcodeStmt::Export(self.read_expr(depth + 1)?),
            11 => PcodeStmt::Build(self.str()?),
            12 => PcodeStmt::Label(self.str()?),
            13 => {
                let name = self.str()?;
                let dst = match self.u8()? {
                    0 => None,
                    1 => Some(self.read_lhs()?),
                    other => return Err(format!("Corrupted .zsla userop dst tag {other}")),
                };
                let n = self.count()?;
                let mut args = Vec::with_capacity(n);
                for _ in 0..n {
                    args.push(self.read_expr(depth + 1)?);
                }
                PcodeStmt::UserOp { name, dst, args }
            }
            14 => PcodeStmt::Nop,
            other => return Err(format!("Corrupted .zsla stmt tag {other}")),
        })
    }
}

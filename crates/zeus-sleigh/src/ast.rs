use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeus_core::arch::Endian;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum SpaceKind {
    Ram,
    Register,
    Unique,
    Const,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SpaceDef {
    pub name: String,
    pub kind: SpaceKind,
    pub size: u16,
    pub wordsize: u16,
    pub is_default: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RegisterDef {
    pub name: String,
    pub offset: u64,
    pub size: u16,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FieldDef {
    pub name: String,
    pub bit_start: u16,
    pub bit_end: u16,
    pub signed: bool,
    pub hex: bool,
    pub is_context: bool,
}

impl FieldDef {
    pub fn bit_len(&self) -> u16 {
        self.bit_end.saturating_sub(self.bit_start) + 1
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TokenDef {
    pub name: String,
    pub bit_size: u16,
    pub endian: Option<Endian>,
    pub fields: Vec<FieldDef>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum AttachKind {
    Variables(Vec<Option<String>>),
    Values(Vec<Option<i64>>),
    Names(Vec<Option<String>>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum CmpOp {
    Eq,
    Ne,
    Lt,
    Gt,
    Le,
    Ge,
    Any,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TokenSliceDef {
    pub start_byte: u8,
    pub end_byte: u8,
    pub start_bit: u8,
    pub end_bit: u8,
    pub shift: u8,
    pub big_endian: bool,
    pub signed: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SlaOperandDef {
    pub binding_name: String,
    pub offset: i16,
    pub base_idx: i16,
    pub min_len: u8,
    pub subtable: Option<String>,
    pub token_slice: Option<TokenSliceDef>,
    pub context_field: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum PatternExpr {
    BitConstraint {
        token: String,
        field: String,
        op: CmpOp,
        value: i64,
    },
    ContextConstraint {
        field: String,
        op: CmpOp,
        value: i64,
    },
    SubtableRef {
        binding_name: String,
        table_name: String,
    },
    And(Box<PatternExpr>, Box<PatternExpr>),
    Or(Box<PatternExpr>, Box<PatternExpr>),
    Concat(Box<PatternExpr>, Box<PatternExpr>),
    EllipsisLeft(Box<PatternExpr>),
    EllipsisRight(Box<PatternExpr>),
    ByteMask {
        offset: u16,
        mask: Vec<u8>,
        value: Vec<u8>,
    },
    ContextMask {
        mask: u128,
        value: u128,
    },
    SlaMatch {
        fixed_len: u8,
        pat: Box<PatternExpr>,
        operands: Vec<SlaOperandDef>,
    },
    Any,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ContextExpr {
    Const(i64),
    Sym(String),
    Unary(UnaryOp, Box<ContextExpr>),
    Binary(BinOp, Box<ContextExpr>, Box<ContextExpr>),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ContextAction {
    Assign { field: String, expr: ContextExpr },
    GlobalSet { addr_sym: String, field: String },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum DisplayPiece {
    Literal(String),
    MnemonicSep,
    Symbol(String),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum UnaryOp {
    Not,
    Neg,
    BoolNot,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    UDiv,
    SDiv,
    URem,
    SRem,
    And,
    Or,
    Xor,
    Shl,
    LShr,
    AShr,
    Eq,
    Ne,
    ULt,
    ULe,
    UGt,
    UGe,
    SLt,
    SLe,
    SGt,
    SGe,
    BoolAnd,
    BoolOr,
    BoolXor,
    FAdd,
    FSub,
    FMul,
    FDiv,
    FEq,
    FNe,
    FLt,
    FLe,
    FGt,
    FGe,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum PcodeLhs {
    Sym {
        name: String,
        size: Option<u16>,
    },
    BitSlice {
        name: String,
        bit_offset: u16,
        bit_len: u16,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum BranchTarget {
    Direct(PcodeExpr),
    LocalLabel(String),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum PcodeExpr {
    Const(u64, Option<u16>),
    Sym(String),
    BitSlice {
        expr: Box<PcodeExpr>,
        bit_offset: u16,
        bit_len: u16,
    },
    Trunc {
        expr: Box<PcodeExpr>,
        bytes: u16,
    },
    Subpiece {
        expr: Box<PcodeExpr>,
        byte_offset: u16,
        size: Option<u16>,
    },
    Load {
        space: String,
        size: u16,
        addr: Box<PcodeExpr>,
    },
    Unary(UnaryOp, Box<PcodeExpr>),
    Binary(BinOp, Box<PcodeExpr>, Box<PcodeExpr>),
    CallIntrinsic {
        name: String,
        args: Vec<PcodeExpr>,
    },
    AddrOf {
        sym: String,
        size: Option<u16>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum PcodeStmt {
    LocalDecl {
        name: String,
        size: u16,
    },
    Assign {
        dst: PcodeLhs,
        expr: PcodeExpr,
    },
    Store {
        space: String,
        size: u16,
        addr: PcodeExpr,
        val: PcodeExpr,
    },
    Branch(BranchTarget),
    CBranch {
        cond: PcodeExpr,
        target: BranchTarget,
    },
    BranchInd(PcodeExpr),
    Call(BranchTarget),
    CallInd(PcodeExpr),
    Return(Option<PcodeExpr>),
    DelaySlot(u8),
    Export(PcodeExpr),
    Build(String),
    Label(String),
    UserOp {
        name: String,
        dst: Option<PcodeLhs>,
        args: Vec<PcodeExpr>,
    },
    Nop,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MacroDef {
    pub name: String,
    pub params: Vec<String>,
    pub body: Vec<PcodeStmt>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ConstructorDef {
    pub table: String,
    pub display: Vec<DisplayPiece>,
    pub pattern: PatternExpr,
    pub context_actions: Vec<ContextAction>,
    pub semantics: Vec<PcodeStmt>,
    pub unimpl: bool,
    pub specificity: u32,
    pub ordinal: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SleighSpec {
    pub endian: Endian,
    pub alignment: u8,
    pub default_space: String,
    pub pointer_bytes: u16,
    pub spaces: Vec<SpaceDef>,
    pub registers: BTreeMap<String, RegisterDef>,
    pub tokens: BTreeMap<String, TokenDef>,
    pub field_tokens: BTreeMap<String, String>,
    pub context_fields: BTreeMap<String, FieldDef>,
    pub context_noflow: BTreeMap<String, bool>,
    pub attachments: BTreeMap<String, AttachKind>,
    pub pcode_ops: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub bitranges: BTreeMap<String, (String, u16, u16)>,
    pub macros: BTreeMap<String, MacroDef>,
    pub tables: BTreeMap<String, Vec<ConstructorDef>>,
}

impl Default for SleighSpec {
    fn default() -> Self {
        Self {
            endian: Endian::Little,
            alignment: 1,
            default_space: "ram".into(),
            pointer_bytes: 4,
            spaces: Vec::new(),
            registers: BTreeMap::new(),
            tokens: BTreeMap::new(),
            field_tokens: BTreeMap::new(),
            context_fields: BTreeMap::new(),
            context_noflow: BTreeMap::new(),
            attachments: BTreeMap::new(),
            pcode_ops: Vec::new(),
            bitranges: BTreeMap::new(),
            macros: BTreeMap::new(),
            tables: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SleighSourceBundle {
    pub root: String,
    pub includes: Vec<String>,
    pub sha256: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum SleighFlow {
    Linear,
    Call,
    Conditional,
    Jump,
    Return,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum SleighSpace {
    Register,
    Ram,
    Constant,
    Temp,
}

#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct SleighVar {
    pub space: SleighSpace,
    pub offset: u64,
    pub size: u16,
    pub name: Option<String>,
}

impl SleighVar {
    pub fn reg(name: impl Into<String>, offset: u64, size: u16) -> Self {
        Self {
            space: SleighSpace::Register,
            offset,
            size,
            name: Some(name.into()),
        }
    }

    pub fn constant(value: u64, size: u16) -> Self {
        Self {
            space: SleighSpace::Constant,
            offset: value,
            size,
            name: None,
        }
    }

    pub fn temp(id: u64, size: u16) -> Self {
        Self {
            space: SleighSpace::Temp,
            offset: id,
            size,
            name: Some(format!("u{id}")),
        }
    }

    pub fn ram(offset: u64, size: u16) -> Self {
        Self {
            space: SleighSpace::Ram,
            offset,
            size,
            name: None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum SleighPcodeOp {
    Copy {
        output: SleighVar,
        input: SleighVar,
    },
    Load {
        output: SleighVar,
        addr: SleighVar,
    },
    Store {
        addr: SleighVar,
        value: SleighVar,
    },
    Add {
        output: SleighVar,
        lhs: SleighVar,
        rhs: SleighVar,
    },
    Sub {
        output: SleighVar,
        lhs: SleighVar,
        rhs: SleighVar,
    },
    Mul {
        output: SleighVar,
        lhs: SleighVar,
        rhs: SleighVar,
    },
    UDiv {
        output: SleighVar,
        lhs: SleighVar,
        rhs: SleighVar,
    },
    SDiv {
        output: SleighVar,
        lhs: SleighVar,
        rhs: SleighVar,
    },
    URem {
        output: SleighVar,
        lhs: SleighVar,
        rhs: SleighVar,
    },
    SRem {
        output: SleighVar,
        lhs: SleighVar,
        rhs: SleighVar,
    },
    And {
        output: SleighVar,
        lhs: SleighVar,
        rhs: SleighVar,
    },
    Or {
        output: SleighVar,
        lhs: SleighVar,
        rhs: SleighVar,
    },
    Xor {
        output: SleighVar,
        lhs: SleighVar,
        rhs: SleighVar,
    },
    Not {
        output: SleighVar,
        input: SleighVar,
    },
    Neg {
        output: SleighVar,
        input: SleighVar,
    },
    Shl {
        output: SleighVar,
        lhs: SleighVar,
        rhs: SleighVar,
    },
    LShr {
        output: SleighVar,
        lhs: SleighVar,
        rhs: SleighVar,
    },
    AShr {
        output: SleighVar,
        lhs: SleighVar,
        rhs: SleighVar,
    },
    ZExt {
        output: SleighVar,
        input: SleighVar,
    },
    SExt {
        output: SleighVar,
        input: SleighVar,
    },
    Trunc {
        output: SleighVar,
        input: SleighVar,
    },
    ExtractBits {
        output: SleighVar,
        input: SleighVar,
        bit_offset: u16,
        bit_len: u16,
    },
    InsertBits {
        output: SleighVar,
        prev: SleighVar,
        value: SleighVar,
        bit_offset: u16,
        bit_len: u16,
    },
    Eq {
        output: SleighVar,
        lhs: SleighVar,
        rhs: SleighVar,
    },
    Ne {
        output: SleighVar,
        lhs: SleighVar,
        rhs: SleighVar,
    },
    ULt {
        output: SleighVar,
        lhs: SleighVar,
        rhs: SleighVar,
    },
    ULe {
        output: SleighVar,
        lhs: SleighVar,
        rhs: SleighVar,
    },
    SLt {
        output: SleighVar,
        lhs: SleighVar,
        rhs: SleighVar,
    },
    SLe {
        output: SleighVar,
        lhs: SleighVar,
        rhs: SleighVar,
    },
    Carry {
        output: SleighVar,
        lhs: SleighVar,
        rhs: SleighVar,
    },
    SCarry {
        output: SleighVar,
        lhs: SleighVar,
        rhs: SleighVar,
    },
    SBorrow {
        output: SleighVar,
        lhs: SleighVar,
        rhs: SleighVar,
    },
    BoolNot {
        output: SleighVar,
        input: SleighVar,
    },
    BoolAnd {
        output: SleighVar,
        lhs: SleighVar,
        rhs: SleighVar,
    },
    BoolOr {
        output: SleighVar,
        lhs: SleighVar,
        rhs: SleighVar,
    },
    BoolXor {
        output: SleighVar,
        lhs: SleighVar,
        rhs: SleighVar,
    },
    FAdd {
        output: SleighVar,
        lhs: SleighVar,
        rhs: SleighVar,
    },
    FSub {
        output: SleighVar,
        lhs: SleighVar,
        rhs: SleighVar,
    },
    FMul {
        output: SleighVar,
        lhs: SleighVar,
        rhs: SleighVar,
    },
    FDiv {
        output: SleighVar,
        lhs: SleighVar,
        rhs: SleighVar,
    },
    FCmpEq {
        output: SleighVar,
        lhs: SleighVar,
        rhs: SleighVar,
    },
    FCmpLt {
        output: SleighVar,
        lhs: SleighVar,
        rhs: SleighVar,
    },
    FCmpLe {
        output: SleighVar,
        lhs: SleighVar,
        rhs: SleighVar,
    },
    IntToFloat {
        output: SleighVar,
        input: SleighVar,
    },
    FloatToInt {
        output: SleighVar,
        input: SleighVar,
    },
    Branch {
        target: u64,
    },
    CBranch {
        cond: SleighVar,
        target: u64,
    },
    BranchInd {
        target: SleighVar,
    },
    Call {
        target: u64,
    },
    CallInd {
        target: SleighVar,
    },
    Return,
    DelaySlot(u8),
    LocalLabel(u32),
    LocalBranch(u32),
    LocalCBranch {
        cond: SleighVar,
        label: u32,
    },
    UserOp {
        name: String,
        output: Option<SleighVar>,
        inputs: Vec<SleighVar>,
    },
    Nop,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SleighDecoded {
    pub address: u64,
    pub size: u8,
    pub mnemonic: String,
    pub operands: String,
    pub flow: SleighFlow,
    pub target: Option<u64>,
    pub data_target: Option<u64>,
    pub delay_slots: u8,
    pub context_out: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub global_context_sets: Vec<(u64, u32, u32)>,
}

impl SleighPcodeOp {
    pub fn is_callother(&self) -> bool {
        matches!(self, Self::UserOp { .. })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SleighLifted {
    pub decoded: SleighDecoded,
    pub ops: Vec<SleighPcodeOp>,
}

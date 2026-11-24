use std::ffi::{CStr, c_char, c_int, c_uint, c_void};
use std::ptr::NonNull;
use zeus_core::arch::{Architecture, Endian};

#[repr(C)]
struct CapstoneInstruction {
    id: c_uint,
    address: u64,
    size: u16,
    bytes: [u8; 24],
    mnemonic: [c_char; 32],
    operands: [c_char; 160],
    detail: *mut c_void,
}

unsafe extern "C" {
    fn cs_version(major: *mut c_int, minor: *mut c_int) -> c_uint;
    fn cs_open(arch: c_int, mode: u32, handle: *mut usize) -> c_int;
    fn cs_close(handle: *mut usize) -> c_int;
    fn cs_malloc(handle: usize) -> *mut CapstoneInstruction;
    fn cs_free(instructions: *mut CapstoneInstruction, count: usize);
    fn cs_option(handle: usize, kind: c_int, value: usize) -> c_int;
    fn cs_disasm_iter(
        handle: usize,
        bytes: *mut *const u8,
        size: *mut usize,
        address: *mut u64,
        instruction: *mut CapstoneInstruction,
    ) -> bool;
    fn cs_insn_group(handle: usize, instruction: *const CapstoneInstruction, group: c_uint)
    -> bool;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Flow {
    Linear,
    Call,
    Conditional,
    Jump,
    Return,
}

pub struct Instruction {
    pub address: u64,
    pub size: u8,
    pub mnemonic: String,
    pub operands: String,
    pub flow: Flow,
    pub target: Option<u64>,
    pub data_target: Option<u64>,
}

pub struct Decoder {
    handle: usize,
    instruction: NonNull<CapstoneInstruction>,
    architecture: Architecture,
    invalid_stride: usize,
}

impl Decoder {
    pub fn new(architecture: Architecture, endian: Endian) -> Result<Self, String> {
        let mut major = 0;
        let mut minor = 0;
        unsafe { cs_version(&mut major, &mut minor) };
        if major != 5 {
            return Err(format!(
                "Instruction decoding requires Capstone 5. Found {major}.{minor}."
            ));
        }
        let (arch, mode, invalid_stride) = match architecture {
            Architecture::Arm64 => (1, 0, 4),
            Architecture::Arm => (0, 0, 4),
            Architecture::Thumb => (0, 1 << 4, 2),
            Architecture::X86 => (3, 1 << 2, 1),
            Architecture::X86_64 => (3, 1 << 3, 1),
            Architecture::RiscV32 => (15, (1 << 0) | (1 << 2), 2),
            Architecture::RiscV64 => (15, (1 << 1) | (1 << 2), 2),
            Architecture::Other(cpu) => {
                return Err(format!(
                    "CPU 0x{cpu:X} has no supported instruction decoder."
                ));
            }
        };
        let mode = mode | if endian == Endian::Big { 1 << 31 } else { 0 };
        let mut handle = 0;
        let result = unsafe { cs_open(arch, mode, &mut handle) };
        if result != 0 {
            return Err(format!(
                "Capstone could not start the {} decoder (error {result}).",
                architecture.label()
            ));
        }
        // Details are required for Capstone's instruction group queries.
        let instruction = unsafe {
            if cs_option(handle, 2, 3) != 0 {
                cs_close(&mut handle);
                return Err("Capstone could not enable instruction details.".into());
            }
            NonNull::new(cs_malloc(handle))
        };
        let Some(instruction) = instruction else {
            unsafe { cs_close(&mut handle) };
            return Err("Capstone could not allocate an instruction buffer.".into());
        };
        Ok(Self {
            handle,
            instruction,
            architecture,
            invalid_stride,
        })
    }

    pub fn section(
        &mut self,
        code: &[u8],
        base: u64,
        limit: usize,
        output: &mut Vec<Instruction>,
    ) -> bool {
        let mut offset = 0;
        while offset < code.len() && output.len() < limit {
            let mut cursor = code[offset..].as_ptr();
            let mut remaining = code.len() - offset;
            let mut address = base + offset as u64;
            let decoded = unsafe {
                cs_disasm_iter(
                    self.handle,
                    &mut cursor,
                    &mut remaining,
                    &mut address,
                    self.instruction.as_ptr(),
                )
            };
            if decoded {
                let native = unsafe { self.instruction.as_ref() };
                let size = usize::from(native.size);
                if size == 0 || size > code.len() - offset {
                    break;
                }
                let mnemonic = unsafe { CStr::from_ptr(native.mnemonic.as_ptr()) }
                    .to_string_lossy()
                    .into_owned();
                let operands = unsafe { CStr::from_ptr(native.operands.as_ptr()) }
                    .to_string_lossy()
                    .into_owned();
                let flow = self.flow(&mnemonic, &operands);
                let target = if matches!(flow, Flow::Call | Flow::Conditional | Flow::Jump) {
                    self.branch_target(&mnemonic, &operands, native.address)
                } else {
                    None
                };
                let data_target =
                    if matches!(self.architecture, Architecture::Arm | Architecture::Thumb)
                        && matches!(
                            mnemonic.trim_end_matches(".w"),
                            "adr" | "add" | "sub" | "addw" | "subw"
                        )
                    {
                        arm_address_target(self.architecture, &mnemonic, &operands, native.address)
                    } else if mnemonic == "adr"
                        || (mnemonic.starts_with("ldr") && !operands.contains('['))
                    {
                        immediate(operands.rsplit(',').next().unwrap_or_default())
                    } else if matches!(self.architecture, Architecture::X86 | Architecture::X86_64)
                    {
                        rip_target(&operands, address)
                    } else {
                        None
                    };
                output.push(Instruction {
                    address: native.address,
                    size: native.size as u8,
                    mnemonic,
                    operands,
                    flow,
                    target,
                    data_target,
                });
                offset += size;
            } else {
                let size = self.invalid_stride.min(code.len() - offset);
                let operands = code[offset..offset + size]
                    .iter()
                    .map(|byte| format!("0x{byte:02X}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                output.push(Instruction {
                    address: base + offset as u64,
                    size: size as u8,
                    mnemonic: ".byte".into(),
                    operands,
                    flow: Flow::Linear,
                    target: None,
                    data_target: None,
                });
                offset += size;
            }
        }
        offset == code.len()
    }

    fn flow(&self, instruction: &str, operands: &str) -> Flow {
        let group = |kind| unsafe { cs_insn_group(self.handle, self.instruction.as_ptr(), kind) };
        let arm = matches!(self.architecture, Architecture::Arm | Architecture::Thumb);
        let riscv = matches!(
            self.architecture,
            Architecture::RiscV32 | Architecture::RiscV64
        );
        if group(3)
            || matches!(instruction, "ret" | "eret" | "retaa" | "retab")
            || arm && instruction == "bx" && operands == "lr"
            || arm && instruction == "pop" && operands.trim_end_matches('}').ends_with("pc")
            || riscv && matches!(instruction, "jr" | "c.jr") && operands == "ra"
        {
            Flow::Return
        } else if riscv && matches!(instruction, "jal" | "jalr") {
            match operands
                .split_once(',')
                .map(|(register, _)| register.trim())
            {
                Some("zero" | "x0") => Flow::Jump,
                _ => Flow::Call,
            }
        } else if group(2)
            || matches!(
                instruction,
                "bl" | "blr" | "blx" | "blraa" | "blrab" | "c.jal" | "c.jalr"
            )
        {
            Flow::Call
        } else if matches!(
            instruction,
            "b" | "br" | "braa" | "brab" | "jmp" | "ljmp" | "j" | "jr" | "c.j" | "c.jr"
        ) || arm && matches!(instruction, "b.w" | "bx" | "bxj")
        {
            Flow::Jump
        } else if group(1)
            || instruction.starts_with("b.")
            || matches!(instruction, "cbz" | "cbnz" | "tbz" | "tbnz")
        {
            Flow::Conditional
        } else {
            Flow::Linear
        }
    }

    fn branch_target(&self, mnemonic: &str, operands: &str, address: u64) -> Option<u64> {
        let text = operands.rsplit(',').next()?;
        if matches!(
            self.architecture,
            Architecture::RiscV32 | Architecture::RiscV64
        ) {
            if matches!(mnemonic, "jalr" | "jr" | "c.jalr" | "c.jr") {
                return None;
            }
            address.checked_add_signed(signed_immediate(text)?)
        } else {
            immediate(text)
        }
    }
}

impl Drop for Decoder {
    fn drop(&mut self) {
        unsafe {
            cs_free(self.instruction.as_ptr(), 1);
            cs_close(&mut self.handle);
        }
    }
}

pub fn immediate(text: &str) -> Option<u64> {
    let text = text.trim().trim_start_matches(['#', '$', '+']).trim();
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        text.parse().ok()
    }
}

fn signed_immediate(text: &str) -> Option<i64> {
    let text = text.trim().trim_start_matches('#');
    if let Some(negative) = text.strip_prefix('-') {
        i64::try_from(immediate(negative)?).ok()?.checked_neg()
    } else {
        i64::try_from(immediate(text)?).ok()
    }
}

fn arm_address_target(
    architecture: Architecture,
    mnemonic: &str,
    operands: &str,
    address: u64,
) -> Option<u64> {
    let mut args = operands.split(',').map(str::trim);
    args.next()?;
    let offset = match (mnemonic.trim_end_matches(".w"), args.next()?) {
        ("adr", offset) => signed_immediate(offset)?,
        ("add" | "addw", "pc") => signed_immediate(args.next()?)?,
        ("sub" | "subw", "pc") => signed_immediate(args.next()?)?.checked_neg()?,
        _ => return None,
    };
    if args.next().is_some() {
        return None;
    }
    let pc = match architecture {
        Architecture::Thumb => address.checked_add(4)? & !3,
        Architecture::Arm => address.checked_add(8)?,
        _ => return None,
    };
    pc.checked_add_signed(offset)
}

fn rip_target(operands: &str, next: u64) -> Option<u64> {
    let (_, rest) = operands.split_once("[rip")?;
    let (delta, _) = rest.split_once(']')?;
    let delta = delta.trim();
    if delta.is_empty() {
        return Some(next);
    }
    let (sign, number) = delta.split_at(1);
    let offset = immediate(number)?;
    match sign {
        "+" => next.checked_add(offset),
        "-" => next.checked_sub(offset),
        _ => None,
    }
}

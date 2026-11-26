use crate::decode::{Flow, Instruction, immediate};
use zeus_core::arch::Endian;

pub fn decode_one(endian: Endian, bytes: &[u8], address: u64) -> Option<Instruction> {
    let raw: [u8; 4] = bytes.get(..4)?.try_into().ok()?;
    let word = match endian {
        Endian::Little => u32::from_le_bytes(raw),
        Endian::Big => u32::from_be_bytes(raw),
    };
    if word >> 16 == 0 {
        return Some(Instruction {
            address,
            size: 4,
            mnemonic: "udf".into(),
            operands: format!("#0x{:x}", word & 0xffff),
            flow: Flow::Linear,
            target: None,
            data_target: None,
            delay_slots: 0,
            sleigh: None,
        });
    }
    let insn = disarm64::decoder::decode(word)?;
    let formatted = format!("{}", disarm64::InsnDisplay::display_at(&insn, address));
    let (mut mnemonic, mut operands) = split_arm64(&formatted);
    normalize_arm64_aliases(&mut mnemonic, &mut operands);
    let flow = classify_flow(&mnemonic);
    let target = if matches!(flow, Flow::Call | Flow::Conditional | Flow::Jump) {
        operands.rsplit(',').next().and_then(immediate)
    } else {
        None
    };
    let data_target = if matches!(mnemonic.as_str(), "adr" | "adrp")
        || (mnemonic.starts_with("ldr") && !operands.contains('['))
    {
        operands.rsplit(',').next().and_then(immediate)
    } else {
        None
    };
    Some(Instruction {
        address,
        size: 4,
        mnemonic,
        operands,
        flow,
        target,
        data_target,
        delay_slots: 0,
        sleigh: None,
    })
}

fn split_arm64(formatted: &str) -> (String, String) {
    let trimmed = formatted.trim();
    let (mnemonic, raw_operands) = match trimmed.split_once(char::is_whitespace) {
        Some((m, rest)) => (m.to_ascii_lowercase(), rest.trim()),
        None => (trimmed.to_ascii_lowercase(), ""),
    };
    let operands = normalize_arm64_operands(raw_operands);
    (mnemonic, operands)
}

fn normalize_arm64_operands(raw: &str) -> String {
    // Normalize tab/double-spaces and ensure lowercase hex/register tokens while preserving `#-0x...`
    let mut compact = String::with_capacity(raw.len());
    let mut prev_space = false;
    for ch in raw.chars() {
        if ch.is_whitespace() {
            if !prev_space {
                compact.push(' ');
                prev_space = true;
            }
        } else {
            compact.push(ch);
            prev_space = false;
        }
    }
    compact.trim().to_owned()
}

fn normalize_arm64_aliases(mnemonic: &mut String, operands: &mut String) {
    if mnemonic == "ret" && operands == "x30" {
        operands.clear();
        return;
    }
    // Canonical ARMv8 aliases: subs/adds/ands xzr|wzr, a, b -> cmp/cmn/tst a, b
    if matches!(mnemonic.as_str(), "subs" | "adds" | "ands")
        && let Some((dst, rest)) = operands.split_once(',')
        && matches!(dst.trim(), "xzr" | "wzr")
    {
        *mnemonic = match mnemonic.as_str() {
            "subs" => "cmp",
            "adds" => "cmn",
            _ => "tst",
        }
        .into();
        *operands = rest.trim().to_owned();
        return;
    }
    // orr rd, xzr|wzr, rm -> mov rd, rm
    if mnemonic == "orr" {
        let parts: Vec<&str> = operands.split(',').map(str::trim).collect();
        if parts.len() == 3 && matches!(parts[1], "xzr" | "wzr") {
            *mnemonic = "mov".into();
            *operands = format!("{}, {}", parts[0], parts[2]);
            return;
        }
    }
    // movz rd, #imm, lsl #0 / lsl #0x0 -> mov rd, #imm
    if mnemonic == "movz"
        && let Some(stripped) = operands
            .strip_suffix(", lsl #0")
            .or_else(|| operands.strip_suffix(", lsl #0x0"))
    {
        *mnemonic = "mov".into();
        *operands = stripped.to_owned();
    }
}

fn classify_flow(mnemonic: &str) -> Flow {
    if matches!(
        mnemonic,
        "ret" | "retaa" | "retab" | "eret" | "eretaa" | "eretab"
    ) {
        Flow::Return
    } else if matches!(
        mnemonic,
        "bl" | "blr" | "blraa" | "blrab" | "blraaz" | "blrabz"
    ) {
        Flow::Call
    } else if matches!(mnemonic, "b" | "br" | "braa" | "brab" | "braaz" | "brabz") {
        Flow::Jump
    } else if mnemonic.starts_with("b.") || matches!(mnemonic, "cbz" | "cbnz" | "tbz" | "tbnz") {
        Flow::Conditional
    } else {
        Flow::Linear
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_udf_and_brk_fault_instructions() {
        let udf = decode_one(Endian::Little, &0x0000_0000_u32.to_le_bytes(), 0x1000).unwrap();
        assert_eq!(udf.mnemonic, "udf");
        assert_eq!(udf.size, 4);
        assert_eq!(udf.flow, Flow::Linear);

        let brk = decode_one(Endian::Little, &0xd420_0020_u32.to_le_bytes(), 0x1004).unwrap();
        assert_eq!(brk.mnemonic, "brk");
        assert_eq!(brk.size, 4);
        assert_eq!(brk.flow, Flow::Linear);
    }
}

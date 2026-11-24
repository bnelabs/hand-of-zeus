//! Embedded firmware metadata decoders:
//! - Spec-exact pure-Rust Flattened Device Tree (DTB) -> human-readable DTS decompiler
//! - Pure-Rust ARM CMSIS-SVD XML peripheral register map loader (`roxmltree`)

use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt::Write};

const FDT_MAGIC: u32 = 0xd00d_feed;
const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_NOP: u32 = 4;
const FDT_END: u32 = 9;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SvdRegister {
    pub peripheral: String,
    pub name: String,
    pub address: u64,
    pub size_bits: u32,
    pub description: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SvdMap {
    pub device_name: String,
    pub registers: BTreeMap<u64, SvdRegister>,
}

impl SvdMap {
    pub fn lookup(&self, address: u64) -> Option<&SvdRegister> {
        self.registers.get(&address)
    }
}

/// Decompile a binary Flattened Device Tree (`.dtb`) blob into human-readable `.dts` source text.
pub fn decompile_dtb_to_dts(dtb: &[u8]) -> Result<String, String> {
    if dtb.len() < 40 {
        return Err("Truncated Flattened Device Tree header.".into());
    }
    let read_be32 = |off: usize| -> Option<u32> {
        Some(u32::from_be_bytes(dtb.get(off..off + 4)?.try_into().ok()?))
    };
    if read_be32(0) != Some(FDT_MAGIC) {
        return Err("Missing DTB magic (0xD00DFEED).".into());
    }
    let total_size = read_be32(4).unwrap_or(0) as usize;
    let off_struct = read_be32(8).unwrap_or(0) as usize;
    let off_strings = read_be32(12).unwrap_or(0) as usize;
    let size_strings = read_be32(32).unwrap_or(0) as usize;
    let size_struct = read_be32(36).unwrap_or(0) as usize;
    if total_size < 40
        || total_size > dtb.len()
        || off_struct.saturating_add(size_struct) > total_size
        || off_strings.saturating_add(size_strings) > total_size
    {
        return Err("DTB block offsets exceed image bounds.".into());
    }
    let strings = &dtb[off_strings..off_strings + size_strings];
    let mut cursor = off_struct;
    let end = off_struct + size_struct;
    let mut depth = 0usize;
    let mut out = String::from("/dts-v1/;\n\n");

    while cursor + 4 <= end {
        let token = read_be32(cursor).ok_or("Unexpected end of DTB struct block.")?;
        cursor += 4;
        match token {
            FDT_BEGIN_NODE => {
                let nul = dtb[cursor..end]
                    .iter()
                    .position(|&b| b == 0)
                    .ok_or("Unterminated DTB node name.")?;
                let raw_name = String::from_utf8_lossy(&dtb[cursor..cursor + nul]);
                let label = if raw_name.is_empty() { "/" } else { &raw_name };
                let indent = "    ".repeat(depth);
                let _ = writeln!(out, "{indent}{label} {{");
                cursor = (cursor + nul + 1 + 3) & !3;
                depth += 1;
            }
            FDT_END_NODE => {
                depth = depth.saturating_sub(1);
                let indent = "    ".repeat(depth);
                let _ = writeln!(out, "{indent}}};");
            }
            FDT_PROP => {
                let len = read_be32(cursor).ok_or("Truncated DTB property length.")? as usize;
                let nameoff =
                    read_be32(cursor + 4).ok_or("Truncated DTB property nameoff.")? as usize;
                cursor += 8;
                let val_end = cursor
                    .checked_add(len)
                    .filter(|&e| e <= end)
                    .ok_or("DTB property value out of bounds.")?;
                let prop_name = strings
                    .get(nameoff..)
                    .and_then(|s| {
                        let nul = s.iter().position(|&b| b == 0)?;
                        Some(String::from_utf8_lossy(&s[..nul]).into_owned())
                    })
                    .unwrap_or_else(|| format!("prop_{nameoff}"));
                let val = format_fdt_value(&dtb[cursor..val_end]);
                let indent = "    ".repeat(depth);
                if len == 0 {
                    let _ = writeln!(out, "{indent}{prop_name};");
                } else {
                    let _ = writeln!(out, "{indent}{prop_name} = {val};");
                }
                cursor = (val_end + 3) & !3;
            }
            FDT_NOP => {}
            FDT_END => break,
            other => return Err(format!("Unknown DTB token 0x{other:X}.")),
        }
    }
    Ok(out)
}

fn format_fdt_value(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "true".into();
    }
    if bytes.last() == Some(&0)
        && bytes[..bytes.len() - 1]
            .iter()
            .all(|&b| b == 0 || (0x20..0x7f).contains(&b))
    {
        let parts: Vec<String> = bytes[..bytes.len() - 1]
            .split(|&b| b == 0)
            .map(|s| format!("{:?}", String::from_utf8_lossy(s)))
            .collect();
        return parts.join(", ");
    }
    if bytes.len().is_multiple_of(4) && bytes.len() <= 64 {
        let cells: Vec<String> = bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| format!("0x{:x}", u32::from_be_bytes(*c)))
            .collect();
        return format!("<{}>", cells.join(" "));
    }
    let hex: Vec<String> = bytes.iter().take(32).map(|b| format!("{b:02x}")).collect();
    format!("[{}]", hex.join(" "))
}

/// Parse an ARM CMSIS-SVD XML description into a lookup map of MMIO peripheral register addresses.
pub fn parse_cmsis_svd(xml: &str) -> Result<SvdMap, String> {
    let doc = roxmltree::Document::parse(xml).map_err(|e| format!("Invalid CMSIS-SVD XML: {e}"))?;
    let root = doc.root_element();
    let device_name = child_text(root, "name")
        .unwrap_or("UnknownDevice")
        .to_owned();
    let mut map = SvdMap {
        device_name,
        registers: BTreeMap::new(),
    };

    if let Some(peripherals) = root.children().find(|n| n.has_tag_name("peripherals")) {
        for periph in peripherals
            .children()
            .filter(|n| n.has_tag_name("peripheral"))
        {
            let Some(p_name) = child_text(periph, "name") else {
                continue;
            };
            let Some(base) = child_text(periph, "baseAddress").and_then(parse_svd_int) else {
                continue;
            };
            let Some(regs) = periph.children().find(|n| n.has_tag_name("registers")) else {
                continue;
            };
            for reg in regs.children().filter(|n| n.has_tag_name("register")) {
                let Some(r_name) = child_text(reg, "name") else {
                    continue;
                };
                let Some(offset) = child_text(reg, "addressOffset").and_then(parse_svd_int) else {
                    continue;
                };
                let size_bits = child_text(reg, "size")
                    .and_then(parse_svd_int)
                    .unwrap_or(32) as u32;
                let description = child_text(reg, "description")
                    .unwrap_or("")
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                let address = base.saturating_add(offset);
                map.registers.insert(
                    address,
                    SvdRegister {
                        peripheral: p_name.to_owned(),
                        name: r_name.to_owned(),
                        address,
                        size_bits,
                        description,
                    },
                );
            }
        }
    }

    Ok(map)
}

fn child_text<'a>(node: roxmltree::Node<'a, 'a>, tag: &str) -> Option<&'a str> {
    node.children()
        .find(|n| n.has_tag_name(tag))
        .and_then(|n| n.text())
        .map(str::trim)
}

fn parse_svd_int(text: &str) -> Option<u64> {
    let t = text.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        t.parse().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decompiles_dtb_blob_into_dts_source() {
        let mut dtb = Vec::new();
        let strings = b"model\0";
        let mut struct_blk = Vec::new();
        // Root node begin
        struct_blk.extend_from_slice(&FDT_BEGIN_NODE.to_be_bytes());
        struct_blk.extend_from_slice(&[0, 0, 0, 0]);
        // Property: model = "ZeusBoard"
        let val = b"ZeusBoard\0";
        struct_blk.extend_from_slice(&FDT_PROP.to_be_bytes());
        struct_blk.extend_from_slice(&(val.len() as u32).to_be_bytes());
        struct_blk.extend_from_slice(&0u32.to_be_bytes());
        struct_blk.extend_from_slice(val);
        while struct_blk.len() % 4 != 0 {
            struct_blk.push(0);
        }
        // End node + FDT_END
        struct_blk.extend_from_slice(&FDT_END_NODE.to_be_bytes());
        struct_blk.extend_from_slice(&FDT_END.to_be_bytes());

        let off_mem_rsv = 40u32;
        let mem_rsv = [0u8; 16];
        let off_struct = off_mem_rsv + mem_rsv.len() as u32;
        let off_strings = off_struct + struct_blk.len() as u32;
        let total = off_strings + strings.len() as u32;

        dtb.extend_from_slice(&FDT_MAGIC.to_be_bytes());
        dtb.extend_from_slice(&total.to_be_bytes());
        dtb.extend_from_slice(&off_struct.to_be_bytes());
        dtb.extend_from_slice(&off_strings.to_be_bytes());
        dtb.extend_from_slice(&off_mem_rsv.to_be_bytes());
        dtb.extend_from_slice(&17u32.to_be_bytes()); // version
        dtb.extend_from_slice(&16u32.to_be_bytes()); // last_comp_version
        dtb.extend_from_slice(&0u32.to_be_bytes()); // boot_cpuid
        dtb.extend_from_slice(&(strings.len() as u32).to_be_bytes());
        dtb.extend_from_slice(&(struct_blk.len() as u32).to_be_bytes());
        dtb.extend_from_slice(&mem_rsv);
        dtb.extend_from_slice(&struct_blk);
        dtb.extend_from_slice(strings);

        let dts = decompile_dtb_to_dts(&dtb).unwrap();
        assert!(dts.contains("/dts-v1/;"), "{dts}");
        assert!(dts.contains(r#"model = "ZeusBoard";"#), "{dts}");
    }

    #[test]
    fn parses_cmsis_svd_peripheral_registers() {
        let svd = r#"
        <device>
          <name>STM32F407</name>
          <peripherals>
            <peripheral>
              <name>USART1</name>
              <baseAddress>0x40011000</baseAddress>
              <registers>
                <register>
                  <name>SR</name>
                  <description>Status register</description>
                  <addressOffset>0x00</addressOffset>
                  <size>32</size>
                </register>
                <register>
                  <name>DR</name>
                  <description>Data register</description>
                  <addressOffset>0x04</addressOffset>
                  <size>32</size>
                </register>
              </registers>
            </peripheral>
          </peripherals>
        </device>
        "#;
        let map = parse_cmsis_svd(svd).unwrap();
        assert_eq!(map.device_name, "STM32F407");
        let dr = map.lookup(0x4001_1004).unwrap();
        assert_eq!(dr.peripheral, "USART1");
        assert_eq!(dr.name, "DR");
    }
}

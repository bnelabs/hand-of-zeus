//! Pure-Rust .NET ReadyToRun (R2R) & NativeAOT metadata linker with full CoreCLR `NativeArray` support.

use crate::pe_cli::{CliAssemblyInfo, le16, le32, parse_pe_cli_offsets};
use serde::{Deserialize, Serialize};

const RTR_MAGIC: u32 = 0x0052_5452; // "RTR\0"
const R2R_SEC_COMPILER_ID: u32 = 100;
const R2R_SEC_IMPORT_SECTIONS: u32 = 101;
const R2R_SEC_RUNTIME_FUNCTIONS: u32 = 102;
const R2R_SEC_METHODDEF_ENTRYPOINTS: u32 = 103;
const R2R_SEC_INSTANCE_METHOD_ENTRYPOINTS: u32 = 104;
const R2R_SEC_AVAILABLE_TYPES: u32 = 106;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct R2REntryPoint {
    pub method_token: u32,
    pub method_name: String,
    pub runtime_function_idx: u32,
    pub native_rva: u32,
    pub native_va: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReadyToRunInfo {
    pub major_version: u16,
    pub minor_version: u16,
    pub flags: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compiler_identifier: Option<String>,
    pub runtime_functions_count: usize,
    pub import_sections_count: usize,
    #[serde(default)]
    pub instance_method_entrypoints_count: usize,
    pub is_native_aot_hint: bool,
    pub entrypoints: Vec<R2REntryPoint>,
}

fn is_arm64_r2r_machine(machine: u16) -> bool {
    matches!(machine, 0xAA64 | 0xEC20 | 0xD11D | 0x07A0)
}

pub fn decode_native_unsigned(buf: &[u8], off: usize) -> Option<(u32, usize)> {
    let b0 = *buf.get(off)?;
    if (b0 & 1) == 0 {
        return Some((u32::from(b0 >> 1), off + 1));
    }
    if (b0 & 2) == 0 {
        let b1 = *buf.get(off + 1)?;
        return Some((u32::from(b0 >> 2) | (u32::from(b1) << 6), off + 2));
    }
    if (b0 & 4) == 0 {
        let b1 = *buf.get(off + 1)?;
        let b2 = *buf.get(off + 2)?;
        return Some((
            u32::from(b0 >> 3) | (u32::from(b1) << 5) | (u32::from(b2) << 13),
            off + 3,
        ));
    }
    if (b0 & 8) == 0 {
        let b1 = *buf.get(off + 1)?;
        let b2 = *buf.get(off + 2)?;
        let b3 = *buf.get(off + 3)?;
        return Some((
            u32::from(b0 >> 4)
                | (u32::from(b1) << 4)
                | (u32::from(b2) << 12)
                | (u32::from(b3) << 20),
            off + 4,
        ));
    }
    let v = le32(buf, off + 1)?;
    Some((v, off + 5))
}

/// Traverse a CoreCLR `NativeArray` sparse block tree and invoke `f(index, payload_offset)`.
pub fn iter_native_array(buf: &[u8]) -> Vec<(usize, usize)> {
    let Some((hdr, base_off)) = decode_native_unsigned(buf, 0) else {
        return Vec::new();
    };
    let entry_idx_size = (hdr & 3) as usize;
    let n_elems = (hdr >> 2) as usize;
    if entry_idx_size > 2 || n_elems == 0 || n_elems > 250_000 {
        return Vec::new();
    }
    let stride = 1usize << entry_idx_size;
    let n_blocks = n_elems.div_ceil(16);
    if base_off + n_blocks * stride > buf.len() {
        return Vec::new();
    }

    let mut hits = Vec::new();
    for idx in 0..n_elems {
        let blk_idx = idx >> 4;
        let bo_off = base_off + blk_idx * stride;
        let bo = match stride {
            1 => usize::from(buf[bo_off]),
            2 => usize::from(le16(buf, bo_off).unwrap_or(0)),
            4 => le32(buf, bo_off).unwrap_or(0) as usize,
            _ => continue,
        };
        let mut off = base_off + bo;
        let slot = (idx & 15) as u32;
        let mut matched = true;
        for bit in [8u32, 4, 2, 1] {
            let Some((v, nxt)) = decode_native_unsigned(buf, off) else {
                matched = false;
                break;
            };
            let cur = off;
            match v & 3 {
                0 => {
                    if (v >> 2) == slot {
                        off = nxt;
                        break;
                    } else {
                        matched = false;
                        break;
                    }
                }
                1 => {
                    if (slot & bit) != 0 {
                        matched = false;
                        break;
                    }
                    off = nxt;
                }
                2 => {
                    if (slot & bit) == 0 {
                        matched = false;
                        break;
                    }
                    off = nxt;
                }
                _ => {
                    off = if (slot & bit) != 0 {
                        cur.saturating_add((v >> 2) as usize)
                    } else {
                        nxt
                    };
                }
            }
        }
        if matched && off < buf.len() {
            hits.push((idx, off));
        }
    }
    hits
}

pub fn parse_ready_to_run(bytes: &[u8], cli: &CliAssemblyInfo) -> Option<ReadyToRunInfo> {
    let pe = parse_pe_cli_offsets(bytes)?;
    let has_native_aot_hint = bytes.windows(13).any(|w| w == b"__managedcode")
        || bytes.windows(10).any(|w| w == b"RhpNewFast");
    if cli.managed_native_rva == 0 || cli.managed_native_size < 16 {
        if has_native_aot_hint {
            return Some(ReadyToRunInfo {
                is_native_aot_hint: true,
                ..ReadyToRunInfo::default()
            });
        }
        return None;
    }
    let hdr_off = pe.rva_to_offset(cli.managed_native_rva)?;
    if hdr_off + 16 > bytes.len() || le32(bytes, hdr_off)? != RTR_MAGIC {
        return None;
    }
    let major_version = le16(bytes, hdr_off + 4)?;
    let minor_version = le16(bytes, hdr_off + 6)?;
    let flags = le32(bytes, hdr_off + 8)?;
    let n_sections = (le32(bytes, hdr_off + 12)? as usize).min(64);

    // CoreCLR ReadyToRunSection is 12 bytes (type: u32, rva: u32, size: u32);
    // tolerate legacy 16-byte padded synthetic headers cleanly if stride 12 doesn't validate.
    let stride_12_valid = (0..n_sections).all(|i| {
        let s_off = hdr_off + 16 + i * 12;
        s_off + 12 <= bytes.len()
            && le32(bytes, s_off).is_some_and(|t| (100..=160).contains(&t))
            && le32(bytes, s_off + 4).is_some_and(|rva| rva == 0 || pe.rva_to_offset(rva).is_some())
    });
    let sec_stride = if stride_12_valid { 12usize } else { 16usize };

    let mut compiler_identifier = None;
    let mut rt_funcs: Vec<u32> = Vec::new();
    let mut method_ep_slice: Option<&[u8]> = None;
    let mut instance_ep_slice: Option<&[u8]> = None;
    let mut import_sections_count = 0usize;

    for i in 0..n_sections {
        let s_off = hdr_off + 16 + i * sec_stride;
        if s_off + sec_stride > bytes.len() {
            break;
        }
        let sec_type = le32(bytes, s_off)?;
        let sec_rva = le32(bytes, s_off + 4)?;
        let sec_len = le32(bytes, s_off + 8)? as usize;
        let Some(off) = pe.rva_to_offset(sec_rva) else {
            continue;
        };
        let end = off.saturating_add(sec_len).min(bytes.len());
        let sec_data = &bytes[off..end];
        match sec_type {
            R2R_SEC_COMPILER_ID => {
                let nul = sec_data
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(sec_data.len());
                compiler_identifier = Some(String::from_utf8_lossy(&sec_data[..nul]).into_owned());
            }
            R2R_SEC_IMPORT_SECTIONS => {
                import_sections_count = sec_data.len() / 24;
            }
            R2R_SEC_RUNTIME_FUNCTIONS => {
                // ARM64 PE RUNTIME_FUNCTION is 8 bytes (BeginAddress + UnwindData);
                // x64 PE RUNTIME_FUNCTION is 12 bytes (BeginAddress + EndAddress + UnwindInfoAddress).
                let rt_stride = if is_arm64_r2r_machine(pe.machine) {
                    8usize
                } else if sec_data.len().is_multiple_of(12) {
                    12usize
                } else {
                    8usize
                };
                for chunk in sec_data.chunks_exact(rt_stride) {
                    if let Some(rva) = le32(chunk, 0) {
                        rt_funcs.push(rva);
                    }
                }
            }
            R2R_SEC_METHODDEF_ENTRYPOINTS => {
                method_ep_slice = Some(sec_data);
            }
            R2R_SEC_INSTANCE_METHOD_ENTRYPOINTS => {
                instance_ep_slice = Some(sec_data);
            }
            R2R_SEC_AVAILABLE_TYPES => {}
            _ => {}
        }
    }

    let mut method_names = std::collections::BTreeMap::new();
    for td in &cli.types {
        for m in &td.methods {
            method_names.insert(m.token, format!("{}.{}", td.full_name, m.name));
        }
    }

    let mut entrypoints = Vec::new();
    if let Some(ep_data) = method_ep_slice
        && !ep_data.is_empty()
    {
        let hdr_u32 = le32(ep_data, 0).unwrap_or(0) as usize;
        if ep_data.len() == 4 + hdr_u32.saturating_mul(8) && hdr_u32 > 0 && hdr_u32 <= 100_000 {
            for idx in 0..hdr_u32 {
                let row = 4 + idx * 8;
                let m_tok = le32(ep_data, row).unwrap_or(0);
                let rt_idx = le32(ep_data, row + 4).unwrap_or(0);
                if let Some(&rva) = rt_funcs.get(rt_idx as usize) {
                    entrypoints.push(R2REntryPoint {
                        method_token: m_tok,
                        method_name: method_names
                            .get(&m_tok)
                            .cloned()
                            .unwrap_or_else(|| format!("Method_0x{m_tok:X}")),
                        runtime_function_idx: rt_idx,
                        native_rva: rva,
                        native_va: cli.image_base.saturating_add(u64::from(rva)),
                    });
                }
            }
        } else {
            // Standard CoreCLR NativeArray decoding.
            for (idx, off) in iter_native_array(ep_data) {
                if let Some((v_ep, _)) = decode_native_unsigned(ep_data, off) {
                    let rt_idx = if major_version >= 6 {
                        v_ep >> 2
                    } else {
                        v_ep >> 1
                    };
                    if let Some(&rva) = rt_funcs.get(rt_idx as usize) {
                        let m_tok = 0x0600_0000 | ((idx + 1) as u32);
                        entrypoints.push(R2REntryPoint {
                            method_token: m_tok,
                            method_name: method_names
                                .get(&m_tok)
                                .cloned()
                                .unwrap_or_else(|| format!("Method_0x{m_tok:X}")),
                            runtime_function_idx: rt_idx,
                            native_rva: rva,
                            native_va: cli.image_base.saturating_add(u64::from(rva)),
                        });
                    }
                }
            }
        }
    }

    let instance_method_entrypoints_count = instance_ep_slice
        .map(|s| iter_native_array(s).len())
        .unwrap_or(0);

    Some(ReadyToRunInfo {
        major_version,
        minor_version,
        flags,
        compiler_identifier,
        runtime_functions_count: rt_funcs.len(),
        import_sections_count,
        instance_method_entrypoints_count,
        is_native_aot_hint: has_native_aot_hint,
        entrypoints,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_coreclr_native_array_entries() {
        // Real NativeArray prefix slice from CoreCLR format: 1 element (n_elems=1 -> hdr=4, stride=1)
        // block 0 at base_off + 1 = 0x02: leaf single slot 0 (val=0 -> 0x00), payload v_ep = (3 << 2) | 3 = 15 (0x1E unsigned).
        let buf = [8u8, 1u8, 0x00, 0x1E];
        let hits = iter_native_array(&buf);
        assert_eq!(hits, vec![(0, 3)]);
        let (v, _) = decode_native_unsigned(&buf, 3).unwrap();
        assert_eq!(v >> 2, 3);
    }
}

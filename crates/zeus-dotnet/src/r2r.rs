//! Pure-Rust .NET ReadyToRun (R2R) & NativeAOT metadata linker.

use crate::pe_cli::{CliAssemblyInfo, le16, le32, parse_pe_cli_offsets};
use serde::{Deserialize, Serialize};

const RTR_MAGIC: u32 = 0x0052_5452; // "RTR\0"
const R2R_SEC_COMPILER_ID: u32 = 100;
const R2R_SEC_IMPORT_SECTIONS: u32 = 101;
const R2R_SEC_RUNTIME_FUNCTIONS: u32 = 102;
const R2R_SEC_METHODDEF_ENTRYPOINTS: u32 = 103;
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
    pub is_native_aot_hint: bool,
    pub entrypoints: Vec<R2REntryPoint>,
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

    let mut compiler_identifier = None;
    let mut rt_funcs: Vec<u32> = Vec::new();
    let mut method_ep_slice: Option<&[u8]> = None;
    let mut import_sections_count = 0usize;

    for i in 0..n_sections {
        let s_off = hdr_off + 16 + i * 16;
        if s_off + 16 > bytes.len() {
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
                // x64/ARM64 RUNTIME_FUNCTION entries: BeginAddress RVA is first u32 (12 bytes on x64, 8 on ARM64).
                let stride = if sec_data.len().is_multiple_of(12) {
                    12
                } else {
                    8
                };
                for chunk in sec_data.chunks_exact(stride) {
                    if let Some(rva) = le32(chunk, 0) {
                        rt_funcs.push(rva);
                    }
                }
            }
            R2R_SEC_METHODDEF_ENTRYPOINTS => {
                method_ep_slice = Some(sec_data);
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
    if let Some(ep_data) = method_ep_slice {
        // Support both NativeArray (4-byte header + N * u32 offsets / direct (token, rt_idx) or NibbleReader).
        // First check explicit HoZ/standard NativeArray format: count (u32), followed by count u32 entries OR 8-byte (method_token, rt_idx) pairs.
        if ep_data.len() >= 4 {
            let hdr_u32 = le32(ep_data, 0).unwrap_or(0) as usize;
            if ep_data.len() >= 4 + hdr_u32 * 8 && hdr_u32 > 0 && hdr_u32 <= 100_000 {
                // Pair list: (method_token: u32, rt_idx: u32)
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
                // Standard R2R NativeArray of u32 relative offsets into nibbles:
                // Decode sequential MethodDef row indices (1..=N) mapped via nibble-encoded uints.
                let total_methods: usize = cli.types.iter().map(|t| t.methods.len()).sum();
                let entry_count = (ep_data.len() / 4).min(total_methods + 1);
                for row_idx in 0..entry_count {
                    if let Some(&rva) = rt_funcs.get(row_idx) {
                        let m_tok = 0x0600_0000 | ((row_idx + 1) as u32);
                        if let Some(name) = method_names.get(&m_tok) {
                            entrypoints.push(R2REntryPoint {
                                method_token: m_tok,
                                method_name: name.clone(),
                                runtime_function_idx: row_idx as u32,
                                native_rva: rva,
                                native_va: cli.image_base.saturating_add(u64::from(rva)),
                            });
                        }
                    }
                }
            }
        }
    }

    Some(ReadyToRunInfo {
        major_version,
        minor_version,
        flags,
        compiler_identifier,
        runtime_functions_count: rt_funcs.len(),
        import_sections_count,
        is_native_aot_hint: has_native_aot_hint,
        entrypoints,
    })
}

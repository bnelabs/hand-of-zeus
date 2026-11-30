//! Pure-Rust .NET & Unity reverse engineering crate (`#![forbid(unsafe_code)]`):
//! Full ECMA-335 PE/CLI metadata & CIL disassembler/SSA C# decompiler,
//! P/Invoke linker, ReadyToRun/NativeAOT parser, and Unity IL2CPP reconstructor.

#![forbid(unsafe_code)]

pub mod cil;
pub mod decompile;
pub mod il2cpp;
pub mod native_aot;
pub mod pe_cli;
pub mod r2r;
pub mod sig;

use cil::{disassemble_cil, format_ilasm};
use decompile::{CilDecompileResult, CilTaintReport, decompile_method, trace_cil_taint};
pub use il2cpp::{
    Il2CppMetadata, Il2CppReconstructedClass, Il2CppReconstructedMethod, Il2CppReconstruction,
    is_il2cpp_metadata,
};
pub use native_aot::{
    NativeAotFrozenString, NativeAotInfo, NativeAotMethod, NativeAotMethodTable, NativeAotSection,
    is_native_aot_binary, parse_native_aot,
};
pub use pe_cli::{
    CliAssemblyInfo, DotNetMethod, DotNetTypeDef, PInvokeInfo, is_dotnet_pe, parse_cli_assembly,
};
pub use r2r::{R2REntryPoint, ReadyToRunInfo, parse_ready_to_run};
use serde::{Deserialize, Serialize};
use sig::method_sig_to_native_signature;
use zeus_types::{CallingConvention, FunctionSignature};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DotNetAssembly {
    pub name: String,
    pub cli: CliAssemblyInfo,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r2r: Option<ReadyToRunInfo>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DotNetMethodSummary {
    pub type_name: String,
    pub method_name: String,
    pub token: u32,
    pub rva: u32,
    pub is_pinvoke: bool,
    pub is_async: bool,
    pub is_iterator: bool,
    pub has_cil_body: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinvoke_module: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinvoke_entry: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r2r_native_va: Option<u64>,
}

impl DotNetAssembly {
    pub fn from_bytes(bytes: &[u8], name: impl Into<String>) -> Result<Self, String> {
        let cli = parse_cli_assembly(bytes)?;
        let r2r = parse_ready_to_run(bytes, &cli);
        let fallback_name = name.into();
        let asm_name = if cli.assembly_name.is_empty() {
            fallback_name
        } else {
            cli.assembly_name.clone()
        };
        Ok(Self {
            name: asm_name,
            cli,
            r2r,
        })
    }

    pub fn all_methods(&self) -> Vec<DotNetMethodSummary> {
        let mut out = Vec::new();
        let r2r_map: std::collections::BTreeMap<u32, u64> = self
            .r2r
            .as_ref()
            .map(|r| {
                r.entrypoints
                    .iter()
                    .map(|e| (e.method_token, e.native_va))
                    .collect()
            })
            .unwrap_or_default();
        for td in &self.cli.types {
            for m in &td.methods {
                out.push(DotNetMethodSummary {
                    type_name: td.full_name.clone(),
                    method_name: m.name.clone(),
                    token: m.token,
                    rva: m.rva,
                    is_pinvoke: m.pinvoke.is_some(),
                    is_async: m.state_machine_kind.as_deref() == Some("async"),
                    is_iterator: m.state_machine_kind.as_deref() == Some("iterator"),
                    has_cil_body: m.body.is_some(),
                    pinvoke_module: m.pinvoke.as_ref().map(|p| p.module_name.clone()),
                    pinvoke_entry: m.pinvoke.as_ref().map(|p| p.entry_point.clone()),
                    r2r_native_va: r2r_map.get(&m.token).copied(),
                });
            }
        }
        out
    }

    pub fn find_method<'a>(
        &'a self,
        type_query: Option<&str>,
        method_query: &str,
    ) -> Option<(&'a DotNetTypeDef, &'a DotNetMethod)> {
        let (t_filter, m_name) = if let Some((t, m)) = method_query.rsplit_once('.') {
            (Some(t), m)
        } else {
            (type_query, method_query)
        };
        for td in &self.cli.types {
            let clean_name = td.name.split('`').next().unwrap_or(&td.name);
            let clean_full = td.full_name.split('`').next().unwrap_or(&td.full_name);
            if let Some(tf) = t_filter
                && !td.full_name.eq_ignore_ascii_case(tf)
                && !td.name.eq_ignore_ascii_case(tf)
                && !td.full_name.ends_with(&format!(".{tf}"))
                && !clean_name.eq_ignore_ascii_case(tf)
                && !clean_full.eq_ignore_ascii_case(tf)
                && !clean_full.ends_with(&format!(".{tf}"))
            {
                continue;
            }
            if let Some(m) = td.methods.iter().find(|m| m.name == m_name) {
                return Some((td, m));
            }
        }
        None
    }

    pub fn disassemble_method(
        &self,
        type_query: Option<&str>,
        method_query: &str,
    ) -> Result<Vec<String>, String> {
        let (_td, m) = self
            .find_method(type_query, method_query)
            .ok_or_else(|| format!(".NET method '{method_query}' not found."))?;
        let Some(body) = &m.body else {
            return Ok(vec![format!("    // {} has no CIL body", m.name)]);
        };
        Ok(format_ilasm(&self.cli, &body.code))
    }

    pub fn decompile_method(
        &self,
        type_query: Option<&str>,
        method_query: &str,
    ) -> Result<CilDecompileResult, String> {
        let (td, m) = self
            .find_method(type_query, method_query)
            .ok_or_else(|| format!(".NET method '{method_query}' not found."))?;
        Ok(decompile_method(&self.cli, td, m))
    }

    pub fn trace_taint(
        &self,
        type_query: Option<&str>,
        method_query: &str,
        seed_param_idx: Option<usize>,
        seed_substring: Option<&str>,
    ) -> Result<CilTaintReport, String> {
        let (td, m) = self
            .find_method(type_query, method_query)
            .ok_or_else(|| format!(".NET method '{method_query}' not found."))?;
        Ok(trace_cil_taint(
            &self.cli,
            td,
            m,
            seed_param_idx,
            seed_substring,
        ))
    }

    pub fn pinvoke_native_signature(
        &self,
        method: &DotNetMethod,
        convention: CallingConvention,
        ptr_bits: u16,
    ) -> FunctionSignature {
        let pnames: Vec<String> = (0..method.signature.params.len())
            .map(|i| {
                method
                    .params
                    .iter()
                    .find(|p| usize::from(p.sequence) == i + 1)
                    .map(|p| p.name.clone())
                    .unwrap_or_else(|| format!("arg{i}"))
            })
            .collect();
        method_sig_to_native_signature(&method.signature, &pnames, convention, ptr_bits)
    }

    pub fn call_edges(&self) -> Vec<(String, String)> {
        let mut edges = Vec::new();
        for td in &self.cli.types {
            for m in &td.methods {
                let Some(body) = &m.body else { continue };
                let caller = format!("{}.{}", td.full_name, m.name);
                for ci in disassemble_cil(&self.cli, &body.code) {
                    if matches!(ci.opcode, 0x28 | 0x6F | 0x73)
                        && let cil::CilOperand::Token(tok) = ci.operand
                    {
                        let callee = cil::resolve_token_label(&self.cli, tok).replace("::", ".");
                        edges.push((caller.clone(), callee));
                    }
                }
            }
        }
        edges
    }
}

#[cfg(test)]
mod tests {
    use crate::sig::{CilType, decode_cil_type, decode_compressed_uint};

    #[test]
    fn decodes_compressed_uint_and_cil_types() {
        let mut pos = 0;
        assert_eq!(decode_compressed_uint(&[0x7F], &mut pos), Some(127));
        let mut pos = 0;
        assert_eq!(decode_compressed_uint(&[0x80, 0x80], &mut pos), Some(128));
        let mut pos = 0;
        let ty = decode_cil_type(&[0x1D, 0x08], &mut pos, &|_| "?".into()).unwrap();
        assert_eq!(ty, CilType::SzArray(Box::new(CilType::I4)));
        assert_eq!(ty.format_cs(), "int[]");
    }
}

#![forbid(unsafe_code)]

use serde::Deserialize;
use std::{collections::BTreeMap, path::Path};
use zeus_analysis::Analysis;
use zeus_core::arch::Architecture;
use zeus_core::mmio::{MmioScript, MmioState};
use zeus_decompiler::{
    DifferentialVector, ExportCOptions, ExportCReport, ExportMemory, bare_metal_initial_registers,
    bare_metal_register, export_compilable_c_project, supports_bare_metal_export,
};
use zeus_dynamic::emu::{EmuStopReason, emulate_analysis_with_hooks};
use zeus_types::TypeLibrary;

const MAX_VECTORS: usize = 128;
const MAX_VECTOR_BYTES: usize = 16 * 1024;
const MAX_VECTOR_FILE: u64 = 8 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmulationVector {
    pub function_va: u64,
    #[serde(default)]
    pub initial_registers: BTreeMap<String, u64>,
    #[serde(default)]
    pub initial_memory: Vec<ExportMemory>,
    #[serde(default)]
    pub output_registers: Vec<String>,
    #[serde(default)]
    pub output_memory: Vec<MemoryRange>,
    #[serde(default)]
    pub max_steps: Option<u64>,
    #[serde(default)]
    pub mmio: MmioScript,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryRange {
    pub address: u64,
    pub length: usize,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExportCRequest {
    pub out_dir: String,
    #[serde(default)]
    verify_compile: bool,
    #[serde(default)]
    binary_name: Option<String>,
    #[serde(default)]
    pub function_filter: Option<Vec<u64>>,
    #[serde(default)]
    pub expand_callees: bool,
    #[serde(default)]
    pub differential_vectors: Vec<DifferentialVector>,
    #[serde(default)]
    pub emulate_vectors: Vec<EmulationVector>,
}

impl ExportCRequest {
    pub(crate) fn run(
        &self,
        analysis: &Analysis,
        types: Option<&TypeLibrary>,
    ) -> Result<ExportCReport, String> {
        export_with_emulation(
            analysis,
            types,
            Path::new(&self.out_dir),
            ExportCOptions {
                verify_compile: self.verify_compile
                    || !self.emulate_vectors.is_empty()
                    || !self.differential_vectors.is_empty(),
                binary_name: self.binary_name.clone(),
                function_filter: self.function_filter.clone(),
                expand_callees: self.expand_callees,
                differential_vectors: self.differential_vectors.clone(),
                ..ExportCOptions::default()
            },
            &self.emulate_vectors,
        )
    }
}

pub(crate) fn read_vectors<T: serde::de::DeserializeOwned>(file: &Path) -> Result<Vec<T>, String> {
    use std::io::Read as _;
    let mut source = Vec::new();
    std::fs::File::open(file)
        .and_then(|file| file.take(MAX_VECTOR_FILE + 1).read_to_end(&mut source))
        .map_err(|error| format!("Read {}: {error}", file.display()))?;
    if source.len() as u64 > MAX_VECTOR_FILE {
        return Err("Differential vector file exceeds 8 MiB.".into());
    }
    let vectors = serde_json::from_slice::<Vec<T>>(&source)
        .map_err(|error| format!("Parse {}: {error}", file.display()))?;
    if vectors.is_empty() || vectors.len() > MAX_VECTORS {
        return Err(format!("Supply 1–{MAX_VECTORS} differential vectors."));
    }
    Ok(vectors)
}

fn validate_range(address: u64, length: usize) -> Result<(), String> {
    if address > u32::MAX.into() || address.saturating_add(length as u64) > (1u64 << 32) {
        return Err(format!(
            "Vector memory at 0x{address:X} is outside the 32-bit address space."
        ));
    }
    Ok(())
}

/// Generate expected results from complete offline ZIR executions before exporting host C.
pub fn export_with_emulation(
    analysis: &Analysis,
    types: Option<&TypeLibrary>,
    out_dir: &Path,
    mut options: ExportCOptions,
    vectors: &[EmulationVector],
) -> Result<ExportCReport, String> {
    if options
        .differential_vectors
        .len()
        .saturating_add(vectors.len())
        > MAX_VECTORS
    {
        return Err(format!(
            "Supply at most {MAX_VECTORS} differential vectors."
        ));
    }
    let arch = analysis.layout.architecture;
    if !vectors.is_empty() && !supports_bare_metal_export(arch) {
        return Err("Emulator-backed export requires a supported bare-metal architecture.".into());
    }
    let defaults = if vectors.is_empty() {
        BTreeMap::new()
    } else {
        bare_metal_initial_registers(analysis)
    };
    for (index, vector) in vectors.iter().enumerate() {
        let mut bytes = 0usize;
        for (address, length) in vector
            .initial_memory
            .iter()
            .map(|r| (r.address, r.bytes.len()))
            .chain(vector.output_memory.iter().map(|r| (r.address, r.length)))
        {
            validate_range(address, length)?;
            bytes = bytes.saturating_add(length);
        }
        if bytes > MAX_VECTOR_BYTES {
            return Err(format!(
                "Vector {index} exceeds {MAX_VECTOR_BYTES} memory bytes."
            ));
        }
        let address = if arch == Architecture::Thumb {
            vector.function_va & !1
        } else {
            vector.function_va
        };
        let inputs: BTreeMap<_, _> = vector
            .initial_registers
            .iter()
            .map(|(register, &value)| (bare_metal_register(arch, register), value))
            .collect();
        if inputs.len() != vector.initial_registers.len() {
            return Err(format!(
                "Vector {index} supplies more than one input for the same register."
            ));
        }
        let mut registers = defaults.clone();
        registers.extend(inputs.clone());
        let memory: Vec<_> = vector
            .initial_memory
            .iter()
            .map(|m| (m.address, m.bytes.clone()))
            .collect();
        let mmio = (!vector.mmio.is_empty())
            .then(|| MmioState::new(&vector.mmio))
            .transpose()?;
        let (result, (expected_registers, expected_memory)) = emulate_analysis_with_hooks(
            analysis,
            address,
            &registers,
            &memory,
            vector.max_steps.unwrap_or(50_000).clamp(1, 500_000),
            false,
            |emulator| emulator.set_mmio(mmio),
            |emulator| {
                let output_regs = vector
                    .output_registers
                    .iter()
                    .map(|name| {
                        let register = bare_metal_register(arch, name);
                        let value = emulator.get_reg(&register);
                        (register, value)
                    })
                    .collect();
                let output_memory = vector
                    .output_memory
                    .iter()
                    .map(|range| ExportMemory {
                        address: range.address,
                        bytes: emulator.read_memory(range.address, range.length),
                    })
                    .collect();
                (output_regs, output_memory)
            },
        )
        .map_err(|error| format!("ZIR vector {index} at 0x{address:X}: {error}"))?;
        if result.unlifted_steps != 0 || !matches!(result.stop_reason, EmuStopReason::Returned(_)) {
            return Err(format!(
                "ZIR vector {index} at 0x{address:X} stopped with {:?} and {} unlifted steps.",
                result.stop_reason, result.unlifted_steps
            ));
        }
        options.differential_vectors.push(DifferentialVector {
            function_va: address,
            initial_registers: inputs,
            initial_memory: vector.initial_memory.clone(),
            expected_return: Some(result.return_value),
            expected_registers,
            expected_memory,
            mmio: vector.mmio.clone(),
            expected_mmio_writes: result.mmio_write_log,
        });
    }
    export_compilable_c_project(analysis, types, out_dir, &options)
}

//! Implementations for the Phase 6 pure-Rust RE suite MCP tools.

#[allow(unused_imports)]
mod prelude {
    pub(super) use crate::evidence::{self, ToolResult};
    pub(super) use serde::{Deserialize, Serialize, Serializer};
    pub(super) use serde_json::{Value, json};
    pub(super) use std::collections::BTreeMap;
    pub(super) use std::path::{Path, PathBuf};
    pub(super) use std::sync::{Arc, atomic::AtomicBool};
    pub(super) use zeus_analysis::{
        analysis::Analysis,
        bindiff::diff_analyses,
        document::{Document, Selection},
        dsc_loader::DscSession,
        signatures::{SignatureRule, scan_signatures},
        workspace::Workspace,
        yara,
    };
    pub(super) use zeus_android::dex::ACC_STATIC;
    pub(super) use zeus_android::jni::jni_function_signature;
    pub(super) use zeus_arch::encode::{assemble_line, nop_sled};
    pub(super) use zeus_core::{
        arch::Architecture,
        collab::{
            CrdtLog, CrdtOp, DeobfRule, MutationKind, ProjectedState, SyncClient, git_merge3,
        },
        evidence_chain::{EvidenceChain, ExperimentBounds, NewEvidenceRecord, VerificationStatus},
        memory::AddressSpace,
        patch::PatchLayer,
        project::Annotation,
        workspace::{CrossImageXref, CrossXrefKind, ImageOrigin},
    };
    pub(super) use zeus_decompiler::{
        DecompileOptions, LocalVarOverride, SsaDecompileResult, VerifiedDeobfOverrides,
        add_prototype_fingerprints, decompile_ssa_with_deobf, decompile_ssa_with_options,
        decompile_zir_function,
    };
    pub(super) use zeus_dynamic::{
        ExecutionTrace, GdbRspClient, Interval, PersistedTraceOverlay, RecoveredJniMethod,
        TaintSource, UnpackConfig, ZirEmulator, analyze_intervals, analyze_taint_on_analysis,
        analyze_trace_hotspots, decode_g_packet, devirtualize_from_traces_layered,
        emulate_analysis_function_with_loader, emulate_analysis_function_with_modules,
        emulate_analysis_with_hooks, emulate_workspace_function, explore_and_devirtualize_layered,
        import_jsonl_trace, import_pc_list_trace, lift_analysis_function,
        lift_exception_driven_cfg, load_windows_dependencies_with_search, load_windows_modules,
        native_platform_info, parse_target_xml_registers, record_function_trace,
        recover_il2cpp_init_registration, recover_jni_register_natives, resolve_elf_ifunc_via_emu,
        unpack_binary_via_emu,
    };
    pub(super) use zeus_firmware::{
        chi_square, decompile_dtb_to_dts, extract_recursive, triage_bytes,
    };
    pub(super) use zeus_formats::{
        patch_export::{export_patched_source, preview_patched_source},
        rebuild::{RebuildOptions, rebuild_unpacked_binary_with_options},
        swift_demangle::{SwiftParamType, parse_swift_symbol},
    };
    pub(super) use zeus_ir::deobf::{DeobfConfig, ZirTransform, deobfuscate_function};
    pub(super) use zeus_ir::mba::{
        MbaConfig, format_mba_expr, parse_mba_expr, simplify_mba_expr,
        simplify_mba_in_function_with_mem,
    };
    pub(super) use zeus_ir::smt::{SolverConfig, parse_bv_predicates_shared, prove_predicate};
    pub(super) use zeus_ir::{ZirFunction, infer_entry_arity, optimize, to_ssa};
    pub(super) use zeus_script::{
        DEFAULT_FUEL, PluginCapability, PluginManifest, PluginRegistry, PluginResourceLimits,
        PluginRole, PluginRunResult, ScriptMutation, TrustedKeyRing, WasmPlugin, WasmPluginHost,
        ZEUS_PLUGIN_ABI_VERSION, ZeusScript, build_analysis_from_loader_image,
        default_official_signer, run_ipc_decryptor, run_ipc_plugin_with_context,
        run_wasm_decryptor, serialize_manifest_json, sign_plugin_dir, verify_plugin_dir,
    };
    pub(super) use zeus_types::pack::{self, PackTarget};
    pub(super) use zeus_types::{
        CallingConvention, Field, FunctionSignature, TypeKind, TypeLibrary, compute_layout,
        default_convention, param_registers, parse_objc_block_signature,
        parse_objc_method_signature, parse_objc_type_encoding,
        synthesize_objc_stub_signature_from_selector,
    };
}

mod collab_plugins;
mod decompile;
mod deobf;
mod dynamic_tools;
mod static_tools;
mod workspace_managed;

use collab_plugins::apply_script_mutations_shared;
pub(crate) use collab_plugins::*;
use decompile::DecompileLines;
pub(crate) use decompile::*;
pub(crate) use deobf::*;
pub(crate) use dynamic_tools::*;
pub(crate) use static_tools::*;
use workspace_managed::populate_managed_types;
pub(crate) use workspace_managed::*;

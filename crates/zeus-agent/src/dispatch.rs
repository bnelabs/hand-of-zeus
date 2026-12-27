#![forbid(unsafe_code)]
//! Domain-grouped MCP tool routing classification and concurrency locking hints.
//! Separates pure read-only queries (which execute under a shared `RwLock::read` guard in HTTP
//! transport) from mutating or cache-populating calls (which require `RwLock::write`).

use serde_json::Value;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ToolDomain {
    CoreNavigation,
    Decompilation,
    SignaturesAndTypes,
    DynamicAndEmulation,
    FirmwareAndEcu,
    ManagedAndMobile,
    CollabAndPlugins,
    WorkspaceAndDsc,
}

#[allow(dead_code)]
pub(crate) fn classify_tool(name: &str) -> ToolDomain {
    match name {
        "zeus_open" | "zeus_overview" | "zeus_triage" | "zeus_status" | "zeus_list"
        | "zeus_artifact" | "zeus_function" | "zeus_bytes" | "zeus_references"
        | "zeus_call_path" | "zeus_remap" | "zeus_note" | "zeus_save_findings"
        | "zeus_gui_session" => ToolDomain::CoreNavigation,
        "zeus_decompile_ssa"
        | "zeus_decompile_ssa_batch"
        | "zeus_deobf"
        | "zeus_certify"
        | "zeus_verify"
        | "zeus_export_c" => ToolDomain::Decompilation,
        "zeus_yara" | "zeus_signatures" | "zeus_types" | "zeus_diff" | "zeus_metadata" => {
            ToolDomain::SignaturesAndTypes
        }
        "zeus_emulate" | "zeus_taint" | "zeus_patch" | "zeus_debug_info" | "zeus_debug_gdb"
        | "zeus_debug_dump" | "zeus_probe" | "zeus_ttd" => ToolDomain::DynamicAndEmulation,
        "zeus_firmware_extract"
        | "zeus_banks"
        | "zeus_map_bank"
        | "zeus_sleigh_compile"
        | "zeus_ecu" => ToolDomain::FirmwareAndEcu,
        "zeus_managed" => ToolDomain::ManagedAndMobile,
        "zeus_script" | "zeus_collab" | "zeus_plugin" => ToolDomain::CollabAndPlugins,
        "zeus_workspace" | "zeus_dsc" => ToolDomain::WorkspaceAndDsc,
        _ => ToolDomain::CoreNavigation,
    }
}

/// Returns `true` when `name` with `arguments` can execute concurrently under `RwLock::read` on an
/// already opened `Session` without mutating case state, draft annotations, or decoded layout.
pub(crate) fn is_read_only_tool(name: &str, arguments: &Value) -> bool {
    match name {
        "zeus_status"
        | "zeus_overview"
        | "zeus_triage"
        | "zeus_list"
        | "zeus_artifact"
        | "zeus_bytes"
        | "zeus_call_path"
        | "zeus_yara"
        | "zeus_banks"
        | "zeus_debug_info"
        | "zeus_decompile_ssa"
        | "zeus_decompile_ssa_batch"
        | "zeus_function" => true,
        "zeus_dsc" => matches!(
            arguments["action"].as_str(),
            Some(
                "info"
                    | "list"
                    | "index_stats"
                    | "query_symbol"
                    | "query_selector"
                    | "query_protocol"
            )
        ),
        "zeus_open" => arguments["action"].as_str() == Some("list"),
        "zeus_gui_session" => matches!(
            arguments["action"].as_str(),
            Some("session_info" | "get_selection")
        ),
        "zeus_certify" => !arguments["location"]
            .as_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("all")),
        "zeus_references" => arguments["direction"].as_str() != Some("outgoing"),
        _ => false,
    }
}

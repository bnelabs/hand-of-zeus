#![forbid(unsafe_code)]
//! Auto-configuration for local MCP clients (`zeus-headless mcp setup` / `mcp status`).

use crate::{CliOutput, InputKind, Launch, ToolProfileSet, mcp_executable};
use serde_json::{Map, Value, json};
use std::{
    ffi::OsString,
    fs,
    io::Write,
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum McpClient {
    ClaudeCode,
    Cursor,
    ClaudeDesktop,
    OpenCode,
}

impl McpClient {
    const ALL: [Self; 4] = [
        Self::ClaudeCode,
        Self::Cursor,
        Self::ClaudeDesktop,
        Self::OpenCode,
    ];

    fn parse_list(spec: &str) -> Result<Vec<Self>, String> {
        let mut out = Vec::new();
        for part in spec.split(',') {
            let trimmed = part.trim().to_ascii_lowercase();
            if trimmed.is_empty() {
                continue;
            }
            match trimmed.as_str() {
                "all" => {
                    for c in Self::ALL {
                        if !out.contains(&c) {
                            out.push(c);
                        }
                    }
                }
                "claude-code" | "claude_code" => push_unique(&mut out, Self::ClaudeCode),
                "cursor" => push_unique(&mut out, Self::Cursor),
                "claude-desktop" | "claude_desktop" => push_unique(&mut out, Self::ClaudeDesktop),
                "opencode" => push_unique(&mut out, Self::OpenCode),
                other => {
                    return Err(format!(
                        "Unknown MCP client '{other}'. Use claude-code, cursor, claude-desktop, opencode, or all."
                    ));
                }
            }
        }
        if out.is_empty() {
            return Err("Specify at least one MCP client for --client.".into());
        }
        Ok(out)
    }

    fn id(self) -> &'static str {
        match self {
            Self::ClaudeCode => "claude-code",
            Self::Cursor => "cursor",
            Self::ClaudeDesktop => "claude-desktop",
            Self::OpenCode => "opencode",
        }
    }

    fn config_path(self, home: &Path) -> PathBuf {
        match self {
            Self::ClaudeCode => home.join(".claude.json"),
            Self::Cursor => home.join(".cursor").join("mcp.json"),
            Self::ClaudeDesktop => {
                if cfg!(target_os = "macos") {
                    home.join("Library")
                        .join("Application Support")
                        .join("Claude")
                        .join("claude_desktop_config.json")
                } else if cfg!(target_os = "windows") {
                    if let Some(appdata) = std::env::var_os("APPDATA")
                        && home == resolve_home_dir().as_path()
                    {
                        return PathBuf::from(appdata)
                            .join("Claude")
                            .join("claude_desktop_config.json");
                    }
                    home.join("AppData")
                        .join("Roaming")
                        .join("Claude")
                        .join("claude_desktop_config.json")
                } else {
                    home.join(".config")
                        .join("Claude")
                        .join("claude_desktop_config.json")
                }
            }
            Self::OpenCode => home.join(".config").join("opencode").join("opencode.json"),
        }
    }

    fn entry_pointer(self) -> &'static str {
        match self {
            Self::OpenCode => "/mcp/zeus",
            Self::ClaudeCode | Self::Cursor | Self::ClaudeDesktop => "/mcpServers/zeus",
        }
    }
}

fn push_unique<T: PartialEq>(vec: &mut Vec<T>, item: T) {
    if !vec.contains(&item) {
        vec.push(item);
    }
}

fn resolve_home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

pub(crate) fn run_mcp_cli(mut args: impl Iterator<Item = OsString>) -> Result<CliOutput, String> {
    let sub = args
        .next()
        .ok_or("Usage: zeus-headless mcp <setup|status> [OPTIONS]")?;
    let sub_str = sub
        .to_str()
        .ok_or("Expected UTF-8 subcommand for `mcp` (setup or status).")?;
    match sub_str {
        "setup" => run_setup(args),
        "status" => run_status(args),
        other => Err(format!(
            "Unknown mcp subcommand '{other}'. Use `setup` or `status`."
        )),
    }
}

fn run_status(mut args: impl Iterator<Item = OsString>) -> Result<CliOutput, String> {
    let mut config_dir: Option<PathBuf> = None;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--config-dir") => {
                let val = args
                    .next()
                    .ok_or("Supply a directory path after --config-dir.")?;
                config_dir = Some(PathBuf::from(val));
            }
            Some(other) => {
                return Err(format!(
                    "Unknown mcp status option '{other}'. Usage: zeus-headless mcp status [--config-dir DIR]"
                ));
            }
            None => return Err("Expected UTF-8 argument for mcp status.".into()),
        }
    }
    let home = config_dir.unwrap_or_else(resolve_home_dir);
    let clients: Vec<Value> = McpClient::ALL
        .iter()
        .map(|&client| {
            let path = client.config_path(&home);
            let exists = path.is_file();
            let configured = if exists {
                fs::read_to_string(&path)
                    .ok()
                    .and_then(|text| serde_json::from_str::<Value>(&text).ok())
                    .and_then(|doc| doc.pointer(client.entry_pointer()).cloned())
            } else {
                None
            };
            json!({
                "client": client.id(),
                "path": path.display().to_string(),
                "file_exists": exists,
                "configured": configured.is_some(),
                "entry": configured,
            })
        })
        .collect();
    Ok(CliOutput::Json(json!({
        "config_root": home.display().to_string(),
        "clients": clients,
    })))
}

fn run_setup(mut args: impl Iterator<Item = OsString>) -> Result<CliOutput, String> {
    let mut clients = McpClient::ALL.to_vec();
    let mut tools_spec: Option<String> = None;
    let mut store: Option<PathBuf> = None;
    let mut use_cache = false;
    let mut gui_socket: Option<PathBuf> = None;
    let mut dry_run = false;
    let mut config_dir: Option<PathBuf> = None;
    let mut input: Option<PathBuf> = None;
    let mut options = true;

    while let Some(arg) = args.next() {
        if options && arg == "--" {
            options = false;
            continue;
        }
        if options {
            match arg.to_str() {
                Some("--client") => {
                    let val = args
                        .next()
                        .ok_or("Supply client name(s) after --client.")?
                        .into_string()
                        .map_err(|_| "Expected UTF-8 value after --client.".to_string())?;
                    clients = McpClient::parse_list(&val)?;
                }
                Some("--tools") => {
                    let val = args
                        .next()
                        .ok_or("Supply profile list after --tools.")?
                        .into_string()
                        .map_err(|_| "Expected UTF-8 value after --tools.".to_string())?;
                    let _ = ToolProfileSet::parse(&val)?;
                    tools_spec = Some(val);
                }
                Some("--store") => {
                    let val = args.next().ok_or("Supply directory path after --store.")?;
                    store = Some(PathBuf::from(val));
                }
                Some("--cache") => {
                    use_cache = true;
                }
                Some("--gui-socket") => {
                    let val = args
                        .next()
                        .ok_or("Supply socket path after --gui-socket.")?;
                    gui_socket = Some(PathBuf::from(val));
                }
                Some("--dry-run") => {
                    dry_run = true;
                }
                Some("--config-dir") => {
                    let val = args
                        .next()
                        .ok_or("Supply directory path after --config-dir.")?;
                    config_dir = Some(PathBuf::from(val));
                }
                Some(flag) if flag.starts_with('-') => {
                    return Err(format!(
                        "Unknown mcp setup option '{flag}'. Usage: zeus-headless mcp setup [--client ...] [--tools ...] [--store DIR] [--cache] [--gui-socket PATH] [--dry-run] [--config-dir DIR] [--] [INPUT]"
                    ));
                }
                _ if input.is_none() => {
                    input = Some(PathBuf::from(arg));
                }
                _ => {
                    return Err("Unexpected positional argument for mcp setup.".into());
                }
            }
        } else if input.is_none() {
            input = Some(PathBuf::from(arg));
        } else {
            return Err("Unexpected positional argument for mcp setup.".into());
        }
    }

    let executable = std::env::current_exe()
        .map_err(|error| format!("Could not locate Hand of Zeus. {error}"))?;
    let executable = mcp_executable(executable);
    let executable_str = executable
        .to_str()
        .ok_or("The executable path cannot be represented as UTF-8 text.")?
        .to_owned();

    let tools = match tools_spec.as_deref() {
        Some(spec) => ToolProfileSet::parse(spec)?,
        None => ToolProfileSet::core(),
    };
    let launch = Launch {
        input: input
            .map(std::path::absolute)
            .transpose()
            .map_err(|e| format!("Could not resolve input path: {e}"))?,
        kind: InputKind::Auto,
        raw: None,
        output_dir: None,
        store: store
            .map(std::path::absolute)
            .transpose()
            .map_err(|e| format!("Could not resolve store path: {e}"))?,
        use_cache,
        tools,
        gui_socket,
        max_message_bytes: None,
        packs_dir: None,
    };
    let launch_args: Vec<String> = launch
        .args()
        .into_iter()
        .map(|s| {
            s.into_string()
                .map_err(|_| "Launch arguments contain non-UTF-8 paths.".to_string())
        })
        .collect::<Result<Vec<_>, _>>()?;

    let home = config_dir.unwrap_or_else(resolve_home_dir);
    let mut results = Vec::with_capacity(clients.len());
    for client in clients {
        let path = client.config_path(&home);
        let existed = path.is_file();
        let mut root = if existed {
            let text = fs::read_to_string(&path)
                .map_err(|e| format!("Failed reading '{}': {e}", path.display()))?;
            if text.trim().is_empty() {
                Value::Object(Map::new())
            } else {
                let parsed: Value = serde_json::from_str(&text)
                    .map_err(|e| format!("Invalid JSON in '{}': {e}", path.display()))?;
                if !parsed.is_object() {
                    return Err(format!(
                        "Expected top-level JSON object in '{}'.",
                        path.display()
                    ));
                }
                parsed
            }
        } else {
            Value::Object(Map::new())
        };

        let entry = merge_client_entry(client, &mut root, &executable_str, &launch_args)?;
        if !dry_run {
            write_json_atomic(&path, &root)?;
        }
        results.push(json!({
            "client": client.id(),
            "path": path.display().to_string(),
            "existed": existed,
            "written": !dry_run,
            "entry": entry,
        }));
    }

    Ok(CliOutput::Json(json!({
        "dry_run": dry_run,
        "executable": executable_str,
        "args": launch_args,
        "tools_profile": launch.tools.label(),
        "clients": results,
    })))
}

fn merge_client_entry(
    client: McpClient,
    root: &mut Value,
    executable: &str,
    args: &[String],
) -> Result<Value, String> {
    let root_obj = root
        .as_object_mut()
        .ok_or("Config root must be a JSON object.")?;
    match client {
        McpClient::ClaudeCode | McpClient::Cursor | McpClient::ClaudeDesktop => {
            let servers = root_obj
                .entry("mcpServers")
                .or_insert_with(|| Value::Object(Map::new()));
            let servers_obj = servers
                .as_object_mut()
                .ok_or("Existing `mcpServers` field is not a JSON object.")?;
            let entry = json!({
                "command": executable,
                "args": args,
            });
            servers_obj.insert("zeus".into(), entry.clone());
            Ok(entry)
        }
        McpClient::OpenCode => {
            let mcp = root_obj
                .entry("mcp")
                .or_insert_with(|| Value::Object(Map::new()));
            let mcp_obj = mcp
                .as_object_mut()
                .ok_or("Existing `mcp` field is not a JSON object.")?;
            let mut command = Vec::with_capacity(1 + args.len());
            command.push(executable.to_owned());
            command.extend(args.iter().cloned());
            let entry = json!({
                "type": "local",
                "command": command,
                "enabled": true,
            });
            mcp_obj.insert("zeus".into(), entry.clone());
            Ok(entry)
        }
    }
}

fn write_json_atomic(path: &Path, doc: &Value) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|e| format!("Could not create directory '{}': {e}", parent.display()))?;
    let mut encoded =
        serde_json::to_vec_pretty(doc).map_err(|e| format!("Failed serializing JSON: {e}"))?;
    encoded.push(b'\n');
    let mut tmp = tempfile::NamedTempFile::new_in(parent)
        .map_err(|e| format!("Could not create temp file in '{}': {e}", parent.display()))?;
    tmp.write_all(&encoded)
        .and_then(|_| tmp.as_file().sync_all())
        .map_err(|e| format!("Could not write '{}': {e}", path.display()))?;
    tmp.persist(path)
        .map_err(|e| format!("Could not persist '{}': {e}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_setup_dry_run_and_config_dir_preserve_existing_entries() {
        let dir = tempfile::tempdir().expect("tempdir");
        let claude_path = dir.path().join(".claude.json");
        fs::write(
            &claude_path,
            r#"{"theme":"dark","mcpServers":{"other":{"command":"echo"}}}"#,
        )
        .unwrap();

        let dry = run_setup(
            [
                "--client",
                "all",
                "--tools",
                "core,ecu",
                "--config-dir",
                dir.path().to_str().unwrap(),
                "--dry-run",
            ]
            .into_iter()
            .map(OsString::from),
        )
        .expect("dry run");
        let CliOutput::Json(dry_val) = dry else {
            panic!("expected json");
        };
        assert_eq!(dry_val["dry_run"], true);
        assert_eq!(dry_val["clients"].as_array().unwrap().len(), 4);
        assert!(!dir.path().join(".cursor/mcp.json").exists());

        let applied = run_setup(
            [
                "--client",
                "claude-code,cursor,claude-desktop,opencode",
                "--tools",
                "core,ecu",
                "--config-dir",
                dir.path().to_str().unwrap(),
            ]
            .into_iter()
            .map(OsString::from),
        )
        .expect("apply setup");
        let CliOutput::Json(app_val) = applied else {
            panic!("expected json");
        };
        assert_eq!(app_val["dry_run"], false);

        let claude_doc: Value =
            serde_json::from_str(&fs::read_to_string(&claude_path).unwrap()).unwrap();
        assert_eq!(claude_doc["theme"], "dark");
        assert_eq!(claude_doc["mcpServers"]["other"]["command"], "echo");
        assert!(claude_doc["mcpServers"]["zeus"]["args"].is_array());

        let opencode_doc: Value = serde_json::from_str(
            &fs::read_to_string(dir.path().join(".config/opencode/opencode.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(opencode_doc["mcp"]["zeus"]["type"], "local");
        assert_eq!(opencode_doc["mcp"]["zeus"]["enabled"], true);

        let status = run_status(
            ["--config-dir", dir.path().to_str().unwrap()]
                .into_iter()
                .map(OsString::from),
        )
        .expect("status");
        let CliOutput::Json(st_val) = status else {
            panic!("expected json");
        };
        assert!(
            st_val["clients"]
                .as_array()
                .unwrap()
                .iter()
                .all(|c| c["configured"] == true)
        );
    }
}

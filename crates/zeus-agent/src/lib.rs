#![recursion_limit = "256"]

pub mod certify;
mod dispatch;
mod ecu_hil;
mod ecu_rehost;
mod ecu_tools;
mod ecu_vehicle;
pub mod gui_bridge;
pub use ecu_tools::{EcuForensicsPaths, EcuForensicsSources};
mod evidence;
pub mod export_c;
mod iot_tools;
mod ipcf;
mod ivi_clients;
pub mod mcp;
pub mod mcp_http;
mod mcp_setup;
pub mod packs;
mod report;
mod session;
pub use session::Session;
mod suite_tools;
mod sweep;
mod tee_tools;
mod telecom_tools;
pub mod triage;
mod update_cli;
mod verify;

use serde_json::{Value, json};
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    process::ExitCode,
};
use zeus_analysis::document::{file_title, is_project};
use zeus_core::ByteSource;
use zeus_formats::artifact::Comparison;
use zeus_script::{DEFAULT_FUEL, WasmPlugin, ZeusScript};

pub const USAGE: &str = "\
       zeus --mcp [--tools PROFILES] [--gui-socket PATH] [--max-message-bytes N] [--file | --project | --firmware] [--raw ARCH:BASE[:ENDIAN]] [--output-dir DIRECTORY] [--store DIR] [--cache] [--] [INPUT]
       zeus --mcp-http 127.0.0.1:PORT [--allow-non-loopback] [--tools PROFILES] [--gui-socket PATH] [--file | --project | --firmware] [--raw ARCH:BASE[:ENDIAN]] [--output-dir DIRECTORY] [--store DIR] [--cache] [--] [INPUT]";
pub const CLI_USAGE: &str = "\
       zeus inspect [--file | --project | --firmware] [--raw ARCH:BASE[:ENDIAN]] [--] [INPUT]
       zeus triage [--store DIR] [--cache] [--json] [--file | --project | --firmware] [--raw ARCH:BASE[:ENDIAN]] [--] INPUT
       zeus decompile [--store DIR] [--cache] [--json] [--file | --project | --firmware] [--raw ARCH:BASE[:ENDIAN]] [--] INPUT VA
       zeus certify INPUT <VA|all> [--count N] [--steps N] [--workers auto|N] [--json] [--unsafe-host-exec]
       zeus index --output NEW.zeusdb [--file | --project | --firmware] [--raw ARCH:BASE[:ENDIAN]] [--] [INPUT]
       zeus sweep [--workers auto|N] [--deadline-ms MS] [--output OUT.tsv] [--emit-code] [--lazy] [--store DIR] [--cache] [--force] [--file | --project | --firmware] [--raw ARCH:BASE[:ENDIAN]] [--] INPUT
       zeus compare BEFORE AFTER
       zeus tools [--tools PROFILES]
       zeus tool TOOL [--args JSON] [--file | --project | --firmware] [--raw ARCH:BASE[:ENDIAN]] [--] [INPUT]
       zeus mcp <setup|status> [--client claude-code|cursor|claude-desktop|opencode|all] [--tools PROFILES] [--store DIR] [--cache] [--gui-socket PATH] [--dry-run] [--config-dir DIR] [--] [INPUT]
       zeus run SCRIPT [--func NAME] [--file | --project | --firmware] [--] [INPUT]
       zeus report [--format sarif|markdown] [--file | --project | --firmware] [--] [INPUT]
       zeus export-c --out DIR [--verify-compile] [--function VA] [--expand-callees] [--vectors FILE | --expected-vectors FILE] [--file | --project] [--raw ARCH:BASE[:ENDIAN]] [--] [INPUT]
       zeus ecu <triage|parse-bus|mdf4-channels|frame-re|correlate|maps|autosar|sda-resolve> [--capture PATH] [--baseline PATH] [--dbc PATH] [--arxml PATH] [--ldf PATH] [--eds PATH] [--group N --channel NAME_OR_INDEX] [--odx PATH] [--a2l PATH] [--export-a2l PATH] [--view VIEW --offset N --limit N] [--interp-helpers VA,VA] [--xcp-can MASTER,SLAVE] [--ccp-can MASTER,SLAVE] [--can-channel N] [--ccp-byte-order little|big] [--file | --project | --firmware] [--raw ARCH:BASE[:ENDIAN]] [--] [INPUT]
       zeus ecu svd-mmio [--svd PATH] [--location VA] [--offset N --limit N] [--] INPUT
       zeus ecu verify-handler --location VA --vectors PATH [--mmio-reads JSON] [--expected-mmio-writes JSON] [--] INPUT
       zeus ecu export-harness --expected-vectors PATH --output DIR [--svd PATH] [--] INPUT
       zeus ecu assemble-flash --manifest PATH --project NEW.zeusdb
       zeus ecu ovc-overlay --project PATH.zeusdb [--core NAME] [--block N --enabled true|false] [--address VA --length N]
       zeus ecu soc-ipc-graph --project PATH.zeusdb [--core NAME] [--view edges|accesses|regions|cores|diagnostics|sources|extents|observations] [--offset N --limit N]
       zeus ecu android-ota --image PAYLOAD [--partition NAME --base IMAGE --output NEW_IMAGE]
       zeus ecu android-super --image SUPER [--slot N] [--view partitions|extents] [--partition NAME --output NEW_IMAGE]
       zeus ecu android-avb --image VBMETA_OR_PARTITION [--trusted-key-sha256 HASH] [--partition NAME --base IMAGE]
       zeus ecu ivi-services --manifest PATH [--view services|clients|observations]
       zeus ecu ipcf-snapshot --manifest PATH [--offset N --limit N]
       zeus iot <inspect|unpack|esp32-diff|esp32-nvs|rtos|functions|rootfs-index|rootfs-query|dataflow|proto-dissect|proto-correlate|proto-parity> ...
       zeus metadata [--file | --project | --firmware] [--] [INPUT]
       zeus siggen INPUT... --output PACK.zsigpack [--header HEADER.h]
       zeus siggen --match PACK.zsigpack [--apply] [--min-confidence F] [--save-project NEW.zeusdb] [--] INPUT
       zeus pack build-til --arch ARCH --bits BITS --format FORMAT [--convention CONV] [--endian little|big] [--name NAME] --output OUT.ztil [--force] HEADER.h...
       zeus pack list [--packs DIR]
       zeus pack apply [--packs DIR] [--min-confidence F] [--] INPUT
       zeus debug info
       zeus debug gdb HOST:PORT [--regs] [--mem HEX:LEN] [--step] [--endian little|big]
       zeus plugin <list|install|enable|disable|verify|sign|run> ...
       zeus sync [--listen 127.0.0.1:23457] [--token SECRET] [--persist-dir DIR] [--self-test]
       zeus update [--check] [--yes] [--force] [--source auto|github|gitlab] [--json]";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ToolProfileSet {
    pub core: bool,
    pub ecu: bool,
    pub iot: bool,
    pub dynamic: bool,
    pub managed: bool,
    pub workspace: bool,
}

impl Default for ToolProfileSet {
    fn default() -> Self {
        Self::core()
    }
}

impl ToolProfileSet {
    pub const fn core() -> Self {
        Self {
            core: true,
            ecu: false,
            iot: false,
            dynamic: false,
            managed: false,
            workspace: false,
        }
    }

    pub const fn all() -> Self {
        Self {
            core: true,
            ecu: true,
            iot: true,
            dynamic: true,
            managed: true,
            workspace: true,
        }
    }

    pub fn parse(spec: &str) -> Result<Self, String> {
        let mut set = Self {
            core: false,
            ecu: false,
            iot: false,
            dynamic: false,
            managed: false,
            workspace: false,
        };
        let mut any = false;
        for part in spec.split(',') {
            let trimmed = part.trim().to_ascii_lowercase();
            if trimmed.is_empty() {
                continue;
            }
            any = true;
            match trimmed.as_str() {
                "core" => set.core = true,
                "ecu" => set.ecu = true,
                "iot" => set.iot = true,
                "dynamic" => set.dynamic = true,
                "managed" => set.managed = true,
                "workspace" => set.workspace = true,
                "all" => return Ok(Self::all()),
                other => {
                    return Err(format!(
                        "Unknown tool profile '{other}'. Use core, ecu, iot, dynamic, managed, workspace, or all."
                    ));
                }
            }
        }
        if !any {
            return Err("Specify at least one tool profile after --tools.".into());
        }
        Ok(set)
    }

    pub fn is_all(&self) -> bool {
        self.core && self.ecu && self.iot && self.dynamic && self.managed && self.workspace
    }

    pub fn label(&self) -> String {
        if self.is_all() {
            return "all".into();
        }
        let mut parts = Vec::new();
        if self.core {
            parts.push("core");
        }
        if self.ecu {
            parts.push("ecu");
        }
        if self.iot {
            parts.push("iot");
        }
        if self.dynamic {
            parts.push("dynamic");
        }
        if self.managed {
            parts.push("managed");
        }
        if self.workspace {
            parts.push("workspace");
        }
        if parts.is_empty() {
            "none".into()
        } else {
            parts.join(",")
        }
    }

    pub fn contains_tool(&self, name: &str) -> bool {
        if self.is_all() {
            return TOOLS.contains(&name);
        }
        tool_matches_profiles(name, *self)
    }
}

#[derive(Debug, Default)]
pub struct Launch {
    pub input: Option<PathBuf>,
    pub kind: InputKind,
    pub raw: Option<zeus_core::arch::RawOptions>,
    pub output_dir: Option<PathBuf>,
    pub store: Option<PathBuf>,
    pub use_cache: bool,
    pub tools: ToolProfileSet,
    pub gui_socket: Option<PathBuf>,
    pub max_message_bytes: Option<usize>,
    pub packs_dir: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum InputKind {
    #[default]
    Auto,
    File,
    Project,
    Firmware,
}

fn parse_raw_flag(spec: &str) -> Result<zeus_core::arch::RawOptions, String> {
    let mut parts = spec.split(':');
    let arch_str = parts
        .next()
        .ok_or("Supply --raw ARCH:BASE[:ENDIAN] (e.g. --raw ebpf:0x1000:little).")?;
    let base_str = parts
        .next()
        .ok_or("Supply --raw ARCH:BASE[:ENDIAN] (e.g. --raw ebpf:0x1000:little).")?;
    let endian_str = parts.next();
    if parts.next().is_some() {
        return Err("Invalid --raw format; expected ARCH:BASE[:ENDIAN].".into());
    }
    let architecture = zeus_core::arch::Architecture::from_name(arch_str)
        .ok_or_else(|| format!("Unknown architecture '{arch_str}' in --raw."))?;
    let base = if let Some(hex) = base_str
        .strip_prefix("0x")
        .or_else(|| base_str.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16)
    } else {
        base_str.parse::<u64>()
    }
    .map_err(|_| format!("Invalid base address '{base_str}' in --raw."))?;
    let endian = match endian_str.map(|s| s.to_ascii_lowercase()).as_deref() {
        None => None,
        Some("little" | "le") => Some(zeus_core::arch::Endian::Little),
        Some("big" | "be") => Some(zeus_core::arch::Endian::Big),
        Some(other) => {
            return Err(format!(
                "Unknown endian '{other}' in --raw (use little or big)."
            ));
        }
    };
    Ok(zeus_core::arch::RawOptions {
        architecture,
        base,
        endian,
    })
}

impl Launch {
    fn args(&self) -> Vec<OsString> {
        let mut args = vec!["--mcp".into()];
        match self.kind {
            InputKind::Auto => {}
            InputKind::File => args.push("--file".into()),
            InputKind::Project => args.push("--project".into()),
            InputKind::Firmware => args.push("--firmware".into()),
        }
        if let Some(raw) = self.raw {
            let endian_suffix = match raw.endian {
                Some(zeus_core::arch::Endian::Little) => ":little",
                Some(zeus_core::arch::Endian::Big) => ":big",
                None => "",
            };
            args.extend([
                "--raw".into(),
                format!(
                    "{}:0x{:X}{endian_suffix}",
                    raw.architecture.label(),
                    raw.base
                )
                .into(),
            ]);
        }
        if let Some(dir) = &self.output_dir {
            args.extend(["--output-dir".into(), dir.as_os_str().into()]);
        }
        if let Some(dir) = &self.store {
            args.extend(["--store".into(), dir.as_os_str().into()]);
        }
        if self.use_cache {
            args.push("--cache".into());
        }
        if self.tools != ToolProfileSet::core() {
            args.extend(["--tools".into(), self.tools.label().into()]);
        }
        if let Some(sock) = &self.gui_socket {
            args.extend(["--gui-socket".into(), sock.as_os_str().into()]);
        }
        if let Some(max_bytes) = self.max_message_bytes {
            args.extend(["--max-message-bytes".into(), max_bytes.to_string().into()]);
        }
        if let Some(dir) = &self.packs_dir {
            args.extend(["--packs".into(), dir.as_os_str().into()]);
        }
        if let Some(input) = &self.input {
            args.extend(["--".into(), input.as_os_str().into()]);
        }
        args
    }

    pub(crate) fn effective_store_dir(&self) -> Option<PathBuf> {
        if let Some(dir) = &self.store {
            return Some(dir.clone());
        }
        if self.use_cache {
            return Some(zeus_core::db::ZeusStore::default_cache_dir());
        }
        std::env::var_os("ZEUS_STORE")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    }

    pub(crate) fn effective_gui_socket(&self) -> Option<PathBuf> {
        self.gui_socket.clone().or_else(|| {
            std::env::var_os("ZEUS_GUI_SOCKET")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
    }

    fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Self, String> {
        let mut launch = Self::default();
        let mut tools_set = false;
        let mut options = true;
        while let Some(arg) = args.next() {
            if options && arg == "--" {
                options = false;
            } else if options && launch.kind == InputKind::Auto && arg == "--firmware" {
                launch.kind = InputKind::Firmware;
            } else if options && launch.kind == InputKind::Auto && arg == "--project" {
                launch.kind = InputKind::Project;
            } else if options && launch.kind == InputKind::Auto && arg == "--file" {
                launch.kind = InputKind::File;
            } else if options && arg == "--raw" && launch.raw.is_none() {
                let raw_val = args
                    .next()
                    .ok_or("Supply ARCH:BASE[:ENDIAN] after --raw.")?;
                let raw_text = raw_val
                    .into_string()
                    .map_err(|_| "Expected UTF-8 text after --raw.".to_string())?;
                launch.raw = Some(parse_raw_flag(&raw_text)?);
            } else if options && arg == "--output-dir" && launch.output_dir.is_none() {
                let dir = args
                    .next()
                    .ok_or("Give --output-dir an existing directory.")?;
                let dir = std::fs::canonicalize(&dir)
                    .map_err(|error| format!("Could not open the findings folder. {error}"))?;
                if !dir.is_dir() {
                    return Err("Choose a directory for the findings.".into());
                }
                launch.output_dir = Some(dir);
            } else if options && arg == "--store" && launch.store.is_none() {
                let dir = args
                    .next()
                    .ok_or("Supply a directory path after --store.")?;
                launch.store = Some(PathBuf::from(dir));
            } else if options && arg == "--packs" && launch.packs_dir.is_none() {
                let dir = args
                    .next()
                    .ok_or("Supply a directory path after --packs.")?;
                launch.packs_dir = Some(PathBuf::from(dir));
            } else if options && arg == "--cache" {
                launch.use_cache = true;
            } else if options && arg == "--tools" {
                let val = args
                    .next()
                    .ok_or("Supply profile list after --tools (e.g. core,ecu or all).")?
                    .into_string()
                    .map_err(|_| "Expected UTF-8 text after --tools.".to_string())?;
                launch.tools = ToolProfileSet::parse(&val)?;
                tools_set = true;
            } else if options && arg == "--gui-socket" && launch.gui_socket.is_none() {
                let val = args
                    .next()
                    .ok_or("Supply a socket path after --gui-socket.")?;
                launch.gui_socket = Some(PathBuf::from(val));
            } else if options && arg == "--max-message-bytes" && launch.max_message_bytes.is_none()
            {
                let val = args
                    .next()
                    .ok_or("Supply a byte limit after --max-message-bytes.")?
                    .into_string()
                    .map_err(|_| "Expected UTF-8 integer after --max-message-bytes.".to_string())?;
                let parsed = val
                    .parse::<usize>()
                    .map_err(|_| format!("Invalid --max-message-bytes value '{val}'."))?;
                if parsed < 4096 {
                    return Err("--max-message-bytes must be at least 4096.".into());
                }
                launch.max_message_bytes = Some(parsed);
            } else if launch.input.is_none()
                && (!options || !arg.to_string_lossy().starts_with('-'))
            {
                launch.input = Some(PathBuf::from(arg));
            } else {
                return Err(USAGE.trim_start().into());
            }
        }
        if !tools_set
            && let Ok(env_tools) = std::env::var("ZEUS_MCP_TOOLS")
            && !env_tools.trim().is_empty()
        {
            launch.tools = ToolProfileSet::parse(&env_tools)?;
        }
        if launch.input.is_none() && matches!(launch.kind, InputKind::Project | InputKind::File) {
            return Err("Supply the input to open.".into());
        }
        Ok(launch)
    }

    fn project(&self) -> Option<&Path> {
        self.input.as_deref().filter(|path| {
            self.kind == InputKind::Project || (self.kind == InputKind::Auto && is_project(path))
        })
    }
}

pub fn configuration(
    input: Option<&Path>,
    kind: InputKind,
    output_dir: Option<&Path>,
) -> Result<String, String> {
    let executable = std::env::current_exe()
        .map_err(|error| format!("Could not locate Hand of Zeus. {error}"))?;
    let executable = mcp_executable(executable);
    let executable = executable
        .to_str()
        .ok_or("The executable path cannot be copied as text.")?;
    let args = Launch {
        input: input
            .map(std::path::absolute)
            .transpose()
            .map_err(|error| format!("Could not locate the input. {error}"))?,
        kind,
        raw: None,
        output_dir: output_dir.map(Path::to_owned),
        ..Launch::default()
    }
    .args();
    let settings = json!({
        "mcpServers": {
            "zeus": { "command": executable, "args": args_as_utf8(&args)? }
        }
    });
    serde_json::to_string_pretty(&settings).map_err(|error| error.to_string())
}

fn mcp_executable(desktop: PathBuf) -> PathBuf {
    let headless = desktop.with_file_name(format!("zeus-headless{}", std::env::consts::EXE_SUFFIX));
    let runnable = headless.metadata().is_ok_and(|metadata| {
        #[cfg(unix)]
        let executable = {
            use std::os::unix::fs::PermissionsExt;
            metadata.permissions().mode() & 0o111 != 0
        };
        #[cfg(not(unix))]
        let executable = true;
        metadata.is_file() && executable
    });
    if runnable { headless } else { desktop }
}

fn args_as_utf8(args: &[OsString]) -> Result<Vec<&str>, String> {
    args.iter()
        .map(|arg| {
            arg.to_str()
                .ok_or_else(|| "This path cannot be copied as text.".into())
        })
        .collect()
}

pub fn run(args: impl Iterator<Item = OsString>) -> ExitCode {
    let result = Launch::parse(args).and_then(|launch| {
        mcp::serve(
            std::io::BufReader::new(std::io::stdin()),
            std::io::stdout().lock(),
            launch,
        )
        .map_err(|error| error.to_string())
    });
    if let Err(error) = result {
        eprintln!("{error}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

pub fn run_mcp_http(args: impl Iterator<Item = OsString>) -> ExitCode {
    let mut iter = args;
    let Some(bind_arg) = iter.next() else {
        eprintln!("Supply BIND_ADDR (e.g. 127.0.0.1:23458) after --mcp-http.");
        return ExitCode::FAILURE;
    };
    let Ok(bind_addr) = bind_arg.into_string() else {
        eprintln!("Expected UTF-8 bind address after --mcp-http.");
        return ExitCode::FAILURE;
    };
    let mut allow_non_loopback = false;
    let mut rest = Vec::new();
    let mut options = true;
    for arg in iter {
        if options && arg == "--" {
            options = false;
            rest.push(arg);
        } else if options && arg == "--allow-non-loopback" {
            allow_non_loopback = true;
        } else {
            rest.push(arg);
        }
    }
    let result = Launch::parse(rest.into_iter())
        .and_then(|launch| mcp_http::serve_blocking(&bind_addr, allow_non_loopback, launch));
    if let Err(error) = result {
        eprintln!("{error}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

pub fn dispatch(command: &str, args: impl Iterator<Item = OsString>) -> Option<ExitCode> {
    match command {
        "--mcp" => Some(run(args)),
        "--mcp-http" => Some(run_mcp_http(args)),
        "inspect" | "triage" | "decompile" | "certify" | "index" | "sweep" | "compare"
        | "tools" | "tool" | "mcp" | "run" | "report" | "export-c" | "ecu" | "iot" | "telecom"
        | "tee" | "metadata" | "siggen" | "pack" | "debug" | "sync" | "plugin" | "update" => {
            Some(cli(command, args))
        }
        _ => None,
    }
}

pub(crate) enum CliOutput {
    Json(Value),
    Text(String),
}

pub fn cli(command: &str, args: impl Iterator<Item = OsString>) -> ExitCode {
    use std::io::Write;

    let result = cli_result(command, args).and_then(|output| {
        let mut stdout = std::io::stdout().lock();
        match output {
            CliOutput::Json(value) => {
                serde_json::to_writer_pretty(&mut stdout, &value)
                    .map_err(|error| error.to_string())?;
                writeln!(stdout).map_err(|error| error.to_string())
            }
            CliOutput::Text(text) => {
                stdout
                    .write_all(text.as_bytes())
                    .map_err(|error| error.to_string())?;
                if !text.ends_with('\n') {
                    writeln!(stdout).map_err(|error| error.to_string())?;
                }
                Ok(())
            }
        }
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn extract_flag_value(
    args: impl Iterator<Item = OsString>,
    flag: &str,
) -> Result<(Option<String>, Vec<OsString>), String> {
    let mut found = None;
    let mut rest = Vec::new();
    let mut options = true;
    let mut iter = args;
    while let Some(arg) = iter.next() {
        if options && arg == "--" {
            options = false;
            rest.push(arg);
        } else if options && arg == flag && found.is_none() {
            let val = iter
                .next()
                .ok_or_else(|| format!("Supply a value after {flag}."))?;
            let text = val
                .into_string()
                .map_err(|_| format!("Expected UTF-8 text after {flag}."))?;
            found = Some(text);
        } else {
            rest.push(arg);
        }
    }
    Ok((found, rest))
}

fn cli_result(command: &str, args: impl Iterator<Item = OsString>) -> Result<CliOutput, String> {
    let mut args = args.peekable();
    match command {
        "inspect" => session::Session::new(Launch::parse(args)?)
            .call("zeus_overview", json!({}), &mut |_| {})
            .and_then(session::SessionReply::into_value)
            .map(CliOutput::Json),
        "triage" => triage::run_triage_cli(args),
        "decompile" => run_decompile_cli(args),
        "certify" => certify::run_certify_cli(args),
        "sweep" => sweep::run_sweep_cli(args),
        "index" => {
            let (output, launch_args) = extract_flag_value(args, "--output")?;
            let output = PathBuf::from(output.ok_or("Supply --output and a new .zeusdb path.")?);
            let launch = Launch::parse(launch_args.into_iter())?;
            let input_project = launch.project().map(Path::to_owned);
            let (document, project) = if let Some(path) = input_project.as_deref() {
                zeus_analysis::Document::open_project_for_index(path, &mut |_| {})?
            } else {
                let document = session::Session::new(launch).open_document(&mut |_| {})?;
                let project = document.project(document.start_address(), Default::default());
                ((*document).clone(), project)
            };
            let counts = zeus_analysis::index::build_project_index(
                &document,
                &project,
                input_project.as_deref(),
                &output,
                &mut |stage| eprintln!("{stage}"),
            )?;
            Ok(CliOutput::Json(
                json!({"project": output, "sha256": document.analysis.hash, "coverage": counts}),
            ))
        }
        "tools" => {
            let (tools_spec, rest) = extract_flag_value(args, "--tools")?;
            if let Some(unexpected) = rest.into_iter().next() {
                return Err(format!(
                    "Unexpected argument '{}' for `zeus tools`. Usage: zeus tools [--tools PROFILES]",
                    unexpected.to_string_lossy()
                ));
            }
            let profiles = match tools_spec.as_deref() {
                Some(spec) => ToolProfileSet::parse(spec)?,
                None => ToolProfileSet::all(),
            };
            Ok(CliOutput::Json(json!({
                "tools": tools_list_for_profiles(profiles, false)
            })))
        }
        "mcp" => mcp_setup::run_mcp_cli(args),
        "tool" => {
            let name = args.next().ok_or("Choose a tool from zeus tools.")?;
            let name = name
                .to_str()
                .filter(|name| TOOLS.contains(name))
                .ok_or("Unknown tool. Run zeus tools to see the names.")?;
            let arguments = if args.peek().is_some_and(|next| next == "--args") {
                args.next();
                let raw = args.next().ok_or("Supply a JSON object after --args.")?;
                let value: Value =
                    serde_json::from_str(raw.to_str().ok_or("Expected UTF-8 JSON.")?)
                        .map_err(|error| format!("Invalid tool arguments. {error}"))?;
                if !value.is_object() {
                    return Err("Tool arguments must be a JSON object.".into());
                }
                value
            } else {
                json!({})
            };
            session::Session::new(Launch::parse(args)?)
                .call(name, arguments, &mut |_| {})
                .and_then(session::SessionReply::into_value)
                .map(CliOutput::Json)
        }
        "compare" => {
            let [Some(before), Some(after), None] = [args.next(), args.next(), args.next()] else {
                return Err("Usage: zeus compare BEFORE AFTER".into());
            };
            let before = Path::new(&before);
            let bytes = ByteSource::open(before)
                .map_err(|error| format!("Could not open {}. {error}", before.display()))?;
            let hash = bytes
                .sha256()
                .map_err(|error| format!("Could not hash the comparison file. {error}"))?;
            let result =
                Comparison::against(file_title(before), &bytes, Some(&hash), Path::new(&after))?;
            serde_json::to_value(result)
                .map(CliOutput::Json)
                .map_err(|error| error.to_string())
        }
        "run" => {
            let script_path = args
                .next()
                .ok_or("Usage: zeus run SCRIPT [--func NAME] [--file | --project | --firmware] [--] [INPUT]")?;
            let script_path = PathBuf::from(script_path);
            let (func_name, launch_args) = extract_flag_value(args, "--func")?;
            let launch = Launch::parse(launch_args.into_iter())?;
            let doc = session::Session::new(launch).open_document(&mut |_| {})?;
            let raw = std::fs::read(&script_path)
                .map_err(|e| format!("Could not read script {}: {e}", script_path.display()))?;
            let is_wasm = script_path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("wasm") || e.eq_ignore_ascii_case("wat"))
                || raw.starts_with(b"\0asm");
            if is_wasm {
                let func = func_name.as_deref().unwrap_or("analyze");
                let mut plugin = WasmPlugin::load(&raw, DEFAULT_FUEL)?;
                let result = plugin.analyze_bytes(func, &doc.analysis.bytes)?;
                Ok(CliOutput::Json(json!({
                    "language": "wasm",
                    "func": func,
                    "result": result,
                    "logs": plugin.logs(),
                    "fuel_consumed": plugin.fuel_consumed()
                })))
            } else {
                let source = String::from_utf8(raw)
                    .map_err(|_| "Rhai scripts must be valid UTF-8 text.".to_owned())?;
                let res = ZeusScript::new(doc).run(&source)?;
                Ok(CliOutput::Json(json!({
                    "language": "rhai",
                    "stdout": res.stdout,
                    "return_value": res.return_value
                })))
            }
        }
        "report" => {
            let (format, launch_args) = extract_flag_value(args, "--format")?;
            let launch = Launch::parse(launch_args.into_iter())?;
            let doc = session::Session::new(launch).open_document(&mut |_| {})?;
            match format.as_deref().unwrap_or("sarif") {
                "sarif" => Ok(CliOutput::Json(report::generate_sarif(&doc))),
                "markdown" | "md" => Ok(CliOutput::Text(report::generate_markdown(&doc))),
                other => Err(format!(
                    "Unsupported report format '{other}'. Use 'sarif' or 'markdown'."
                )),
            }
        }
        "metadata" => {
            let launch = Launch::parse(args)?;
            let doc = session::Session::new(launch).open_document(&mut |_| {})?;
            suite_tools::run_metadata(&doc).map(CliOutput::Json)
        }
        "debug" => {
            let sub = args.next().ok_or("Usage: zeus debug <info|gdb>")?;
            match sub.to_str() {
                Some("info") => suite_tools::run_debug_info().map(CliOutput::Json),
                Some("gdb") => {
                    let mut host_port: Option<String> = None;
                    let mut regs_flag = false;
                    let mut step = false;
                    let mut endian = None;
                    let mut mem_addr = None;
                    let mut mem_len = None;
                    while let Some(arg) = args.next() {
                        match arg.to_str() {
                            Some("--regs") => regs_flag = true,
                            Some("--step") => step = true,
                            Some("--endian") => {
                                endian = Some(
                                    args.next()
                                        .ok_or("Supply little or big after --endian.")?
                                        .into_string()
                                        .map_err(|_| "Expected UTF-8 endianness".to_owned())?,
                                );
                            }
                            Some("--mem") => {
                                let spec = args
                                    .next()
                                    .ok_or("Supply HEX_ADDR:LEN after --mem.")?
                                    .into_string()
                                    .map_err(|_| "Expected UTF-8 memory range".to_owned())?;
                                let (a, l) = spec
                                    .split_once(':')
                                    .ok_or("Memory range must be HEX_ADDR:LEN (e.g. 0x1000:64).")?;
                                mem_addr = Some(a.to_owned());
                                mem_len = Some(
                                    l.parse::<usize>()
                                        .map_err(|_| format!("Invalid memory length '{l}'."))?,
                                );
                            }
                            Some(flag) if flag.starts_with('-') => {
                                return Err(format!("Unknown debug flag '{flag}'."));
                            }
                            Some(pos) => {
                                if host_port.is_some() {
                                    return Err(format!("Unexpected debug argument '{pos}'."));
                                }
                                host_port = Some(pos.to_owned());
                            }
                            None => return Err("Expected UTF-8 debug argument.".into()),
                        }
                    }
                    let host_port = host_port.ok_or(
                        "Usage: zeus debug gdb HOST:PORT [--regs] [--mem HEX:LEN] [--step] [--endian little|big]",
                    )?;
                    let read_regs = regs_flag || (mem_addr.is_none() && !step);
                    suite_tools::run_debug_gdb(suite_tools::DebugGdbArgs {
                        host_port,
                        endian,
                        step: Some(step),
                        regs: Some(read_regs),
                        memory_address: mem_addr,
                        memory_length: mem_len,
                    })
                    .map(CliOutput::Json)
                }
                _ => Err("Usage: zeus debug <info|gdb ...>".into()),
            }
        }
        "sync" => {
            let mut listen = "127.0.0.1:23457".to_owned();
            let mut token: Option<String> = None;
            let mut persist_dir: Option<PathBuf> = None;
            let mut self_test = false;
            while let Some(arg) = args.next() {
                match arg.to_str() {
                    Some("--listen") => {
                        listen = args
                            .next()
                            .ok_or("Supply HOST:PORT after --listen.")?
                            .into_string()
                            .map_err(|_| "Expected UTF-8 HOST:PORT.")?;
                    }
                    Some("--token") => {
                        token = Some(
                            args.next()
                                .ok_or("Supply SECRET after --token.")?
                                .into_string()
                                .map_err(|_| "Expected UTF-8 SECRET.")?,
                        );
                    }
                    Some("--persist-dir") => {
                        persist_dir = Some(PathBuf::from(
                            args.next().ok_or("Supply DIR after --persist-dir.")?,
                        ));
                    }
                    Some("--self-test") => self_test = true,
                    Some(other) => return Err(format!("Unknown sync flag '{other}'.")),
                    None => return Err("Expected UTF-8 sync flag.".into()),
                }
            }
            if self_test {
                let srv = zeus_core::collab::ZeusSyncServer::spawn(
                    "127.0.0.1:0",
                    token.clone(),
                    persist_dir,
                )?;
                let client = zeus_core::collab::SyncClient::new(srv.url(), token);
                let health = client.health()?;
                let addr_str = srv.addr.to_string();
                srv.shutdown();
                Ok(CliOutput::Json(json!({
                    "self_test": true,
                    "addr": addr_str,
                    "health": health,
                })))
            } else {
                let srv = zeus_core::collab::ZeusSyncServer::spawn(&listen, token, persist_dir)?;
                eprintln!("zeus sync listening on {}", srv.url());
                let sig = zeus_core::signal::wait_for_shutdown_signal();
                eprintln!("zeus sync received {sig}, shutting down");
                srv.shutdown();
                Ok(CliOutput::Text(String::new()))
            }
        }
        "siggen" => run_siggen_cli(args),
        "pack" => run_pack_cli(args),
        "export-c" => run_export_c_cli(args),
        "ecu" => run_ecu_cli(args),
        "iot" => iot_tools::run_iot_cli(args),
        "telecom" => telecom_tools::run_telecom_cli(args),
        "tee" => tee_tools::run_tee_cli(args),
        "plugin" => run_plugin_cli(args),
        "update" => update_cli::run_update_cli(args),
        _ => Err(CLI_USAGE.into()),
    }
}

const DECOMPILE_USAGE: &str = "Usage: zeus decompile [--store DIR] [--cache] [--json] [--file | --project | --firmware] [--raw ARCH:BASE[:ENDIAN]] [--] INPUT VA";

fn prepend_standalone_c_headers(code: &str) -> String {
    if code.trim_start().starts_with("#include ") {
        return code.to_owned();
    }
    let mut out = String::with_capacity(code.len() + 64);
    out.push_str("#include <stdint.h>\n");
    if code.contains("bool ")
        || code.contains("(bool)")
        || code.contains("true")
        || code.contains("false")
    {
        out.push_str("#include <stdbool.h>\n");
    }
    if code.contains("size_t")
        || code.contains("wchar_t")
        || code.contains("NULL")
        || code.contains("L\"")
    {
        out.push_str("#include <stddef.h>\n");
    }
    out.push_str(code);
    out
}

fn run_decompile_cli(args: impl Iterator<Item = OsString>) -> Result<CliOutput, String> {
    let mut json_out = false;
    let mut help = false;
    let mut options = true;
    let mut launch_args: Vec<OsString> = Vec::new();
    let mut positionals: Vec<OsString> = Vec::new();
    let mut iter = args;
    while let Some(arg) = iter.next() {
        if options && arg == "--" {
            options = false;
        } else if options && (arg == "--help" || arg == "-h") {
            help = true;
        } else if options && arg == "--json" {
            json_out = true;
        } else if options
            && matches!(
                arg.to_str(),
                Some("--store" | "--raw" | "--output-dir" | "--packs")
            )
        {
            launch_args.push(arg);
            if let Some(val) = iter.next() {
                launch_args.push(val);
            }
        } else if options
            && matches!(
                arg.to_str(),
                Some("--cache" | "--file" | "--project" | "--firmware")
            )
        {
            launch_args.push(arg);
        } else if !options || !arg.to_string_lossy().starts_with('-') {
            positionals.push(arg);
        } else {
            launch_args.push(arg);
        }
    }
    if help {
        return Ok(CliOutput::Text(DECOMPILE_USAGE.into()));
    }
    let [input_os, target_os]: [OsString; 2] = positionals
        .try_into()
        .map_err(|_| DECOMPILE_USAGE.to_owned())?;
    let target = target_os
        .into_string()
        .map_err(|_| "Expected UTF-8 VA or function name.".to_owned())?;
    launch_args.push(OsString::from("--"));
    launch_args.push(input_os);
    let launch = Launch::parse(launch_args.into_iter())?;

    if let Some(store_dir) = launch.effective_store_dir()
        && launch.project().is_none()
        && let Some(input_path) = launch.input.as_deref()
        && !is_project(input_path)
        && let Ok(Some(store)) =
            zeus_core::db::ZeusStore::open_warm_for_path(&store_dir, input_path)
        && let Some(va) = session::parse_va_or_resolve_store(&store, &target)?
        && let Some(rec) = store.read_decompiled(va)?
    {
        let code = prepend_standalone_c_headers(&rec.c_code);
        if json_out {
            return Ok(CliOutput::Json(json!({
                "va": format!("0x{:X}", rec.va),
                "name": rec.name,
                "signature": rec.signature,
                "status": session::store_code_to_status(rec.status),
                "elapsed_ms": rec.elapsed_ms,
                "lines": rec.line_count,
                "gotos": rec.goto_count,
                "code": code,
                "store_hit": true,
            })));
        }
        return Ok(CliOutput::Text(code));
    }

    let mut sess = session::Session::new(launch);
    let val = sess
        .call(
            "zeus_decompile_ssa",
            json!({ "location": target }),
            &mut |_| {},
        )?
        .into_value()?;
    let sig = val["signature"].as_str().unwrap_or("");
    let mut code = String::new();
    if let (Some(parent), Some(queried)) = (
        val["cold_fragment_of"].as_str(),
        val["queried_address"].as_str(),
    ) {
        let name = val["function"].as_str().unwrap_or("parent");
        code.push_str(&format!(
            "/* {queried} is a cold split fragment of {name} ({parent}) */\n"
        ));
    }
    if !sig.is_empty() {
        code.push_str(sig);
        code.push('\n');
    }
    if let Some(lines) = val["lines"].as_array() {
        for item in lines {
            if let Some(text) = item["text"].as_str() {
                code.push_str(text);
                code.push('\n');
            }
        }
    }
    if !sig.is_empty() {
        code.push_str("}\n");
    }
    let code = prepend_standalone_c_headers(&code);
    if json_out {
        let mut obj = json!({
            "va": val["address"],
            "name": val["function"],
            "signature": val["signature"],
            "status": val["status"],
            "code": code,
            "epistemic": val["epistemic"],
            "provenance": val["provenance"],
            "store_hit": val["store_hit"].as_bool().unwrap_or(false),
        });
        if let (Some(parent), Some(queried)) = (
            val["cold_fragment_of"].as_str(),
            val["queried_address"].as_str(),
        ) {
            obj["cold_fragment_of"] = json!(parent);
            obj["queried_address"] = json!(queried);
        }
        Ok(CliOutput::Json(obj))
    } else {
        Ok(CliOutput::Text(code))
    }
}

fn run_export_c_cli(args: impl Iterator<Item = OsString>) -> Result<CliOutput, String> {
    let (out_opt, rest) = extract_flag_value(args, "--out")?;
    let out_dir = PathBuf::from(out_opt.ok_or("Supply --out DIR for export-c.")?);
    let mut verify_compile = false;
    let mut expand_callees = false;
    let mut launch_args = Vec::new();
    let mut options = true;
    let mut function_filter = Vec::new();
    let mut differential_vectors = Vec::new();
    let mut emulate_vectors = Vec::new();
    let mut rest = rest.into_iter();
    while let Some(arg) = rest.next() {
        if options && arg == "--" {
            options = false;
            launch_args.push(arg);
        } else if options && arg == "--verify-compile" {
            verify_compile = true;
        } else if options && arg == "--json" {
            // export-c already emits JSON.
        } else if options && arg == "--expand-callees" {
            expand_callees = true;
        } else if options && arg == "--function" {
            let address = rest
                .next()
                .ok_or("Supply a virtual address after --function.")?;
            function_filter.push(evidence::address(
                address.to_str().ok_or("Expected UTF-8 address.")?,
            )?);
        } else if options && (arg == "--vectors" || arg == "--expected-vectors") {
            let path = PathBuf::from(
                rest.next()
                    .ok_or("Supply a differential vector file path.")?,
            );
            if arg == "--vectors" {
                emulate_vectors.extend(export_c::read_vectors::<export_c::EmulationVector>(&path)?);
            } else {
                differential_vectors
                    .extend(export_c::read_vectors::<zeus_decompiler::DifferentialVector>(&path)?);
            }
            verify_compile = true;
        } else {
            launch_args.push(arg);
        }
    }
    let launch = Launch::parse(launch_args.into_iter())?;
    let mut session = session::Session::new(launch);
    let mut doc = if emulate_vectors.is_empty() && differential_vectors.is_empty() {
        session.open_document_for_export(&mut |_| {})?
    } else {
        session.open_document(&mut |_| {})?
    };
    if doc.analysis.is_on_demand()
        && zeus_decompiler::supports_bare_metal_export(doc.analysis.layout.architecture)
    {
        drop(doc);
        doc = session.reopen_document_eager(&mut |_| {})?;
    }
    if doc.analysis.is_on_demand()
        && !zeus_decompiler::supports_bare_metal_export(doc.analysis.layout.architecture)
        && !expand_callees
        && !function_filter.is_empty()
    {
        // A filtered export only needs the requested roots decoded (plus
        // depth-1 direct branch/tail-call targets); whole-binary export decodes
        // ephemerally per batch to keep peak RSS bounded.
        let addrs = function_filter.clone();
        let doc_mut = std::sync::Arc::make_mut(&mut doc);
        for &addr in &addrs {
            doc_mut.analysis.ensure_function_decoded(addr);
        }
        let mut extra_targets = Vec::new();
        for &addr in &addrs {
            if let Some(func) = doc_mut.analysis.function(addr).cloned() {
                let range = doc_mut.analysis.instruction_range(func.start, func.end);
                for idx in range {
                    if let Some(target) = doc_mut.analysis.instruction_target_at(idx)
                        && (target < func.start || target >= func.end)
                        && doc_mut.analysis.function(target).is_some()
                    {
                        extra_targets.push(target);
                    }
                }
            }
        }
        for target in extra_targets {
            doc_mut.analysis.ensure_function_decoded(target);
        }
    }
    let binary_name = Some("rebuilt".to_owned());
    let report = export_c::export_with_emulation(
        &doc.analysis,
        None,
        &out_dir,
        zeus_decompiler::ExportCOptions {
            verify_compile,
            binary_name,
            function_filter: (!function_filter.is_empty()).then_some(function_filter),
            expand_callees,
            differential_vectors,
            ..zeus_decompiler::ExportCOptions::default()
        },
        &emulate_vectors,
    )?;
    drop(doc);
    drop(session);
    if report.functions.len() > 256 {
        serde_json::to_string(&report)
            .map(CliOutput::Text)
            .map_err(|e| e.to_string())
    } else {
        serde_json::to_value(report)
            .map(CliOutput::Json)
            .map_err(|e| e.to_string())
    }
}

fn run_ecu_cli(mut args: impl Iterator<Item = OsString>) -> Result<CliOutput, String> {
    let sub = args.next().and_then(|s| s.into_string().ok()).ok_or(
        "Usage: zeus ecu <triage|sda-resolve|maps|migrate-a2l|autosar|bsw-graph|flash-inspect|audit-hsm|qnx-inspect|aaos-inspect|adaptive-inspect|sdv-graph|parse-bus|mdf4-channels|frame-re|correlate|svd-mmio|verify-handler|export-harness|assemble-flash|ovc-overlay|soc-ipc-graph> ...",
    )?;
    let soc_action = sub.replace('-', "_");
    if ecu_tools::is_soc_action(&soc_action) {
        return run_ecu_soc_cli(soc_action, args);
    }
    let action = match sub.as_str() {
        "triage" => "triage",
        "sda-resolve" | "sda_resolve" => "sda_resolve",
        "maps" => "maps",
        "migrate-a2l" | "migrate_a2l" => "migrate_a2l",
        "autosar" => "autosar",
        "bsw-graph" | "bsw_graph" => "bsw_graph",
        "flash-inspect" | "flash_inspect" => "flash_inspect",
        "audit-hsm" | "audit_hsm" => "audit_hsm",
        "qnx-inspect" | "qnx_inspect" => "qnx_inspect",
        "aaos-inspect" | "aaos_inspect" => "aaos_inspect",
        "adaptive-inspect" | "adaptive_inspect" => "adaptive_inspect",
        "sdv-graph" | "sdv_graph" => "sdv_graph",
        "parse-bus" | "parse_bus" => "parse_bus",
        "mdf4-channels" | "mdf4_channels" => "mdf4_channels",
        "mdf4-bus" | "mdf4_bus" => "mdf4_bus",
        "mdf4-inspect" | "mdf4_inspect" => "mdf4_inspect",
        "flexray" => "flexray",
        "canxl" => "canxl",
        "someip-sd" | "someip_sd" => "someip_sd",
        "tls-sessions" | "tls_sessions" => "tls_sessions",
        "secoc-audit" | "secoc_audit" => "secoc_audit",
        "e2e-audit" | "e2e_audit" => "e2e_audit",
        "bus-audit" | "bus_audit" => "bus_audit",
        "capture-inspect" | "capture_inspect" => "capture_inspect",
        "frame-re" | "frame_re" => "frame_re",
        "correlate" => "correlate",
        "svd-mmio" | "svd_mmio" => "svd_mmio",
        "verify-handler" | "verify_handler" => "verify_handler",
        "export-harness" | "export_harness" => "export_harness",
        "hil-restbus" | "hil_restbus" => "hil_restbus",
        "hil-mitm" | "hil_mitm" => "hil_mitm",
        "hil-virtual-ecu" | "hil_virtual_ecu" => "hil_virtual_ecu",
        "hil-coverage" | "hil_coverage" => "hil_coverage",
        "hil-xcp" | "hil_xcp" => "hil_xcp",
        "hil-script" | "hil_script" => "hil_script",
        "rehost" => "rehost",
        "fuzz" => "fuzz",
        "mmio-models" | "mmio_models" => "mmio_models",
        "export-subsystem" | "export_subsystem" => "export_subsystem",
        "vehicle-build" | "vehicle_build" => "vehicle_build",
        "vehicle-paths" | "vehicle_paths" => "vehicle_paths",
        "vehicle-replay" | "vehicle_replay" => "vehicle_replay",
        "vehicle-report" | "vehicle_report" => "vehicle_report",
        "vehicle-verify" | "vehicle_verify" | "vehicle_verify_bundle" => "vehicle_verify_bundle",
        other => return Err(format!("Unknown zeus ecu subcommand '{other}'.")),
    };
    let (cap_opt, rest) = extract_flag_value(args, "--capture")?;
    let (base_opt, rest) = extract_flag_value(rest.into_iter(), "--baseline")?;
    let (dbc_opt, rest) = extract_flag_value(rest.into_iter(), "--dbc")?;
    let (arxml_opt, rest) = extract_flag_value(rest.into_iter(), "--arxml")?;
    let (ldf_opt, rest) = extract_flag_value(rest.into_iter(), "--ldf")?;
    let (eds_opt, rest) = extract_flag_value(rest.into_iter(), "--eds")?;
    let (group, rest) = extract_flag_value(rest.into_iter(), "--group")?;
    let (mdf_channel, rest) = extract_flag_value(rest.into_iter(), "--channel")?;
    let (odx_opt, rest) = extract_flag_value(rest.into_iter(), "--odx")?;
    let (a2l_opt, rest) = extract_flag_value(rest.into_iter(), "--a2l")?;
    let (export_a2l_opt, rest) = extract_flag_value(rest.into_iter(), "--export-a2l")?;
    let (target_binary_opt, rest) = extract_flag_value(rest.into_iter(), "--target")?;
    let (view, rest) = extract_flag_value(rest.into_iter(), "--view")?;
    let (offset, rest) = extract_flag_value(rest.into_iter(), "--offset")?;
    let (limit, rest) = extract_flag_value(rest.into_iter(), "--limit")?;
    let (helpers, rest) = extract_flag_value(rest.into_iter(), "--interp-helpers")?;
    let (xcp, rest) = extract_flag_value(rest.into_iter(), "--xcp-can")?;
    let (ccp, rest) = extract_flag_value(rest.into_iter(), "--ccp-can")?;
    let (channel, rest) = extract_flag_value(rest.into_iter(), "--can-channel")?;
    let (ccp_byte_order, rest) = extract_flag_value(rest.into_iter(), "--ccp-byte-order")?;
    let (svd_path, rest) = extract_flag_value(rest.into_iter(), "--svd")?;
    let (location, rest) = extract_flag_value(rest.into_iter(), "--location")?;
    let (vector_path, rest) = extract_flag_value(rest.into_iter(), "--vectors")?;
    let (harness_path, rest) = extract_flag_value(rest.into_iter(), "--expected-vectors")?;
    let (output_path, rest) = extract_flag_value(rest.into_iter(), "--output")?;
    let (max_steps, rest) = extract_flag_value(rest.into_iter(), "--max-steps")?;
    let (mmio_reads, rest) = extract_flag_value(rest.into_iter(), "--mmio-reads")?;
    let (mmio_write_addresses, rest) =
        extract_flag_value(rest.into_iter(), "--mmio-write-addresses")?;
    let (read_returns_last_write, rest) =
        extract_flag_value(rest.into_iter(), "--read-returns-last-write")?;
    let (expected_mmio_writes, rest) =
        extract_flag_value(rest.into_iter(), "--expected-mmio-writes")?;
    let (image_opt, rest) = extract_flag_value(rest.into_iter(), "--image")?;
    let (project_opt, rest) = extract_flag_value(rest.into_iter(), "--project")?;
    let (cow_opt, rest) = extract_flag_value(rest.into_iter(), "--cow")?;
    let (part_opt, rest) = extract_flag_value(rest.into_iter(), "--partition")?;
    let (manifest_opt, rest) = extract_flag_value(rest.into_iter(), "--manifest")?;
    let (qnx_img_opt, rest) = extract_flag_value(rest.into_iter(), "--qnx-image")?;
    let (aaos_img_opt, rest) = extract_flag_value(rest.into_iter(), "--aaos-image")?;
    let (adaptive_bin_opt, rest) = extract_flag_value(rest.into_iter(), "--adaptive-binary")?;
    let (save_proj_opt, rest) = extract_flag_value(rest.into_iter(), "--save-project")?;
    let (keylog_opt, rest) = extract_flag_value(rest.into_iter(), "--keylog")?;
    let (secoc_keys_opt, rest) = extract_flag_value(rest.into_iter(), "--secoc-keys")?;
    let (fibex_opt, rest) = extract_flag_value(rest.into_iter(), "--fibex")?;
    let (ecu_bin_opt, rest) = extract_flag_value(rest.into_iter(), "--ecu-binary")?;
    let (hil_cfg_opt, rest) = extract_flag_value(rest.into_iter(), "--hil-config")?;
    let (hil_script_opt, rest) = extract_flag_value(rest.into_iter(), "--hil-script")?;
    let (hil_endpoint_opt, rest) = extract_flag_value(rest.into_iter(), "--hil-endpoint")?;
    let (hil_dur_opt, rest) = extract_flag_value(rest.into_iter(), "--hil-duration-ms")?;
    let (hil_iters_opt, rest) = extract_flag_value(rest.into_iter(), "--hil-iterations")?;
    let (pcapng_out_opt, rest) = extract_flag_value(rest.into_iter(), "--pcapng-out")?;
    let (xcp_addr_opt, rest) = extract_flag_value(rest.into_iter(), "--xcp-addr")?;
    let (xcp_len_opt, rest) = extract_flag_value(rest.into_iter(), "--xcp-len")?;
    let (xcp_write_opt, rest) = extract_flag_value(rest.into_iter(), "--xcp-write-hex")?;
    let (handler_va_opt, rest) = extract_flag_value(rest.into_iter(), "--handler-va")?;
    let (uds_va_opt, rest) = extract_flag_value(rest.into_iter(), "--uds-handler-va")?;
    let (fault_rules_opt, rest) = extract_flag_value(rest.into_iter(), "--fault-rules")?;
    let (sig_overrides_opt, rest) = extract_flag_value(rest.into_iter(), "--signal-overrides")?;
    let (safety_pol_opt, rest) = extract_flag_value(rest.into_iter(), "--safety-policy")?;
    let (out_dir_opt, rest) = extract_flag_value(rest.into_iter(), "--out-dir")?;
    let (protocol_opt, rest) = extract_flag_value(rest.into_iter(), "--protocol")?;
    let (iters_opt, rest) = extract_flag_value(rest.into_iter(), "--iterations")?;
    let (models_opt, rest) = extract_flag_value(rest.into_iter(), "--models")?;
    let (stop_pcs_opt, rest) = extract_flag_value(rest.into_iter(), "--stop-pcs")?;
    let (irq_vecs_opt, rest) = extract_flag_value(rest.into_iter(), "--irq-vectors")?;
    let (buf_addr_opt, rest) = extract_flag_value(rest.into_iter(), "--buf-addr")?;
    let (ptr_reg_opt, rest) = extract_flag_value(rest.into_iter(), "--ptr-reg")?;
    let (len_reg_opt, rest) = extract_flag_value(rest.into_iter(), "--len-reg")?;
    let (native_fuzz_opt, rest) = extract_flag_value(rest.into_iter(), "--native-fuzz-iters")?;
    let (max_closure_opt, rest) = extract_flag_value(rest.into_iter(), "--max-closure")?;
    let (seed_opt, rest) = extract_flag_value(rest.into_iter(), "--seed")?;
    let (v_manifest_opt, rest) = extract_flag_value(rest.into_iter(), "--vehicle-manifest")?;
    let (node_id_opt, rest) = extract_flag_value(rest.into_iter(), "--node-id")?;
    let (replay_rep_opt, rest) = extract_flag_value(rest.into_iter(), "--replay-report")?;
    let (bundle_opt, rest) = extract_flag_value(rest.into_iter(), "--bundle")?;
    let (signer_id_opt, rest) = extract_flag_value(rest.into_iter(), "--signer-id")?;
    let (signing_pass_opt, rest) = extract_flag_value(rest.into_iter(), "--signing-passphrase")?;
    let (pubkey_opt, rest) = extract_flag_value(rest.into_iter(), "--pubkey")?;
    let (mdf4_opt, rest) = extract_flag_value(rest.into_iter(), "--mdf4")?;
    let mut allow_live_tx = false;
    let mut packet_sequence = false;
    let mut fast_rehost = false;
    let mut fast_compile = false;
    let mut verify_vectors_val: Option<Value> = None;
    let mut filtered_rest: Vec<OsString> = Vec::new();
    let mut rest_iter = rest.into_iter().peekable();
    let mut options_active = true;
    while let Some(arg) = rest_iter.next() {
        if options_active && arg == "--" {
            options_active = false;
            filtered_rest.push(arg);
        } else if options_active && arg == "--allow-live-tx" {
            allow_live_tx = true;
        } else if options_active && arg == "--packet-sequence" {
            packet_sequence = true;
        } else if options_active && arg == "--fast-rehost" {
            fast_rehost = true;
        } else if options_active && arg == "--fast-compile" {
            fast_compile = true;
        } else if options_active && arg == "--verify-vectors" {
            if let Some(next_arg) = rest_iter.peek()
                && let Some(s) = next_arg.to_str()
                && !s.starts_with('-')
                && let Ok(n) = s.parse::<u64>()
            {
                let _ = rest_iter.next();
                verify_vectors_val = Some(json!(n));
            } else {
                verify_vectors_val = Some(json!(100));
            }
        } else {
            filtered_rest.push(arg);
        }
    }
    let rest = filtered_rest;

    let unsigned = |value: Option<String>, field| {
        value
            .map(|text| {
                text.parse::<usize>()
                    .map_err(|_| format!("Use a nonnegative integer for {field}."))
            })
            .transpose()
    };
    let can_ids = |value: Option<String>| {
        value
            .map(|pair| {
                let (master, slave) = pair
                    .split_once(',')
                    .ok_or("Supply CAN IDs as MASTER,SLAVE.")?;
                Ok::<_, String>([json!(master.trim()), json!(slave.trim())])
            })
            .transpose()
    };
    fn ecu_json<T: serde::de::DeserializeOwned>(
        argument: Option<&str>,
        name: &str,
    ) -> Result<Option<T>, String> {
        argument
            .map(|text| {
                serde_json::from_str(text).map_err(|error| format!("Parse {name} JSON: {error}"))
            })
            .transpose()
    }
    let ecu_args = ecu_tools::EcuArgs {
        action: action.to_owned(),
        offset: unsigned(offset, "--offset")?,
        limit: unsigned(limit, "--limit")?,
        capture_path: cap_opt,
        baseline_capture_path: base_opt,
        dbc_path: dbc_opt,
        arxml_path: arxml_opt,
        ldf_path: ldf_opt,
        eds_path: eds_opt,
        group: unsigned(group, "--group")?,
        channel: mdf_channel,
        odx_path: odx_opt,
        a2l_path: a2l_opt,
        export_a2l_path: export_a2l_opt,
        target_binary_path: target_binary_opt,
        view,
        interp_helpers: helpers
            .as_deref()
            .map(|list| list.split(',').map(|item| json!(item.trim())).collect())
            .unwrap_or_default(),
        xcp_can_ids: can_ids(xcp)?,
        ccp_can_ids: can_ids(ccp)?,
        can_channel: unsigned(channel, "--can-channel")?
            .map(u8::try_from)
            .transpose()
            .map_err(|_| "CAN channel must fit in an unsigned byte.")?,
        ccp_byte_order,
        svd_path,
        location,
        output_path: output_path.or(out_dir_opt),
        vectors: vector_path
            .as_deref()
            .map(|path| export_c::read_vectors(Path::new(path)))
            .transpose()?
            .unwrap_or_default(),
        harness_vectors: harness_path
            .as_deref()
            .map(|path| export_c::read_vectors(Path::new(path)))
            .transpose()?
            .unwrap_or_default(),
        max_steps: max_steps
            .as_deref()
            .map(str::parse::<u64>)
            .transpose()
            .map_err(|_| "Use a nonnegative integer for --max-steps.")?,
        mmio_reads: ecu_json(mmio_reads.as_deref(), "--mmio-reads")?.unwrap_or_default(),
        mmio_write_addresses: ecu_json(mmio_write_addresses.as_deref(), "--mmio-write-addresses")?
            .unwrap_or_default(),
        read_returns_last_write: ecu_json(
            read_returns_last_write.as_deref(),
            "--read-returns-last-write",
        )?
        .unwrap_or_default(),
        expected_mmio_writes: ecu_json(expected_mmio_writes.as_deref(), "--expected-mmio-writes")?,
        image_path: image_opt,
        project_path: project_opt,
        cow_path: cow_opt,
        partition: part_opt,
        manifest_path: manifest_opt,
        qnx_image_path: qnx_img_opt,
        aaos_image_path: aaos_img_opt,
        adaptive_binary_path: adaptive_bin_opt,
        save_project_path: save_proj_opt,
        keylog_path: keylog_opt,
        secoc_keys: secoc_keys_opt,
        fibex_path: fibex_opt,
        ecu_binary_path: ecu_bin_opt,
        hil_config_path: hil_cfg_opt,
        hil_script_path: hil_script_opt,
        hil_endpoint: hil_endpoint_opt,
        hil_duration_ms: hil_dur_opt
            .as_deref()
            .map(str::parse::<u64>)
            .transpose()
            .map_err(|_| "Use a nonnegative integer for --hil-duration-ms.")?,
        hil_iterations: unsigned(hil_iters_opt, "--hil-iterations")?,
        allow_live_tx,
        pcapng_out_path: pcapng_out_opt,
        xcp_addr: xcp_addr_opt.map(|s| json!(s)),
        xcp_len: unsigned(xcp_len_opt, "--xcp-len")?,
        xcp_write_hex: xcp_write_opt,
        handler_va: handler_va_opt.map(|s| json!(s)),
        uds_handler_va: uds_va_opt.map(|s| json!(s)),
        fault_rules_json: fault_rules_opt,
        signal_overrides_json: sig_overrides_opt,
        safety_policy_json: safety_pol_opt,
        protocol: protocol_opt,
        iterations: unsigned(iters_opt, "--iterations")?,
        models_path: models_opt,
        stop_pcs: stop_pcs_opt,
        irq_vectors: irq_vecs_opt,
        buf_addr: buf_addr_opt.map(|s| json!(s)),
        ptr_reg: ptr_reg_opt,
        len_reg: len_reg_opt,
        packet_sequence,
        verify_vectors: verify_vectors_val,
        native_fuzz_iters: unsigned(native_fuzz_opt, "--native-fuzz-iters")?,
        max_closure: unsigned(max_closure_opt, "--max-closure")?,
        fuzz_seed: seed_opt
            .as_deref()
            .map(str::parse::<u64>)
            .transpose()
            .map_err(|_| "Use a nonnegative integer for --seed.")?,
        vehicle_manifest_path: v_manifest_opt,
        node_id: node_id_opt,
        replay_report_path: replay_rep_opt,
        bundle_path: bundle_opt,
        signer_id: signer_id_opt,
        signing_passphrase: signing_pass_opt,
        expected_pubkey_hex: pubkey_opt,
        mdf4_path: mdf4_opt,
        fast_rehost,
        fast_compile,
        ..Default::default()
    };

    let mut ecu_args = ecu_args;
    let doc_opt = if matches!(
        action,
        "parse_bus"
            | "mdf4_channels"
            | "frame_re"
            | "flexray"
            | "canxl"
            | "someip_sd"
            | "tls_sessions"
            | "secoc_audit"
            | "e2e_audit"
            | "mdf4_bus"
            | "mdf4_inspect"
            | "bus_audit"
            | "capture_inspect"
    ) {
        let rem: Vec<_> = rest.into_iter().collect();
        let has_raw = rem.iter().any(|a| a == "--raw");
        if rem.is_empty() {
            None
        } else if ecu_args.capture_path.is_none()
            && !has_raw
            && rem.len() == 1
            && !rem[0].to_string_lossy().starts_with('-')
        {
            ecu_args.capture_path = rem[0].to_str().map(str::to_owned);
            None
        } else if ecu_args.capture_path.is_none()
            && !has_raw
            && rem.len() == 2
            && rem[0] == "--"
            && !rem[1].to_string_lossy().starts_with('-')
        {
            ecu_args.capture_path = rem[1].to_str().map(str::to_owned);
            None
        } else {
            let launch = Launch::parse(rem.into_iter())?;
            Some(session::Session::new(launch).open_document(&mut |_| {})?)
        }
    } else if matches!(
        action,
        "hil_restbus"
            | "hil_mitm"
            | "hil_virtual_ecu"
            | "hil_coverage"
            | "hil_xcp"
            | "hil_script"
            | "mmio_models"
            | "vehicle_build"
            | "vehicle_paths"
            | "vehicle_replay"
            | "vehicle_report"
            | "vehicle_verify_bundle"
    ) {
        let rem: Vec<_> = rest.into_iter().collect();
        if rem.is_empty() {
            None
        } else {
            let launch = Launch::parse(rem.into_iter())?;
            Some(session::Session::new(launch).open_document(&mut |_| {})?)
        }
    } else if matches!(action, "flash_inspect" | "qnx_inspect" | "aaos_inspect")
        && ecu_args.project_path.is_none()
    {
        let rem: Vec<_> = rest.into_iter().collect();
        let has_raw = rem.iter().any(|a| a == "--raw");
        if ecu_args.image_path.is_some() {
            None
        } else if !has_raw && rem.len() == 1 {
            ecu_args.image_path = rem[0].to_str().map(str::to_owned);
            None
        } else if !has_raw && rem.len() == 2 && rem[0] == "--" {
            ecu_args.image_path = rem[1].to_str().map(str::to_owned);
            None
        } else {
            let launch = Launch::parse(rem.into_iter())?;
            Some(session::Session::new(launch).open_document(&mut |_| {})?)
        }
    } else if ((action == "sdv_graph"
        && (ecu_args.project_path.is_some()
            || ecu_args.qnx_image_path.is_some()
            || ecu_args.aaos_image_path.is_some()
            || ecu_args.adaptive_binary_path.is_some()
            || ecu_args.ecu_binary_path.is_some()
            || ecu_args.capture_path.is_some()))
        || (matches!(
            action,
            "audit_hsm" | "autosar" | "bsw_graph" | "maps" | "flash_inspect"
        ) && ecu_args.project_path.is_some()))
        && rest.is_empty()
    {
        None
    } else {
        let launch = Launch::parse(rest.into_iter())?;
        Some(session::Session::new(launch).open_document(&mut |_| {})?)
    };

    let out = ecu_tools::run_ecu_tool(doc_opt.as_deref(), ecu_args)?;
    Ok(CliOutput::Json(out))
}

fn run_ecu_soc_cli(
    action: String,
    mut args: impl Iterator<Item = OsString>,
) -> Result<CliOutput, String> {
    let mut input = json!({"action": action});
    while let Some(arg) = args.next() {
        let flag = arg.to_str().ok_or("Expected a UTF-8 ECU option.")?;
        let field = match flag {
            "--manifest" => "manifest_path",
            "--project" => "project_path",
            "--image" => "image_path",
            "--base" => "base_path",
            "--output" => "output_path",
            "--trusted-key-sha256" => "trusted_key_sha256",
            "--view" | "--core" | "--address" | "--block" | "--enabled" | "--length"
            | "--offset" | "--limit" | "--slot" | "--partition" => &flag[2..],
            _ => return Err(format!("Unknown ECU option '{flag}'.")),
        };
        if input.get(field).is_some() {
            return Err(format!("Duplicate ECU option '{flag}'."));
        }
        let value = args
            .next()
            .and_then(|s| s.into_string().ok())
            .ok_or_else(|| format!("Supply a value after {flag}."))?;
        input[field] = match field {
            "block" | "length" | "offset" | "limit" | "slot" => json!(
                value
                    .parse::<u64>()
                    .map_err(|e| format!("Invalid integer for {flag}: {e}"))?
            ),
            "enabled" => json!(
                value
                    .parse::<bool>()
                    .map_err(|_| "Use true or false for --enabled.")?
            ),
            _ => json!(value),
        };
    }
    let args: ecu_tools::EcuSocArgs = serde_json::from_value(input).map_err(|e| e.to_string())?;
    let mut workspace = if ecu_tools::standalone_soc_action(&args.action) {
        None
    } else {
        let path = Path::new(
            args.project_path
                .as_deref()
                .ok_or("Supply --project PATH.zeusdb.")?,
        );
        let (doc, _) = zeus_analysis::Document::open_project(path, &mut |_| {})?;
        let mut ws = zeus_analysis::workspace::Workspace::from_document(&doc);
        ws.restore_from_zeusdb_into(path)?;
        Some(ws)
    };
    ecu_tools::run_ecu_soc_tool(workspace.as_mut(), args).map(CliOutput::Json)
}

fn run_plugin_cli(mut args: impl Iterator<Item = OsString>) -> Result<CliOutput, String> {
    let sub = args
        .next()
        .and_then(|s| s.into_string().ok())
        .ok_or("Usage: zeus plugin <list|install|enable|disable|verify|sign|run> ...")?;
    let mut registry_dir: Option<String> = None;
    let mut trusted_keys: Option<String> = None;
    let mut sdk_dir: Option<String> = None;
    let mut signer_id: Option<String> = None;
    let mut passphrase: Option<String> = None;
    let mut secret_hex: Option<String> = None;
    let mut plugin_args_raw: Option<String> = None;
    let mut enable_on_install = true;
    let mut positional: Vec<OsString> = Vec::new();
    let mut launch_tail: Vec<OsString> = Vec::new();
    let mut in_launch_tail = false;

    while let Some(arg) = args.next() {
        let s = arg.to_str();
        if !in_launch_tail && matches!(s, Some("--" | "--file" | "--project" | "--firmware")) {
            in_launch_tail = true;
            launch_tail.push(arg);
            continue;
        }
        if in_launch_tail {
            launch_tail.push(arg);
            continue;
        }
        match s {
            Some("--registry") => {
                registry_dir = Some(
                    args.next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Supply path after --registry.")?,
                );
            }
            Some("--trusted-keys") => {
                trusted_keys = Some(
                    args.next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Supply path after --trusted-keys.")?,
                );
            }
            Some("--sdk-dir") => {
                sdk_dir = Some(
                    args.next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Supply path after --sdk-dir.")?,
                );
            }
            Some("--signer-id") => {
                signer_id = Some(
                    args.next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Supply ID after --signer-id.")?,
                );
            }
            Some("--passphrase") => {
                passphrase = Some(
                    args.next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Supply passphrase after --passphrase.")?,
                );
            }
            Some("--secret-hex") => {
                secret_hex = Some(
                    args.next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Supply hex key after --secret-hex.")?,
                );
            }
            Some("--args") => {
                plugin_args_raw = Some(
                    args.next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("Supply JSON after --args.")?,
                );
            }
            Some("--disabled") => {
                enable_on_install = false;
            }
            _ => positional.push(arg),
        }
    }

    let trusted = match trusted_keys.as_deref() {
        Some(p) => Some(zeus_script::TrustedKeyRing::load_toml(Path::new(p))?),
        None => None,
    };
    let default_reg = || {
        registry_dir.clone().unwrap_or_else(|| {
            let p = Path::new("plugins");
            if p.exists() {
                "plugins".to_owned()
            } else {
                ".zeus/plugins".to_owned()
            }
        })
    };

    match sub.as_str() {
        "sign" => {
            let dir = positional
                .first()
                .ok_or("Usage: zeus plugin sign PLUGIN_DIR [--signer-id ID] [--passphrase SECRET | --secret-hex HEX]")?;
            let signer = suite_tools::signer_from_args(
                signer_id.as_deref(),
                secret_hex.as_deref(),
                passphrase.as_deref(),
            )?;
            let signed = zeus_script::sign_plugin_dir(Path::new(dir), &signer)?;
            let report = zeus_script::verify_plugin_dir(Path::new(dir), None)?;
            let mut val = zeus_script::serialize_manifest_json(&report);
            val["signature_hex"] = json!(signed.signature_hex);
            Ok(CliOutput::Json(val))
        }
        "verify" => {
            let dir = positional
                .first()
                .ok_or("Usage: zeus plugin verify PLUGIN_DIR [--trusted-keys PATH]")?;
            let report = zeus_script::verify_plugin_dir(Path::new(dir), trusted.as_ref())?;
            Ok(CliOutput::Json(zeus_script::serialize_manifest_json(
                &report,
            )))
        }
        "install" => {
            let dir = positional
                .first()
                .ok_or("Usage: zeus plugin install PLUGIN_DIR [--registry DIR] [--trusted-keys PATH] [--disabled]")?;
            let reg_path = default_reg();
            let mut reg = zeus_script::PluginRegistry::open(&reg_path)?;
            let report = reg.install(Path::new(dir), trusted.as_ref(), enable_on_install)?;
            let mut val = zeus_script::serialize_manifest_json(&report);
            val["installed"] = json!(true);
            val["enabled"] = json!(enable_on_install);
            val["registry_dir"] = json!(reg_path);
            Ok(CliOutput::Json(val))
        }
        "list" => {
            let reg_path = default_reg();
            let reg = zeus_script::PluginRegistry::open(&reg_path)?;
            let plugins = reg.list(None, trusted.as_ref())?;
            Ok(CliOutput::Json(json!({
                "registry_dir": reg_path,
                "count": plugins.len(),
                "plugins": plugins,
            })))
        }
        "enable" | "disable" => {
            let name = positional
                .first()
                .and_then(|s| s.to_str())
                .ok_or("Usage: zeus plugin enable|disable NAME [--registry DIR]")?;
            let enable = sub == "enable";
            let reg_path = default_reg();
            let mut reg = zeus_script::PluginRegistry::open(&reg_path)?;
            reg.set_enabled(name, enable)?;
            Ok(CliOutput::Json(json!({
                "name": name,
                "enabled": enable,
                "registry_dir": reg_path,
            })))
        }
        "run" => {
            let name = positional
                .first()
                .and_then(|s| s.to_str())
                .ok_or("Usage: zeus plugin run NAME [--registry DIR] [--trusted-keys PATH] [--args JSON] [--] [INPUT]")?
                .to_owned();
            if launch_tail.is_empty() && positional.len() > 1 {
                launch_tail.push(positional[1].clone());
            }
            let p_args: Value = match plugin_args_raw.as_deref() {
                Some(raw) => {
                    serde_json::from_str(raw).map_err(|e| format!("Invalid --args JSON: {e}"))?
                }
                None => json!({}),
            };
            let mut args_map = json!({
                "action": "registry_run",
                "name": name,
                "registry_dir": default_reg(),
                "plugin_args": p_args,
            });
            if let Some(tk) = trusted_keys {
                args_map["trusted_keys_path"] = json!(tk);
            }
            if let Some(sdk) = sdk_dir {
                args_map["sdk_dir"] = json!(sdk);
            }
            session::Session::new(Launch::parse(launch_tail.into_iter())?)
                .call("zeus_plugin", args_map, &mut |_| {})
                .and_then(session::SessionReply::into_value)
                .map(CliOutput::Json)
        }
        other => Err(format!(
            "Unknown zeus plugin subcommand '{other}'. Use list, install, enable, disable, verify, sign, or run."
        )),
    }
}

fn run_siggen_cli(args: impl Iterator<Item = OsString>) -> Result<CliOutput, String> {
    let mut output: Option<PathBuf> = None;
    let mut match_pack: Option<PathBuf> = None;
    let mut header_path: Option<PathBuf> = None;
    let mut save_project: Option<PathBuf> = None;
    let mut apply = false;
    let mut min_conf = 0.80f64;
    let mut positional: Vec<String> = Vec::new();
    let mut options = true;
    let mut iter = args;
    while let Some(arg) = iter.next() {
        let s = arg.to_str();
        if options && s == Some("--") {
            options = false;
            continue;
        }
        if options {
            match s {
                Some("--output" | "-o") => {
                    let v = iter.next().ok_or("Supply pack path after --output.")?;
                    output = Some(PathBuf::from(v));
                    continue;
                }
                Some("--match" | "-m") => {
                    let v = iter.next().ok_or("Supply pack path after --match.")?;
                    match_pack = Some(PathBuf::from(v));
                    continue;
                }
                Some("--header") => {
                    let v = iter.next().ok_or("Supply C header path after --header.")?;
                    header_path = Some(PathBuf::from(v));
                    continue;
                }
                Some("--save-project") => {
                    let v = iter
                        .next()
                        .ok_or("Supply .zeusdb path after --save-project.")?;
                    save_project = Some(PathBuf::from(v));
                    continue;
                }
                Some("--apply") => {
                    apply = true;
                    continue;
                }
                Some("--min-confidence") => {
                    let v = iter
                        .next()
                        .and_then(|x| x.into_string().ok())
                        .ok_or("Supply numeric threshold after --min-confidence.")?;
                    min_conf = v
                        .parse::<f64>()
                        .map_err(|_| format!("Invalid --min-confidence '{v}'."))?;
                    continue;
                }
                Some(flag) if flag.starts_with('-') => {
                    return Err(format!("Unknown siggen flag '{flag}'."));
                }
                _ => {}
            }
        }
        let text = arg
            .into_string()
            .map_err(|_| "Input paths must be valid UTF-8.")?;
        positional.push(text);
    }

    if let Some(pack_path) = match_pack {
        let target_arg = positional
            .pop()
            .ok_or("Supply a target binary after --match PACK.zsigpack.")?;
        if !positional.is_empty() {
            return Err("Pass a single target binary when matching a WARP pack.".into());
        }
        let launch = Launch {
            input: Some(PathBuf::from(&target_arg)),
            kind: InputKind::File,
            ..Launch::default()
        };
        let mut doc = (*session::Session::new(launch).open_document(&mut |_| {})?).clone();
        let report = zeus_analysis::warp::match_warp_pack(&doc.analysis, &pack_path, min_conf)?;
        let mut out = serde_json::to_value(&report).map_err(|e| e.to_string())?;
        if apply || save_project.is_some() {
            let mut types = zeus_types::TypeLibrary::default();
            let applied = zeus_analysis::warp::apply_warp_matches(
                &mut doc.analysis,
                &mut types,
                &report,
                min_conf,
            );
            out["applied"] = serde_json::to_value(&applied).map_err(|e| e.to_string())?;
            if let Some(proj_path) = save_project {
                let mut notes: std::collections::BTreeMap<u64, zeus_core::project::Annotation> =
                    std::collections::BTreeMap::new();
                for (addr, sym_name) in &applied.applied {
                    notes.entry(*addr).or_default().label = sym_name.clone();
                }
                let project = doc.project(doc.start_address(), notes);
                zeus_analysis::index::build_project_index(
                    &doc,
                    &project,
                    None,
                    &proj_path,
                    &mut |_| {},
                )?;
                let encoded_types = serde_json::to_string(&types).map_err(|e| e.to_string())?;
                let db = zeus_core::db::ZeusDb::open(&proj_path)?;
                db.set_kv(zeus_core::project::TYPE_LIBRARY_KEY, Some(&encoded_types))?;
                out["project"] = json!(proj_path);
            }
        }
        return Ok(CliOutput::Json(out));
    }

    let out_path = output.ok_or("Supply --output PACK.zsigpack or --match PACK.zsigpack.")?;
    if positional.is_empty() {
        return Err("Supply at least one input (.a, .o, or binary) to siggen.".into());
    }
    let header_src = if let Some(hp) = header_path {
        Some(
            std::fs::read_to_string(&hp)
                .map_err(|e| format!("Failed reading header `{}`: {e}", hp.display()))?,
        )
    } else {
        None
    };
    let inputs: Vec<PathBuf> = positional.into_iter().map(PathBuf::from).collect();
    let report = zeus_analysis::warp::build_warp_pack(&inputs, &out_path, header_src.as_deref())?;
    Ok(CliOutput::Json(
        serde_json::to_value(report).map_err(|e| e.to_string())?,
    ))
}

fn run_pack_cli(args: impl Iterator<Item = OsString>) -> Result<CliOutput, String> {
    let mut iter = args;
    let sub = iter
        .next()
        .and_then(|s| s.into_string().ok())
        .ok_or("Usage: zeus pack <build-til|list|apply> ...")?;
    match sub.as_str() {
        "list" => {
            let (dir_opt, _) = extract_flag_value(iter, "--packs")?;
            let explicit = dir_opt.as_deref().map(Path::new);
            let Some(dir) = packs::resolve_packs_dir(explicit) else {
                return Ok(CliOutput::Json(json!({
                    "packs_dir": explicit,
                    "packs": [],
                })));
            };
            let items = packs::list_packs(&dir);
            Ok(CliOutput::Json(json!({
                "packs_dir": dir,
                "count": items.len(),
                "packs": items,
            })))
        }
        "build-til" => {
            let mut arch = None;
            let mut bits: u8 = 64;
            let mut format = String::from("ELF");
            let mut convention = None;
            let mut endian = zeus_core::arch::Endian::Little;
            let mut name = None;
            let mut output = None;
            let mut force = false;
            let mut headers = Vec::new();
            while let Some(arg) = iter.next() {
                match arg.to_str() {
                    Some("--arch") => {
                        arch = Some(
                            iter.next()
                                .ok_or("Supply architecture after --arch.")?
                                .into_string()
                                .map_err(|_| "Expected UTF-8 arch.")?,
                        );
                    }
                    Some("--bits") => {
                        let v = iter
                            .next()
                            .ok_or("Supply 32 or 64 after --bits.")?
                            .into_string()
                            .map_err(|_| "Expected UTF-8 bits.")?;
                        bits = v
                            .parse::<u8>()
                            .map_err(|_| format!("Invalid --bits '{v}'."))?;
                    }
                    Some("--format") => {
                        format = iter
                            .next()
                            .ok_or("Supply format (ELF, PE, Mach-O, *) after --format.")?
                            .into_string()
                            .map_err(|_| "Expected UTF-8 format.")?;
                    }
                    Some("--convention") => {
                        convention = Some(
                            iter.next()
                                .ok_or("Supply convention after --convention.")?
                                .into_string()
                                .map_err(|_| "Expected UTF-8 convention.")?,
                        );
                    }
                    Some("--endian") => {
                        let v = iter
                            .next()
                            .ok_or("Supply little or big after --endian.")?
                            .into_string()
                            .map_err(|_| "Expected UTF-8 endian.")?;
                        endian = match v.to_ascii_lowercase().as_str() {
                            "little" | "le" => zeus_core::arch::Endian::Little,
                            "big" | "be" => zeus_core::arch::Endian::Big,
                            _ => return Err(format!("Invalid --endian '{v}'.")),
                        };
                    }
                    Some("--name") => {
                        name = Some(
                            iter.next()
                                .ok_or("Supply name after --name.")?
                                .into_string()
                                .map_err(|_| "Expected UTF-8 name.")?,
                        );
                    }
                    Some("--output") => {
                        output = Some(PathBuf::from(
                            iter.next().ok_or("Supply output path after --output.")?,
                        ));
                    }
                    Some("--force") => force = true,
                    Some(flag) if flag.starts_with('-') => {
                        return Err(format!("Unknown pack build-til flag '{flag}'."));
                    }
                    _ => headers.push(PathBuf::from(arg)),
                }
            }
            let arch_str = arch.ok_or("Supply --arch ARCH for pack build-til.")?;
            let architecture = packs::parse_pack_arch(&arch_str)?;
            let out_path = output.ok_or("Supply --output OUT.ztil for pack build-til.")?;
            if headers.is_empty() {
                return Err("Supply at least one header file for pack build-til.".into());
            }
            let conv = match convention.as_deref() {
                Some(c) => packs::parse_pack_convention(c)?,
                None if format == "*" => zeus_types::CallingConvention::Unknown,
                None => zeus_types::default_convention(architecture, &format),
            };
            let target = zeus_types::pack::PackTarget {
                architecture,
                endian,
                bits,
                format,
                convention: conv,
            };
            let mut library = zeus_types::TypeLibrary::default();
            for hp in &headers {
                let src = std::fs::read_to_string(hp)
                    .map_err(|e| format!("Failed reading header `{}`: {e}", hp.display()))?;
                library.load_c_header(&src)?;
            }
            let pack_name = name.unwrap_or_else(|| {
                out_path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("pack")
                    .to_owned()
            });
            zeus_types::pack::save_ztil(&out_path, &pack_name, target.clone(), &library, force)?;
            let bytes = std::fs::metadata(&out_path).map(|m| m.len()).unwrap_or(0);
            Ok(CliOutput::Json(json!({
                "name": pack_name,
                "path": out_path,
                "bytes": bytes,
                "target": target,
                "type_count": library.definitions.len(),
                "prototype_count": library.functions.len(),
            })))
        }
        "apply" => {
            let mut packs_dir = None;
            let mut min_conf = 0.75f64;
            let mut options = true;
            let mut target_bin = None;
            while let Some(arg) = iter.next() {
                if options && arg == "--" {
                    options = false;
                    continue;
                }
                if options {
                    match arg.to_str() {
                        Some("--packs") => {
                            packs_dir = Some(PathBuf::from(
                                iter.next().ok_or("Supply directory after --packs.")?,
                            ));
                            continue;
                        }
                        Some("--min-confidence") => {
                            let v = iter
                                .next()
                                .ok_or("Supply float after --min-confidence.")?
                                .into_string()
                                .map_err(|_| "Expected UTF-8 float.")?;
                            min_conf = v
                                .parse::<f64>()
                                .map_err(|_| format!("Invalid --min-confidence '{v}'."))?;
                            continue;
                        }
                        Some(flag) if flag.starts_with('-') => {
                            return Err(format!("Unknown pack apply flag '{flag}'."));
                        }
                        _ => {}
                    }
                }
                target_bin = Some(PathBuf::from(arg));
            }
            let input_path = target_bin.ok_or("Supply a target binary for pack apply.")?;
            let launch = Launch {
                input: Some(input_path),
                kind: InputKind::File,
                packs_dir: packs_dir.clone(),
                ..Launch::default()
            };
            let mut doc = (*session::Session::new(launch).open_document(&mut |_| {})?).clone();
            let Some(dir) = packs::resolve_packs_dir(packs_dir.as_deref()) else {
                return Ok(CliOutput::Json(json!({
                    "packs_dir": packs_dir,
                    "ztil_packs_loaded": 0,
                    "zsigpack_applied": 0,
                    "symbols_renamed": 0,
                    "types_added": 0,
                    "prototypes_imported": 0,
                })));
            };
            let discovered = packs::discover_matching_packs(&dir, &doc.analysis.layout);
            let mut types = zeus_types::TypeLibrary::default();
            let (ztil_loaded, til_items) =
                packs::load_til_packs(&discovered, &doc.analysis.layout, &mut types);
            let (sig_applied, renamed, protos) =
                packs::apply_sig_packs(&discovered, &mut doc.analysis, &mut types, min_conf);
            Ok(CliOutput::Json(json!({
                "packs_dir": dir,
                "matched_ztil": discovered.ztil_paths,
                "matched_zsigpack": discovered.zsigpack_paths,
                "ztil_packs_loaded": ztil_loaded,
                "til_items_loaded": til_items,
                "zsigpack_applied": sig_applied,
                "symbols_renamed": renamed,
                "types_total": types.definitions.len(),
                "prototypes_total": types.functions.len(),
                "prototypes_imported": protos,
            })))
        }
        other => Err(format!(
            "Unknown pack subcommand '{other}'. Use 'build-til', 'list', or 'apply'."
        )),
    }
}

const TOOLS: &[&str] = &[
    "zeus_open",
    "zeus_overview",
    "zeus_status",
    "zeus_list",
    "zeus_artifact",
    "zeus_function",
    "zeus_bytes",
    "zeus_references",
    "zeus_call_path",
    "zeus_remap",
    "zeus_note",
    "zeus_save_findings",
    "zeus_gui_session",
    "zeus_yara",
    "zeus_signatures",
    "zeus_types",
    "zeus_decompile_ssa",
    "zeus_decompile_ssa_batch",
    "zeus_diff",
    "zeus_firmware_extract",
    "zeus_emulate",
    "zeus_taint",
    "zeus_patch",
    "zeus_script",
    "zeus_metadata",
    "zeus_banks",
    "zeus_map_bank",
    "zeus_sleigh_compile",
    "zeus_debug_info",
    "zeus_debug_gdb",
    "zeus_debug_dump",
    "zeus_probe",
    "zeus_ttd",
    "zeus_workspace",
    "zeus_dsc",
    "zeus_managed",
    "zeus_deobf",
    "zeus_collab",
    "zeus_plugin",
    "zeus_verify",
    "zeus_export_c",
    "zeus_ecu",
    "zeus_triage",
    "zeus_certify",
];

fn tool_matches_profiles(name: &str, profiles: ToolProfileSet) -> bool {
    match name {
        "zeus_open"
        | "zeus_overview"
        | "zeus_status"
        | "zeus_triage"
        | "zeus_list"
        | "zeus_function"
        | "zeus_decompile_ssa"
        | "zeus_decompile_ssa_batch"
        | "zeus_bytes"
        | "zeus_references"
        | "zeus_call_path"
        | "zeus_note"
        | "zeus_types"
        | "zeus_signatures"
        | "zeus_remap"
        | "zeus_patch"
        | "zeus_gui_session"
        | "zeus_certify"
        | "zeus_save_findings" => profiles.core,
        "zeus_ecu" | "zeus_sleigh_compile" => profiles.ecu,
        "zeus_banks" | "zeus_map_bank" => profiles.ecu || profiles.iot,
        "zeus_firmware_extract" | "zeus_yara" => profiles.iot,
        "zeus_artifact" | "zeus_metadata" => profiles.iot || profiles.managed,
        "zeus_emulate" | "zeus_taint" | "zeus_debug_info" | "zeus_debug_gdb"
        | "zeus_debug_dump" | "zeus_probe" | "zeus_ttd" | "zeus_deobf" | "zeus_verify"
        | "zeus_script" => profiles.dynamic,
        "zeus_managed" | "zeus_dsc" => profiles.managed,
        "zeus_workspace" | "zeus_diff" | "zeus_collab" | "zeus_plugin" | "zeus_export_c" => {
            profiles.workspace
        }
        _ => false,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ToolSchemaDetail {
    Brief,
    Full,
}

pub(crate) fn parse_tools_list_detail(params: &Value) -> Result<ToolSchemaDetail, &'static str> {
    match params.get("detail") {
        None => Ok(ToolSchemaDetail::Brief),
        Some(val) => match val.as_str() {
            Some("brief") => Ok(ToolSchemaDetail::Brief),
            Some("full") => Ok(ToolSchemaDetail::Full),
            _ => Err("detail must be 'brief' or 'full'."),
        },
    }
}

pub(crate) fn tools_list_for_profiles(profiles: ToolProfileSet, can_save: bool) -> Vec<Value> {
    tools_list_full(can_save)
        .into_iter()
        .filter(|tool| {
            tool.get("name")
                .and_then(Value::as_str)
                .is_some_and(|name| profiles.contains_tool(name))
        })
        .collect()
}

#[cfg(test)]
fn tools_list(can_save: bool) -> Vec<Value> {
    tools_list_for_profiles(ToolProfileSet::all(), can_save)
}

fn tools_list_full(can_save: bool) -> Vec<Value> {
    fn tool(
        name: &str,
        description: &str,
        input: Value,
        required: &[&str],
        read_only: bool,
    ) -> Value {
        json!({
            "name": name,
            "description": description,
            "inputSchema": {
                "type": "object",
                "properties": input,
                "required": required,
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": read_only,
                "destructiveHint": false,
                "openWorldHint": false
            }
        })
    }

    let page = json!({
        "type": "object",
        "properties": {
            "offset": {"type": "integer", "minimum": 0, "default": 0},
            "limit": {"type": "integer", "minimum": 1, "maximum": evidence::MAX_PAGE, "default": 24},
            "max_bytes": {"type": "integer", "minimum": 1, "description": "Max response bytes."}
        },
        "additionalProperties": false
    });
    let location = json!({
        "type": "string",
        "description": "Symbol, label, or 0x-prefixed hex VA."
    });
    let revision = json!({
        "type": "integer", "minimum": 1,
        "description": "Current mapping_revision."
    });
    let mut tools = vec![
        tool(
            "zeus_open",
            "Open, switch, list, or close binary/project targets in this session.",
            json!({
                "action": {"enum": ["open", "switch", "list", "close"], "default": "open"},
                "path": {"type": "string", "description": "Path to binary, firmware, or .zeusdb/.zeus.json."},
                "target_id": {"type": "string", "description": "Target identifier for open, switch, or close."},
                "kind": {"enum": ["auto", "file", "project", "firmware"], "default": "auto"},
                "raw": {"type": "string", "description": "Optional ARCH:BASE[:ENDIAN] for raw images."},
                "packs_dir": {"type": "string", "description": "Optional external .ztil/.zsigpack packs directory."}
            }),
            &[],
            false,
        ),
        tool(
            "zeus_overview",
            "Summarize active mapping, SHA-256 fingerprint, coverage, and slices.",
            json!({}),
            &[],
            true,
        ),
        tool(
            "zeus_status",
            "Show active target, open targets, and recent calls/timings/errors.",
            json!({}),
            &[],
            true,
        ),
        tool(
            "zeus_list",
            "List or search functions, instructions, sections, symbols, strings, types, regions, entropy, or notes.",
            json!({
                "kind": {"enum": ["functions", "instructions", "sections", "symbols", "strings", "types", "regions", "entropy", "notes"]},
                "query": {"type": "string", "description": "Case-insensitive filter."},
                "page": page
            }),
            &["kind"],
            true,
        ),
        tool(
            "zeus_function",
            "Read function pseudocode, review lines, assembly, or basic blocks with file offsets.",
            json!({
                "location": location,
                "view": {"enum": ["pseudocode", "review", "assembly", "blocks"], "default": "pseudocode"},
                "svd_path": {"type": "string", "description": "Optional CMSIS-SVD XML path."},
                "page": page
            }),
            &["location"],
            true,
        ),
        tool(
            "zeus_artifact",
            "Inspect the currently open package or bytecode file. List indexed contents, with original offsets when available.",
            json!({
                "query": {"type": "string", "description": "Optional case-insensitive filter for entry name, type, or detail."},
                "page": page
            }),
            &[],
            true,
        ),
        tool(
            "zeus_bytes",
            "Read bounded original/patched bytes at a file_offset or virtual address.",
            json!({
                "file_offset": {"type": "integer", "minimum": 0},
                "address": {"type": "string", "description": "0x-prefixed hex VA."},
                "length": {"type": "integer", "minimum": 1, "maximum": evidence::MAX_BYTES, "default": 64}
            }),
            &[],
            true,
        ),
        tool(
            "zeus_references",
            "Read static incoming or outgoing xrefs for a location.",
            json!({
                "location": location,
                "direction": {"enum": ["incoming", "outgoing"], "default": "incoming"},
                "page": page
            }),
            &["location"],
            true,
        ),
        tool(
            "zeus_call_path",
            "Find shortest direct-call chain between two functions.",
            json!({
                "from": location, "to": location, "page": page
            }),
            &["from", "to"],
            true,
        ),
        tool(
            "zeus_remap",
            "Switch mapping of current bytes (reset, image, native, slice, region, raw).",
            json!({
                "revision": revision,
                "mapping": {
                    "type": "object",
                    "properties": {
                        "mode": {"enum": ["reset", "image", "native", "slice", "region", "raw"]},
                        "slice": {"type": "integer", "minimum": 0},
                        "region": {"type": "integer", "minimum": 0},
                        "file_offset": {"type": "integer", "minimum": 0},
                        "length": {"type": "integer", "minimum": 1},
                        "architecture": {"enum": ["Arm64", "Arm", "Thumb", "X86", "X86_64", "RiscV32", "RiscV64", "Mips32", "Mips64", "Avr", "Ebpf"]},
                        "endian": {"enum": ["Little", "Big"]},
                        "base": {"type": "string", "description": "0x-prefixed VA."},
                        "code_start": {"type": "integer", "minimum": 0},
                        "entry": {"type": "integer", "minimum": 0}
                    },
                    "required": ["mode"],
                    "additionalProperties": false
                }
            }),
            &["revision", "mapping"],
            false,
        ),
        tool(
            "zeus_note",
            "Set label, note, or bookmark at a location (empty clears). Syncs analysis and caches.",
            json!({
                "revision": revision, "location": location,
                "label": {"type": "string", "maxLength": 256},
                "note": {"type": "string", "maxLength": 4096},
                "bookmarked": {"type": "boolean"}
            }),
            &["revision", "location"],
            false,
        ),
        tool(
            "zeus_gui_session",
            "Bridge with live zeus-ui workstation: inspect cursor/selection, jump GUI, or sync renames/comments.",
            json!({
                "action": {"enum": ["session_info", "show_in_gui", "get_selection", "rename", "comment", "sync_annotations"]},
                "location": location,
                "view": {"enum": ["overview", "disassembly", "flow", "pseudocode", "hex", "names", "strings", "notes", "firmware", "contents", "file"]},
                "label": {"type": "string", "maxLength": 256},
                "note": {"type": "string", "maxLength": 4096},
                "bookmarked": {"type": "boolean"},
                "author": {"type": "string"}
            }),
            &["action"],
            false,
        ),
        tool(
            "zeus_yara",
            "Scan the open binary or firmware using built-in YARA-X rules (crypto, PEM, patterns) or a custom YARA-X rule string.",
            json!({
                "rule": {"type": "string", "description": "Optional custom YARA-X rule source text."}
            }),
            &[],
            true,
        ),
        tool(
            "zeus_signatures",
            "Match byte/FLIRT signatures, build/match HoZ native .zsigpack UUIDv5 signature packs, or resolve offline symbols.",
            json!({
                "action": {"enum": ["scan", "warp_build", "warp_match", "resolve_symbols"], "default": "scan"},
                "pattern": {"type": "string", "description": "Masked hex e.g. '55 48 89 E5 ??'."},
                "name": {"type": "string"},
                "max_hits": {"type": "integer", "minimum": 1, "maximum": 2048},
                "pat_source": {"type": "string"},
                "flirt": {"type": "boolean"},
                "apply_flirt": {"type": "boolean"},
                "pack_path": {"type": "string"},
                "inputs": {"type": "array", "items": {"type": "string"}},
                "header": {"type": "string"},
                "apply": {"type": "boolean"},
                "min_confidence": {"type": "number", "minimum": 0.5, "maximum": 0.99},
                "symbol_dirs": {"type": "array", "items": {"type": "string"}},
                "allow_network": {"type": "boolean", "default": false}
            }),
            &[],
            false,
        ),
        tool(
            "zeus_types",
            "Load C declarations, compute struct layouts, or save/load type packs.",
            json!({
                "action": {"enum": ["load", "list", "layout", "save_pack", "load_pack", "save_project", "reload_project"]},
                "header": {"type": "string"},
                "type_name": {"type": "string"},
                "path": {"type": "string"}
            }),
            &["action"],
            false,
        ),
        tool(
            "zeus_decompile_ssa",
            "Decompile function via SSA with byte-backed line provenance and optional paged IR/memory views.",
            json!({
                "location": location,
                "line_page": page,
                "memory_page": page,
                "hir_page": page,
                "expression_page": page,
                "exception_page": page,
                "range_page": page,
                "virtual_page": page,
                "provenance_page": page,
                "provenance_mode": {
                    "type": "string",
                    "enum": ["compact", "full", "summary", "none"],
                    "default": "compact"
                },
                "svd_path": {"type": "string"},
                "a2l_path": {"type": "string"},
                "autosar_types": {"type": "boolean", "default": false},
                "type_pack": {"type": "string"},
                "deobfuscate": {"type": "boolean", "default": false},
                "smt_solver": {"type": "string"},
                "fold_arc": {"type": "boolean", "default": true}
            }),
            &["location"],
            true,
        ),
        tool(
            "zeus_decompile_ssa_batch",
            "Batch SSA-decompile multiple functions in parallel.",
            json!({
                "locations": {
                    "type": "array",
                    "items": location,
                    "minItems": 1,
                    "maxItems": session::MAX_DECOMPILE_BATCH
                }
            }),
            &["locations"],
            true,
        ),
        tool(
            "zeus_diff",
            "Perform structural BinDiff function and instruction matching against another binary file.",
            json!({
                "other_path": {"type": "string", "description": "Path to the second binary file to compare against."},
                "max_functions": {"type": "integer", "minimum": 1, "maximum": 2000}
            }),
            &["other_path"],
            true,
        ),
        tool(
            "zeus_firmware_extract",
            "Run bounded recursive Matryoshka extraction (U-Boot, gzip/xz/zstd/bzip2/lz4, CPIO, TAR, SquashFS), secret triage, chi-square, optional DTB->DTS decompilation, and IoT firmware/RTOS/rootfs/dataflow actions.",
            json!({
                "action": {"type": "string", "enum": ["extract", "iot_inspect", "iot_rtos", "esp32_nvs", "esp32_diff", "rootfs_index", "rootfs_query", "iot_dataflow", "proto_dissect", "proto_correlate", "baseband_inspect", "telecom_dissect", "telecom_audit", "telecom_fuzz", "telecom_twin_replay", "tee_inspect", "tee_audit", "javacard_audit", "apdu_audit"], "description": "Optional IoT/Telecom/TEE action (defaults to 'extract')."},
                "max_depth": {"type": "integer", "minimum": 1, "maximum": 8},
                "max_bytes": {"type": "integer", "minimum": 4096},
                "dtb_offset": {"type": "integer", "minimum": 0, "description": "Optional file offset of a Flattened Device Tree to decompile to DTS."},
                "other_path": {"type": "string", "description": "Optional second image or rootfs path (used by esp32_diff, rootfs_index, iot_dataflow)."},
                "db_path": {"type": "string", "description": "Path to rootfs .zeusdb (used by rootfs_index, rootfs_query)."},
                "firmware_name": {"type": "string", "description": "Optional firmware label for rootfs_index."},
                "query_kind": {"type": "string", "description": "Query view for rootfs_query (summary, elfs, unhardened, setuid, services, inittab, uci, ubus, web)."},
                "search": {"type": "string", "description": "Substring filter for rootfs_query."},
                "filter": {"type": "string", "description": "Hardening filter for rootfs_query (no_nx, no_pie, no_relro, no_canary)."},
                "max_binaries": {"type": "integer", "minimum": 1, "maximum": 512},
                "capture_path": {"type": "string", "description": "Path to PCAP/PCAPNG/btsnoop capture (used by proto_dissect, proto_correlate)."},
                "keylog_path": {"type": "string", "description": "Optional SSLKEYLOGFILE path for DTLS metadata correlation."},
                "zigbee_key": {"type": "string", "description": "Optional 32-hex AES-128 Zigbee link key."},
                "matter_key": {"type": "string", "description": "Optional Matter AES-128 session key (32-hex), secret:<hex>[/<salt_hex>], or epoch:<hex>[/<fabric_hex>]."},
                "matter_keyfile": {"type": "string", "description": "Optional path to a Matter key file with I2R/R2I/KEY/SECRET/EPOCH lines."},
                "offset": {"type": "integer", "minimum": 0},
                "limit": {"type": "integer", "minimum": 1, "maximum": 64},
                "protocol": {"type": "string", "description": "Fuzz protocol grammar (raw, nas_5g, nas_lte, rrc_uper, sip_sdp, gtp, diameter, ble_att, zigbee, mqtt, coap, uds, can, isotp, someip)."},
                "entry": {"type": "string", "description": "Optional target function address or symbol name for telecom_fuzz / telecom_twin_replay."},
                "buf_addr": {"type": "string", "description": "Optional RAM address for packet delivery buffer (hex)."},
                "iterations": {"type": "integer", "minimum": 1, "maximum": 1000000},
                "seed": {"type": "integer", "minimum": 0},
                "max_seconds": {"type": "integer", "minimum": 1, "description": "Wall-clock budget for the fuzz engine; the run stops early when exceeded."},
                "max_packets": {"type": "integer", "minimum": 1, "maximum": 4096}
            }),
            &[],
            true,
        ),
        tool(
            "zeus_emulate",
            "Execute a function inside the ZIR virtual machine with optional register and memory seeds. Use write_page for modified memory and exception_page for modeled Windows exception dispatch.",
            json!({
                "location": location,
                "registers": {"type": "object", "additionalProperties": {"type": ["string", "integer"]}},
                "memory": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "address": {"type": "string"},
                            "hex": {"type": "string"}
                        },
                        "required": ["address", "hex"],
                        "additionalProperties": false
                    }
                },
                "max_steps": {"type": "integer", "minimum": 1, "maximum": 2000000},
                "sve_vl_bytes": {"type": "integer", "enum": [16, 32, 64], "description": "Optional ARM64 SVE / RISC-V RVV vector length in bytes (16=128-bit, 32=256-bit default, 64=512-bit)."},
                "vlen_bytes": {"type": "integer", "enum": [16, 32, 64], "description": "Optional vector length alias in bytes (16=128-bit, 32=256-bit default, 64=512-bit)."},
                "modules": {
                    "type": "array",
                    "maxItems": zeus_dynamic::MAX_WINDOWS_MODULES,
                    "items": {"type": "string"},
                    "description": "Absolute paths of Win64 PE companion modules for guest imports and cross-image exceptions."
                },
                "load_dependencies": {
                    "type": "boolean",
                    "description": "Discover imported Win64 DLLs beside the selected file and run guest process startup, including static TLS, executable TLS callbacks, and dependency process attach."
                },
                "dependency_dirs": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Additional absolute Win64 dependency directories to search in order after the selected image's directory. Requires load_dependencies."
                },
                "write_page": page,
                "exception_page": page,
            }),
            &["location"],
            true,
        ),
        tool(
            "zeus_taint",
            "Run forward ZIR taint propagation and interval opaque-predicate detection over a recognized function.",
            json!({
                "location": location,
                "sources": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "location": {"type": "string"},
                            "label": {"type": "string"}
                        },
                        "required": ["location", "label"],
                        "additionalProperties": false
                    }
                }
            }),
            &["location", "sources"],
            true,
        ),
        tool(
            "zeus_patch",
            "Assemble, NOP, hex-patch, toggle, remove, preview, or export binary patches (with PE checksum and Mach-O ad-hoc signature refresh).",
            json!({
                "action": {"enum": ["list", "assemble", "nop", "hex", "toggle", "remove", "preview", "export"]},
                "location": location,
                "file_offset": {"type": "integer", "minimum": 0},
                "assembly": {"type": "string"},
                "hex": {"type": "string"},
                "id": {"type": "integer", "minimum": 1},
                "enabled": {"type": "boolean"},
                "description": {"type": "string"},
                "output_path": {"type": "string"}
            }),
            &["action"],
            false,
        ),
        tool(
            "zeus_script",
            "Execute a bounded pure-Rust Rhai automation script (mutations update session notes, types, functions, and patches) or WAT/Wasm analysis plugin against the open binary.",
            json!({
                "language": {"enum": ["rhai", "wat"], "default": "rhai"},
                "source": {"type": "string"},
                "func": {"type": "string"},
                "max_operations": {"type": "integer", "minimum": 1}
            }),
            &["source"],
            false,
        ),
        tool(
            "zeus_metadata",
            "Inspect extracted Objective-C classes/protocols/categories/blocks, Go gopclntab functions, Swift nominal types/protocols/conformances/async continuations, C++ vtables, and cross-image metadata xrefs.",
            json!({
                "image": {"type": "string", "description": "Optional mounted image name/install_name in multi-image workspace."}
            }),
            &[],
            true,
        ),
        tool(
            "zeus_banks",
            "List configured memory banks and overlays on the current mapping, including active virtual windows and linear ROM bases.",
            json!({}),
            &[],
            true,
        ),
        tool(
            "zeus_map_bank",
            "Register a memory bank/overlay or switch the active bank mapped at a virtual base address.",
            json!({
                "action": {"enum": ["add", "switch"]},
                "id": {"type": "integer", "minimum": 0, "maximum": 65535},
                "virtual_base": {"type": "string", "description": "0x-prefixed hex virtual base address."},
                "size": {"type": "integer", "minimum": 1},
                "file_offset": {"type": "integer", "minimum": 0},
                "file_size": {"type": "integer", "minimum": 0},
                "name": {"type": "string"},
                "group": {"type": "string"},
                "executable": {"type": "boolean"},
                "writable": {"type": "boolean"},
                "active": {"type": "boolean"},
                "overlay": {"type": "boolean"},
                "linear_base": {"type": "string"}
            }),
            &["action", "id", "virtual_base"],
            false,
        ),
        tool(
            "zeus_sleigh_compile",
            "Compile a pure-Rust SLEIGH .slaspec or .sla XML specification (with optional @include resolution and .zsla binary cache save/load in disk or .zeusdb) and optionally decode and lift hex bytes into ZIR.",
            json!({
                "source": {"type": "string"},
                "path": {"type": "string", "description": "Path to a root .slaspec file (supports relative @include resolution)."},
                "include_dirs": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Additional include search directories for @include directives."
                },
                "format": {"enum": ["slaspec", "sla_xml", "sla", "zsla"], "default": "slaspec"},
                "save_zsla": {"type": "string", "description": "Optional path to write compiled .zsla binary cache."},
                "zsla_path": {"type": "string", "description": "Optional path to load a compiled .zsla binary cache."},
                "db_path": {"type": "string", "description": "Optional .zeusdb path for persisting/loading .zsla cache blobs."},
                "cache_key": {"type": "string", "description": "Cache key inside .zeusdb zsla_cache table."},
                "expected_sha256": {"type": "string", "description": "Optional 64-char hex source SHA-256 digest to verify against .zsla cache."},
                "verify_digest": {"type": "boolean", "default": false, "description": "When loading .zsla alongside path, verify source SHA-256 matches the current files on disk."},
                "hex": {"type": "string", "description": "Optional hex bytes to decode and lift."},
                "address": {"type": "string", "description": "Optional 0x-prefixed start address."},
                "endian": {"enum": ["little", "big"]},
                "context": {"type": "integer", "minimum": 0}
            }),
            &[],
            true,
        ),
        tool(
            "zeus_debug_info",
            "Inspect host platform pure-Rust live debugging capabilities (Mach / ptrace / GDB RSP).",
            json!({}),
            &[],
            true,
        ),
        tool(
            "zeus_debug_gdb",
            "Connect to a GDB Remote Serial Protocol TCP stub, parse target.xml, read registers/memory, and optionally single-step.",
            json!({
                "host_port": {"type": "string", "description": "TCP stub endpoint e.g. 127.0.0.1:1234."},
                "endian": {"enum": ["little", "big"], "default": "little"},
                "step": {"type": "boolean", "default": false},
                "regs": {"type": "boolean", "default": true, "description": "Read CPU registers from the stub (default true)."},
                "memory_address": {"type": "string", "description": "Optional 0x-prefixed hex address to read."},
                "memory_length": {"type": "integer", "minimum": 1, "maximum": 4096}
            }),
            &["host_port"],
            false,
        ),
        tool(
            "zeus_debug_dump",
            "Inspect, read virtual/physical memory (including explicit CR3 per-process translation), walk multi-build kernel PsLoadedModuleList/PsActiveProcessHead/ETHREAD objects (or resolve offsets from PDB), recover PEB/TEB/threads, deobfuscate KDBG, backtrace, and mount Windows Minidump (.dmp) and Kernel Crash Dump (PAGEDU64 / FDMPDUMP) files offline.",
            json!({
                "action": {"enum": ["inspect", "mount", "read_memory", "threads", "backtrace", "peb_teb", "kdbg_deobfuscate", "kernel_objects"]},
                "path": {"type": "string"},
                "pdb_path": {"type": "string"},
                "thread_id": {"type": "integer", "minimum": 0},
                "address": {"type": "string"},
                "cr3": {"type": "string"},
                "length": {"type": "integer", "minimum": 1, "maximum": 65536},
                "ki_wait_never": {"type": "string"},
                "ki_wait_always": {"type": "string"}
            }),
            &["action"],
            false,
        ),
        tool(
            "zeus_probe",
            "Compile stealth dynamic instrumentation plans (Rhai/Wasm, ARM64/x86_64 relocating detours, zero-.text-patch HW-BP hooks, declarative ObjC/Swift/C-buffer templates), export the live C probe runtime (libzeus_probe), ingest lock-free ZEUSPRB1 shared-memory ring buffers into static analysis feedback and .zeusdb notes/evidence, check consent gates, and query remote zeus-stub targets.",
            json!({
                "action": {"enum": ["compile_plan", "compile_template", "ingest_ring", "apply_feedback", "feedback_status", "live_attach_check", "stub_query", "export_runtime_c"]},
                "script": {"type": "string"},
                "specs": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": {"type": "integer", "minimum": 0},
                            "kind": {"enum": ["NativeDetour", "HwBreakpoint", "ObjCMethod", "SwiftMethod", "ArtMethod", "ClrMethod"]},
                            "target_address": {"type": "integer", "minimum": 0},
                            "symbol": {"type": "string"}
                        },
                        "required": ["id", "kind", "target_address", "symbol"]
                    }
                },
                "templates": {"type": "array", "items": {"type": "object", "additionalProperties": {"type": ["string", "integer", "boolean"]}}},
                "arch": {"type": "string"},
                "trampoline_base": {"type": "string"},
                "wasm_filter_wat": {"type": "string"},
                "path": {"type": "string"},
                "output": {"type": "string"},
                "hex": {"type": "string"},
                "events": {"type": "array", "items": {"type": "object", "additionalProperties": {"type": ["string", "integer", "boolean"]}}},
                "apply": {"type": "boolean", "default": true},
                "persist_notes": {"type": "boolean", "default": false},
                "record_evidence": {"type": "boolean", "default": false},
                "pid": {"type": "integer", "minimum": 0},
                "explicit_user_consent": {"type": "boolean", "default": false},
                "host_port": {"type": "string"},
                "install_hook": {
                    "type": "object",
                    "properties": {
                        "hook_id": {"type": "integer", "minimum": 0},
                        "address": {"type": "integer", "minimum": 0},
                        "symbol": {"type": "string"},
                        "mode": {"type": "string"}
                    },
                    "required": ["hook_id", "address", "symbol", "mode"]
                },
                "drain": {"type": "boolean", "default": false},
                "query_modules": {"type": "boolean", "default": false},
                "ingest_shm_path": {"type": "string"},
                "record_ttd_steps": {"type": "integer", "minimum": 1, "maximum": 512},
                "read_registers": {"type": "boolean", "default": false}
            }),
            &["action"],
            false,
        ),
        tool(
            "zeus_ttd",
            "Decode Intel PT, Linux perf.data (PERFILE2, including per-CPU demux + sideband) AUX, ARM CoreSight ETMv4, and live ZEUSPRB1 probe/stalker rings into deterministic or disk-backed streaming multi-million-step Time-Travel Debugging sessions, run reverse watchpoints, backward taint slices, offline .dSYM/DWARF/PDB/debuginfod symbolication, native EL2 hardware VMs via Apple Hypervisor.framework (`hv_run`), and control QEMU QMP / Windows KDNet-EXDI targets.",
            json!({
                "action": {"enum": [
                    "decode_pt", "decode_coresight", "decode_perf_data", "from_probe_ring", "hv_run",
                    "load", "stream_ingest", "stream_open", "step", "reverse_step", "continue",
                    "reverse_continue", "seek", "watch_history", "reverse_watchpoint",
                    "register_history", "taint_backslice", "symbolicate", "query_state",
                    "hypervisor_qmp", "kdnet_probe"
                ]},
                "path": {"type": "string"},
                "db_path": {"type": "string"},
                "output_path": {"type": "string"},
                "aux_format": {"type": "string"},
                "cpu": {"type": "integer", "minimum": 0},
                "arch": {"type": "string"},
                "hex": {"type": "string"},
                "data_hex": {"type": "string"},
                "initial_regs": {"type": "object", "additionalProperties": {"type": ["string", "integer"]}},
                "trap_data_writes": {"type": "boolean"},
                "single_step": {"type": "boolean"},
                "max_steps": {"type": "integer", "minimum": 1, "maximum": 4096},
                "test_snapshot_rollback": {"type": "boolean"},
                "trace": {
                    "type": "object",
                    "properties": {
                        "trace_id": {"type": "string"},
                        "architecture": {"type": "string"},
                        "initial_regs": {"type": "object", "additionalProperties": {"type": "integer", "minimum": 0}},
                        "initial_memory": {"type": "object", "additionalProperties": {"type": "array", "items": {"type": "integer", "minimum": 0, "maximum": 255}}},
                        "events": {"type": "array", "items": {"type": "object", "additionalProperties": {"type": ["string", "integer"]}}}
                    },
                    "required": ["trace_id", "architecture", "initial_regs", "initial_memory", "events"]
                },
                "trace_id": {"type": "string"},
                "seq": {"type": "integer", "minimum": 0},
                "steps": {"type": "integer", "minimum": 1},
                "stream": {"type": "boolean"},
                "target_reg": {"type": "string"},
                "register": {"type": "string"},
                "max_hops": {"type": "integer", "minimum": 1, "maximum": 512},
                "limit": {"type": "integer", "minimum": 1, "maximum": 256},
                "breakpoints": {"type": "array", "items": {"type": "string"}},
                "address": {"type": "string"},
                "addresses": {"type": "array", "items": {"type": "string"}},
                "size": {"type": "integer", "minimum": 1, "maximum": 4096},
                "length": {"type": "integer", "minimum": 1, "maximum": 4096},
                "apply_feedback": {"type": "boolean", "default": false},
                "persist_notes": {"type": "boolean", "default": false},
                "dsym_paths": {"type": "array", "items": {"type": "string"}},
                "dwarf_paths": {"type": "array", "items": {"type": "string"}},
                "pdb_paths": {"type": "array", "items": {"type": "string"}},
                "debuginfod_dirs": {"type": "array", "items": {"type": "string"}},
                "build_id": {"type": "string"},
                "image_base": {"type": "string"},
                "host_port": {"type": "string"},
                "gdb_host_port": {"type": "string"},
                "qmp_command": {"type": "string"},
                "snapshot_name": {"type": "string"},
                "hmp_command": {"type": "string"},
                "kdnet_key": {"type": "string"},
                "kdnet_op": {"type": "string"},
                "protocol": {"type": "string"}
            }),
            &["action"],
            false,
        ),
        tool(
            "zeus_workspace",
            "Manage multi-image analysis workspaces (list/mount/mount_apk/unmount images, inspect cross-image xrefs, resolve symbols/addresses across modules, recover JNI RegisterNatives, or save .zeusdb project).",
            json!({
                "action": {"enum": ["list", "mount", "mount_apk", "unmount", "xrefs", "resolve", "recover_jni", "save_project"]},
                "path": {"type": "string"},
                "base": {"type": "string", "description": "Optional 0x-prefixed target base address for mount."},
                "resolve_deps": {"type": "boolean", "default": false},
                "search_dirs": {"type": "array", "items": {"type": "string"}},
                "image_id": {"type": "integer", "minimum": 1},
                "name": {"type": "string"},
                "image": {"type": "string"},
                "address": {"type": "string"},
                "kind": {"type": "string"},
                "query": {"type": "string"},
                "abi": {"type": "string"},
                "output": {"type": "string"}
            }),
            &["action"],
            false,
        ),
        tool(
            "zeus_dsc",
            "Inspect, selectively mount dylibs/frameworks, and build/query a bounded streaming cross-image redb graph index from an Apple dyld_shared_cache.",
            json!({
                "action": {"enum": [
                    "info", "list", "mount", "symbols", "resolve_pointer", "resolve_stub",
                    "index_build", "index_open", "index_stats", "query_symbol", "query_selector", "query_protocol"
                ]},
                "query": {"type": "string"},
                "image": {"type": "string"},
                "images": {"type": "array", "items": {"type": "string"}},
                "filter": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 2000},
                "transitive_depth": {"type": "integer", "minimum": 0, "maximum": 8},
                "with_deps": {"type": "boolean", "default": false},
                "address": {"type": "string"},
                "slot_address": {"type": "string"},
                "raw_value": {"type": "string"},
                "output": {"type": "string"},
                "path": {"type": "string"},
                "max_images": {"type": "integer", "minimum": 1, "maximum": 64}
            }),
            &["action"],
            false,
        ),
        tool(
            "zeus_managed",
            "Inspect, disassemble (Smali/CIL), SSA-decompile (Java/Kotlin/C#), link JNI/P/Invoke/R2R/IL2CPP bridges, and trace cross-boundary call paths and taint across Android (APK/DEX/ODEX/VDEX/OAT/AXML/ARSC) and .NET/Unity (ECMA-335/R2R/IL2CPP).",
            json!({
                "action": {"enum": ["info", "manifest", "resources", "classes", "methods", "disassemble", "decompile", "bridges", "apply_il2cpp", "mount", "call_path", "taint", "native_aot"]},
                "path": {"type": "string"},
                "image": {"type": "string"},
                "image_id": {"type": "integer", "minimum": 1},
                "class_name": {"type": "string"},
                "method": {"type": "string"},
                "location": {"type": "string"},
                "query": {"type": "string"},
                "kind": {"type": "string"},
                "from": {"type": "string"},
                "to": {"type": "string"},
                "param_index": {"type": "integer", "minimum": 0},
                "source_substring": {"type": "string"},
                "xor_key": {"type": "string"},
                "raw": {"type": "boolean"},
                "decrypt_wasm_path": {"type": "string"},
                "decrypt_func": {"type": "string"},
                "decrypt_fuel": {"type": "integer", "minimum": 1},
                "decrypt_command": {"type": "array", "items": {"type": "string"}},
                "decrypt_args": {"type": "object", "additionalProperties": {"type": "string"}},
                "decrypt_timeout_ms": {"type": "integer", "minimum": 100, "maximum": 120000},
                "emulate_init": {"type": "boolean"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 5000}
            }),
            &["action"],
            false,
        ),
        tool(
            "zeus_deobf",
            "Adversarial deobfuscation, MBA simplification, bitvector SMT theorem proving, trace recording/import, VM devirtualization, exception-CFG lifting, and W^X self-modifying binary unpacking/rebuilding (all traces and overlays persist to .zeusdb).",
            {
                let mut props = json!({
                    "action": {"enum": ["mba_simplify", "prove", "deobfuscate", "trace_record", "trace_import", "trace_list", "devirt", "lift_exceptions", "unpack", "decrypt_strings", "solve"]},
                    "location": location,
                    "expr": {"type": "string"},
                    "width_bits": {"type": "integer", "minimum": 1, "maximum": 64},
                    "assumptions": {"type": "array", "items": {"type": "string"}},
                    "smt_solver": {"type": "string"},
                    "max_steps": {"type": "integer", "minimum": 1, "maximum": 500000},
                    "max_blocks": {"type": "integer", "minimum": 1, "maximum": 10000},
                    "enable_mba": {"type": "boolean"},
                    "enable_bcf": {"type": "boolean"},
                    "enable_cff": {"type": "boolean"},
                    "enable_indirect": {"type": "boolean"},
                    "emulate_strings": {"type": "boolean"},
                    "test_inputs": {"type": "array", "items": {"type": "object", "additionalProperties": {"type": ["string", "integer"]}}},
                    "trace_id": {"type": "string"},
                    "trace_ids": {"type": "array", "items": {"type": "string"}},
                    "format": {"enum": ["jsonl", "pc_list"]},
                    "path": {"type": "string"},
                    "data": {"type": "string"},
                    "regs": {"type": "object", "additionalProperties": {"type": ["string", "integer"]}},
                    "memory": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "address": {"type": "string"},
                                "hex": {"type": "string"}
                            },
                            "required": ["address", "hex"],
                            "additionalProperties": false
                        }
                    },
                    "input_sets": {"type": "array", "items": {"type": "object", "additionalProperties": {"type": ["string", "integer"]}}},
                    "input_regs": {"type": "array", "items": {"type": "string"}},
                    "stop_address": {"type": "string"},
                    "api_stubs": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "address": {"type": "string"},
                                "library": {"type": "string"},
                                "symbol": {"type": "string"}
                            },
                            "required": ["address", "library", "symbol"],
                            "additionalProperties": false
                        }
                    }
                });
                if let Some(obj) = props.as_object_mut() {
                    obj.insert("output".into(), json!({"type": "string"}));
                    obj.insert("mount".into(), json!({"type": "boolean", "default": false}));
                    obj.insert(
                        "max_stages".into(),
                        json!({"type": "integer", "minimum": 1, "maximum": 16}),
                    );
                    obj.insert(
                        "verify_equivalence".into(),
                        json!({"type": "boolean", "default": true}),
                    );
                    obj.insert(
                        "auto_explore".into(),
                        json!({"type": "boolean", "default": false}),
                    );
                    obj.insert(
                        "max_paths".into(),
                        json!({"type": "integer", "minimum": 1, "maximum": 256}),
                    );
                    obj.insert(
                        "max_depth".into(),
                        json!({"type": "integer", "minimum": 1, "maximum": 128}),
                    );
                    obj.insert("target_address".into(), json!({"type": "string"}));
                    obj.insert(
                        "expected_return".into(),
                        json!({"type": ["string", "integer"]}),
                    );
                    obj.insert(
                        "max_candidates".into(),
                        json!({"type": "integer", "minimum": 1, "maximum": 32}),
                    );
                    obj.insert(
                        "max_callsites".into(),
                        json!({"type": "integer", "minimum": 1, "maximum": 128}),
                    );
                    obj.insert("verify_inputs".into(), json!({"type": "array", "items": {"type": "object", "additionalProperties": {"type": ["string", "integer"]}}}));
                    obj.insert(
                        "max_layers".into(),
                        json!({"type": "integer", "minimum": 1, "maximum": 16}),
                    );
                    obj.insert("shadow_clean_read".into(), json!({"type": "boolean"}));
                    obj.insert(
                        "code_patches".into(),
                        json!({
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "address": {"type": "string"},
                                    "bytes_hex": {"type": "string"}
                                },
                                "required": ["address", "bytes_hex"],
                                "additionalProperties": false
                            }
                        }),
                    );
                    obj.insert(
                        "sbox_tables".into(),
                        json!({
                            "type": "object",
                            "additionalProperties": {
                                "type": "array",
                                "items": {"type": "integer"}
                            }
                        }),
                    );
                    obj.insert("enable_cegis".into(), json!({"type": "boolean"}));
                    obj.insert(
                        "timeout_ms".into(),
                        json!({"type": "integer", "minimum": 10, "maximum": 60000}),
                    );
                    obj.insert("rebuild_pdata".into(), json!({"type": "boolean"}));
                    obj.insert("relocate_iat".into(), json!({"type": "boolean"}));
                    obj.insert("rebuild_reloc".into(), json!({"type": "boolean"}));
                    obj.insert("trace_iat_thunks".into(), json!({"type": "boolean"}));
                    obj.insert("stolen_oep_prefix_hex".into(), json!({"type": "string"}));
                    obj.insert("initialize_executable".into(), json!({"type": "boolean"}));
                    obj.insert("commit".into(), json!({"type": "boolean"}));
                }
                props
            },
            &["action"],
            false,
        ),
        tool(
            "zeus_collab",
            "Multiplayer CRDT operation log, Git-friendly .zeuslog JSONL 3-way merge, interactive conflict resolution, live SSE/presence/RBAC sync against zeus-sync.",
            json!({
                "action": {"enum": ["status", "record", "apply_ops", "export_jsonl", "import_jsonl", "git_merge3", "conflicts", "project_state", "sync_push", "sync_pull", "sync_bidirectional", "resolve_conflict", "presence_update", "presence_list", "audit_log", "subscribe_sse"]},
                "peer_id": {"type": "string"},
                "mutation": {"type": "object", "additionalProperties": {"type": ["string", "integer", "boolean"]}},
                "ops": {"type": "array", "items": {"type": "object", "additionalProperties": {"type": ["string", "integer", "boolean"]}}},
                "jsonl": {"type": "string"},
                "base_jsonl": {"type": "string"},
                "ours_jsonl": {"type": "string"},
                "theirs_jsonl": {"type": "string"},
                "apply": {"type": "boolean", "default": true},
                "server_url": {"type": "string"},
                "auth_token": {"type": "string"},
                "target_key": {"type": "string"},
                "chosen_op_hash": {"type": "string"},
                "address": location,
                "function_name": {"type": "string"},
                "status": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 1024},
                "since_seq": {"type": "integer", "minimum": 0},
                "timeout_ms": {"type": "integer", "minimum": 50, "maximum": 30000},
                "max_events": {"type": "integer", "minimum": 1, "maximum": 128}
            }),
            &["action"],
            false,
        ),
        tool(
            "zeus_plugin",
            "Run capability-gated Wasm (`wasmi`), out-of-process JSON-RPC (`run_ipc`), or P-256 signed registry (`registry_*`) plugins supporting custom binary loaders, deobfuscators, annotations, and declarative UI panels.",
            json!({
                "action": {"enum": ["run_wasm", "run_ipc", "list_panels", "registry_list", "registry_install", "registry_enable", "registry_disable", "registry_verify", "registry_sign", "registry_run"]},
                "name": {"type": "string"},
                "abi_version": {"type": "integer", "minimum": 1},
                "role": {"enum": ["loader", "deobfuscator", "analyzer", "ui_panel", "composite"]},
                "capabilities": {"type": "array", "items": {"enum": ["read_memory", "read_disasm", "read_ssa", "write_annotations", "write_patches", "register_loader", "deobfuscate_ir", "render_ui_panel"]}},
                "source": {"type": "string"},
                "path": {"type": "string"},
                "func": {"type": "string"},
                "payload_hex": {"type": "string"},
                "command": {"type": "array", "items": {"type": "string"}},
                "plugin_args": {"type": "object", "additionalProperties": {"type": ["string", "integer", "boolean"]}},
                "max_fuel": {"type": "integer", "minimum": 1},
                "max_memory_bytes": {"type": "integer", "minimum": 1},
                "max_output_bytes": {"type": "integer", "minimum": 1},
                "timeout_ms": {"type": "integer", "minimum": 1, "maximum": 60000},
                "peer_id": {"type": "string"},
                "registry_dir": {"type": "string"},
                "trusted_keys_path": {"type": "string"},
                "sdk_dir": {"type": "string"},
                "signer_id": {"type": "string"},
                "signer_passphrase": {"type": "string"},
                "signer_secret_hex": {"type": "string"},
                "enable": {"type": "boolean"}
            }),
            &["action"],
            false,
        ),
        tool(
            "zeus_triage",
            "Fast binary triage: format, mitigations, capabilities, blind spots, top functions.",
            json!({}),
            &[],
            true,
        ),
        tool(
            "zeus_certify",
            "Compile emitted C and differentially check against ZIR emulator or sandboxed native oracle.",
            json!({
                "location": {"type": "string", "description": "Function VA ('0x...'), name, or 'all'."},
                "count": {"type": "integer", "minimum": 1, "maximum": 64, "default": 20},
                "steps": {"type": "integer", "minimum": 64, "maximum": 500000, "default": 50000},
                "workers": {"type": "string", "description": "'auto' or 1..=256."},
                "unsafe_host_exec": {"type": "boolean", "default": false, "description": "Opt-in sandboxed native oracle."},
                "oracle": {"enum": ["auto", "native", "zir"], "default": "auto"},
                "max_functions": {"type": "integer", "minimum": 1, "maximum": 10000},
                "timeout_ms": {"type": "integer", "minimum": 100, "maximum": 120000}
            }),
            &["location"],
            true,
        ),
        tool(
            "zeus_verify",
            "Closed-loop autonomous verification engine: self-directed binary auto_analyze, hypothesis verification (decrypt_buffer, opaque_predicate, mba_equivalence, function_prototype, vm_semantic_equivalence), atomic commit, ECDSA P-256 attestation & keypair generation.",
            json!({
                "action": {"enum": ["hypothesize", "auto_analyze", "generate_keypair", "verify_chain", "list_evidence", "export_report"]},
                "kind": {"enum": ["decrypt_buffer", "opaque_predicate", "mba_equivalence", "function_prototype", "vm_semantic_equivalence"]},
                "location": location,
                "claim": {"type": "string"},
                "peer_id": {"type": "string"},
                "max_steps": {"type": "integer", "minimum": 64, "maximum": 200000},
                "timeout_ms": {"type": "integer", "minimum": 50, "maximum": 30000},
                "smt_solver": {"type": "string"},
                "regs": {"type": "object", "additionalProperties": {"type": ["string", "integer"]}},
                "memory": {"type": "array", "items": {"type": "object", "properties": {"address": {"type": "string"}, "hex": {"type": "string"}}, "required": ["address", "hex"], "additionalProperties": false}},
                "output_address": {"type": "string"},
                "output_len": {"type": "integer", "minimum": 1, "maximum": 4096},
                "expected_substring": {"type": "string"},
                "expected_hex": {"type": "string"},
                "function_name": {"type": "string"},
                "expr": {"type": "string"},
                "candidate_expr": {"type": "string"},
                "width_bits": {"type": "integer", "minimum": 1, "maximum": 64},
                "assumptions": {"type": "array", "items": {"type": "string"}},
                "expected_result": {"type": "string"},
                "c_header": {"type": "string"},
                "test_inputs": {"type": "array", "items": {"type": "object", "additionalProperties": {"type": ["string", "integer"]}}},
                "input_sets": {"type": "array", "items": {"type": "object", "additionalProperties": {"type": ["string", "integer"]}}},
                "input_regs": {"type": "array", "items": {"type": "string"}},
                "expected_outputs": {"type": "array", "items": {"type": "integer"}},
                "chain": {"type": "object", "additionalProperties": {"type": ["string", "integer", "boolean"]}},
                "expected_sample_sha256": {"type": "string"},
                "expected_mapping_revision": {"type": "integer", "minimum": 1},
                "strict_revision": {"type": "boolean"},
                "format": {"enum": ["sarif", "markdown"]},
                "signer_id": {"type": "string"},
                "signer_secret_hex": {"type": "string"},
                "signer_passphrase": {"type": "string"},
                "required_pubkey_hex": {"type": "string"},
                "require_signatures": {"type": "boolean"},
                "max_functions": {"type": "integer", "minimum": 1, "maximum": 64},
                "enable_mba": {"type": "boolean"},
                "enable_decryptors": {"type": "boolean"},
                "enable_prototypes": {"type": "boolean"},
                "auto_commit": {"type": "boolean"}
            }),
            &["action"],
            false,
        ),
        tool(
            "zeus_export_c",
            "Export the opened binary or selected routines and their direct callees as a standalone C11 project. Bare-metal targets support differential host verification against explicit expected outputs or offline ZIR emulator runs.",
            json!({
                "out_dir": {"type": "string", "description": "Destination directory for the generated C11 project."},
                "verify_compile": {"type": "boolean", "default": false, "description": "Invoke cc -std=c11 -O2 inside out_dir to verify clean compilation."},
                "binary_name": {"type": "string", "description": "Optional Makefile target binary name (defaults to 'rebuilt')."},
                "function_filter": {"type": "array", "items": {"type": "integer", "minimum": 0}, "description": "Virtual addresses of functions to export (minimal by default; set expand_callees for the transitive callee closure)."},
                "expand_callees": {"type": "boolean", "description": "Expand function_filter to the transitive callee closure (default false)."},
                "differential_vectors": {"type": "array", "maxItems": 128, "items": {
                    "type": "object", "required": ["function_va"], "additionalProperties": false,
                    "properties": {
                        "function_va": {"type": "integer", "minimum": 0},
                        "initial_registers": {"type": "object", "additionalProperties": {"type": "integer", "minimum": 0}},
                        "initial_memory": {"type": "array", "items": {"type": "object", "required": ["address", "bytes"], "properties": {"address": {"type": "integer", "minimum": 0}, "bytes": {"type": "array", "items": {"type": "integer", "minimum": 0, "maximum": 255}}}}},
                        "expected_return": {"type": "integer", "minimum": 0},
                        "expected_registers": {"type": "object", "additionalProperties": {"type": "integer", "minimum": 0}},
                        "expected_memory": {"type": "array", "items": {"type": "object", "required": ["address", "bytes"], "properties": {"address": {"type": "integer", "minimum": 0}, "bytes": {"type": "array", "items": {"type": "integer", "minimum": 0, "maximum": 255}}}}}
                    }
                }},
                "emulate_vectors": {"type": "array", "maxItems": 128, "items": {
                    "type": "object", "required": ["function_va"], "additionalProperties": false,
                    "properties": {
                        "function_va": {"type": "integer", "minimum": 0},
                        "initial_registers": {"type": "object", "additionalProperties": {"type": "integer", "minimum": 0}},
                        "initial_memory": {"type": "array", "items": {"type": "object", "required": ["address", "bytes"], "properties": {"address": {"type": "integer", "minimum": 0}, "bytes": {"type": "array", "items": {"type": "integer", "minimum": 0, "maximum": 255}}}}},
                        "output_registers": {"type": "array", "items": {"type": "string"}},
                        "output_memory": {"type": "array", "items": {"type": "object", "required": ["address", "length"], "properties": {"address": {"type": "integer", "minimum": 0}, "length": {"type": "integer", "minimum": 0}}}},
                        "max_steps": {"type": "integer", "minimum": 1, "maximum": 500000}
                    }
                }}
            }),
            &["out_dir"],
            false,
        ),
        tool(
            "zeus_ecu",
            "Assemble offline ECU flash projects, inspect Android firmware images and infotainment services, switch TC3xx calibration views, inspect cross-core IPC, recover SDA/maps/AUTOSAR tables, inspect recorded vehicle bus protocols and MDF4 measurements, and correlate captures to firmware.",
            {
                let mut props = json!({
                    "action": {
                        "type": "string",
                        "enum": ["triage", "sda_resolve", "maps", "migrate_a2l", "autosar", "bsw_graph", "flash_inspect", "audit_hsm", "qnx_inspect", "aaos_inspect", "adaptive_inspect", "sdv_graph", "parse_bus", "mdf4_channels", "mdf4_bus", "mdf4_inspect", "flexray", "canxl", "someip_sd", "tls_sessions", "secoc_audit", "e2e_audit", "bus_audit", "capture_inspect", "hil_restbus", "hil_mitm", "hil_virtual_ecu", "hil_coverage", "hil_xcp", "hil_script", "rehost", "fuzz", "mmio_models", "export_subsystem", "vehicle_build", "vehicle_paths", "vehicle_replay", "vehicle_report", "vehicle_verify_bundle", "frame_re", "correlate", "verify_handler", "svd_mmio", "export_harness", "assemble_flash", "ovc_overlay", "soc_ipc_graph", "android_ota", "android_super", "android_avb", "ivi_services", "ipcf_snapshot"]
                    },
                    "hil_config_path": {"type": "string", "description": "JSON file or inline config for HIL restbus/mitm/coverage (e2e_configs, period_ms, ram_init)."},
                    "hil_script_path": {"type": "string", "description": "Rhai HIL QA automation script file path or inline source."},
                    "hil_endpoint": {"type": "string", "description": "Live UDP socket endpoint for HIL TX, MitM (LISTEN_A->TARGET_B), or Virtual ECU Twin."},
                    "hil_duration_ms": {"type": "integer", "minimum": 1, "description": "Duration in milliseconds for live HIL restbus/MitM/Twin execution."},
                    "hil_iterations": {"type": "integer", "minimum": 1, "description": "Iteration budget for coverage-guided HIL testing."},
                    "allow_live_tx": {"type": "boolean", "default": false, "description": "Explicit safety opt-in required before transmitting onto live network or hardware sockets."},
                    "pcapng_out_path": {"type": "string", "description": "Destination PCAPNG file path for recording live HIL traffic."},
                    "xcp_addr": {"type": ["integer", "string"], "description": "Virtual ECU RAM address for XCP read/write."},
                    "xcp_len": {"type": "integer", "minimum": 1, "maximum": 128, "description": "Byte length for XCP SHORT_UPLOAD."},
                    "xcp_write_hex": {"type": "string", "description": "Optional hex bytes to write via XCP DOWNLOAD before reading."},
                    "handler_va": {"type": ["integer", "string"], "description": "Target ECU bus handler VA for Virtual ECU Twin or coverage testing."},
                    "uds_handler_va": {"type": ["integer", "string"], "description": "Optional separate UDS handler VA for Virtual ECU Twin."},
                    "fault_rules_json": {"type": "string", "description": "JSON array or path of FaultRule objects for hil_mitm."},
                    "signal_overrides_json": {"type": "string", "description": "JSON array/object or path overriding physical DBC/FIBEX signals during restbus."},
                    "safety_policy_json": {"type": "string", "description": "JSON SafetyPolicy (allowed_ids, blocked_ids, max_frames_per_sec, signal_clamps, allow_live_tx)."},
                    "keylog_path": {"type": "string", "description": "NSS SSLKEYLOGFILE path for DoIP/SOME/IP TLS 1.2/1.3 decryption."},
                    "secoc_keys": {"type": "string", "description": "SecOC 128-bit hex key(s), JSON SecOcStreamSpec array/map, or file path."},
                    "fibex_path": {"type": "string", "description": "ASAM FIBEX 3.x/4.x .xml path for FlexRay cluster & signal decoding."},
                    "ecu_binary_path": {"type": "string", "description": "Classic ECU firmware binary path for blind SecOC key recovery & bus-to-firmware correlation."},
                    "manifest_path": {"type": "string", "description": "JSON manifest for assemble_flash, ivi_services, ipcf_snapshot, or Adaptive AUTOSAR (comma-separated for multiple)."},
                    "project_path": {"type": "string", "description": "Destination for assemble_flash, or existing multi-core / SDV .zeusdb."},
                    "cow_path": {"type": "string", "description": "Android Virtual A/B (VAB) COW snapshot file for aaos_inspect / sdv_graph."},
                    "qnx_image_path": {"type": "string", "description": "QNX IFS, QNX6FS, or QNX ELF path for sdv_graph."},
                    "aaos_image_path": {"type": "string", "description": "AAOS super.img or EROFS image path for sdv_graph."},
                    "adaptive_binary_path": {"type": "string", "description": "Adaptive AUTOSAR C++ ELF path for adaptive_inspect / sdv_graph."},
                    "save_project_path": {"type": "string", "description": "Destination .zeusdb path to persist unified sdv_graph."},
                    "core": {"type": "string", "description": "Restrict the SoC view to a named core."},
                    "view": {"enum": ["edges", "accesses", "regions", "cores", "diagnostics", "sources", "partitions", "extents", "services", "clients", "observations", "maps", "annotations", "interp_helpers", "shared_axes", "nvm_blocks", "dem_dtcs", "pdur", "com", "secoc", "os", "rte", "cryif", "fee", "dcm_sids", "dcm_dids", "dcm_rids", "canif", "bindings", "blocks", "oem_headers", "ucbs", "nxp", "rh850", "issues", "findings", "mailbox_accesses", "mailbox_edges", "handlers", "boot_security", "binaries", "mounts", "devctl", "ipc", "pps", "entries", "vab_deltas", "vhal_handlers", "bridges", "methods", "vtables", "diag", "exec", "pcap", "sd", "classic_gateway", "nodes", "attack_chains", "xcp_events", "xcp_daq_samples", "ccp_events", "ccp_daq_samples", "calibration_correlations", "dtc_correlations", "frames", "flexray", "canxl", "someip_sd", "tls_sessions", "tls", "e2e", "signals", "schedule", "someip", "doip", "offers", "subscriptions", "anomalies", "sessions", "streams", "alerts", "keys", "groups", "channels", "correlations", "uds", "lin", "lin_uds", "j1939", "canopen", "gptp", "avtp", "mdf4_groups", "mdf4_samples", "xcp", "ccp"]},
                    "interp_helpers": {"type": "array", "maxItems": 64, "items": {"type": ["integer", "string"]}, "description": "Additional interpolation helper addresses or firmware symbols."},
                    "apply_annotations": {"type": "boolean", "description": "Save calibration annotations in this session. Use maps with the current mapping revision."}
                });
                if let Some(extra) = json!({
                    "xcp_can_ids": {"type": "array", "minItems": 2, "maxItems": 2, "items": {"type": ["integer", "string"]}, "description": "Explicit XCP CAN master and slave IDs in that order."},
                    "ccp_can_ids": {"type": "array", "minItems": 2, "maxItems": 2, "items": {"type": ["integer", "string"]}, "description": "Explicit CCP CAN CRO and CRM IDs in that order."},
                    "can_channel": {"type": "integer", "minimum": 0, "maximum": 255, "description": "Channel for explicit CAN ID pairs."},
                    "ccp_byte_order": {"enum": ["little", "big"], "description": "CCP 32-bit parameter byte order. Defaults to big."},
                    "image_path": {"type": "string", "description": "Android CrAU payload, super image, or AVB image."},
                    "base_path": {"type": "string", "description": "Source for OTA delta reconstruction or a separate partition image for AVB hashing."},
                    "output_path": {"type": "string", "description": "New output image path for reconstruction or extraction."},
                    "partition": {"type": "string"},
                    "slot": {"type": "integer", "minimum": 0, "maximum": 25, "description": "Explicit super metadata slot."},
                    "trusted_key_sha256": {"type": "string", "description": "Independently trusted SHA-256 of the serialized AVB public key."},
                    "block": {"type": "integer", "minimum": 0, "maximum": 31},
                    "enabled": {"type": "boolean", "description": "Switch the OVC block for this session. Requires block and revision."},
                    "revision": {"type": "integer", "minimum": 1},
                    "address": {"type": ["integer", "string"], "description": "Optional virtual memory read with ovc_overlay."},
                    "length": {"type": "integer", "minimum": 1, "maximum": 256},
                    "offset": {"type": "integer", "minimum": 0},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 64},
                    "location": {"type": "string", "description": "Target handler address (0x...) or symbol name for verify_handler."},
                    "svd_path": {"type": "string", "description": "CMSIS-SVD XML map for symbolic peripheral analysis."},
                    "mmio_reads": {"type": "object", "additionalProperties": {"type": "array", "items": {"type": "integer"}}, "description": "FIFO values indexed by decimal register address for offline execution."},
                    "mmio_write_addresses": {"type": "array", "items": {"type": "integer"}, "description": "Additional register addresses to record."},
                    "read_returns_last_write": {"type": "object", "additionalProperties": {"type": "integer"}, "description": "Latched register addresses and their reset values."},
                    "expected_mmio_writes": {"type": "array", "items": {"type": "object", "properties": {"address": {"type": "integer"}, "width": {"type": "integer"}, "value": {"type": "integer"}}, "required": ["address", "width", "value"]}, "description": "Exact ordered write log with widths in bytes."},
                    "harness_vectors": {"type": "array", "items": {"type": "object", "required": ["function_va"], "properties": {"function_va": {"type": "integer", "minimum": 0}, "expected_return": {"type": "integer", "minimum": 0}}}, "description": "Bare-metal C11 differential vectors for export_harness."},
                    "autosar_types": {"type": "boolean", "default": false, "description": "Annotate export_harness parameter types from recovered NvM and Dem descriptor addresses."},
                    "capture_path": {"type": "string", "description": "Path to ASC, BLF, MF4, CSV, LOG, TRC, or PCAP/PCAPNG bus capture."},
                    "baseline_capture_path": {"type": "string", "description": "Optional baseline capture for differential capture diffing in frame_re."},
                    "dbc_path": {"type": "string"},
                    "arxml_path": {"type": "string"},
                    "ldf_path": {"type": "string", "description": "LIN description file for LIN signal decoding."},
                    "eds_path": {"type": "string", "description": "CANopen EDS or DCF object dictionary."},
                    "group": {"type": "integer", "minimum": 0, "description": "Zero-based MDF4 channel-group index."},
                    "channel": {"type": "string", "description": "Exact MDF4 channel name or decimal index within its group."},
                    "odx_path": {"type": "string", "description": "Path to ODX, PDX, or CDD diagnostic database."},
                    "a2l_path": {"type": "string"},
                    "export_a2l_path": {"type": "string", "description": "Optional output path to synthesize an ASAP2 .a2l file from discovered maps."},
                    "target_binary_path": {"type": "string", "description": "Target v2.0 ECU binary path for migrate_a2l."},
                    "vectors": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "input_regs": {"type": "object", "additionalProperties": {"type": ["string", "integer"]}},
                                "expected_reg": {"type": "string"},
                                "initial_memory": {"type": "array", "items": {"type": "object", "required": ["address", "bytes"], "properties": {"address": {"type": "integer", "minimum": 0}, "bytes": {"type": "array", "items": {"type": "integer", "minimum": 0, "maximum": 255}}}}},
                                "expected_memory": {"type": "array", "items": {"type": "object", "required": ["address", "bytes"], "properties": {"address": {"type": "integer", "minimum": 0}, "bytes": {"type": "array", "items": {"type": "integer", "minimum": 0, "maximum": 255}}}}},
                                "expected_registers": {"type": "object", "additionalProperties": {"type": "integer", "minimum": 0}},
                                "expected_value": {}
                            },
                            "required": ["expected_value"]
                        }
                    },
                    "max_steps": {"type": "integer", "minimum": 1, "maximum": 500000},
                    "protocol": {"enum": ["raw", "can", "isotp", "uds", "someip"], "description": "Fuzzing protocol mutator grammar."},
                    "iterations": {"type": "integer", "minimum": 1, "maximum": 200000, "description": "Fuzzing iteration budget."},
                    "models_path": {"type": "string", "description": "Path to synthesized MmioModelSet JSON file."},
                    "stop_pcs": {"type": "string", "description": "Comma-separated boot stop PC addresses for snapshot fuzzing."},
                    "irq_vectors": {"type": "string", "description": "Comma-separated IRQ vector indices for periodic/WFI dispatch."},
                    "buf_addr": {"type": ["integer", "string"], "description": "Target RAM buffer address for memory-delivered fuzzing."},
                    "ptr_reg": {"type": "string", "description": "ABI pointer register for fuzz buffer delivery."},
                    "len_reg": {"type": "string", "description": "ABI length register for fuzz buffer delivery."},
                    "packet_sequence": {"type": "boolean", "default": false, "description": "Deliver fuzz test cases as sequential stateful frames."},
                    "verify_vectors": {"type": ["integer", "string"], "description": "Number of streaming differential parity vectors to verify in export_subsystem."},
                    "native_fuzz_iters": {"type": "integer", "minimum": 1, "description": "Native host C11 throughput benchmark iterations in export_subsystem."},
                    "max_closure": {"type": "integer", "minimum": 1, "maximum": 2048, "description": "Maximum function count in transitive subsystem closure."},
                    "fast_rehost": {"type": "boolean", "default": false, "description": "Use compiled-C11 whole-firmware fast-rehosting engine for fuzz."},
                    "fast_compile": {"type": "boolean", "default": false, "description": "Optimize C11 export for minimal memory & compile speed (-O0 chunk TUs)."},
                    "vehicle_manifest_path": {"type": "string", "description": "JSON VehicleManifest path for vehicle_build / vehicle_replay."},
                    "node_id": {"type": "string", "description": "Starting VehicleNode ID for vehicle_paths blast_radius view."},
                    "replay_report_path": {"type": "string", "description": "Optional VehicleTwinReplayReport JSON path for vehicle_report."},
                    "bundle_path": {"type": "string", "description": "Signed VehicleForensicBundle JSON path for vehicle_verify_bundle."},
                    "signer_id": {"type": "string", "description": "Signer identity for P-256 vehicle_report attestation."},
                    "signing_passphrase": {"type": "string", "description": "Passphrase deriving the deterministic P-256 signing key for vehicle_report."},
                    "expected_pubkey_hex": {"type": "string", "description": "Optional expected compressed SEC1 P-256 public key hex for vehicle_verify_bundle."},
                    "mdf4_path": {"type": "string", "description": "Optional MDF4 capture path for vehicle_build."},
                    "fuzz_seed": {"type": "integer", "minimum": 0}
                }).as_object()
                    && let Some(dst) = props.as_object_mut()
                {
                    for (k, v) in extra {
                        dst.insert(k.clone(), v.clone());
                    }
                }
                props
            },
            &["action"],
            false,
        ),
    ];
    if can_save {
        tools.push(tool(
            "zeus_save_findings",
            "Save mapping, notes, types, and patches to findings folder.",
            json!({}),
            &[],
            false,
        ));
    }
    tools
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use zeus_analysis::Document;

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn raw_flag_parses_arch_base_and_endian() {
        let parsed = parse_raw_flag("ebpf:0x1000:little").expect("parse ebpf little");
        assert_eq!(parsed.architecture, zeus_core::arch::Architecture::Ebpf);
        assert_eq!(parsed.base, 0x1000);
        assert_eq!(parsed.endian, Some(zeus_core::arch::Endian::Little));

        let parsed_be = parse_raw_flag("arm64:4096:be").expect("parse arm64 big");
        assert_eq!(parsed_be.architecture, zeus_core::arch::Architecture::Arm64);
        assert_eq!(parsed_be.base, 4096);
        assert_eq!(parsed_be.endian, Some(zeus_core::arch::Endian::Big));

        let parsed_default = parse_raw_flag("riscv64:0x8000").expect("parse default endian");
        assert_eq!(parsed_default.endian, None);
        assert!(parse_raw_flag("ebpf:0x1000:pdp").is_err());
    }

    #[test]
    fn sleigh_compile_and_bank_suite_tools_roundtrip() {
        let spec = r#"
define endian=little;
define alignment=1;
define space ram type=ram_space size=4 default;
define space register type=register_space size=4;
define register offset=0x0 size=4 [ r0 r1 ];
define token op(8) opc=(0,7);
:noop is opc=0x90 { r0 = r0 + 1; }
:ret  is opc=0xc3 { return [r0]; }
"#;
        let compiled = suite_tools::run_sleigh_compile(suite_tools::SleighCompileArgs {
            source: Some(spec.into()),
            format: Some("slaspec".into()),
            hex: Some("90 c3".into()),
            address: Some("0x1000".into()),
            ..Default::default()
        })
        .expect("sleigh compile tool");
        assert_eq!(compiled["instructions"].as_array().map(Vec::len), Some(2));
        assert!(compiled["zir_count"].as_u64().unwrap_or(0) >= 2);

        let dir = std::env::temp_dir().join(format!(
            "zeus_agent_bank_test_{}_{}",
            std::process::id(),
            TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let rom_path = dir.join("banks.bin");
        let mut rom = vec![0x90u8; 64];
        rom[0] = 0xAA;
        rom[32] = 0xBB;
        std::fs::write(&rom_path, &rom).expect("write rom");

        let mut doc = Arc::new(
            Document::open(
                rom_path,
                None,
                Some(zeus_core::arch::RawOptions {
                    architecture: zeus_core::arch::Architecture::Ebpf,
                    base: 0x1000,
                    endian: Some(zeus_core::arch::Endian::Little),
                }),
                None,
            )
            .expect("open raw"),
        );
        let mut rev = 0u64;
        let mut cached = None;

        suite_tools::run_map_bank(
            &mut doc,
            &mut rev,
            &mut cached,
            suite_tools::MapBankArgs {
                action: "add".into(),
                id: 0,
                virtual_base: "0x4000".into(),
                size: Some(32),
                file_offset: Some(0),
                file_size: Some(32),
                name: Some("rom0".into()),
                group: None,
                executable: Some(true),
                writable: Some(false),
                active: Some(true),
                overlay: Some(false),
                linear_base: Some("0x0000".into()),
            },
        )
        .expect("add bank 0");
        suite_tools::run_map_bank(
            &mut doc,
            &mut rev,
            &mut cached,
            suite_tools::MapBankArgs {
                action: "add".into(),
                id: 1,
                virtual_base: "0x4000".into(),
                size: Some(32),
                file_offset: Some(32),
                file_size: Some(32),
                name: Some("rom1".into()),
                group: None,
                executable: Some(true),
                writable: Some(false),
                active: Some(true),
                overlay: Some(false),
                linear_base: Some("0x4000".into()),
            },
        )
        .expect("add bank 1");

        let listed = suite_tools::run_banks(&doc).expect("list banks");
        assert_eq!(listed["count"], 2);
        assert_eq!(listed["banks"][1]["active"], true);

        let switched = suite_tools::run_map_bank(
            &mut doc,
            &mut rev,
            &mut cached,
            suite_tools::MapBankArgs {
                action: "switch".into(),
                id: 0,
                virtual_base: "0x4000".into(),
                size: None,
                file_offset: None,
                file_size: None,
                name: None,
                group: None,
                executable: None,
                writable: None,
                active: None,
                overlay: None,
                linear_base: None,
            },
        )
        .expect("switch to bank 0");
        assert_eq!(switched["banks"][0]["active"], true);
        assert_eq!(switched["banks"][1]["active"], false);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn workspace_and_dsc_tools_are_registered_and_persist_to_zeusdb() {
        let listed = tools_list(false);
        assert!(listed.iter().any(|t| t["name"] == "zeus_workspace"));
        assert!(listed.iter().any(|t| t["name"] == "zeus_dsc"));
        assert!(TOOLS.contains(&"zeus_workspace"));
        assert!(TOOLS.contains(&"zeus_dsc"));
        let ws_tool = listed
            .iter()
            .find(|t| t["name"] == "zeus_workspace")
            .expect("zeus_workspace schema");
        let actions = ws_tool["inputSchema"]["properties"]["action"]["enum"]
            .as_array()
            .expect("action enum");
        assert!(actions.iter().any(|v| v == "recover_jni"));

        let dir = std::env::temp_dir().join(format!("zeus_ws_agent_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let db_path = dir.join("ws_agent.zeusdb");
        let doc = Arc::new(Document::sample().expect("sample doc"));
        let mut session = session::Session::new(Launch {
            input: None,
            output_dir: None,
            raw: None,
            kind: InputKind::Auto,
            ..Launch::default()
        });
        let list_res = session
            .call("zeus_workspace", json!({"action": "list"}), &mut |_| {})
            .expect("workspace list")
            .into_value()
            .expect("json");
        assert_eq!(list_res["images_count"], 1);

        let jni_res = session
            .call(
                "zeus_workspace",
                json!({"action": "recover_jni"}),
                &mut |_| {},
            )
            .expect("workspace recover_jni")
            .into_value()
            .expect("json");
        assert_eq!(jni_res["recovered_count"], 0);

        let dsc_err = session.call("zeus_dsc", json!({"action": "info"}), &mut |_| {});
        assert!(dsc_err.is_err());

        let save_res = session
            .call(
                "zeus_workspace",
                json!({"action": "save_project", "output": db_path.to_string_lossy()}),
                &mut |_| {},
            )
            .expect("save_project")
            .into_value()
            .expect("json");
        assert_eq!(save_res["images_count"], 1);

        let mut reopened = session::Session::new(Launch {
            input: Some(db_path.clone()),
            output_dir: None,
            raw: None,
            kind: InputKind::Project,
            ..Launch::default()
        });
        let relist = reopened
            .call("zeus_workspace", json!({"action": "list"}), &mut |_| {})
            .expect("reopen list")
            .into_value()
            .expect("json");
        assert_eq!(relist["images_count"], 1);
        assert_eq!(relist["images"][0]["sha256"], doc.analysis.hash);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn deobf_tool_is_registered_and_persists_traces_to_zeusdb() {
        let listed = tools_list(false);
        assert!(listed.iter().any(|t| t["name"] == "zeus_deobf"));
        assert!(TOOLS.contains(&"zeus_deobf"));

        let dir =
            std::env::temp_dir().join(format!("zeus_deobf_agent_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let trace_path = dir.join("trace.jsonl");
        let db_path = dir.join("deobf_agent.zeusdb");
        std::fs::write(
            &trace_path,
            concat!(
                "{\"step\":1,\"pc\":\"0x1000\",\"op\":\"branch_ind\",\"branch_target\":\"0x1100\"}\n",
                "{\"step\":2,\"pc\":\"0x1000\",\"op\":\"branch_ind\",\"branch_target\":\"0x1200\"}\n",
            ),
        )
        .expect("write trace jsonl");

        let mut session = session::Session::new(Launch {
            input: None,
            output_dir: None,
            raw: None,
            kind: InputKind::Auto,
            ..Launch::default()
        });

        let mba = session
            .call(
                "zeus_deobf",
                json!({"action": "mba_simplify", "expr": "(x ^ y) + 2 * (x & y)", "width_bits": 32}),
                &mut |_| {},
            )
            .expect("mba_simplify")
            .into_value()
            .expect("json");
        assert_eq!(mba["changed"], true);

        let proved = session
            .call(
                "zeus_deobf",
                json!({"action": "prove", "expr": "7 * y * y - 1 != x * x", "width_bits": 64}),
                &mut |_| {},
            )
            .expect("prove")
            .into_value()
            .expect("json");
        assert_eq!(proved["result"], "ProvenTrue");

        let imp = session
            .call(
                "zeus_deobf",
                json!({
                    "action": "trace_import",
                    "path": trace_path.to_string_lossy(),
                    "format": "jsonl",
                    "trace_id": "imported_vm_1"
                }),
                &mut |_| {},
            )
            .expect("trace_import")
            .into_value()
            .expect("json");
        assert_eq!(imp["total_steps"], 2);

        session
            .call(
                "zeus_workspace",
                json!({"action": "save_project", "output": db_path.to_string_lossy()}),
                &mut |_| {},
            )
            .expect("save_project");

        let mut reopened = session::Session::new(Launch {
            input: Some(db_path),
            output_dir: None,
            raw: None,
            kind: InputKind::Project,
            ..Launch::default()
        });
        let list_res = reopened
            .call("zeus_deobf", json!({"action": "trace_list"}), &mut |_| {})
            .expect("trace_list")
            .into_value()
            .expect("json");
        assert_eq!(list_res["traces_count"], 1);
        assert_eq!(list_res["traces"][0]["trace_id"], "imported_vm_1");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn debug_tools_are_registered_and_persist_to_zeusdb() {
        let listed = tools_list(false);
        for name in ["zeus_debug_dump", "zeus_probe", "zeus_ttd"] {
            assert!(listed.iter().any(|t| t["name"] == name), "missing {name}");
            assert!(TOOLS.contains(&name), "TOOLS missing {name}");
        }

        let dir = std::env::temp_dir().join(format!("zeus_m15_agent_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let db_path = dir.join("m15_agent.zeusdb");

        let mut session = session::Session::new(Launch {
            input: None,
            output_dir: None,
            raw: None,
            kind: InputKind::Auto,
            ..Launch::default()
        });

        let plan = session
            .call(
                "zeus_probe",
                json!({
                    "action": "compile_plan",
                    "arch": "arm64",
                    "script": "hook_hwbp(0x1000, \"target_fn\", 2);"
                }),
                &mut |_| {},
            )
            .expect("compile_plan")
            .into_value()
            .expect("json");
        assert_eq!(plan["zero_text_patch"], true);
        assert!(plan["total_payload_bytes"].as_u64().unwrap() < 100 * 1024);

        let pt_bytes = zeus_dynamic::encode_intel_pt_sample(0x40_1000, &[true, false], 0x40_2200);
        let pt_res = session
            .call(
                "zeus_ttd",
                json!({
                    "action": "decode_pt",
                    "hex": zeus_dynamic::gdb_rsp::hex_encode(&pt_bytes),
                    "apply_feedback": true
                }),
                &mut |_| {},
            )
            .expect("decode_pt")
            .into_value()
            .expect("json");
        assert!(pt_res["events_count"].as_u64().unwrap() >= 3);

        session
            .call(
                "zeus_workspace",
                json!({"action": "save_project", "output": db_path.to_string_lossy()}),
                &mut |_| {},
            )
            .expect("save_project");

        let mut reopened = session::Session::new(Launch {
            input: Some(db_path),
            output_dir: None,
            raw: None,
            kind: InputKind::Project,
            ..Launch::default()
        });
        let fb = reopened
            .call(
                "zeus_probe",
                json!({"action": "feedback_status"}),
                &mut |_| {},
            )
            .expect("feedback_status")
            .into_value()
            .expect("json");
        assert_eq!(fb["has_feedback"], true);
        let ttd_state = reopened
            .call("zeus_ttd", json!({"action": "query_state"}), &mut |_| {})
            .expect("query_state")
            .into_value()
            .expect("json");
        assert_eq!(ttd_state["trace_id"], "intel_pt_1");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn collab_plugin_tools_are_registered_and_persist_to_zeusdb() {
        let listed = tools_list(false);
        for name in ["zeus_collab", "zeus_plugin", "zeus_verify"] {
            assert!(listed.iter().any(|t| t["name"] == name), "missing {name}");
            assert!(TOOLS.contains(&name), "TOOLS missing {name}");
        }

        let dir = std::env::temp_dir().join(format!("zeus_m16_agent_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let db_path = dir.join("m16_agent.zeusdb");

        let mut session = session::Session::new(Launch {
            input: None,
            output_dir: None,
            raw: None,
            kind: InputKind::Auto,
            ..Launch::default()
        });

        let panel_json = r#"{"title":"M16 Unit Panel","widgets":[{"kind":"metric","label":"Status","value":"OK"}]}"#;
        let wat = format!(
            r#"
            (module
              (import "env" "zeus_emit_ui_panel" (func $panel (param i32 i32) (result i32)))
              (memory (export "memory") 1)
              (data (i32.const 0) "{panel_esc}")
              (func (export "run") (result i32)
                (call $panel (i32.const 0) (i32.const {panel_len}))))
            "#,
            panel_esc = panel_json.replace('"', "\\\""),
            panel_len = panel_json.len(),
        );
        let plug = session
            .call(
                "zeus_plugin",
                json!({
                    "action": "run_wasm",
                    "name": "m16-unit-plugin",
                    "capabilities": ["render_ui_panel"],
                    "source": wat,
                }),
                &mut |_| {},
            )
            .expect("run_wasm")
            .into_value()
            .expect("json");
        assert_eq!(plug["return_value"], 0);
        assert_eq!(plug["ui_panels"].as_array().map(Vec::len), Some(1));

        let ver = session
            .call(
                "zeus_verify",
                json!({
                    "action": "hypothesize",
                    "kind": "mba_equivalence",
                    "expr": "(x ^ y) + 2 * (x & y)",
                    "candidate_expr": "x + y",
                    "width_bits": 32,
                }),
                &mut |_| {},
            )
            .expect("verify mba")
            .into_value()
            .expect("json");
        assert_eq!(ver["status"], "verified");
        assert_eq!(ver["committed"], true);

        session
            .call(
                "zeus_workspace",
                json!({"action": "save_project", "output": db_path.to_string_lossy()}),
                &mut |_| {},
            )
            .expect("save_project");

        let mut reopened = session::Session::new(Launch {
            input: Some(db_path),
            output_dir: None,
            raw: None,
            kind: InputKind::Project,
            ..Launch::default()
        });
        let panels = reopened
            .call("zeus_plugin", json!({"action": "list_panels"}), &mut |_| {})
            .expect("list_panels")
            .into_value()
            .expect("json");
        assert_eq!(panels["count"], 1);

        let chain = reopened
            .call(
                "zeus_verify",
                json!({"action": "verify_chain", "strict_revision": true}),
                &mut |_| {},
            )
            .expect("verify_chain")
            .into_value()
            .expect("json");
        assert_eq!(chain["valid"], true);
        assert_eq!(chain["entry_count"], 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn deobf_schema_exposes_protector_options() {
        let defs = tools_list(true);
        let deobf = defs
            .iter()
            .find(|t| t["name"] == "zeus_deobf")
            .expect("zeus_deobf tool definition");
        let props = &deobf["inputSchema"]["properties"];
        let actions = props["action"]["enum"]
            .as_array()
            .expect("action enum array");
        assert!(actions.iter().any(|v| v == "lift_exceptions"));
        for key in [
            "max_layers",
            "shadow_clean_read",
            "code_patches",
            "sbox_tables",
            "enable_cegis",
            "timeout_ms",
            "rebuild_pdata",
            "relocate_iat",
            "rebuild_reloc",
            "trace_iat_thunks",
            "stolen_oep_prefix_hex",
            "initialize_executable",
            "commit",
        ] {
            assert!(
                props.get(key).is_some(),
                "missing zeus_deobf property '{key}'"
            );
        }
    }

    #[test]
    fn export_c_tool_schema_and_cli_roundtrip() {
        let defs = tools_list(true);
        let export_tool = defs
            .iter()
            .find(|t| t["name"] == "zeus_export_c")
            .expect("zeus_export_c tool definition");
        assert!(
            export_tool["inputSchema"]["properties"]
                .get("out_dir")
                .is_some()
        );
        assert!(
            export_tool["inputSchema"]["properties"]
                .get("verify_compile")
                .is_some()
        );

        let dir = std::env::temp_dir().join(format!(
            "zeus_agent_export_c_test_{}_{}",
            std::process::id(),
            TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let bin_path = dir.join("raw_arm64.bin");
        let out_path = dir.join("out_c");
        std::fs::create_dir_all(&dir).expect("mkdir");
        // ARM64: add x0, x0, x1; ret
        std::fs::write(&bin_path, [0x00, 0x00, 0x01, 0x8b, 0xc0, 0x03, 0x5f, 0xd6]).unwrap();

        let res = run_export_c_cli(
            [
                OsString::from("--out"),
                OsString::from(&out_path),
                OsString::from("--verify-compile"),
                OsString::from("--raw"),
                OsString::from("arm64:0x1000:little"),
                OsString::from(&bin_path),
            ]
            .into_iter(),
        )
        .expect("run_export_c_cli");
        let CliOutput::Json(val) = res else {
            panic!("expected JSON output");
        };
        assert_eq!(val["compile_ok"], true, "{val}");
        assert!(out_path.join("Makefile").exists());
        assert!(out_path.join("manifest.json").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ecu_tool_schema_and_verify_handler_roundtrip() {
        let defs = tools_list(true);
        assert_eq!(defs.len(), TOOLS.len());
        let ecu_tool = defs
            .iter()
            .find(|t| t["name"] == "zeus_ecu")
            .expect("zeus_ecu tool definition");
        assert!(
            ecu_tool["inputSchema"]["properties"]
                .get("action")
                .is_some()
        );
        assert!(
            ecu_tool["inputSchema"]["properties"]
                .get("capture_path")
                .is_some()
        );

        // TriCore 0x27 Seed-Key handler: xor d4, #0xA5 (via mov.u d2, #0xA5; xor d2, d4, d2; ret)
        // mov.u d2, #0xA5: opc=0xBB, c=2, a=0, imm16=0xA5 -> 0x200A_50BB
        // xor d2, d4, d2: opc=0x0F, op2_8=0x0C, c=2, a=4, b=2 -> 0x20C0_240F
        // ret: 0x9000
        let mut rom = Vec::new();
        rom.extend(0x200A_50BBu32.to_le_bytes());
        rom.extend(0x20C0_240Fu32.to_le_bytes());
        rom.extend(0x9000u16.to_le_bytes());
        let dir = std::env::temp_dir().join(format!(
            "zeus_agent_ecu_test_{}_{}",
            std::process::id(),
            TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let bin_path = dir.join("tricore_ecu.bin");
        std::fs::write(&bin_path, &rom).expect("write rom");
        let doc = Document::open(
            bin_path,
            None,
            Some(zeus_core::arch::RawOptions {
                architecture: zeus_core::arch::Architecture::TriCore,
                base: 0x8000_0000,
                endian: Some(zeus_core::arch::Endian::Little),
            }),
            None,
        )
        .expect("open TriCore doc");

        let triage = ecu_tools::run_ecu_tool(
            Some(&doc),
            ecu_tools::EcuArgs {
                action: "triage".into(),
                offset: None,
                limit: None,
                location: None,
                capture_path: None,
                baseline_capture_path: None,
                dbc_path: None,
                arxml_path: None,
                odx_path: None,
                a2l_path: None,
                export_a2l_path: None,
                vectors: Vec::new(),
                max_steps: None,
                ..Default::default()
            },
        )
        .expect("ecu triage");
        assert_eq!(triage["architecture"], "TriCore");

        let verified = ecu_tools::run_ecu_tool(
            Some(&doc),
            ecu_tools::EcuArgs {
                action: "verify_handler".into(),
                offset: None,
                limit: None,
                location: Some("0x80000000".into()),
                capture_path: None,
                baseline_capture_path: None,
                dbc_path: None,
                arxml_path: None,
                odx_path: None,
                a2l_path: None,
                export_a2l_path: None,
                vectors: vec![ecu_tools::VerifyVector {
                    input_regs: [("d4".into(), json!(0x1234))].into_iter().collect(),
                    expected_reg: Some("d2".into()),
                    expected_value: json!(0x1234 ^ 0xA5),
                    initial_memory: Vec::new(),
                    expected_memory: Vec::new(),
                    expected_registers: Default::default(),
                }],
                max_steps: None,
                ..Default::default()
            },
        )
        .expect("verify_handler");
        assert_eq!(verified["all_passed"], true, "{verified}");
        assert_eq!(verified["results"][0]["unlifted_steps"], 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn synthesize_value_for_schema(schema: &Value, key: Option<&str>) -> Value {
        if let Some(en) = schema.get("enum").and_then(Value::as_array)
            && let Some(first) = en.first()
        {
            return first.clone();
        }
        if key == Some("mapping") {
            return json!({"mode": "reset"});
        }
        if key == Some("install_hook") {
            return json!({"hook_id": 1, "address": 4096, "symbol": "fn", "mode": "bp"});
        }
        if key == Some("trace") {
            return json!({
                "trace_id": "t",
                "architecture": "X86_64",
                "initial_regs": {},
                "initial_memory": {},
                "events": []
            });
        }
        if matches!(key, Some("initial_memory" | "expected_memory"))
            && schema.pointer("/items/properties").is_none()
        {
            return json!([{"address": 4096, "bytes": [0]}]);
        }
        if matches!(
            key,
            Some("specs" | "templates" | "events" | "ops" | "harness_vectors")
        ) {
            return json!([]);
        }
        if matches!(key, Some("initial_regs" | "regs"))
            && schema.get("type").and_then(Value::as_str) != Some("boolean")
        {
            return json!({"rax": 1});
        }
        let ty = match schema.get("type") {
            Some(Value::String(s)) => Some(s.as_str()),
            Some(Value::Array(arr)) => arr.first().and_then(Value::as_str),
            _ => None,
        };
        match ty {
            Some("boolean") => json!(true),
            Some("integer") => json!(1),
            Some("number") => json!(0.85),
            Some("string") => json!("test"),
            Some("array") => {
                if key == Some("locations") {
                    return json!(["0x1000"]);
                }
                if key == Some("xcp_can_ids") || key == Some("ccp_can_ids") {
                    return json!([1, 2]);
                }
                let item = schema
                    .get("items")
                    .map(|it| synthesize_value_for_schema(it, None))
                    .unwrap_or_else(|| json!("test"));
                json!([item])
            }
            Some("object") => {
                let mut map = serde_json::Map::new();
                if let Some(props) = schema.get("properties").and_then(Value::as_object) {
                    for (pk, pv) in props {
                        map.insert(pk.clone(), synthesize_value_for_schema(pv, Some(pk)));
                    }
                } else if let Some(addl) = schema.get("additionalProperties")
                    && addl.is_object()
                {
                    map.insert("1".into(), synthesize_value_for_schema(addl, None));
                }
                Value::Object(map)
            }
            _ => json!(1),
        }
    }

    fn count_bare_object_schemas(val: &Value) -> usize {
        match val {
            Value::Object(map) => {
                let self_bare = usize::from(
                    map.get("type").and_then(Value::as_str) == Some("object")
                        && !map.contains_key("properties")
                        && !map
                            .get("additionalProperties")
                            .is_some_and(Value::is_object),
                );
                self_bare + map.values().map(count_bare_object_schemas).sum::<usize>()
            }
            Value::Array(arr) => arr.iter().map(count_bare_object_schemas).sum(),
            _ => 0,
        }
    }

    #[test]
    fn all_advertised_tool_schema_properties_deserialize_cleanly() {
        let full = tools_list_full(true);
        let core_default = tools_list_for_profiles(ToolProfileSet::core(), false);
        assert_eq!(full.len(), TOOLS.len());
        assert_eq!(core_default.len(), 18);

        let core_default_bytes = serde_json::to_vec(&json!({"tools": core_default}))
            .expect("serialize default core tools/list")
            .len();
        assert!(
            core_default_bytes < 14_000,
            "default core tools/list bytes must be < 14,000, got {core_default_bytes}"
        );
        let core_bare: usize = core_default
            .iter()
            .map(|t| count_bare_object_schemas(&t["inputSchema"]))
            .sum();
        assert_eq!(core_bare, 0, "default core must have 0 bare object schemas");
        let full_bare: usize = full
            .iter()
            .map(|t| count_bare_object_schemas(&t["inputSchema"]))
            .sum();
        assert_eq!(
            full_bare, 0,
            "full tools/list must have 0 bare object schemas"
        );

        for tool in &full {
            let name = tool["name"].as_str().expect("tool name");
            assert!(TOOLS.contains(&name), "unexpected tool {name}");
            let sample = synthesize_value_for_schema(&tool["inputSchema"], None);
            session::validate_tool_args_schema(name, sample.clone())
                .unwrap_or_else(|e| panic!("schema mismatch for {name}: {e}\nsample={sample}"));
            if name == "zeus_remap"
                && let Some(mprops) =
                    tool["inputSchema"]["properties"]["mapping"]["properties"].as_object()
            {
                let remap_variants = [
                    json!({"mode": "reset"}),
                    json!({"mode": "image"}),
                    json!({"mode": "native", "slice": 0}),
                    json!({"mode": "slice", "slice": 0}),
                    json!({"mode": "region", "region": 0, "slice": 0}),
                    json!({
                        "mode": "raw",
                        "file_offset": 0,
                        "length": 4,
                        "architecture": "X86_64",
                        "endian": "Little",
                        "base": "0x1000",
                        "code_start": 0,
                        "entry": 0
                    }),
                ];
                let covered: std::collections::BTreeSet<&str> = remap_variants
                    .iter()
                    .flat_map(|v| v.as_object().unwrap().keys().map(String::as_str))
                    .collect();
                for key in mprops.keys() {
                    assert!(
                        covered.contains(key.as_str()),
                        "zeus_remap mapping property '{key}' not covered by Remap variants"
                    );
                }
                for v in remap_variants {
                    session::validate_tool_args_schema(
                        "zeus_remap",
                        json!({"revision": 1, "mapping": v}),
                    )
                    .expect("zeus_remap variant deserializes");
                }
            }
        }
    }

    #[test]
    fn sleigh_compile_rejects_non_ascii_utf8_hex_without_panicking() {
        let spec = r#"
define endian=little;
define alignment=1;
define space ram type=ram_space size=4 default;
define space register type=register_space size=4;
define register offset=0x0 size=4 [ r0 ];
define token op(8) opc=(0,7);
:ret is opc=0xc3 { return [r0]; }
"#;
        for bad in ["é", "aéa", "🔥a", "éé", "00🔥11"] {
            let err = suite_tools::run_sleigh_compile(suite_tools::SleighCompileArgs {
                source: Some(spec.into()),
                format: Some("slaspec".into()),
                hex: Some(bad.into()),
                ..Default::default()
            })
            .expect_err("non-ASCII hex must return clean Err");
            assert!(
                err.contains("ASCII") || err.contains("even") || err.contains("Invalid hex"),
                "unexpected err for {bad:?}: {err}"
            );
        }
    }

    #[test]
    fn debug_gdb_cli_requires_host_and_honors_regs_flag() {
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;
        use std::thread;

        let missing_host = cli_result("debug", ["gdb", "--regs"].into_iter().map(OsString::from))
            .err()
            .expect("missing host_port must error");
        assert!(
            missing_host.contains("Usage: zeus debug gdb"),
            "{missing_host}"
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let frame = |body: &str| -> Vec<u8> {
                let sum = body.bytes().fold(0u8, |a, b| a.wrapping_add(b));
                format!("${body}#{sum:02x}").into_bytes()
            };
            let mut buf = [0u8; 512];
            loop {
                let n = sock.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                let text = String::from_utf8_lossy(&buf[..n]).into_owned();
                if text.contains("qSupported") {
                    sock.write_all(b"+").unwrap();
                    sock.write_all(&frame("PacketSize=4000;qXfer:features:read+"))
                        .unwrap();
                } else if text.contains("qXfer:features:read:target.xml") {
                    sock.write_all(b"+").unwrap();
                    let xml = "<target><architecture>i386:x86-64</architecture><reg name=\"rax\" bitsize=\"64\"/><reg name=\"rip\" bitsize=\"64\"/></target>";
                    sock.write_all(&frame(&format!("l{xml}"))).unwrap();
                } else if text.contains("$g#") {
                    sock.write_all(b"+").unwrap();
                    sock.write_all(&frame("42000000000000000010000000000000"))
                        .unwrap();
                } else if text.contains("$D#") {
                    sock.write_all(b"+").unwrap();
                    sock.write_all(&frame("OK")).unwrap();
                    break;
                }
            }
        });

        let addr_str = addr.to_string();
        let out = cli_result(
            "debug",
            ["gdb", "--regs", &addr_str].into_iter().map(OsString::from),
        )
        .expect("debug gdb --regs");
        let CliOutput::Json(val) = out else {
            panic!("expected json");
        };
        assert_eq!(val["pc"], "0x1000");
        assert_eq!(val["registers"]["rax"], 0x42);
        server.join().unwrap();
    }

    #[test]
    fn decompile_ssa_provenance_modes_shrink_payload_cleanly() {
        let mut session = session::Session::new(Launch::default());
        let call = |sess: &mut session::Session, args: Value| -> Vec<u8> {
            let reply = sess
                .call("zeus_decompile_ssa", args, &mut |_| {})
                .expect("decompile_ssa");
            serde_json::to_vec(&reply).expect("serialize reply")
        };
        let full_bytes = call(
            &mut session,
            json!({"location": "_main", "provenance_mode": "full"}),
        );
        let compact_bytes = call(&mut session, json!({"location": "_main"}));
        let summary_bytes = call(
            &mut session,
            json!({"location": "_main", "provenance_mode": "summary"}),
        );
        let none_bytes = call(
            &mut session,
            json!({"location": "_main", "provenance_mode": "none"}),
        );

        assert!(
            full_bytes.len() > compact_bytes.len(),
            "compact ({}) must be smaller than full ({})",
            compact_bytes.len(),
            full_bytes.len()
        );
        assert!(
            compact_bytes.len() > summary_bytes.len(),
            "summary ({}) must be smaller than compact ({})",
            summary_bytes.len(),
            compact_bytes.len()
        );
        assert!(
            summary_bytes.len() >= none_bytes.len(),
            "none ({}) must be no larger than summary ({})",
            none_bytes.len(),
            summary_bytes.len()
        );

        let compact: Value = serde_json::from_slice(&compact_bytes).unwrap();
        let line0 = &compact["lines"][0];
        assert!(line0["addresses"].is_array());
        assert!(compact["status"].is_string());
        assert!(compact["function_origin"].is_string());
        assert!(line0.get("file_offset").is_none());
        assert!(line0.get("line").is_none());

        let summary: Value = serde_json::from_slice(&summary_bytes).unwrap();
        assert!(summary["code"].is_string());
        assert!(summary.get("lines").is_none());
        assert!(summary["provenance"].is_object());

        let none: Value = serde_json::from_slice(&none_bytes).unwrap();
        assert!(none["code"].is_string());
        assert!(none.get("lines").is_none());
        assert!(none.get("provenance").is_none());
    }
}

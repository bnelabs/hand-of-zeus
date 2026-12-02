#![recursion_limit = "256"]

mod ecu_tools;
mod evidence;
mod ipcf;
mod ivi_clients;
mod mcp;
mod report;
mod session;
mod suite_tools;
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

pub const USAGE: &str = "       zeus --mcp [--file | --project | --firmware] [--raw ARCH:BASE[:ENDIAN]] [--output-dir DIRECTORY] [--] [INPUT]";
pub const CLI_USAGE: &str = "\
       zeus inspect [--file | --project | --firmware] [--raw ARCH:BASE[:ENDIAN]] [--] [INPUT]
       zeus index --output NEW.zeusdb [--file | --project | --firmware] [--raw ARCH:BASE[:ENDIAN]] [--] [INPUT]
       zeus compare BEFORE AFTER
       zeus tools
       zeus tool TOOL [--args JSON] [--file | --project | --firmware] [--raw ARCH:BASE[:ENDIAN]] [--] [INPUT]
       zeus run SCRIPT [--func NAME] [--file | --project | --firmware] [--] [INPUT]
       zeus report [--format sarif|markdown] [--file | --project | --firmware] [--] [INPUT]
       zeus export-c --out DIR [--verify-compile] [--file | --project] [--raw ARCH:BASE[:ENDIAN]] [--] [INPUT]
       zeus ecu <triage|parse-bus|frame-re|correlate|maps|autosar|sda-resolve> [--capture PATH] [--baseline PATH] [--dbc PATH] [--arxml PATH] [--odx PATH] [--a2l PATH] [--export-a2l PATH] [--view VIEW --offset N --limit N] [--interp-helpers VA,VA] [--xcp-can MASTER,SLAVE] [--ccp-can MASTER,SLAVE] [--can-channel N] [--ccp-byte-order little|big] [--file | --project | --firmware] [--raw ARCH:BASE[:ENDIAN]] [--] [INPUT]
       zeus ecu assemble-flash --manifest PATH --project NEW.zeusdb
       zeus ecu ovc-overlay --project PATH.zeusdb [--core NAME] [--block N --enabled true|false] [--address VA --length N]
       zeus ecu soc-ipc-graph --project PATH.zeusdb [--core NAME] [--view edges|accesses|regions|cores|diagnostics|sources|extents|observations] [--offset N --limit N]
       zeus ecu android-ota --image PAYLOAD [--partition NAME --base IMAGE --output NEW_IMAGE]
       zeus ecu android-super --image SUPER [--slot N] [--view partitions|extents] [--partition NAME --output NEW_IMAGE]
       zeus ecu android-avb --image VBMETA_OR_PARTITION [--trusted-key-sha256 HASH] [--partition NAME --base IMAGE]
       zeus ecu ivi-services --manifest PATH [--view services|clients|observations]
       zeus ecu ipcf-snapshot --manifest PATH [--offset N --limit N]
       zeus metadata [--file | --project | --firmware] [--] [INPUT]
       zeus siggen INPUT... --output PACK.zsigpack [--header HEADER.h]
       zeus siggen --match PACK.zsigpack [--apply] [--min-confidence F] [--save-project NEW.zeusdb] [--] INPUT
       zeus debug info
       zeus debug gdb HOST:PORT [--regs] [--mem HEX:LEN] [--step] [--endian little|big]
       zeus plugin <list|install|enable|disable|verify|sign|run> ...
       zeus sync [--listen 127.0.0.1:23457] [--token SECRET] [--persist-dir DIR] [--self-test]";

#[derive(Debug, Default)]
struct Launch {
    input: Option<PathBuf>,
    kind: InputKind,
    raw: Option<zeus_core::arch::RawOptions>,
    output_dir: Option<PathBuf>,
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
        if let Some(input) = &self.input {
            args.extend(["--".into(), input.as_os_str().into()]);
        }
        args
    }

    fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Self, String> {
        let mut launch = Self::default();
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
            } else if launch.input.is_none()
                && (!options || !arg.to_string_lossy().starts_with('-'))
            {
                launch.input = Some(PathBuf::from(arg));
            } else {
                return Err(USAGE.trim_start().into());
            }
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
        mcp::serve(std::io::stdin().lock(), std::io::stdout().lock(), launch)
            .map_err(|error| error.to_string())
    });
    if let Err(error) = result {
        eprintln!("{error}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

pub fn dispatch(command: &str, args: impl Iterator<Item = OsString>) -> Option<ExitCode> {
    match command {
        "--mcp" => Some(run(args)),
        "inspect" | "index" | "compare" | "tools" | "tool" | "run" | "report" | "export-c"
        | "ecu" | "metadata" | "siggen" | "debug" | "sync" | "plugin" => Some(cli(command, args)),
        _ => None,
    }
}

enum CliOutput {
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
        "tools" if args.next().is_none() => {
            Ok(CliOutput::Json(json!({ "tools": tools_list(false) })))
        }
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
                    let host_port = args
                        .next()
                        .ok_or("Usage: zeus debug gdb HOST:PORT [--regs] [--mem HEX:LEN] [--step]")?
                        .into_string()
                        .map_err(|_| "Expected UTF-8 host:port".to_owned())?;
                    let mut step = false;
                    let mut endian = None;
                    let mut mem_addr = None;
                    let mut mem_len = None;
                    while let Some(flag) = args.next() {
                        match flag.to_str() {
                            Some("--regs") => {}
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
                            Some(other) => {
                                return Err(format!("Unknown debug flag '{other}'."));
                            }
                            None => return Err("Expected UTF-8 debug flag.".into()),
                        }
                    }
                    suite_tools::run_debug_gdb(suite_tools::DebugGdbArgs {
                        host_port,
                        endian,
                        step: Some(step),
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
                loop {
                    std::thread::sleep(std::time::Duration::from_secs(3600));
                }
            }
        }
        "siggen" => run_siggen_cli(args),
        "export-c" => run_export_c_cli(args),
        "ecu" => run_ecu_cli(args),
        "plugin" => run_plugin_cli(args),
        _ => Err(CLI_USAGE.into()),
    }
}

fn run_export_c_cli(args: impl Iterator<Item = OsString>) -> Result<CliOutput, String> {
    let (out_opt, rest) = extract_flag_value(args, "--out")?;
    let out_dir = PathBuf::from(out_opt.ok_or("Supply --out DIR for export-c.")?);
    let mut verify_compile = false;
    let mut launch_args = Vec::new();
    let mut options = true;
    for arg in rest {
        if options && arg == "--" {
            options = false;
            launch_args.push(arg);
        } else if options && arg == "--verify-compile" {
            verify_compile = true;
        } else {
            launch_args.push(arg);
        }
    }
    let launch = Launch::parse(launch_args.into_iter())?;
    let mut doc = session::Session::new(launch).open_document(&mut |_| {})?;
    if doc.analysis.is_on_demand() {
        let addrs: Vec<u64> = doc.analysis.functions.iter().map(|f| f.start).collect();
        let doc_mut = std::sync::Arc::make_mut(&mut doc);
        for addr in addrs {
            doc_mut.analysis.ensure_function_decoded(addr);
        }
    }
    let binary_name = Some("rebuilt".to_owned());
    let report = zeus_decompiler::export_compilable_c_project(
        &doc.analysis,
        None,
        &out_dir,
        &zeus_decompiler::ExportCOptions {
            verify_compile,
            binary_name,
        },
    )?;
    serde_json::to_value(report)
        .map(CliOutput::Json)
        .map_err(|e| e.to_string())
}

fn run_ecu_cli(mut args: impl Iterator<Item = OsString>) -> Result<CliOutput, String> {
    let sub = args.next().and_then(|s| s.into_string().ok()).ok_or(
        "Usage: zeus ecu <triage|sda-resolve|maps|autosar|parse-bus|frame-re|correlate|assemble-flash|ovc-overlay|soc-ipc-graph> ...",
    )?;
    let soc_action = sub.replace('-', "_");
    if ecu_tools::is_soc_action(&soc_action) {
        return run_ecu_soc_cli(soc_action, args);
    }
    let action = match sub.as_str() {
        "triage" => "triage",
        "sda-resolve" | "sda_resolve" => "sda_resolve",
        "maps" => "maps",
        "autosar" => "autosar",
        "parse-bus" | "parse_bus" => "parse_bus",
        "frame-re" | "frame_re" => "frame_re",
        "correlate" => "correlate",
        other => return Err(format!("Unknown zeus ecu subcommand '{other}'.")),
    };
    let (cap_opt, rest) = extract_flag_value(args, "--capture")?;
    let (base_opt, rest) = extract_flag_value(rest.into_iter(), "--baseline")?;
    let (dbc_opt, rest) = extract_flag_value(rest.into_iter(), "--dbc")?;
    let (arxml_opt, rest) = extract_flag_value(rest.into_iter(), "--arxml")?;
    let (odx_opt, rest) = extract_flag_value(rest.into_iter(), "--odx")?;
    let (a2l_opt, rest) = extract_flag_value(rest.into_iter(), "--a2l")?;
    let (export_a2l_opt, rest) = extract_flag_value(rest.into_iter(), "--export-a2l")?;
    let (view, rest) = extract_flag_value(rest.into_iter(), "--view")?;
    let (offset, rest) = extract_flag_value(rest.into_iter(), "--offset")?;
    let (limit, rest) = extract_flag_value(rest.into_iter(), "--limit")?;
    let (helpers, rest) = extract_flag_value(rest.into_iter(), "--interp-helpers")?;
    let (xcp, rest) = extract_flag_value(rest.into_iter(), "--xcp-can")?;
    let (ccp, rest) = extract_flag_value(rest.into_iter(), "--ccp-can")?;
    let (channel, rest) = extract_flag_value(rest.into_iter(), "--can-channel")?;
    let (ccp_byte_order, rest) = extract_flag_value(rest.into_iter(), "--ccp-byte-order")?;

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
    let ecu_args = ecu_tools::EcuArgs {
        action: action.to_owned(),
        offset: unsigned(offset, "--offset")?,
        limit: unsigned(limit, "--limit")?,
        capture_path: cap_opt,
        baseline_capture_path: base_opt,
        dbc_path: dbc_opt,
        arxml_path: arxml_opt,
        odx_path: odx_opt,
        a2l_path: a2l_opt,
        export_a2l_path: export_a2l_opt,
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
        ..Default::default()
    };

    let doc_opt = if matches!(action, "parse_bus" | "frame_re") {
        let rem: Vec<_> = rest.into_iter().collect();
        if rem.is_empty() {
            None
        } else {
            let launch = Launch::parse(rem.into_iter())?;
            Some(session::Session::new(launch).open_document(&mut |_| {})?)
        }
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

const TOOLS: &[&str] = &[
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
];

fn tools_list(can_save: bool) -> Vec<Value> {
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
        "description": "Pass next_offset from the previous page with the same view and query.",
        "properties": {
            "offset": {"type": "integer", "minimum": 0, "default": 0},
            "limit": {"type": "integer", "minimum": 1, "maximum": evidence::MAX_PAGE, "default": 24}
        },
        "additionalProperties": false
    });
    let location = json!({
        "type": "string",
        "description": "An exact label, symbol, or hexadecimal virtual address with a 0x prefix."
    });
    let revision = json!({
        "type": "integer", "minimum": 1,
        "description": "Current mapping revision from the latest tool result."
    });
    let mut tools = vec![
        tool(
            "zeus_overview",
            "Open the configured input and summarize its mapping, fingerprint, coverage, and available evidence.",
            json!({}),
            &[],
            true,
        ),
        tool(
            "zeus_status",
            "Show the active mapping and recent tool calls, stages, timings, and errors. Works before loading the input.",
            json!({}),
            &[],
            true,
        ),
        tool(
            "zeus_list",
            "Browse or search discovered items. Use the original file offsets to cross-check the results.",
            json!({
                "kind": {"enum": ["functions", "instructions", "sections", "symbols", "strings", "types", "regions", "entropy", "notes"]},
                "query": {"type": "string", "description": "Optional case-insensitive substring. Entropy is ordered by file offset."},
                "page": page
            }),
            &["kind"],
            true,
        ),
        tool(
            "zeus_function",
            "Read a function as pseudocode, unresolved lines, decoded instructions, or basic blocks. Each row includes the source address and file offset.",
            json!({
                "location": location,
                "view": {"enum": ["pseudocode", "review", "assembly", "blocks"], "default": "pseudocode"},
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
            "Read a bounded range of original bytes. Supply one file offset or mapped virtual address.",
            json!({
                "file_offset": {"type": "integer", "minimum": 0},
                "address": {"type": "string", "description": "Virtual address as 0x-prefixed hex."},
                "length": {"type": "integer", "minimum": 1, "maximum": evidence::MAX_BYTES, "default": 64}
            }),
            &[],
            true,
        ),
        tool(
            "zeus_references",
            "Read static incoming or outgoing references for an exact location.",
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
            "Find one shortest chain of recognized direct calls between two functions.",
            json!({
                "from": location, "to": location, "page": page
            }),
            &["from", "to"],
            true,
        ),
        tool(
            "zeus_remap",
            "Compare another mapping of the same bytes with the current mapping. Reset restores the original view.",
            json!({
                "revision": revision,
                "mapping": {
                    "type": "object",
                    "properties": {
                        "mode": {"enum": ["reset", "image", "native", "slice", "region", "raw"]},
                        "slice": {"type": "integer", "minimum": 0, "description": "Slice index for slice, native, or region mode."},
                        "region": {"type": "integer", "minimum": 0, "description": "Reported region index for region mode."},
                        "file_offset": {"type": "integer", "minimum": 0, "description": "Start of the range in raw mode."},
                        "length": {"type": "integer", "minimum": 1, "description": "Range size in bytes in raw mode."},
                        "architecture": {"enum": ["Arm64", "Arm", "Thumb", "X86", "X86_64", "RiscV32", "RiscV64", "Mips32", "Mips64", "Avr", "Ebpf"]},
                        "endian": {"enum": ["Little", "Big"], "description": "Optional byte order override in raw mode."},
                        "base": {"type": "string", "description": "0x-prefixed virtual load address in raw mode."},
                        "code_start": {"type": "integer", "minimum": 0, "description": "Optional offset from the range start where instructions begin."},
                        "entry": {"type": "integer", "minimum": 0, "description": "Optional entry offset from the range start. Defaults to code_start."}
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
            "Draft a label, note, or bookmark at a mapped location. Record evidence and identify hypotheses as such. Empty text clears the field.",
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
            "Match masked byte signatures (.zsig), FLIRT .pat signatures, build/match WARP v2 structural packs (.zsigpack), or resolve offline symbol artifacts (.dSYM, ELF build-id, PE PDB).",
            json!({
                "action": {"enum": ["scan", "warp_build", "warp_match", "resolve_symbols"], "default": "scan", "description": "Operation mode."},
                "pattern": {"type": "string", "description": "Optional masked hex signature such as '55 48 89 E5 ?? ??'."},
                "name": {"type": "string"},
                "max_hits": {"type": "integer", "minimum": 1, "maximum": 2048},
                "pat_source": {"type": "string", "description": "Optional IDA FLIRT .pat text signature database to match against functions."},
                "flirt": {"type": "boolean", "description": "Set true to match the built-in FLIRT .pat database."},
                "apply_flirt": {"type": "boolean", "description": "Rename unnamed sub_*/fn_* functions from matched FLIRT symbols."},
                "pack_path": {"type": "string", "description": "Path to .zsigpack v2 file for warp_build or warp_match."},
                "inputs": {"type": "array", "items": {"type": "string"}, "description": "Input .a/.o/binary paths for action='warp_build'."},
                "header": {"type": "string", "description": "Optional C header text or file path with prototypes for action='warp_build'."},
                "apply": {"type": "boolean", "description": "Apply matched WARP names/prototypes or resolved debug symbols to the session."},
                "min_confidence": {"type": "number", "minimum": 0.5, "maximum": 0.99, "description": "Minimum WARP confidence score (default 0.80)."},
                "symbol_dirs": {"type": "array", "items": {"type": "string"}, "description": "Local directories for offline .dSYM / .debug / .pdb lookup."},
                "allow_network": {"type": "boolean", "default": false, "description": "Offline-first default false."}
            }),
            &[],
            false,
        ),
        tool(
            "zeus_types",
            "Load C declarations, compute ABI layouts, or save and load local versioned type and prototype packs.",
            json!({
                "action": {"enum": ["load", "list", "layout", "save_pack", "load_pack", "save_project", "reload_project"],
                    "description": "Save session types to an opened .zeusdb, or reload and replace session types with the saved project library."},
                "header": {"type": "string", "description": "C declarations for 'load', or additional declarations for 'save_pack'."},
                "type_name": {"type": "string", "description": "Type name for action='layout'."},
                "path": {"type": "string", "description": "Local pack path for 'save_pack' or 'load_pack'. Saving requires a new path."}
            }),
            &["action"],
            false,
        ),
        tool(
            "zeus_decompile_ssa",
            "Decompile a recognized function through value and memory SSA. Request hir_page and expression_page for the source-mapped typed tree, memory_page for memory effects and joins, exception_page for exception call sites, range_page for call-site arguments and result ranges, or virtual_page for proven C++ dispatch targets.",
            json!({
                "location": location,
                "memory_page": page,
                "hir_page": page,
                "expression_page": page,
                "exception_page": page,
                "range_page": page,
                "virtual_page": page,
                "type_pack": {"type": "string", "description": "Local, target-compatible type pack to use for this decompilation."},
                "deobfuscate": {"type": "boolean", "default": false, "description": "Enable Phase M14 MBA, opaque-predicate, CFF unflattening, and indirect-branch passes."},
                "smt_solver": {"type": "string", "description": "Optional external SMT-LIB2 solver binary path (e.g. /opt/homebrew/bin/z3)."},
                "fold_arc": {"type": "boolean", "default": true, "description": "Fold Objective-C & Swift ARC runtime calls (objc_retain/release, swift_retain/release, etc.) into clean assignments/stores. Set false to inspect raw ARC calls."},
            }),
            &["location"],
            true,
        ),
        tool(
            "zeus_decompile_ssa_batch",
            "Decompile several recognized functions with value and memory SSA. Returns each pseudocode result or its error in request order. Use zeus_decompile_ssa to page individual evidence views.",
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
            "Run bounded recursive Matryoshka extraction (U-Boot, gzip/xz/zstd/bzip2/lz4, CPIO, TAR, SquashFS), secret triage, chi-square, and optional DTB->DTS decompilation.",
            json!({
                "max_depth": {"type": "integer", "minimum": 1, "maximum": 8},
                "max_bytes": {"type": "integer", "minimum": 4096},
                "dtb_offset": {"type": "integer", "minimum": 0, "description": "Optional file offset of a Flattened Device Tree to decompile to DTS."}
            }),
            &[],
            true,
        ),
        tool(
            "zeus_emulate",
            "Execute a function inside the ZIR virtual machine with optional register and memory seeds. Use write_page for modified memory and exception_page for modeled Windows exception dispatch.",
            json!({
                "location": location,
                "registers": {"type": "object", "additionalProperties": true},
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
            "Non-destructively draft, assemble, NOP, toggle, remove, or preview binary patches in memory.",
            json!({
                "action": {"enum": ["list", "assemble", "nop", "hex", "toggle", "remove", "preview"]},
                "location": location,
                "file_offset": {"type": "integer", "minimum": 0},
                "assembly": {"type": "string"},
                "hex": {"type": "string"},
                "id": {"type": "integer", "minimum": 1},
                "enabled": {"type": "boolean"},
                "description": {"type": "string"}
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
                "format": {"enum": ["slaspec", "sla_xml", "zsla"], "default": "slaspec"},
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
                "specs": {"type": "array", "items": {"type": "object", "additionalProperties": true}},
                "templates": {"type": "array", "items": {"type": "object", "additionalProperties": true}},
                "arch": {"type": "string"},
                "trampoline_base": {"type": "string"},
                "wasm_filter_wat": {"type": "string"},
                "path": {"type": "string"},
                "output": {"type": "string"},
                "hex": {"type": "string"},
                "events": {"type": "array", "items": {"type": "object", "additionalProperties": true}},
                "apply": {"type": "boolean", "default": true},
                "persist_notes": {"type": "boolean", "default": false},
                "record_evidence": {"type": "boolean", "default": false},
                "pid": {"type": "integer", "minimum": 0},
                "explicit_user_consent": {"type": "boolean", "default": false},
                "host_port": {"type": "string"},
                "install_hook": {"type": "object", "additionalProperties": true},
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
                "initial_regs": {"type": "object", "additionalProperties": true},
                "trap_data_writes": {"type": "boolean"},
                "single_step": {"type": "boolean"},
                "max_steps": {"type": "integer", "minimum": 1, "maximum": 4096},
                "test_snapshot_rollback": {"type": "boolean"},
                "trace": {"type": "object", "additionalProperties": true},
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
                "decrypt_args": {"type": "object"},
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
                    "action": {"enum": ["mba_simplify", "prove", "deobfuscate", "trace_record", "trace_import", "trace_list", "devirt", "lift_exceptions", "unpack"]},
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
                    "test_inputs": {"type": "array", "items": {"type": "object", "additionalProperties": true}},
                    "trace_id": {"type": "string"},
                    "trace_ids": {"type": "array", "items": {"type": "string"}},
                    "format": {"enum": ["jsonl", "pc_list"]},
                    "path": {"type": "string"},
                    "data": {"type": "string"},
                    "regs": {"type": "object", "additionalProperties": true},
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
                    "input_sets": {"type": "array", "items": {"type": "object", "additionalProperties": true}},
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
                        json!({"type": "integer", "minimum": 1, "maximum": 32}),
                    );
                    obj.insert("verify_inputs".into(), json!({"type": "array", "items": {"type": "object", "additionalProperties": true}}));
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
                "mutation": {"type": "object", "additionalProperties": true},
                "ops": {"type": "array", "items": {"type": "object", "additionalProperties": true}},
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
                "plugin_args": {"type": "object", "additionalProperties": true},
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
                "regs": {"type": "object", "additionalProperties": true},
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
                "test_inputs": {"type": "array", "items": {"type": "object", "additionalProperties": true}},
                "input_sets": {"type": "array", "items": {"type": "object", "additionalProperties": true}},
                "input_regs": {"type": "array", "items": {"type": "string"}},
                "expected_outputs": {"type": "array", "items": {"type": "integer"}},
                "chain": {"type": "object", "additionalProperties": true},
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
            "Export the entire opened binary or .zeusdb project into a standalone, buildable C11 project directory (hoz_runtime.h, hoz_globals.h/.c, hoz_imports.h, funcs.c, main.c, Makefile, manifest.json) with optional cc -std=c11 -O2 compile verification.",
            json!({
                "out_dir": {"type": "string", "description": "Destination directory for the generated C11 project."},
                "verify_compile": {"type": "boolean", "default": false, "description": "Invoke cc -std=c11 -O2 inside out_dir to verify clean compilation."},
                "binary_name": {"type": "string", "description": "Optional Makefile target binary name (defaults to 'rebuilt')."}
            }),
            &["out_dir"],
            false,
        ),
        tool(
            "zeus_ecu",
            "Assemble offline ECU flash projects, inspect Android firmware images and infotainment services, switch TC3xx calibration views, inspect cross-core IPC, recover SDA/maps/AUTOSAR tables, and correlate vehicle captures to firmware.",
            json!({
                "action": {
                    "type": "string",
                    "enum": ["triage", "sda_resolve", "maps", "autosar", "parse_bus", "frame_re", "correlate", "verify_handler", "assemble_flash", "ovc_overlay", "soc_ipc_graph", "android_ota", "android_super", "android_avb", "ivi_services", "ipcf_snapshot"]
                },
                "manifest_path": {"type": "string", "description": "JSON manifest for assemble_flash, ivi_services, or ipcf_snapshot. Relative paths resolve from the manifest."},
                "project_path": {"type": "string", "description": "Destination for a new, self-contained .zeusdb with assemble_flash."},
                "core": {"type": "string", "description": "Restrict the SoC view to a named core."},
                "view": {"enum": ["edges", "accesses", "regions", "cores", "diagnostics", "sources", "partitions", "extents", "services", "clients", "observations", "maps", "annotations", "interp_helpers", "nvm_blocks", "dem_dtcs", "xcp_events", "xcp_daq_samples", "ccp_events", "ccp_daq_samples", "calibration_correlations", "dtc_correlations"]},
                "interp_helpers": {"type": "array", "maxItems": 64, "items": {"type": ["integer", "string"]}, "description": "Additional interpolation helper addresses or firmware symbols."},
                "apply_annotations": {"type": "boolean", "description": "Save calibration annotations in this session. Use maps with the current mapping revision."},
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
                "capture_path": {"type": "string", "description": "Path to ASC, BLF, MF4, CSV, LOG, TRC, or PCAP/PCAPNG bus capture."},
                "baseline_capture_path": {"type": "string", "description": "Optional baseline capture for differential capture diffing in frame_re."},
                "dbc_path": {"type": "string"},
                "arxml_path": {"type": "string"},
                "odx_path": {"type": "string", "description": "Path to ODX, PDX, or CDD diagnostic database."},
                "a2l_path": {"type": "string"},
                "export_a2l_path": {"type": "string", "description": "Optional output path to synthesize an ASAP2 .a2l file from discovered maps."},
                "vectors": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "input_regs": {"type": "object", "additionalProperties": true},
                            "expected_reg": {"type": "string"},
                            "expected_value": {}
                        },
                        "required": ["expected_value"]
                    }
                },
                "max_steps": {"type": "integer", "minimum": 1, "maximum": 500000}
            }),
            &["action"],
            false,
        ),
    ];
    if can_save {
        tools.push(tool("zeus_save_findings", "Save a new project in the configured findings folder. The project holds this mapping and its draft notes.", json!({}), &[], false));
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
    fn m15_tools_are_registered_and_persist_to_zeusdb() {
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
    fn m16_tools_are_registered_and_persist_to_zeusdb() {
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
    fn n5_deobf_schema_exposes_commercial_protector_options() {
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
    fn n10_export_c_tool_schema_and_cli_roundtrip() {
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
    fn n11_ecu_tool_schema_and_verify_handler_roundtrip() {
        let defs = tools_list(true);
        assert_eq!(defs.len(), 40); // 39 read/write + zeus_save_findings when can_save=true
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
}

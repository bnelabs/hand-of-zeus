mod evidence;
mod mcp;
mod session;

use serde_json::{Value, json};
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    process::ExitCode,
};
use zeus_analysis::{
    analysis::Analysis,
    document::{file_title, is_project},
};
use zeus_formats::artifact::Comparison;

pub const USAGE: &str =
    "       zeus --mcp [--file | --project | --firmware] [--output-dir DIRECTORY] [--] [INPUT]";
pub const CLI_USAGE: &str = "\
       zeus inspect [--file | --project | --firmware] [--] [INPUT]
       zeus compare BEFORE AFTER
       zeus tools
       zeus tool TOOL [--args JSON] [--file | --project | --firmware] [--] [INPUT]";

#[derive(Debug, Default)]
struct Launch {
    input: Option<PathBuf>,
    kind: InputKind,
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

impl Launch {
    fn args(&self) -> Vec<OsString> {
        let mut args = vec!["--mcp".into()];
        match self.kind {
            InputKind::Auto => {}
            InputKind::File => args.push("--file".into()),
            InputKind::Project => args.push("--project".into()),
            InputKind::Firmware => args.push("--firmware".into()),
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
    let executable = executable
        .to_str()
        .ok_or("The executable path cannot be copied as text.")?;
    let args = Launch {
        input: input
            .map(std::path::absolute)
            .transpose()
            .map_err(|error| format!("Could not locate the input. {error}"))?,
        kind,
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

pub fn cli(command: &str, args: impl Iterator<Item = OsString>) -> ExitCode {
    use std::io::Write;

    let result = cli_result(command, args).and_then(|result| {
        let mut stdout = std::io::stdout().lock();
        serde_json::to_writer_pretty(&mut stdout, &result).map_err(|error| error.to_string())?;
        writeln!(stdout).map_err(|error| error.to_string())
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn cli_result(command: &str, args: impl Iterator<Item = OsString>) -> Result<Value, String> {
    let mut args = args.peekable();
    match command {
        "inspect" => session::Session::new(Launch::parse(args)?).call(
            "zeus_overview",
            json!({}),
            &mut |_| {},
        ),
        "tools" if args.next().is_none() => Ok(json!({ "tools": tools_list(false) })),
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
            session::Session::new(Launch::parse(args)?).call(name, arguments, &mut |_| {})
        }
        "compare" => {
            let [Some(before), Some(after), None] = [args.next(), args.next(), args.next()] else {
                return Err("Usage: zeus compare BEFORE AFTER".into());
            };
            let before = Path::new(&before);
            let bytes = Analysis::read(before)?;
            let result = Comparison::against(file_title(before), &bytes, None, Path::new(&after))?;
            serde_json::to_value(result).map_err(|error| error.to_string())
        }
        _ => Err(CLI_USAGE.into()),
    }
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
                "kind": {"enum": ["functions", "instructions", "sections", "symbols", "strings", "regions", "entropy", "notes"]},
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
                        "architecture": {"enum": ["Arm64", "Arm", "Thumb", "X86", "X86_64", "RiscV32", "RiscV64", "Mips32", "Mips64", "Avr"]},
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
    ];
    if can_save {
        tools.push(tool("zeus_save_findings", "Save a new project in the configured findings folder. The project holds this mapping and its draft notes.", json!({}), &[], false));
    }
    tools
}

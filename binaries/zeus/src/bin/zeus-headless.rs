use std::{ffi::OsStr, process::ExitCode};

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let first = args.next();
    let command = first.as_deref().and_then(OsStr::to_str);
    if matches!(command, Some("-V" | "--version")) {
        println!("{} {}", zeus_core::APP_NAME, env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if let Some(status) = command.and_then(|name| zeus_agent::dispatch(name, args)) {
        return status;
    }

    let usage = format!("{}\n{}", zeus_agent::CLI_USAGE, zeus_agent::USAGE)
        .replace("zeus ", "zeus-headless ");
    if matches!(command, Some("-h" | "--help")) {
        println!("{usage}");
        ExitCode::SUCCESS
    } else {
        eprintln!("{usage}");
        ExitCode::FAILURE
    }
}

mod agent;
mod analysis;
mod artifact;
mod binary;
mod decode;
mod decompiler;
mod document;
mod firmware;
mod project;
mod ui;

const APP_NAME: &str = "Hand of Zeus (HoZ)";

fn main() -> std::process::ExitCode {
    let mut args = std::env::args_os().skip(1);
    match args.next().as_deref().and_then(std::ffi::OsStr::to_str) {
        Some("--mcp") => agent::run(args),
        Some(command @ ("inspect" | "compare" | "tools" | "tool")) => agent::cli(command, args),
        Some("--help" | "-h") => {
            println!("{APP_NAME}");
            println!("Usage: zeus [--screenshot FILE.png] [--firmware] [FILE | PROJECT.zeus.json]");
            println!("{}", agent::CLI_USAGE);
            println!("{}", agent::USAGE);
            std::process::ExitCode::SUCCESS
        }
        _ => ui::run(),
    }
}

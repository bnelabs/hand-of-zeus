use zeus_core::APP_NAME;

fn main() -> std::process::ExitCode {
    let mut args = std::env::args_os().skip(1);
    match args.next().as_deref().and_then(std::ffi::OsStr::to_str) {
        Some("--mcp") => zeus_agent::run(args),
        Some(
            command @ ("inspect" | "compare" | "tools" | "tool" | "run" | "report" | "metadata"
            | "debug"),
        ) => zeus_agent::cli(command, args),
        Some("--help" | "-h") => {
            println!("{APP_NAME}");
            println!(
                "Usage: zeus [--screenshot FILE.png] [--firmware] [FILE | PROJECT.zeus.json | PROJECT.zeusdb]"
            );
            println!("{}", zeus_agent::CLI_USAGE);
            println!("{}", zeus_agent::USAGE);
            std::process::ExitCode::SUCCESS
        }
        _ => zeus_ui::run(),
    }
}

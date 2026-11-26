use zeus_core::APP_NAME;

fn main() -> std::process::ExitCode {
    let mut args = std::env::args_os().skip(1);
    match args.next().as_deref().and_then(std::ffi::OsStr::to_str) {
        Some("--help" | "-h") => {
            println!("{APP_NAME}");
            println!(
                "Usage: zeus [--screenshot FILE.png] [--firmware] [FILE | PROJECT.zeus.json | PROJECT.zeusdb]"
            );
            println!("{}", zeus_agent::CLI_USAGE);
            println!("{}", zeus_agent::USAGE);
            std::process::ExitCode::SUCCESS
        }
        Some(command) => zeus_agent::dispatch(command, args).unwrap_or_else(zeus_ui::run),
        None => zeus_ui::run(),
    }
}

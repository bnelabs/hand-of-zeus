use zeus_core::APP_NAME;

fn main() -> std::process::ExitCode {
    let mut args = std::env::args_os().skip(1);
    let Some(first) = args.next() else {
        return zeus_ui::run();
    };
    let Some(command) = first.to_str() else {
        if std::path::Path::new(&first).exists() {
            return zeus_ui::run();
        }
        eprintln!(
            "Unknown command or missing file '{}'. Run `zeus --help` for usage.",
            first.to_string_lossy()
        );
        return std::process::ExitCode::FAILURE;
    };
    match command {
        "--version" | "-V" => {
            println!("{APP_NAME} {}", env!("CARGO_PKG_VERSION"));
            std::process::ExitCode::SUCCESS
        }
        "--help" | "-h" => {
            println!("{APP_NAME}");
            println!(
                "Usage: zeus [--version] [--screenshot FILE.png] [--theme dark|light] [--view code|graph|pseudocode|bytes|overview|firmware|palette|update] [--firmware] [--gui-socket PATH] [FILE | PROJECT.zeus.json | PROJECT.zeusdb]"
            );
            println!("{}", zeus_agent::CLI_USAGE);
            println!("{}", zeus_agent::USAGE);
            std::process::ExitCode::SUCCESS
        }
        _ => {
            if let Some(code) = zeus_agent::dispatch(command, args) {
                return code;
            }
            let is_ui_launch = matches!(
                command,
                "--screenshot"
                    | "--firmware"
                    | "--ui-script"
                    | "--gui-socket"
                    | "--theme"
                    | "--view"
            ) || (!command.starts_with('-')
                && std::path::Path::new(command).exists());
            if is_ui_launch {
                zeus_ui::run()
            } else {
                eprintln!("Unknown command or option '{command}'. Run `zeus --help` for usage.");
                std::process::ExitCode::FAILURE
            }
        }
    }
}

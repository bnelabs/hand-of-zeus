#![forbid(unsafe_code)]

/// Block the current thread until `SIGINT` or `SIGTERM` arrives, returning the signal name.
#[cfg(unix)]
pub fn wait_for_shutdown_signal() -> &'static str {
    use signal_hook::consts::signal::{SIGINT, SIGTERM};
    use signal_hook::iterator::Signals;

    if let Ok(mut signals) = Signals::new([SIGINT, SIGTERM])
        && let Some(sig) = signals.forever().next()
    {
        return match sig {
            SIGINT => "SIGINT",
            SIGTERM => "SIGTERM",
            _ => "signal",
        };
    }
    loop {
        std::thread::park_timeout(std::time::Duration::from_secs(3600));
    }
}

#[cfg(not(unix))]
pub fn wait_for_shutdown_signal() -> &'static str {
    loop {
        std::thread::park_timeout(std::time::Duration::from_secs(3600));
    }
}

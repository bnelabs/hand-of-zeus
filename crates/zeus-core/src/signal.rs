#![forbid(unsafe_code)]

/// Register a non-blocking flag that turns `true` when `SIGINT` or `SIGTERM` arrives.
#[cfg(unix)]
pub fn register_shutdown_flag() -> std::sync::Arc<std::sync::atomic::AtomicBool> {
    use signal_hook::consts::signal::{SIGINT, SIGTERM};
    use std::sync::{Arc, atomic::AtomicBool};

    let flag = Arc::new(AtomicBool::new(false));
    let _ = signal_hook::flag::register(SIGINT, Arc::clone(&flag));
    let _ = signal_hook::flag::register(SIGTERM, Arc::clone(&flag));
    flag
}

#[cfg(not(unix))]
pub fn register_shutdown_flag() -> std::sync::Arc<std::sync::atomic::AtomicBool> {
    std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false))
}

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

#[cfg(feature = "desktop")]
pub const ZEUS_CLI: &str = env!("CARGO_BIN_EXE_zeus");

#[cfg(not(feature = "desktop"))]
pub const ZEUS_CLI: &str = env!("CARGO_BIN_EXE_zeus-headless");

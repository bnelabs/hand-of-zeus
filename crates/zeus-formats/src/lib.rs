#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

pub mod apk;
pub mod artifact;
pub mod baseband;
pub mod binary;
pub mod debuginfo;
pub mod demangle;
pub mod dsc;
pub mod ecu_flash;
pub mod esp_rom;
pub mod javacard;
pub mod metadata;
pub mod minidump;
pub mod patch_export;
pub mod rebuild;
pub mod swift_demangle;
pub mod tee;
pub mod ti_coff;
pub mod wasm;

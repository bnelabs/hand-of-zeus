#![no_std]
//! Minimal `#![no_std]` WebAssembly guest SDK for Hand of Zeus (`zeus-script`) plugins.
//!
//! Compile with: `rustc --target wasm32-unknown-unknown --crate-type cdylib -O my_plugin.rs`

use core::sync::atomic::{AtomicUsize, Ordering};

pub const ZEUS_PLUGIN_ABI_VERSION: i32 = 2;

static HEAP_CURSOR: AtomicUsize = AtomicUsize::new(65_536);

#[unsafe(no_mangle)]
pub extern "C" fn zeus_abi_version() -> i32 {
    ZEUS_PLUGIN_ABI_VERSION
}

/// Safe bounded bump allocator invoked by the Zeus host when passing input payloads.
#[unsafe(no_mangle)]
pub extern "C" fn alloc(size: i32) -> i32 {
    if size <= 0 {
        return 0;
    }
    let len = size as usize;
    let ptr = HEAP_CURSOR.fetch_add(len, Ordering::SeqCst);
    ptr as i32
}

#[link(wasm_import_module = "env")]
unsafe extern "C" {
    pub fn zeus_log(ptr: i32, len: i32) -> i32;
    pub fn zeus_read_bytes(va: i64, dst_ptr: i32, dst_len: i32) -> i32;
    pub fn zeus_read_disasm(va: i64, max_insns: i32, dst_ptr: i32, dst_cap: i32) -> i32;
    pub fn zeus_read_ssa(va: i64, dst_ptr: i32, dst_cap: i32) -> i32;
    pub fn zeus_add_comment(va: i64, ptr: i32, len: i32) -> i32;
    pub fn zeus_rename_symbol(va: i64, ptr: i32, len: i32) -> i32;
    pub fn zeus_apply_patch(
        file_off: i32,
        bytes_ptr: i32,
        bytes_len: i32,
        desc_ptr: i32,
        desc_len: i32,
    ) -> i32;
    pub fn zeus_register_loader(json_ptr: i32, json_len: i32) -> i32;
    pub fn zeus_emit_deobf_rule(va: i64, json_ptr: i32, json_len: i32) -> i32;
    pub fn zeus_emit_ir_transform(json_ptr: i32, json_len: i32) -> i32;
    pub fn zeus_emit_ui_panel(json_ptr: i32, json_len: i32) -> i32;
}

pub fn log_str(msg: &str) -> i32 {
    unsafe { zeus_log(msg.as_ptr() as i32, msg.len() as i32) }
}

pub fn add_comment(va: u64, note: &str) -> i32 {
    unsafe { zeus_add_comment(va as i64, note.as_ptr() as i32, note.len() as i32) }
}

pub fn rename_symbol(va: u64, name: &str) -> i32 {
    unsafe { zeus_rename_symbol(va as i64, name.as_ptr() as i32, name.len() as i32) }
}

pub fn emit_ir_transform_json(json: &str) -> i32 {
    unsafe { zeus_emit_ir_transform(json.as_ptr() as i32, json.len() as i32) }
}

pub fn emit_deobf_rule_json(va: u64, json: &str) -> i32 {
    unsafe { zeus_emit_deobf_rule(va as i64, json.as_ptr() as i32, json.len() as i32) }
}

pub fn emit_ui_panel_json(json: &str) -> i32 {
    unsafe { zeus_emit_ui_panel(json.as_ptr() as i32, json.len() as i32) }
}

pub fn register_loader_json(json: &str) -> i32 {
    unsafe { zeus_register_loader(json.as_ptr() as i32, json.len() as i32) }
}

//! Sandboxed, fuel-bounded WebAssembly plugin host built on pure-Rust `wasmi`.
//!
//! Plugin ABI (all optional except the functions you call):
//! - `memory` export: linear memory used for byte-buffer exchange.
//! - `alloc(len: i32) -> i32`: returns a pointer where the host may write `len` bytes.
//! - Any `fn(ptr: i32, len: i32) -> i32|i64` export can analyze a host buffer via
//!   [`WasmPlugin::analyze_bytes`].
//! - Host import `env.zeus_log(ptr: i32, len: i32)` appends a UTF-8 log line.
//!
//! Plugins have no filesystem, network, clock, or host-memory access.

use wasmi::{Caller, Config, Engine, Extern, Instance, Linker, Module, Store, Val, ValType};

pub const DEFAULT_FUEL: u64 = 50_000_000;
const MAX_LOG_LINES: usize = 1024;

#[derive(Default)]
struct HostState {
    logs: Vec<String>,
}

pub struct WasmPlugin {
    store: Store<HostState>,
    instance: Instance,
    fuel_limit: u64,
}

impl WasmPlugin {
    /// Load a plugin from a WebAssembly binary or WAT text module.
    pub fn load(source: &[u8], fuel: u64) -> Result<Self, String> {
        let binary = if source.starts_with(b"\0asm") {
            source.to_vec()
        } else {
            let text = std::str::from_utf8(source)
                .map_err(|_| "Plugin is neither a Wasm binary nor UTF-8 WAT text.")?;
            wat::parse_str(text).map_err(|e| format!("Invalid WAT plugin: {e}"))?
        };
        let mut config = Config::default();
        config.consume_fuel(true);
        let engine = Engine::new(&config);
        let module =
            Module::new(&engine, &binary[..]).map_err(|e| format!("Invalid Wasm plugin: {e}"))?;
        let mut store = Store::new(&engine, HostState::default());
        store
            .set_fuel(fuel)
            .map_err(|e| format!("Could not set plugin fuel: {e}"))?;

        let mut linker = <Linker<HostState>>::new(&engine);
        linker
            .func_wrap(
                "env",
                "zeus_log",
                |mut caller: Caller<'_, HostState>, ptr: i32, len: i32| {
                    let Some(memory) = caller.get_export("memory").and_then(Extern::into_memory)
                    else {
                        return;
                    };
                    let len = (len.max(0) as usize).min(64 * 1024);
                    let mut buf = vec![0u8; len];
                    if memory.read(&caller, ptr.max(0) as usize, &mut buf).is_ok()
                        && caller.data().logs.len() < MAX_LOG_LINES
                    {
                        let line = String::from_utf8_lossy(&buf).into_owned();
                        caller.data_mut().logs.push(line);
                    }
                },
            )
            .map_err(|e| format!("Could not link host functions: {e}"))?;
        let instance = linker
            .instantiate_and_start(&mut store, &module)
            .map_err(|e| format!("Could not instantiate plugin: {e}"))?;
        Ok(Self {
            store,
            instance,
            fuel_limit: fuel,
        })
    }

    pub fn exports(&self) -> Vec<String> {
        self.instance
            .exports(&self.store)
            .map(|e| e.name().to_owned())
            .collect()
    }

    pub fn logs(&self) -> &[String] {
        &self.store.data().logs
    }

    pub fn fuel_consumed(&self) -> u64 {
        self.fuel_limit
            .saturating_sub(self.store.get_fuel().unwrap_or(0))
    }

    /// Call an exported function with integer arguments (coerced to each parameter's i32/i64 type).
    pub fn call(&mut self, name: &str, args: &[i64]) -> Result<Vec<i64>, String> {
        let func = self
            .instance
            .get_func(&self.store, name)
            .ok_or_else(|| format!("Plugin does not export a function named `{name}`."))?;
        let ty = func.ty(&self.store);
        if ty.params().len() != args.len() {
            return Err(format!(
                "`{name}` expects {} argument(s), got {}.",
                ty.params().len(),
                args.len()
            ));
        }
        let inputs: Vec<Val> = ty
            .params()
            .iter()
            .zip(args)
            .map(|(t, &a)| match t {
                ValType::I64 => Ok(Val::I64(a)),
                ValType::I32 => Ok(Val::I32(a as i32)),
                other => Err(format!("Unsupported plugin parameter type {other:?}")),
            })
            .collect::<Result<_, _>>()?;
        let mut outputs: Vec<Val> = ty
            .results()
            .iter()
            .map(|t| match t {
                ValType::I64 => Val::I64(0),
                _ => Val::I32(0),
            })
            .collect();
        func.call(&mut self.store, &inputs, &mut outputs)
            .map_err(|e| format!("Plugin `{name}` trapped: {e}"))?;
        outputs
            .iter()
            .map(|v| match v {
                Val::I32(x) => Ok(i64::from(*x)),
                Val::I64(x) => Ok(*x),
                other => Err(format!("Unsupported plugin result {other:?}")),
            })
            .collect()
    }

    /// Copy `data` into plugin memory via `alloc` and call `func(ptr, len)`.
    pub fn analyze_bytes(&mut self, func: &str, data: &[u8]) -> Result<i64, String> {
        let len = i32::try_from(data.len()).map_err(|_| "Input exceeds 2 GiB.")?;
        let ptr = *self
            .call("alloc", &[i64::from(len)])?
            .first()
            .ok_or("`alloc` must return a pointer.")?;
        let memory = self
            .instance
            .get_memory(&self.store, "memory")
            .ok_or("Plugin must export `memory` to receive bytes.")?;
        memory
            .write(&mut self.store, ptr as usize, data)
            .map_err(|e| format!("Plugin memory too small for {} bytes: {e}", data.len()))?;
        self.call(func, &[ptr, i64::from(len)])?
            .first()
            .copied()
            .ok_or_else(|| format!("`{func}` must return a value."))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLUGIN: &str = r#"
    (module
      (import "env" "zeus_log" (func $log (param i32 i32)))
      (memory (export "memory") 1)
      (global $heap (mut i32) (i32.const 1024))
      (data (i32.const 16) "scanning buffer")
      (func (export "add") (param i32 i32) (result i32)
        local.get 0 local.get 1 i32.add)
      (func (export "alloc") (param $n i32) (result i32) (local $p i32)
        global.get $heap local.set $p
        global.get $heap local.get $n i32.add global.set $heap
        local.get $p)
      (func (export "count_nops") (param $ptr i32) (param $len i32) (result i32)
        (local $i i32) (local $c i32)
        i32.const 16 i32.const 15 call $log
        block $done
          loop $next
            local.get $i local.get $len i32.ge_u br_if $done
            local.get $ptr local.get $i i32.add i32.load8_u
            i32.const 0x90 i32.eq
            if local.get $c i32.const 1 i32.add local.set $c end
            local.get $i i32.const 1 i32.add local.set $i
            br $next
          end
        end
        local.get $c)
      (func (export "spin") (loop $l br $l)))
    "#;

    #[test]
    fn wasm_plugin_exchanges_buffers_logs_and_is_fuel_bounded() {
        let mut plugin = WasmPlugin::load(PLUGIN.as_bytes(), DEFAULT_FUEL).unwrap();
        assert!(plugin.exports().contains(&"count_nops".to_owned()));
        assert_eq!(plugin.call("add", &[40, 2]).unwrap(), vec![42]);
        let data = [0x90, 0x31, 0xC0, 0x90, 0x90, 0xC3];
        assert_eq!(plugin.analyze_bytes("count_nops", &data).unwrap(), 3);
        assert_eq!(plugin.logs(), ["scanning buffer"]);
        assert!(plugin.fuel_consumed() > 0);

        let mut bounded = WasmPlugin::load(PLUGIN.as_bytes(), 10_000).unwrap();
        let error = bounded.call("spin", &[]).unwrap_err();
        assert!(error.to_lowercase().contains("fuel"), "{error}");
    }

    #[test]
    fn wasm_plugin_rejects_invalid_modules() {
        assert!(WasmPlugin::load(b"\0asm\x01\0\0\0\xff", DEFAULT_FUEL).is_err());
        assert!(WasmPlugin::load(b"(module (func (export", DEFAULT_FUEL).is_err());
    }
}

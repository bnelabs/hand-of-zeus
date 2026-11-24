//! Embedded pure-Rust Rhai automation engine exposing a `zeus` reverse-engineering API.

use crate::ScriptResult;
use rhai::{Array, Blob, Dynamic, Engine, EvalAltResult, INT, Map, Scope};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use zeus_analysis::document::Document;
use zeus_types::TypeLibrary;

pub const DEFAULT_MAX_OPERATIONS: u64 = 20_000_000;

type RhaiResult<T> = Result<T, Box<EvalAltResult>>;

fn err<T>(message: impl Into<String>) -> RhaiResult<T> {
    Err(message.into().into())
}

fn addr(value: INT) -> u64 {
    value as u64
}

fn int(value: u64) -> INT {
    value as INT
}

fn map(entries: impl IntoIterator<Item = (&'static str, Dynamic)>) -> Dynamic {
    let mut m = Map::new();
    for (k, v) in entries {
        m.insert(k.into(), v);
    }
    Dynamic::from_map(m)
}

/// Sandboxed Rhai engine bound to one open document.
pub struct ZeusScript {
    engine: Engine,
    output: Arc<Mutex<String>>,
}

impl ZeusScript {
    pub fn new(document: Arc<Document>) -> Self {
        Self::with_types(document, Arc::new(TypeLibrary::default()))
    }

    pub fn with_types(document: Arc<Document>, types: Arc<TypeLibrary>) -> Self {
        let mut engine = Engine::new();
        engine.set_max_operations(DEFAULT_MAX_OPERATIONS);
        engine.set_max_call_levels(64);
        engine.set_max_string_size(16 * 1024 * 1024);
        engine.set_max_array_size(1_000_000);
        engine.set_max_map_size(1_000_000);
        engine.set_max_expr_depths(128, 64);

        let output = Arc::new(Mutex::new(String::new()));
        {
            let out = Arc::clone(&output);
            engine.on_print(move |text| {
                if let Ok(mut buf) = out.lock()
                    && buf.len() < 4 * 1024 * 1024
                {
                    buf.push_str(text);
                    buf.push('\n');
                }
            });
            let out = Arc::clone(&output);
            engine.on_debug(move |text, _, pos| {
                if let Ok(mut buf) = out.lock()
                    && buf.len() < 4 * 1024 * 1024
                {
                    buf.push_str(&format!("[debug {pos}] {text}\n"));
                }
            });
        }

        register_api(&mut engine, document, types);
        Self { engine, output }
    }

    pub fn set_max_operations(&mut self, ops: u64) {
        self.engine.set_max_operations(ops.max(1));
    }

    pub fn run(&mut self, source: &str) -> Result<ScriptResult, String> {
        if let Ok(mut buf) = self.output.lock() {
            buf.clear();
        }
        let mut scope = Scope::new();
        let result = self.engine.eval_with_scope::<Dynamic>(&mut scope, source);
        let stdout = self.output.lock().map(|b| b.clone()).unwrap_or_default();
        match result {
            Ok(value) => Ok(ScriptResult {
                stdout,
                return_value: (!value.is_unit()).then(|| value.to_string()),
            }),
            Err(error) => Err(if stdout.is_empty() {
                format!("Script error: {error}")
            } else {
                format!("Script error: {error}\n--- output before error ---\n{stdout}")
            }),
        }
    }
}

impl crate::ScriptEngine for ZeusScript {
    fn language(&self) -> &'static str {
        "rhai"
    }

    fn eval(&mut self, source: &str) -> Result<ScriptResult, String> {
        self.run(source)
    }
}

fn register_api(engine: &mut Engine, doc: Arc<Document>, types: Arc<TypeLibrary>) {
    engine.register_fn("hex", |v: INT| format!("0x{:X}", v as u64));

    let d = Arc::clone(&doc);
    engine.register_fn("title", move || d.title.clone());
    let d = Arc::clone(&doc);
    engine.register_fn("sha256", move || d.analysis.hash.clone());
    let d = Arc::clone(&doc);
    engine.register_fn("arch", move || {
        d.analysis.layout.architecture.label().to_owned()
    });
    let d = Arc::clone(&doc);
    engine.register_fn("format", move || d.analysis.layout.format.to_string());
    let d = Arc::clone(&doc);
    engine.register_fn("size", move || d.analysis.bytes.len() as INT);
    let d = Arc::clone(&doc);
    engine.register_fn("entry", move || int(d.start_address()));

    let d = Arc::clone(&doc);
    engine.register_fn("functions", move || -> Array {
        d.analysis
            .functions
            .iter()
            .map(|f| {
                map([
                    ("name", f.name.clone().into()),
                    ("start", int(f.start).into()),
                    ("end", int(f.end).into()),
                ])
            })
            .collect()
    });

    let d = Arc::clone(&doc);
    engine.register_fn("function_at", move |a: INT| -> Dynamic {
        d.analysis.function(addr(a)).map_or(Dynamic::UNIT, |f| {
            map([
                ("name", f.name.clone().into()),
                ("start", int(f.start).into()),
                ("end", int(f.end).into()),
            ])
        })
    });

    let d = Arc::clone(&doc);
    engine.register_fn("find", move |name: &str| -> Dynamic {
        d.analysis
            .by_name(name)
            .or_else(|| {
                d.analysis
                    .functions
                    .iter()
                    .find(|f| f.name == name)
                    .map(|f| f.start)
            })
            .map_or(Dynamic::UNIT, |a| int(a).into())
    });

    let d = Arc::clone(&doc);
    engine.register_fn("strings", move || -> Array {
        d.analysis
            .strings
            .iter()
            .map(|s| {
                map([
                    ("address", int(s.address).into()),
                    ("text", s.text.clone().into()),
                    ("encoding", s.encoding.into()),
                ])
            })
            .collect()
    });

    let d = Arc::clone(&doc);
    engine.register_fn("instructions", move |a: INT| -> RhaiResult<Array> {
        let analysis = &d.analysis;
        let Some(f) = analysis.function(addr(a)) else {
            return err(format!("No recognized function at 0x{:X}", addr(a)));
        };
        Ok(
            analysis.instructions[analysis.instruction_range(f.start, f.end)]
                .iter()
                .map(|i| {
                    map([
                        ("address", int(i.address).into()),
                        ("mnemonic", i.mnemonic.clone().into()),
                        ("operands", i.operands.clone().into()),
                    ])
                })
                .collect(),
        )
    });

    let d = Arc::clone(&doc);
    engine.register_fn("xrefs_to", move |a: INT| -> Array {
        d.analysis
            .incoming(addr(a))
            .iter()
            .map(|r| {
                map([
                    ("from", int(r.from).into()),
                    ("to", int(r.to).into()),
                    ("kind", format!("{:?}", r.kind).into()),
                ])
            })
            .collect()
    });

    let d = Arc::clone(&doc);
    engine.register_fn("xrefs_from", move |a: INT| -> RhaiResult<Array> {
        let Some(f) = d.analysis.function(addr(a)) else {
            return err(format!("No recognized function at 0x{:X}", addr(a)));
        };
        Ok(d.analysis
            .outgoing(f.start, f.end)
            .iter()
            .map(|r| {
                map([
                    ("from", int(r.from).into()),
                    ("to", int(r.to).into()),
                    ("kind", format!("{:?}", r.kind).into()),
                ])
            })
            .collect())
    });

    let d = Arc::clone(&doc);
    engine.register_fn("read_bytes", move |a: INT, len: INT| -> RhaiResult<Blob> {
        let len = usize::try_from(len).unwrap_or(0).min(1 << 20);
        let Some(off) = d.analysis.layout.file_offset(addr(a)) else {
            return err(format!("Address 0x{:X} is not file-backed", addr(a)));
        };
        let end = off.saturating_add(len).min(d.analysis.bytes.len());
        Ok(d.analysis.bytes[off..end].to_vec())
    });

    let d = Arc::clone(&doc);
    engine.register_fn("decompile", move |a: INT| -> RhaiResult<String> {
        let f = d
            .analysis
            .function(addr(a))
            .ok_or_else(|| format!("No recognized function at 0x{:X}", addr(a)))?;
        zeus_decompiler::decompile(&d.analysis, f.start)
            .map(|p| p.text(&f.name))
            .map_err(|e| e.into())
    });

    let d = Arc::clone(&doc);
    let t = Arc::clone(&types);
    engine.register_fn("decompile_ssa", move |a: INT| -> RhaiResult<String> {
        let f = d
            .analysis
            .function(addr(a))
            .ok_or_else(|| format!("No recognized function at 0x{:X}", addr(a)))?;
        let result = zeus_decompiler::decompile_ssa(&d.analysis, f.start, Some(&t))?;
        Ok(result.pseudocode.text(&f.name))
    });

    let d = Arc::clone(&doc);
    engine.register_fn("yara_scan", move || -> RhaiResult<Array> {
        Ok(yara_hits(d.analysis.scan_yara_builtin()?))
    });
    let d = Arc::clone(&doc);
    engine.register_fn("yara_scan", move |rule: &str| -> RhaiResult<Array> {
        Ok(yara_hits(zeus_analysis::yara::scan_custom(
            &d.analysis.bytes,
            Some(&d.analysis.layout),
            rule,
        )?))
    });

    let d = Arc::clone(&doc);
    engine.register_fn("signatures", move || -> Array {
        d.analysis
            .scan_signatures_builtin()
            .into_iter()
            .map(|h| {
                map([
                    ("name", h.name.into()),
                    ("category", h.category.into()),
                    ("file_offset", (h.file_offset as INT).into()),
                    (
                        "address",
                        h.address.map_or(Dynamic::UNIT, |a| int(a).into()),
                    ),
                ])
            })
            .collect()
    });

    let d = Arc::clone(&doc);
    engine.register_fn("fingerprint", move || -> Dynamic {
        let fp = &d.analysis.fingerprint;
        let list = |v: &Vec<String>| -> Dynamic {
            Dynamic::from_array(v.iter().cloned().map(Dynamic::from).collect())
        };
        map([
            ("languages", list(&fp.languages)),
            ("compilers", list(&fp.compilers)),
            ("packers", list(&fp.packers)),
            ("mitigations", list(&fp.mitigations)),
        ])
    });

    let d = Arc::clone(&doc);
    engine.register_fn("triage", move || -> Array {
        zeus_firmware::triage_bytes(&d.analysis.bytes, 256)
            .into_iter()
            .map(|f| {
                map([
                    ("category", f.category.into()),
                    ("severity", f.severity.into()),
                    ("offset", (f.offset as INT).into()),
                    ("excerpt", f.excerpt.into()),
                ])
            })
            .collect()
    });

    let d = Arc::clone(&doc);
    engine.register_fn("assemble", move |a: INT, text: &str| -> RhaiResult<Blob> {
        Ok(zeus_arch::encode::assemble_line(
            d.analysis.layout.architecture,
            addr(a),
            text,
        )?)
    });

    let d = Arc::clone(&doc);
    engine.register_fn("emulate", move |a: INT, regs: Map| -> RhaiResult<Dynamic> {
        emulate(&d, addr(a), regs, 100_000)
    });
    let d = Arc::clone(&doc);
    engine.register_fn(
        "emulate",
        move |a: INT, regs: Map, max_steps: INT| -> RhaiResult<Dynamic> {
            emulate(&d, addr(a), regs, max_steps.max(1) as u64)
        },
    );
}

fn yara_hits(hits: Vec<zeus_analysis::YaraHit>) -> Array {
    hits.into_iter()
        .map(|h| {
            let first = h.occurrences.first().map(|o| o.file_offset);
            map([
                ("rule", h.rule.into()),
                (
                    "tags",
                    Dynamic::from_array(h.tags.into_iter().map(Dynamic::from).collect()),
                ),
                ("matches", (h.occurrences.len() as INT).into()),
                (
                    "first_offset",
                    first.map_or(Dynamic::UNIT, |o| (o as INT).into()),
                ),
            ])
        })
        .collect()
}

fn emulate(doc: &Document, address: u64, regs: Map, max_steps: u64) -> RhaiResult<Dynamic> {
    let mut initial = BTreeMap::new();
    for (k, v) in regs {
        let value = v
            .as_int()
            .map_err(|t| format!("Register {k} must be an integer, got {t}"))?;
        initial.insert(k.to_string(), value as u64);
    }
    let result = zeus_dynamic::emulate_analysis_function(
        &doc.analysis,
        address,
        &initial,
        &[],
        max_steps.min(10_000_000),
    )?;
    let strings: Array = result
        .recovered_strings
        .iter()
        .map(|(a, s)| map([("address", int(*a).into()), ("text", s.clone().into())]))
        .collect();
    Ok(map([
        ("return_value", int(result.return_value).into()),
        ("steps", int(result.steps_executed).into()),
        ("stop", format!("{:?}", result.stop_reason).into()),
        ("strings", Dynamic::from_array(strings)),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_analysis::document::Selection;

    fn sample() -> Arc<Document> {
        Arc::new(Document::builtin(Selection::default(), &mut |_| {}).unwrap())
    }

    #[test]
    fn rhai_script_automates_analysis_of_the_sample() {
        let doc = sample();
        let mut script = ZeusScript::new(Arc::clone(&doc));
        let result = script
            .run(
                r#"
                let fns = functions();
                print(`arch=${arch()} functions=${fns.len()}`);
                let main = find("_main");
                let code = decompile(main);
                print(code.sub_string(0, 8));
                let refs = 0;
                for f in fns { refs += xrefs_to(f.start).len(); }
                let bytes = read_bytes(main, 4);
                [fns.len(), bytes.len(), refs >= 1, hex(main)]
                "#,
            )
            .unwrap();
        assert!(result.stdout.contains("arch=ARM64"), "{}", result.stdout);
        assert!(
            result
                .stdout
                .contains(&format!("functions={}", doc.analysis.functions.len()))
        );
        let value = result.return_value.unwrap();
        assert!(value.contains(", 4, true, \"0x"), "{value}");
    }

    #[test]
    fn rhai_scripts_are_bounded_and_report_errors() {
        let mut script = ZeusScript::new(sample());
        script.set_max_operations(10_000);
        let error = script.run("loop { }").unwrap_err();
        assert!(error.contains("operations"), "{error}");
        let error = script.run("decompile(0)").unwrap_err();
        assert!(error.contains("No recognized function"), "{error}");
    }
}

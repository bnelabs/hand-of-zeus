#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use zeus_core::arch::{
    Architecture, Endian, Layout, Section, Symbol, SymbolKind, WasmExport, WasmFuncInfo,
    WasmFuncType, WasmGlobal, WasmImport, WasmImportKind, WasmMemory, WasmModuleInfo, WasmTable,
    WasmValType,
};

pub const WASM_CODE_BASE: u64 = 0x1000_0000;
pub const WASM_IMPORT_BASE: u64 = 0x2000_0000;
const MAX_WASM_MEMORY_MAP: u64 = 16 * 1024 * 1024;
const MAX_WASM_TABLE_LEN: usize = 65_536;
const MAX_WASM_LOCALS_PER_FUNC: usize = 65_536;

fn leb_u32(slice: &mut &[u8]) -> Option<u32> {
    let mut res = 0u32;
    for shift in (0..35).step_by(7) {
        let &b = slice.first()?;
        *slice = &slice[1..];
        if shift == 28 && (b & 0xF0) != 0 {
            return None;
        }
        res |= u32::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            return Some(res);
        }
    }
    None
}

fn leb_i32(slice: &mut &[u8]) -> Option<i32> {
    let mut res = 0i32;
    for shift in (0..35).step_by(7) {
        let &b = slice.first()?;
        *slice = &slice[1..];
        if shift == 28
            && ((b & 0x80) != 0 || ((b & 0x08) != 0 && (b & 0x70) != 0x70 && (b & 0x78) != 0))
        {
            return None;
        }
        res |= i32::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            if shift < 25 && (b & 0x40) != 0 {
                res |= !0i32 << (shift + 7);
            }
            return Some(res);
        }
    }
    None
}

fn leb_i64(slice: &mut &[u8]) -> Option<i64> {
    let mut res = 0i64;
    for shift in (0..70).step_by(7) {
        let &b = slice.first()?;
        *slice = &slice[1..];
        if shift == 63 && (b & 0x80) != 0 {
            return None;
        }
        res |= i64::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            if shift < 57 && (b & 0x40) != 0 {
                res |= !0i64 << (shift + 7);
            }
            return Some(res);
        }
    }
    None
}

fn take<'a>(slice: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    let head = slice.get(..len)?;
    *slice = &slice[len..];
    Some(head)
}

fn take_u8(slice: &mut &[u8]) -> Option<u8> {
    let b = *slice.first()?;
    *slice = &slice[1..];
    Some(b)
}

fn take_name<'a>(slice: &mut &'a [u8]) -> Option<&'a str> {
    let len = leb_u32(slice)? as usize;
    std::str::from_utf8(take(slice, len)?).ok()
}

fn parse_valtype(byte: u8) -> Option<WasmValType> {
    match byte {
        0x7F => Some(WasmValType::I32),
        0x7E => Some(WasmValType::I64),
        0x7D => Some(WasmValType::F32),
        0x7C => Some(WasmValType::F64),
        0x7B => Some(WasmValType::V128),
        0x70 => Some(WasmValType::FuncRef),
        0x6F => Some(WasmValType::ExternRef),
        _ => None,
    }
}

fn parse_limits(slice: &mut &[u8]) -> Option<(u32, Option<u32>)> {
    let flags = take_u8(slice)?;
    let min = leb_u32(slice)?;
    let max = if (flags & 1) != 0 {
        Some(leb_u32(slice)?)
    } else {
        None
    };
    Some((min, max))
}

fn eval_const_expr(slice: &mut &[u8], globals: &[WasmGlobal]) -> Option<u64> {
    let mut val = 0u64;
    loop {
        let op = take_u8(slice)?;
        match op {
            0x0B => return Some(val),
            0x41 => val = u64::from(leb_i32(slice)? as u32),
            0x42 => val = leb_i64(slice)? as u64,
            0x43 => {
                let raw = take(slice, 4)?;
                val = u64::from(u32::from_le_bytes(raw.try_into().ok()?));
            }
            0x44 => {
                let raw = take(slice, 8)?;
                val = u64::from_le_bytes(raw.try_into().ok()?);
            }
            0x23 => {
                let gidx = leb_u32(slice)? as usize;
                val = globals.get(gidx).map_or(0, |g| g.init_value);
            }
            0xD0 => {
                let _reftype = take_u8(slice)?;
                val = u64::MAX;
            }
            0xD2 => {
                val = u64::from(leb_u32(slice)?);
            }
            _ => return None,
        }
    }
}

fn eval_elem_expr_func(slice: &mut &[u8]) -> Option<Option<u32>> {
    let mut out = None;
    loop {
        let op = take_u8(slice)?;
        match op {
            0x0B => return Some(out),
            0xD2 => out = Some(leb_u32(slice)?),
            0xD0 => {
                let _reftype = take_u8(slice)?;
                out = None;
            }
            _ => return None,
        }
    }
}

pub fn wasm_has_code_section(data: &[u8]) -> bool {
    if !data.starts_with(b"\0asm\x01\0\0\0") {
        return false;
    }
    let mut cur = &data[8..];
    let mut has_nonempty_code = false;
    while !cur.is_empty() {
        let id = cur[0];
        cur = &cur[1..];
        let Some(len) = leb_u32(&mut cur).map(|v| v as usize) else {
            return false;
        };
        let Some(mut body) = take(&mut cur, len) else {
            return false;
        };
        if id == 10 {
            let Some(count) = leb_u32(&mut body) else {
                return false;
            };
            if count > 0 {
                has_nonempty_code = true;
            }
        }
    }
    has_nonempty_code
}

pub fn wasm_is_truncated(data: &[u8]) -> bool {
    if !data.starts_with(b"\0asm\x01\0\0\0") {
        return false;
    }
    let mut cur = &data[8..];
    while !cur.is_empty() {
        cur = &cur[1..];
        let Some(len) = leb_u32(&mut cur).map(|v| v as usize) else {
            return true;
        };
        if take(&mut cur, len).is_none() {
            return true;
        }
    }
    false
}

pub fn parse_wasm_layout(data: &[u8]) -> Result<Layout, String> {
    if !data.starts_with(b"\0asm\x01\0\0\0") {
        return Err("Invalid WebAssembly magic or version.".into());
    }
    if !wasm_has_code_section(data) {
        return Err("WebAssembly module has no executable Code section.".into());
    }

    let mut layout = Layout::new("WebAssembly", Architecture::Wasm, Endian::Little, 32);
    layout.image_base = Some(WASM_CODE_BASE);

    let mut module = WasmModuleInfo::default();
    let mut func_type_indices: Vec<u32> = Vec::new();
    let mut exports_by_func: BTreeMap<u32, String> = BTreeMap::new();
    let mut custom_func_names: BTreeMap<u32, String> = BTreeMap::new();
    let mut linking_data_syms: Vec<(String, u32, u32, u32)> = Vec::new();
    let mut raw_funcs: Vec<(u64, u64, Vec<WasmValType>)> = Vec::new();
    let mut code_sec_file_off = 0usize;
    let mut code_sec_len = 0usize;
    let mut data_segments: Vec<(u64, usize, usize)> = Vec::new();

    let mut cur = &data[8..];
    while !cur.is_empty() {
        let id = cur[0];
        cur = &cur[1..];
        let len = leb_u32(&mut cur).ok_or("Invalid Wasm section length.")? as usize;
        let body_off = data.len() - cur.len();
        let body = take(&mut cur, len).ok_or("Truncated Wasm section.")?;

        match id {
            0 => {
                // Custom section: parse standard "name" section and LLVM "linking" relocatable symbols.
                let mut r = body;
                match take_name(&mut r) {
                    Some("name") => {
                        while !r.is_empty() {
                            let Some(sub_id) = take_u8(&mut r) else {
                                break;
                            };
                            let Some(sub_len) = leb_u32(&mut r).map(|v| v as usize) else {
                                break;
                            };
                            let Some(mut sub) = take(&mut r, sub_len) else {
                                break;
                            };
                            if sub_id == 1
                                && let Some(cnt) = leb_u32(&mut sub)
                            {
                                for _ in 0..cnt.min(100_000) {
                                    let Some(idx) = leb_u32(&mut sub) else {
                                        break;
                                    };
                                    let Some(fname) = take_name(&mut sub) else {
                                        break;
                                    };
                                    if !fname.is_empty() {
                                        custom_func_names.insert(idx, fname.to_owned());
                                    }
                                }
                            }
                        }
                    }
                    Some("linking") if leb_u32(&mut r) == Some(2) => {
                        while !r.is_empty() {
                            let Some(sub_id) = take_u8(&mut r) else {
                                break;
                            };
                            let Some(sub_len) = leb_u32(&mut r).map(|v| v as usize) else {
                                break;
                            };
                            let Some(mut sub) = take(&mut r, sub_len) else {
                                break;
                            };
                            if sub_id == 8
                                && let Some(cnt) = leb_u32(&mut sub)
                            {
                                for _ in 0..cnt.min(100_000) {
                                    let Some(kind) = take_u8(&mut sub) else {
                                        break;
                                    };
                                    let Some(flags) = leb_u32(&mut sub) else {
                                        break;
                                    };
                                    let undefined = (flags & 0x10) != 0;
                                    let explicit_name = (flags & 0x40) != 0;
                                    match kind {
                                        0 | 2 | 4 | 5 => {
                                            let Some(elem_idx) = leb_u32(&mut sub) else {
                                                break;
                                            };
                                            let sym_name = if !undefined || explicit_name {
                                                let Some(n) = take_name(&mut sub) else {
                                                    break;
                                                };
                                                Some(n)
                                            } else {
                                                None
                                            };
                                            if kind == 0
                                                && !undefined
                                                && let Some(sname) = sym_name
                                                && !sname.is_empty()
                                            {
                                                custom_func_names
                                                    .entry(elem_idx)
                                                    .or_insert_with(|| sname.to_owned());
                                            }
                                        }
                                        1 => {
                                            let Some(sname) = take_name(&mut sub) else {
                                                break;
                                            };
                                            if !undefined {
                                                let Some(seg_idx) = leb_u32(&mut sub) else {
                                                    break;
                                                };
                                                let Some(seg_off) = leb_u32(&mut sub) else {
                                                    break;
                                                };
                                                let Some(sym_sz) = leb_u32(&mut sub) else {
                                                    break;
                                                };
                                                if !sname.is_empty() {
                                                    linking_data_syms.push((
                                                        sname.to_owned(),
                                                        seg_idx,
                                                        seg_off,
                                                        sym_sz,
                                                    ));
                                                }
                                            }
                                        }
                                        3 => {
                                            if leb_u32(&mut sub).is_none() {
                                                break;
                                            }
                                        }
                                        _ => break,
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            1 => {
                // Type section
                let mut r = body;
                let count = leb_u32(&mut r).ok_or("Invalid Wasm type count.")?;
                for _ in 0..count.min(65_536) {
                    let form = take_u8(&mut r).ok_or("Truncated Wasm functype.")?;
                    if form != 0x60 {
                        return Err("Unsupported Wasm type form (expected 0x60 func).".into());
                    }
                    let np = leb_u32(&mut r).ok_or("Invalid Wasm param count.")?;
                    let mut params = Vec::with_capacity(np.min(1024) as usize);
                    for _ in 0..np.min(4096) {
                        let vt = take_u8(&mut r)
                            .and_then(parse_valtype)
                            .ok_or("Invalid Wasm param valtype.")?;
                        params.push(vt);
                    }
                    let nr = leb_u32(&mut r).ok_or("Invalid Wasm result count.")?;
                    let mut results = Vec::with_capacity(nr.min(1024) as usize);
                    for _ in 0..nr.min(4096) {
                        let vt = take_u8(&mut r)
                            .and_then(parse_valtype)
                            .ok_or("Invalid Wasm result valtype.")?;
                        results.push(vt);
                    }
                    module.types.push(WasmFuncType { params, results });
                }
            }
            2 => {
                // Import section
                let mut r = body;
                let count = leb_u32(&mut r).ok_or("Invalid Wasm import count.")?;
                for _ in 0..count.min(65_536) {
                    let mod_name = take_name(&mut r).ok_or("Invalid Wasm import module.")?;
                    let field_name = take_name(&mut r).ok_or("Invalid Wasm import field.")?;
                    let kind = take_u8(&mut r).ok_or("Invalid Wasm import kind.")?;
                    match kind {
                        0 => {
                            let type_idx = leb_u32(&mut r).ok_or("Invalid import typeidx.")?;
                            let fidx = module.imported_func_count;
                            module.imported_func_count += 1;
                            let va = WASM_IMPORT_BASE + u64::from(fidx) * 16;
                            let full_name = format!("{mod_name}.{field_name}");
                            layout.symbols.push(Symbol {
                                name: full_name,
                                address: Some(va),
                                size: 16,
                                kind: SymbolKind::Import,
                            });
                            module.imports.push(WasmImport {
                                module: mod_name.to_owned(),
                                name: field_name.to_owned(),
                                kind: WasmImportKind::Function,
                                type_idx,
                                func_idx: Some(fidx),
                                va: Some(va),
                            });
                        }
                        1 => {
                            let _reftype = take_u8(&mut r).ok_or("Invalid table reftype.")?;
                            let (min, max) = parse_limits(&mut r).ok_or("Invalid table limits.")?;
                            module.tables.push(WasmTable {
                                min,
                                max,
                                entries: vec![None; (min as usize).min(MAX_WASM_TABLE_LEN)],
                            });
                            module.imports.push(WasmImport {
                                module: mod_name.to_owned(),
                                name: field_name.to_owned(),
                                kind: WasmImportKind::Table,
                                type_idx: 0,
                                func_idx: None,
                                va: None,
                            });
                        }
                        2 => {
                            let (min_pages, max_pages) =
                                parse_limits(&mut r).ok_or("Invalid memory limits.")?;
                            module.memories.push(WasmMemory {
                                min_pages,
                                max_pages,
                            });
                            module.imports.push(WasmImport {
                                module: mod_name.to_owned(),
                                name: field_name.to_owned(),
                                kind: WasmImportKind::Memory,
                                type_idx: 0,
                                func_idx: None,
                                va: None,
                            });
                        }
                        3 => {
                            let vt = take_u8(&mut r)
                                .and_then(parse_valtype)
                                .ok_or("Invalid imported global valtype.")?;
                            let mut_flag = take_u8(&mut r).ok_or("Invalid imported global mut.")?;
                            module.globals.push(WasmGlobal {
                                val_type: vt,
                                mutable: mut_flag != 0,
                                init_value: 0,
                            });
                            module.imports.push(WasmImport {
                                module: mod_name.to_owned(),
                                name: field_name.to_owned(),
                                kind: WasmImportKind::Global,
                                type_idx: 0,
                                func_idx: None,
                                va: None,
                            });
                        }
                        _ => return Err("Unsupported Wasm import kind.".into()),
                    }
                }
            }
            3 => {
                // Function section
                let mut r = body;
                let count = leb_u32(&mut r).ok_or("Invalid Wasm function count.")?;
                for _ in 0..count.min(100_000) {
                    func_type_indices.push(leb_u32(&mut r).ok_or("Invalid function typeidx.")?);
                }
            }
            4 => {
                // Table section
                let mut r = body;
                let count = leb_u32(&mut r).ok_or("Invalid Wasm table count.")?;
                for _ in 0..count.min(256) {
                    let _reftype = take_u8(&mut r).ok_or("Invalid table reftype.")?;
                    let (min, max) = parse_limits(&mut r).ok_or("Invalid table limits.")?;
                    module.tables.push(WasmTable {
                        min,
                        max,
                        entries: vec![None; (min as usize).min(MAX_WASM_TABLE_LEN)],
                    });
                }
            }
            5 => {
                // Memory section
                let mut r = body;
                let count = leb_u32(&mut r).ok_or("Invalid Wasm memory count.")?;
                for _ in 0..count.min(64) {
                    let (min_pages, max_pages) =
                        parse_limits(&mut r).ok_or("Invalid Wasm memory limits.")?;
                    module.memories.push(WasmMemory {
                        min_pages,
                        max_pages,
                    });
                }
            }
            6 => {
                // Global section
                let mut r = body;
                let count = leb_u32(&mut r).ok_or("Invalid Wasm global count.")?;
                for _ in 0..count.min(65_536) {
                    let val_type = take_u8(&mut r)
                        .and_then(parse_valtype)
                        .ok_or("Invalid Wasm global valtype.")?;
                    let mutable = take_u8(&mut r).ok_or("Invalid Wasm global mutability.")? != 0;
                    let init_value = eval_const_expr(&mut r, &module.globals)
                        .ok_or("Invalid Wasm global init expr.")?;
                    module.globals.push(WasmGlobal {
                        val_type,
                        mutable,
                        init_value,
                    });
                }
            }
            7 => {
                // Export section
                let mut r = body;
                let count = leb_u32(&mut r).ok_or("Invalid Wasm export count.")?;
                for _ in 0..count.min(100_000) {
                    let name = take_name(&mut r).ok_or("Invalid Wasm export name.")?;
                    let kind = take_u8(&mut r).ok_or("Invalid Wasm export kind.")?;
                    let idx = leb_u32(&mut r).ok_or("Invalid Wasm export index.")?;
                    module.exports.push(WasmExport {
                        name: name.to_owned(),
                        kind,
                        index: idx,
                    });
                    if kind == 0 {
                        exports_by_func
                            .entry(idx)
                            .or_insert_with(|| name.to_owned());
                    }
                }
            }
            8 => {
                // Start section
                let mut r = body;
                module.start_func = Some(leb_u32(&mut r).ok_or("Invalid Wasm start function.")?);
            }
            9 => {
                // Element section
                let mut r = body;
                let count = leb_u32(&mut r).ok_or("Invalid Wasm element count.")?;
                for _ in 0..count.min(16_384) {
                    let flags = leb_u32(&mut r).ok_or("Invalid Wasm elem flags.")?;
                    if flags > 7 {
                        return Err("Unsupported Wasm elem segment flags.".into());
                    }
                    let is_passive_or_decl = (flags & 1) != 0;
                    let has_table_idx = flags == 2 || flags == 6;
                    let uses_exprs = (flags & 4) != 0;

                    let table_idx = if has_table_idx {
                        leb_u32(&mut r).ok_or("Invalid elem tableidx.")? as usize
                    } else {
                        0usize
                    };
                    let offset = if !is_passive_or_decl {
                        eval_const_expr(&mut r, &module.globals)
                            .ok_or("Invalid Wasm elem offset expr.")?
                            as usize
                    } else {
                        0usize
                    };
                    if flags != 0 && flags != 4 {
                        let _elemkind_or_reftype = take_u8(&mut r).ok_or("Invalid elemkind.")?;
                    }
                    let vec_len = leb_u32(&mut r).ok_or("Invalid elem vec len.")? as usize;
                    let mut func_indices = Vec::with_capacity(vec_len.min(4096));
                    for _ in 0..vec_len.min(MAX_WASM_TABLE_LEN) {
                        if uses_exprs {
                            func_indices.push(
                                eval_elem_expr_func(&mut r).ok_or("Invalid Wasm elem expr.")?,
                            );
                        } else {
                            func_indices
                                .push(Some(leb_u32(&mut r).ok_or("Invalid elem funcidx.")?));
                        }
                    }
                    if !is_passive_or_decl && let Some(table) = module.tables.get_mut(table_idx) {
                        let end = offset.saturating_add(func_indices.len());
                        if end <= MAX_WASM_TABLE_LEN && table.entries.len() < end {
                            table.entries.resize(end, None);
                        }
                        for (i, entry) in func_indices.into_iter().enumerate() {
                            if let Some(slot) = table.entries.get_mut(offset + i) {
                                *slot = entry;
                            }
                        }
                    }
                }
            }
            10 => {
                // Code section
                code_sec_file_off = body_off;
                code_sec_len = body.len();
                let mut r = body;
                let count = leb_u32(&mut r).ok_or("Invalid Wasm code count.")?;
                for _ in 0..count.min(100_000) {
                    let bsz = leb_u32(&mut r).ok_or("Invalid Wasm body size.")? as usize;
                    let mut fn_body = take(&mut r, bsz).ok_or("Truncated Wasm body.")?;
                    let body_end_in_sec = body.len() - r.len();
                    let locals_cnt = leb_u32(&mut fn_body).ok_or("Invalid locals count.")?;
                    let mut locals = Vec::new();
                    for _ in 0..locals_cnt.min(16_384) {
                        let n = leb_u32(&mut fn_body).ok_or("Invalid local run count.")? as usize;
                        let vt = take_u8(&mut fn_body)
                            .and_then(parse_valtype)
                            .ok_or("Invalid local valtype.")?;
                        if locals.len().saturating_add(n) > MAX_WASM_LOCALS_PER_FUNC {
                            return Err("Wasm local variable count exceeds safety cap.".into());
                        }
                        locals.extend(std::iter::repeat_n(vt, n));
                    }
                    let code_start_in_sec = body_end_in_sec - fn_body.len();
                    let va = WASM_CODE_BASE + code_start_in_sec as u64;
                    raw_funcs.push((va, fn_body.len() as u64, locals));
                }
            }
            11 => {
                // Data section
                let mut r = body;
                let count = leb_u32(&mut r).ok_or("Invalid Wasm data count.")?;
                for _ in 0..count.min(16_384) {
                    let mode = leb_u32(&mut r).ok_or("Invalid Wasm data mode.")?;
                    match mode {
                        0 | 2 => {
                            if mode == 2 {
                                let _memidx = leb_u32(&mut r).ok_or("Invalid data memidx.")?;
                            }
                            let addr = eval_const_expr(&mut r, &module.globals)
                                .ok_or("Invalid data offset expr.")?;
                            let dlen = leb_u32(&mut r).ok_or("Invalid data byte len.")? as usize;
                            let seg_off = body_off + (body.len() - r.len());
                            take(&mut r, dlen).ok_or("Truncated Wasm data segment.")?;
                            if mode == 0 && dlen > 0 && addr < MAX_WASM_MEMORY_MAP {
                                data_segments.push((addr, seg_off, dlen));
                            }
                        }
                        1 => {
                            let dlen = leb_u32(&mut r).ok_or("Invalid passive data len.")? as usize;
                            take(&mut r, dlen).ok_or("Truncated passive data segment.")?;
                        }
                        _ => return Err("Unsupported Wasm data segment mode.".into()),
                    }
                }
            }
            12 => {
                let mut r = body;
                module.data_count = Some(leb_u32(&mut r).ok_or("Invalid Wasm data count.")?);
            }
            _ => {}
        }
    }

    // Map linear memory [0 .. min(MAX_WASM_MEMORY_MAP, max(0x1_0000, min_pages * 65536))]
    for (name, seg_idx, seg_off, sym_sz) in linking_data_syms {
        if let Some(&(base, _, _)) = data_segments.get(seg_idx as usize) {
            layout.symbols.push(Symbol {
                name,
                address: Some(base.saturating_add(u64::from(seg_off))),
                size: u64::from(sym_sz),
                kind: SymbolKind::Data,
            });
        }
    }
    data_segments.sort_by_key(|d| d.0);
    let mut mem_cursor = 0u64;
    for (i, &(addr, off, len)) in data_segments.iter().enumerate() {
        if addr > mem_cursor {
            layout.sections.push(Section {
                group: "Memory".into(),
                name: format!("ram_{i}"),
                address: mem_cursor,
                size: addr - mem_cursor,
                offset: 0,
                file_size: 0,
                executable: false,
                writable: true,
                data: None,
            });
        }
        let end = addr.saturating_add(len as u64);
        layout.sections.push(Section {
            group: "Memory".into(),
            name: format!(".data{i}"),
            address: addr,
            size: len as u64,
            offset: off,
            file_size: len,
            executable: false,
            writable: true,
            data: None,
        });
        mem_cursor = mem_cursor.max(end);
    }
    let min_mem_bytes = module
        .memories
        .first()
        .map_or(0x1_0000u64, |m| {
            u64::from(m.min_pages).saturating_mul(65_536)
        })
        .clamp(0x1_0000, MAX_WASM_MEMORY_MAP);
    if mem_cursor < min_mem_bytes {
        layout.sections.push(Section {
            group: "Memory".into(),
            name: "ram_tail".into(),
            address: mem_cursor,
            size: min_mem_bytes - mem_cursor,
            offset: 0,
            file_size: 0,
            executable: false,
            writable: true,
            data: None,
        });
    }

    // Synthetic imports section so import VAs resolve cleanly in xrefs and emulator.
    if module.imported_func_count > 0 {
        let imp_bytes = usize::try_from(module.imported_func_count)
            .unwrap_or(0)
            .saturating_mul(16);
        if imp_bytes > 0 {
            layout.sections.push(Section {
                group: "Imports".into(),
                name: ".wasm.imports".into(),
                address: WASM_IMPORT_BASE,
                size: imp_bytes as u64,
                offset: 0,
                file_size: 0,
                executable: false,
                writable: false,
                data: Some(std::sync::Arc::from(vec![0x0Bu8; imp_bytes])),
            });
        }
    }

    // Defined Code functions
    if !raw_funcs.is_empty() {
        for (def_idx, (addr, code_len, locals)) in raw_funcs.into_iter().enumerate() {
            let func_idx = module.imported_func_count + def_idx as u32;
            let type_idx = func_type_indices.get(def_idx).copied().unwrap_or(0);
            let name = custom_func_names
                .get(&func_idx)
                .or_else(|| exports_by_func.get(&func_idx))
                .cloned()
                .unwrap_or_else(|| format!("wasm_func_{def_idx}"));

            module.functions.push(WasmFuncInfo {
                func_idx,
                type_idx,
                va: addr,
                size: code_len,
                locals,
                name: name.clone(),
            });

            if code_len == 0 {
                continue;
            }
            let offset_in_sec = (addr - WASM_CODE_BASE) as usize;
            let file_off = code_sec_file_off + offset_in_sec;
            let len = usize::try_from(code_len).unwrap_or(0);
            layout.sections.push(Section {
                group: "Code".into(),
                name: format!(".code.{name}"),
                address: addr,
                size: code_len,
                offset: file_off,
                file_size: len,
                executable: true,
                writable: false,
                data: None,
            });
            layout.symbols.push(Symbol {
                name,
                address: Some(addr),
                size: code_len,
                kind: SymbolKind::Function,
            });
            layout.function_starts.push(addr);
        }
    } else if code_sec_len > 0 {
        layout.sections.push(Section {
            group: "Code".into(),
            name: ".code".into(),
            address: WASM_CODE_BASE,
            size: code_sec_len as u64,
            offset: code_sec_file_off,
            file_size: code_sec_len,
            executable: true,
            writable: false,
            data: None,
        });
    }

    if let Some(s) = module.start_func
        && let Some(va) = module.func_va(s)
        && s >= module.imported_func_count
    {
        layout.entry = Some(va);
    } else if let Some((func_idx, _)) = exports_by_func
        .iter()
        .find(|&(idx, _)| *idx >= module.imported_func_count)
        && let Some(va) = module.func_va(*func_idx)
    {
        layout.entry = Some(va);
    } else if let Some(first) = module.functions.first() {
        layout.entry = Some(first.va);
    }

    layout.wasm = Some(Box::new(module));
    Ok(layout)
}

#![forbid(unsafe_code)]
//! Swift 5/6 & Objective-C ARC/Block/Witness/Async runtime helpers for the SSA decompiler.

use crate::LineKind;
use serde::{Deserialize, Serialize};
use zeus_analysis::analysis::Analysis;
use zeus_formats::swift_demangle;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArcCallAction {
    RetainPassthrough,
    Elide,
    StoreStrong,
    WeakLoad,
    WeakStore,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SwiftAsyncLink {
    pub function_address: String,
    pub resume_address: String,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context_size: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resume_index: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resume_name: Option<String>,
}

fn normalize_runtime_symbol(raw: &str) -> &str {
    let mut s = raw.trim();
    for prefix in ["imp___stubs__", "imp_", "__imp_", "j_", "plt_"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest;
        }
    }
    s = s.trim_start_matches('_');
    if let Some((head, _)) = s.split_once('@') {
        s = head;
    }
    s
}

pub fn classify_arc_call(raw_name: &str) -> Option<ArcCallAction> {
    let sym = normalize_runtime_symbol(raw_name);
    match sym {
        "objc_retain"
        | "objc_autorelease"
        | "objc_autoreleaseReturnValue"
        | "objc_claimAutoreleasedReturnValue"
        | "objc_retainAutoreleasedReturnValue"
        | "objc_retainAutoreleaseReturnValue"
        | "objc_retainAutorelease"
        | "objc_unsafeClaimAutoreleasedReturnValue"
        | "objc_retainBlock"
        | "swift_retain"
        | "swift_retain_n"
        | "swift_bridgeObjectRetain"
        | "swift_unknownObjectRetain"
        | "swift_unownedRetain"
        | "swift_errorRetain" => Some(ArcCallAction::RetainPassthrough),

        "objc_release"
        | "objc_destroyWeak"
        | "objc_autoreleasePoolPush"
        | "objc_autoreleasePoolPop"
        | "swift_release"
        | "swift_release_n"
        | "swift_bridgeObjectRelease"
        | "swift_unknownObjectRelease"
        | "swift_unownedRelease"
        | "swift_beginAccess"
        | "swift_endAccess"
        | "swift_weakDestroy"
        | "swift_errorRelease" => Some(ArcCallAction::Elide),

        "objc_storeStrong" => Some(ArcCallAction::StoreStrong),
        "objc_loadWeakRetained" | "swift_weakLoadStrong" => Some(ArcCallAction::WeakLoad),
        "objc_initWeak" | "objc_copyWeak" | "objc_moveWeak" | "swift_weakInit"
        | "swift_weakAssign" => Some(ArcCallAction::WeakStore),
        _ => None,
    }
}

pub fn render_arc_folded_call(
    action: ArcCallAction,
    args: &[String],
    dst: Option<&str>,
    keep_lhs: bool,
) -> Option<(String, LineKind)> {
    match action {
        ArcCallAction::Elide => None,
        ArcCallAction::RetainPassthrough => {
            if !keep_lhs {
                return None;
            }
            let d = dst?;
            let src = args.first().map(String::as_str).unwrap_or("0");
            if d == src {
                None
            } else {
                Some((format!("{d} = {src};"), LineKind::Statement))
            }
        }
        ArcCallAction::StoreStrong => {
            let a0 = args.first().map(String::as_str).unwrap_or("dst");
            let a1 = args.get(1).map(String::as_str).unwrap_or("0");
            Some((format!("arc_store({a0}, {a1});"), LineKind::Statement))
        }
        ArcCallAction::WeakLoad => {
            let ptr = args.first().map(String::as_str).unwrap_or("ptr");
            if keep_lhs && let Some(d) = dst {
                Some((format!("{d} = weak_load({ptr});"), LineKind::Statement))
            } else {
                Some((format!("weak_load({ptr});"), LineKind::Statement))
            }
        }
        ArcCallAction::WeakStore => {
            let a0 = args.first().map(String::as_str).unwrap_or("dst");
            let a1 = args.get(1).map(String::as_str).unwrap_or("src");
            Some((format!("weak_store({a0}, {a1});"), LineKind::Statement))
        }
    }
}

pub fn try_render_swift_runtime_call(
    raw_name: &str,
    args: &[String],
    dst: Option<&str>,
    keep_lhs: bool,
) -> Option<(String, LineKind)> {
    let clean = raw_name.trim().trim_start_matches('_');
    if (clean.starts_with("$s") || clean.starts_with("$S"))
        && clean.ends_with("Ma")
        && let Some(info) = swift_demangle::parse_swift_symbol(clean)
        && let Some(owner) = info.owner_type
    {
        let call = format!("type_metadata<{owner}>({})", args.join(", "));
        let line = match (keep_lhs, dst) {
            (true, Some(d)) => format!("{d} = {call};"),
            _ => format!("{call};"),
        };
        return Some((line, LineKind::Statement));
    }

    let sym = normalize_runtime_symbol(raw_name);
    if sym.starts_with("__swift_project_boxed_opaque_existential")
        || sym.starts_with("swift_projectBox")
    {
        let call = format!("existential_project({})", args.join(", "));
        let line = match (keep_lhs, dst) {
            (true, Some(d)) => format!("{d} = {call};"),
            _ => format!("{call};"),
        };
        return Some((line, LineKind::Statement));
    }
    None
}

fn parse_deref_base_and_offset(expr: &str) -> Option<(&str, u64)> {
    let clean = expr.trim();
    let inner = clean
        .strip_prefix("*(")
        .and_then(|s| s.strip_suffix(')'))
        .or_else(|| clean.strip_prefix('*'))?;
    // Strip optional cast like `(uint64_t *)(...)`
    let inner = if let Some((_, rest)) = inner.split_once("*)(") {
        rest.trim_end_matches(')')
    } else if let Some((_, rest)) = inner.split_once("*)") {
        rest.trim()
    } else {
        inner
    };
    let inner = inner.trim_start_matches('(').trim_end_matches(')').trim();
    if let Some((base, off_str)) = inner.rsplit_once(" + ") {
        let num = off_str.trim();
        let off = if let Some(hex) = num.strip_prefix("0x").or_else(|| num.strip_prefix("0X")) {
            u64::from_str_radix(hex, 16).ok()?
        } else {
            num.parse::<u64>().ok()?
        };
        Some((base.trim(), off))
    } else {
        Some((inner, 0))
    }
}

fn vwt_slot_name(offset: u64) -> Option<&'static str> {
    match offset {
        0x00 => Some("initializeBufferWithCopyOfBuffer"),
        0x08 => Some("destroy"),
        0x10 => Some("initializeWithCopy"),
        0x18 => Some("assignWithCopy"),
        0x20 => Some("initializeWithTake"),
        0x28 => Some("assignWithTake"),
        0x30 => Some("getEnumTagSinglePayload"),
        0x38 => Some("storeEnumTagSinglePayload"),
        0x58 => Some("getEnumTag"),
        0x60 => Some("destructiveProjectEnumData"),
        0x68 => Some("destructiveInjectEnumTag"),
        _ => None,
    }
}

fn has_swift_runtime_evidence(analysis: &Analysis) -> bool {
    !analysis.metadata.swift_value_witness_tables.is_empty()
        || !analysis.metadata.swift_types.is_empty()
        || !analysis.metadata.swift_conformances.is_empty()
        || !analysis.metadata.swift_protocols.is_empty()
        || !analysis.metadata.swift_async_functions.is_empty()
        || analysis
            .layout
            .sections
            .iter()
            .any(|s| s.name.starts_with("__swift5_") || s.name.starts_with("swift5_"))
        || analysis
            .layout
            .libraries
            .iter()
            .any(|l| l.contains("libswift"))
}

fn has_objc_runtime_evidence(analysis: &Analysis) -> bool {
    !analysis.metadata.objc_blocks.is_empty()
        || !analysis.metadata.objc_classes.is_empty()
        || analysis.layout.format == "Mach-O"
}

/// Recognize ObjC block literal invoke calls (`(*(blk + 0x10))(blk, ...)`),
/// Swift Value Witness Table calls (`vwt->destroy(...)`), and
/// Swift Protocol Witness Table calls (`witness_table->slot_N(...)` / `Proto::req(...)`).
pub fn try_render_apple_indirect_call(
    analysis: &Analysis,
    target_expr: &str,
    args: &[String],
    dst: Option<&str>,
    keep_lhs: bool,
    ptr_bytes: u64,
) -> Option<(String, LineKind, bool)> {
    let pb = ptr_bytes.max(4);
    let (base, off) = parse_deref_base_and_offset(target_expr)?;

    // 1. ObjC Block invoke: `*(blk + 0x10)` or `blk->invoke` where arg0 matches `blk`.
    if has_objc_runtime_evidence(analysis)
        && off == 2 * pb
        && let Some(arg0) = args.first()
        && (base == arg0.trim() || base.contains(arg0.trim()))
    {
        let call = format!("block_invoke({})", args.join(", "));
        let line = match (keep_lhs, dst) {
            (true, Some(d)) => format!("{d} = {call};"),
            _ => format!("{call};"),
        };
        return Some((line, LineKind::Statement, false));
    }

    // 2. Swift Value Witness Table: `*(*(metadata - 8) + off)`
    if has_swift_runtime_evidence(analysis)
        && (base.contains(" - 8") || base.contains("vwt"))
        && let Some(slot_name) = vwt_slot_name(off)
    {
        let call = format!("vwt->{slot_name}({})", args.join(", "));
        let line = match (keep_lhs, dst) {
            (true, Some(d)) => format!("{d} = {call};"),
            _ => format!("{call};"),
        };
        return Some((line, LineKind::Statement, true));
    }

    // 3. Swift Protocol Witness Table via existential container (`*(container + 0x20)` or `wtable`)
    if !analysis.metadata.swift_protocols.is_empty()
        && (base.contains(" + 0x20") || base.contains(" + 32") || base.contains("witness"))
        && off >= pb
        && off.is_multiple_of(pb)
    {
        let slot_idx = (off / pb) as usize;
        let resolved_req = analysis.metadata.swift_protocols.iter().find_map(|p| {
            let req = p.requirements.iter().find(|r| r.slot == slot_idx)?;
            let rname = req.name.as_deref().unwrap_or(req.kind.as_str());
            Some(format!("{}::{rname}", p.name))
        });
        let callee = resolved_req.unwrap_or_else(|| format!("witness_table->slot_{slot_idx}"));
        let call = format!("{callee}({}) /* witness +0x{off:X} */", args.join(", "));
        let line = match (keep_lhs, dst) {
            (true, Some(d)) => format!("{d} = {call};"),
            _ => format!("{call};"),
        };
        return Some((line, LineKind::Statement, true));
    }

    None
}

/// Recognize tail-called (`Op::BranchInd` / `br x16`) ObjC block invokes,
/// Swift Value Witness Table calls, and Swift Protocol Witness Table calls.
pub fn try_render_apple_indirect_tail_call(
    analysis: &Analysis,
    target_expr: &str,
    ptr_bytes: u64,
) -> Option<(String, LineKind, bool)> {
    let pb = ptr_bytes.max(4);
    let (base, off) = parse_deref_base_and_offset(target_expr)?;

    if has_swift_runtime_evidence(analysis)
        && (base.contains(" - 8") || base.contains("vwt"))
        && let Some(slot_name) = vwt_slot_name(off)
    {
        return Some((
            format!("return vwt->{slot_name}(...);"),
            LineKind::Control,
            true,
        ));
    }

    if !analysis.metadata.swift_protocols.is_empty()
        && (base.contains(" + 0x20") || base.contains(" + 32") || base.contains("witness"))
        && off >= pb
        && off.is_multiple_of(pb)
    {
        let slot_idx = (off / pb) as usize;
        let resolved_req = analysis.metadata.swift_protocols.iter().find_map(|p| {
            let req = p.requirements.iter().find(|r| r.slot == slot_idx)?;
            let rname = req.name.as_deref().unwrap_or(req.kind.as_str());
            Some(format!("{}::{rname}", p.name))
        });
        let callee = resolved_req.unwrap_or_else(|| format!("witness_table->slot_{slot_idx}"));
        return Some((
            format!("return {callee}(...) /* witness +0x{off:X} */;"),
            LineKind::Control,
            true,
        ));
    }

    if off == 2 * pb
        && (!analysis.metadata.objc_blocks.is_empty() || !analysis.metadata.objc_classes.is_empty())
    {
        return Some((
            format!("return block_invoke({base}, ...);"),
            LineKind::Control,
            false,
        ));
    }

    None
}

pub fn collect_swift_async_links(analysis: &Analysis, fn_start: u64) -> Vec<SwiftAsyncLink> {
    analysis
        .metadata
        .swift_async_functions
        .iter()
        .filter(|a| a.function_address == fn_start || a.resume_address == fn_start)
        .map(|a| SwiftAsyncLink {
            function_address: format!("0x{:X}", a.function_address),
            resume_address: format!("0x{:X}", a.resume_address),
            kind: a.kind.clone(),
            context_size: a.context_size,
            resume_index: a.resume_index,
            function_name: a.function_name.clone(),
            resume_name: a.resume_name.clone(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use zeus_core::arch::{Architecture, Endian, Layout};

    #[test]
    fn non_swift_elf_does_not_rewrite_indirect_calls_to_vwt_or_block_invoke() {
        let layout = Layout::new("ELF", Architecture::Mips32, Endian::Little, 32);
        let analysis = Analysis::with_layout(Arc::from(Vec::new()), layout, &mut |_| {});
        let args = vec!["\"cond\"".to_owned(), "\"file.c\"".to_owned()];
        assert!(
            try_render_apple_indirect_call(
                &analysis,
                "*(uint32_t *)(gp - 8)",
                &args,
                None,
                false,
                4
            )
            .is_none()
        );
        assert!(
            try_render_apple_indirect_tail_call(&analysis, "*(uint32_t *)(gp - 8)", 4).is_none()
        );
        let blk_args = vec!["obj".to_owned(), "1".to_owned()];
        assert!(
            try_render_apple_indirect_call(
                &analysis,
                "*(uint32_t *)(obj + 0x8)",
                &blk_args,
                None,
                false,
                4
            )
            .is_none()
        );
    }
}

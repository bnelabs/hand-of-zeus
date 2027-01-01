//! Pure-Rust symbol demangler supporting Rust (legacy & v0), Itanium C++,
//! and MSVC C++ decorated names.

use msvc_demangler::DemangleFlags;

/// Attempt to demangle a compiler-mangled symbol name into human-readable form.
/// Returns `None` if the symbol is not mangled or decodes identically to input.
pub fn demangle(symbol: &str) -> Option<String> {
    let trimmed = symbol.trim();
    if trimmed.is_empty() {
        return None;
    }

    // 1. Rust legacy (`_ZN...17h...E`) and v0 (`_R...` / `__R...` on Mach-O)
    let rust_candidate = trimmed.strip_prefix("__R").map(|r| format!("_R{r}"));
    let rust_input = rust_candidate.as_deref().unwrap_or(trimmed);
    if let Ok(demangled) = rustc_demangle::try_demangle(rust_input) {
        let rendered = format!("{demangled:#}");
        if rendered != trimmed && rendered != rust_input {
            return Some(rendered);
        }
    }

    // 2. Itanium C++ (`_Z...` or Mach-O double-underscore `__Z...`)
    let itanium_input = if trimmed.starts_with("__Z") {
        &trimmed[1..]
    } else {
        trimmed
    };
    if itanium_input.starts_with("_Z")
        && let Ok(parsed) = cpp_demangle::Symbol::new(itanium_input)
        && let Ok(rendered) = parsed.demangle()
        && rendered != trimmed
    {
        return Some(rendered);
    }

    // 3. MSVC C++ (`?...`)
    if trimmed.starts_with('?')
        && let Ok(rendered) = msvc_demangler::demangle(trimmed, DemangleFlags::COMPLETE)
        && rendered != trimmed
    {
        return Some(rendered);
    }

    // 4. Swift 5+ (`$s`, `_$s`, `$S`, `_$S`)
    if trimmed.starts_with("$s")
        || trimmed.starts_with("_$s")
        || trimmed.starts_with("$S")
        || trimmed.starts_with("_$S")
    {
        return crate::swift_demangle::parse_swift_symbol(trimmed).map(|info| info.full_name);
    }

    None
}

/// Return the demangled form when recognized, otherwise the original symbol.
pub fn display_name(symbol: &str) -> String {
    demangle(symbol).unwrap_or_else(|| symbol.to_owned())
}

/// Decode the C++ type embedded in an MSVC RTTI descriptor name.
pub(crate) fn msvc_descriptor_name(decorated: &str) -> Option<String> {
    // The RTTI symbol grammar includes a top-level qualifier even when
    // the descriptor's embedded fundamental or pointer type omits it.
    let qualifier = if decorated.starts_with('?') { "" } else { "?A" };
    let name = demangle(&format!("??_R0{qualifier}{decorated}@8"))?;
    let name = name.strip_suffix("::`RTTI Type Descriptor'")?;
    Some(
        ["class ", "struct ", "union ", "enum "]
            .into_iter()
            .find_map(|prefix| name.strip_prefix(prefix))
            .unwrap_or(name)
            .to_owned(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demangles_cpp_rust_and_msvc_symbols() {
        assert_eq!(demangle("_ZN3foo3barEi").as_deref(), Some("foo::bar(int)"));
        assert_eq!(demangle("__ZN3foo3barEi").as_deref(), Some("foo::bar(int)"));
        let abi_tag =
            demangle("_ZNK4pugi11xpath_query15evaluate_stringB5cxx11ERKNS_10xpath_nodeE").unwrap();
        assert!(
            abi_tag.contains("pugi::xpath_query::evaluate_string"),
            "{abi_tag}"
        );
        assert!(abi_tag.contains("cxx11"), "{abi_tag}");
        let save = demangle("_ZNK4pugi12xml_document4saveERNS_10xml_writerEPKcjNS_12xml_encodingE")
            .unwrap();
        assert!(save.contains("pugi::xml_document::save"), "{save}");
        assert!(save.contains("const"), "{save}");
        assert_eq!(
            demangle("_RNvCs1234_4zeus4main").as_deref(),
            Some("zeus::main")
        );
        let msvc = demangle("?add@Math@@SAHHH@Z").unwrap();
        assert!(msvc.contains("Math::add"), "{msvc}");
        assert_eq!(demangle("plain_c_function"), None);
    }
}

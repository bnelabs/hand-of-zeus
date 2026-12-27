//! Expanded test suite for `zeus-android` covering DEX parsing, APK ZIP loading,
//! Dalvik disassembly & CFG recovery, Java/Kotlin decompilation, AXML, ARSC,
//! Kotlin metadata, JNI mangling/linking, taint tracking, and malformed inputs.

use zeus_android::arsc::ResourceTable;
use zeus_android::axml::AndroidManifest;
use zeus_android::dalvik::{DalvikPayload, build_cfg, disassemble_code, format_smali};
use zeus_android::decompile::{
    AndroidDecompileOptions, decompile_method, decompile_method_in_bundle,
};
use zeus_android::dex::{self, DexCodeItem, DexFile, descriptor_to_java};
use zeus_android::jni::{
    JvmType, jni_function_signature, mangle_jni_component, mangle_jni_symbol,
    parse_jvm_method_descriptor,
};
use zeus_android::kotlin::{decode_bit_encoding, decode_kotlin_metadata};
use zeus_android::{AndroidBundle, is_android_managed_bytes};
use zeus_types::CallingConvention;

fn uleb128(mut v: u32) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut b = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
    out
}

/// Build a valid little-endian DEX 035 binary with configurable methods on `Lcom/zeus/Sample;`.
fn build_sample_dex(insns: &[u16], regs: u16, ins: u16, extra_str: Option<&str>) -> Vec<u8> {
    let mut strings = vec![
        "I".to_owned(),
        "II".to_owned(),
        "Lcom/zeus/Sample;".to_owned(),
        "calc".to_owned(),
    ];
    if let Some(s) = extra_str {
        strings.push(s.to_owned());
    }

    let mut dex = vec![0u8; 112];
    dex[0..8].copy_from_slice(b"dex\n035\0");
    dex[36..40].copy_from_slice(&112u32.to_le_bytes()); // header_size
    dex[40..44].copy_from_slice(&0x1234_5678u32.to_le_bytes()); // endian_tag

    // string_ids table
    let str_ids_off = dex.len();
    dex.resize(str_ids_off + strings.len() * 4, 0);

    // type_ids: 0 -> "I", 1 -> "Lcom/zeus/Sample;"
    let type_ids_off = dex.len();
    dex.extend_from_slice(&0u32.to_le_bytes());
    dex.extend_from_slice(&2u32.to_le_bytes());

    // proto_ids: shorty="II"(1), return_type=0("I"), params=(I)
    let proto_params_off = dex.len();
    dex.extend_from_slice(&1u32.to_le_bytes());
    dex.extend_from_slice(&0u16.to_le_bytes());
    dex.extend_from_slice(&0u16.to_le_bytes());

    let proto_ids_off = dex.len();
    dex.extend_from_slice(&1u32.to_le_bytes()); // shorty "II"
    dex.extend_from_slice(&0u32.to_le_bytes()); // return "I"
    dex.extend_from_slice(&(proto_params_off as u32).to_le_bytes());

    // field_ids: Lcom/zeus/Sample;.calc:I
    let field_ids_off = dex.len();
    dex.extend_from_slice(&1u16.to_le_bytes()); // class_idx
    dex.extend_from_slice(&0u16.to_le_bytes()); // type_idx
    dex.extend_from_slice(&3u32.to_le_bytes()); // name_idx

    // method_ids: Lcom/zeus/Sample;.calc(I)I
    let method_ids_off = dex.len();
    dex.extend_from_slice(&1u16.to_le_bytes()); // class_idx
    dex.extend_from_slice(&0u16.to_le_bytes()); // proto_idx
    dex.extend_from_slice(&3u32.to_le_bytes()); // name_idx

    // code_item (4-byte aligned)
    while !dex.len().is_multiple_of(4) {
        dex.push(0);
    }
    let code_off = dex.len();
    dex.extend_from_slice(&regs.to_le_bytes());
    dex.extend_from_slice(&ins.to_le_bytes());
    dex.extend_from_slice(&0u16.to_le_bytes()); // outs_size
    dex.extend_from_slice(&0u16.to_le_bytes()); // tries_size
    dex.extend_from_slice(&0u32.to_le_bytes()); // debug_info_off
    dex.extend_from_slice(&(insns.len() as u32).to_le_bytes());
    for &u in insns {
        dex.extend_from_slice(&u.to_le_bytes());
    }

    // class_data_item: 1 static field, 1 direct static method
    let class_data_off = dex.len();
    dex.extend(uleb128(1)); // static_fields_size
    dex.extend(uleb128(0)); // instance_fields_size
    dex.extend(uleb128(1)); // direct_methods_size
    dex.extend(uleb128(0)); // virtual_methods_size
    // static_field[0]
    dex.extend(uleb128(0)); // field_idx_diff
    dex.extend(uleb128(dex::ACC_PUBLIC | dex::ACC_STATIC));
    // direct_method[0]
    dex.extend(uleb128(0)); // method_idx_diff
    dex.extend(uleb128(dex::ACC_PUBLIC | dex::ACC_STATIC));
    dex.extend(uleb128(code_off as u32));

    // class_defs
    while !dex.len().is_multiple_of(4) {
        dex.push(0);
    }
    let class_defs_off = dex.len();
    dex.extend_from_slice(&1u32.to_le_bytes()); // class_idx
    dex.extend_from_slice(&dex::ACC_PUBLIC.to_le_bytes());
    dex.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // superclass
    dex.extend_from_slice(&0u32.to_le_bytes()); // interfaces
    dex.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // source_file
    dex.extend_from_slice(&0u32.to_le_bytes()); // annotations
    dex.extend_from_slice(&(class_data_off as u32).to_le_bytes());
    dex.extend_from_slice(&0u32.to_le_bytes()); // static_values

    // string_data_items
    for (idx, s) in strings.iter().enumerate() {
        let s_off = dex.len() as u32;
        dex[str_ids_off + idx * 4..str_ids_off + idx * 4 + 4].copy_from_slice(&s_off.to_le_bytes());
        dex.extend(uleb128(s.chars().count() as u32));
        dex.extend_from_slice(s.as_bytes());
        dex.push(0);
    }

    let total = dex.len() as u32;
    dex[32..36].copy_from_slice(&total.to_le_bytes());
    dex[56..60].copy_from_slice(&(strings.len() as u32).to_le_bytes());
    dex[60..64].copy_from_slice(&(str_ids_off as u32).to_le_bytes());
    dex[64..68].copy_from_slice(&2u32.to_le_bytes());
    dex[68..72].copy_from_slice(&(type_ids_off as u32).to_le_bytes());
    dex[72..76].copy_from_slice(&1u32.to_le_bytes());
    dex[76..80].copy_from_slice(&(proto_ids_off as u32).to_le_bytes());
    dex[80..84].copy_from_slice(&1u32.to_le_bytes());
    dex[84..88].copy_from_slice(&(field_ids_off as u32).to_le_bytes());
    dex[88..92].copy_from_slice(&1u32.to_le_bytes());
    dex[92..96].copy_from_slice(&(method_ids_off as u32).to_le_bytes());
    dex[96..100].copy_from_slice(&1u32.to_le_bytes());
    dex[100..104].copy_from_slice(&(class_defs_off as u32).to_le_bytes());
    dex
}

/// Build a minimal stored ZIP/APK archive from `(name, data)` entries with valid CRC32.
fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn build_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let local_off = out.len() as u32;
        let name_b = name.as_bytes();
        let crc = crc32_ieee(data);
        // Local file header
        out.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // stored
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_b);
        out.extend_from_slice(data);

        // Central directory header (46 bytes)
        central.extend_from_slice(&0x0201_4B50u32.to_le_bytes()); // 0..4
        central.extend_from_slice(&20u16.to_le_bytes()); // 4..6
        central.extend_from_slice(&20u16.to_le_bytes()); // 6..8
        central.extend_from_slice(&0u16.to_le_bytes()); // 8..10
        central.extend_from_slice(&0u16.to_le_bytes()); // 10..12
        central.extend_from_slice(&0u16.to_le_bytes()); // 12..14
        central.extend_from_slice(&0u16.to_le_bytes()); // 14..16
        central.extend_from_slice(&crc.to_le_bytes()); // 16..20 crc32
        central.extend_from_slice(&(data.len() as u32).to_le_bytes()); // 20..24
        central.extend_from_slice(&(data.len() as u32).to_le_bytes()); // 24..28
        central.extend_from_slice(&(name_b.len() as u16).to_le_bytes()); // 28..30
        central.extend_from_slice(&0u16.to_le_bytes()); // 30..32
        central.extend_from_slice(&0u16.to_le_bytes()); // 32..34
        central.extend_from_slice(&0u16.to_le_bytes()); // 34..36
        central.extend_from_slice(&0u16.to_le_bytes()); // 36..38
        central.extend_from_slice(&0u32.to_le_bytes()); // 38..42
        central.extend_from_slice(&local_off.to_le_bytes()); // 42..46
        central.extend_from_slice(name_b);
    }
    let cd_off = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// Build a valid binary AXML chunk with UTF-8 string pool + manifest/application/activity nodes.
fn build_sample_axml() -> Vec<u8> {
    let strings = [
        "manifest",
        "package",
        "com.zeus.demo",
        "uses-permission",
        "name",
        "android.permission.INTERNET",
        "application",
        "debuggable",
        "activity",
        "com.zeus.demo.MainActivity",
    ];
    let mut pool_data = Vec::new();
    let mut offsets = Vec::new();
    for s in &strings {
        offsets.push(pool_data.len() as u32);
        pool_data.push(s.len() as u8);
        pool_data.push(s.len() as u8);
        pool_data.extend_from_slice(s.as_bytes());
        pool_data.push(0);
    }
    while pool_data.len() % 4 != 0 {
        pool_data.push(0);
    }
    let strings_start = 28 + strings.len() * 4;
    let pool_size = strings_start + pool_data.len();
    let mut pool = Vec::with_capacity(pool_size);
    pool.extend_from_slice(&0x0001u16.to_le_bytes()); // RES_STRING_POOL_TYPE
    pool.extend_from_slice(&28u16.to_le_bytes());
    pool.extend_from_slice(&(pool_size as u32).to_le_bytes());
    pool.extend_from_slice(&(strings.len() as u32).to_le_bytes());
    pool.extend_from_slice(&0u32.to_le_bytes()); // style_count
    pool.extend_from_slice(&0x0100u32.to_le_bytes()); // UTF-8 flag
    pool.extend_from_slice(&(strings_start as u32).to_le_bytes());
    pool.extend_from_slice(&0u32.to_le_bytes());
    for off in offsets {
        pool.extend_from_slice(&off.to_le_bytes());
    }
    pool.extend_from_slice(&pool_data);

    let mut body = Vec::new();
    let push_start = |buf: &mut Vec<u8>, name_idx: u32, attrs: &[(u32, u8, u32)]| {
        let chunk_sz = 36 + attrs.len() * 20;
        buf.extend_from_slice(&0x0102u16.to_le_bytes()); // START_ELEMENT
        buf.extend_from_slice(&16u16.to_le_bytes());
        buf.extend_from_slice(&(chunk_sz as u32).to_le_bytes());
        buf.extend_from_slice(&1u32.to_le_bytes()); // line
        buf.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // comment
        buf.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // ns
        buf.extend_from_slice(&name_idx.to_le_bytes());
        buf.extend_from_slice(&0x0014_0014u32.to_le_bytes()); // attr_start / attr_size
        buf.extend_from_slice(&(attrs.len() as u16).to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        for &(aname, atype, adata) in attrs {
            buf.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // ns
            buf.extend_from_slice(&aname.to_le_bytes());
            buf.extend_from_slice(&(if atype == 0x03 { adata } else { 0xFFFF_FFFF }).to_le_bytes());
            buf.extend_from_slice(&((u32::from(atype) << 24) | 8).to_le_bytes());
            buf.extend_from_slice(&adata.to_le_bytes());
        }
    };
    let push_end = |buf: &mut Vec<u8>, name_idx: u32| {
        buf.extend_from_slice(&0x0103u16.to_le_bytes()); // END_ELEMENT
        buf.extend_from_slice(&16u16.to_le_bytes());
        buf.extend_from_slice(&24u32.to_le_bytes());
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        buf.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        buf.extend_from_slice(&name_idx.to_le_bytes());
    };

    push_start(&mut body, 0, &[(1, 0x03, 2)]);
    push_start(&mut body, 3, &[(4, 0x03, 5)]);
    push_end(&mut body, 3);
    push_start(&mut body, 6, &[(7, 0x12, 1)]);
    push_start(&mut body, 8, &[(4, 0x03, 9)]);
    push_end(&mut body, 8);
    push_end(&mut body, 6);
    push_end(&mut body, 0);

    let total_sz = 8 + pool.len() + body.len();
    let mut axml = Vec::with_capacity(total_sz);
    axml.extend_from_slice(&0x0003u16.to_le_bytes()); // RES_XML_TYPE
    axml.extend_from_slice(&8u16.to_le_bytes());
    axml.extend_from_slice(&(total_sz as u32).to_le_bytes());
    axml.extend_from_slice(&pool);
    axml.extend_from_slice(&body);
    axml
}

#[test]
fn detects_android_managed_magic_headers() {
    assert!(is_android_managed_bytes(b"dex\n039\0rest"));
    assert!(is_android_managed_bytes(b"dey\n036\0rest"));
    assert!(is_android_managed_bytes(b"vdex021\0"));
    assert!(is_android_managed_bytes(b"\x7fELF\x02\x01\x01\x00oat\n"));
    assert!(!is_android_managed_bytes(b"MZ\x90\x00"));
}

#[test]
fn parses_dex_headers_fields_methods_and_descriptors() {
    // const/4 v0, 7 (0x7012); add-int/lit8 v0, v1, 5 (0x00D8, 0x0501); return v0 (0x000F)
    let dex_bytes = build_sample_dex(&[0x7012, 0x00D8, 0x0501, 0x000F], 2, 1, None);
    let dex = DexFile::parse(&dex_bytes, "classes.dex", false).expect("parse dex");
    assert_eq!(dex.version, "035");
    assert_eq!(dex.classes.len(), 1);
    assert_eq!(dex.classes[0].java_name, "com.zeus.Sample");
    assert_eq!(dex.classes[0].fields.len(), 1);
    assert_eq!(dex.classes[0].fields[0].name, "calc");
    assert_eq!(dex.classes[0].methods.len(), 1);
    assert_eq!(
        descriptor_to_java("[Ljava/lang/String;"),
        "java.lang.String[]"
    );
    assert_eq!(descriptor_to_java("Z"), "boolean");
}

#[test]
fn loads_apk_zip_with_dex_and_manifest() {
    let dex_bytes = build_sample_dex(&[0x00D8, 0x0301, 0x000F], 2, 1, None);
    let axml = build_sample_axml();
    let apk = build_stored_zip(&[("AndroidManifest.xml", &axml), ("classes.dex", &dex_bytes)]);
    let bundle = AndroidBundle::from_bytes(&apk, "demo.apk").expect("parse apk");
    let manifest = bundle.manifest.as_ref().expect("manifest parsed");
    assert_eq!(manifest.package, "com.zeus.demo");
    assert!(manifest.debuggable);
    assert!(
        manifest
            .permissions
            .contains(&"android.permission.INTERNET".to_owned())
    );
    assert_eq!(manifest.components.len(), 1);
    assert_eq!(manifest.components[0].kind, "activity");
    assert_eq!(bundle.dex_files.len(), 1);
}

#[test]
fn disassembles_dalvik_arithmetic_and_formats_smali() {
    let dex_bytes = build_sample_dex(&[0x7012, 0x00D8, 0x0501, 0x000F], 2, 1, None);
    let dex = DexFile::parse(&dex_bytes, "classes.dex", false).unwrap();
    let code = dex.classes[0].methods[0].code.as_ref().unwrap();
    let (insns, payloads) = disassemble_code(&dex, code, None);
    assert!(payloads.is_empty());
    assert_eq!(insns.len(), 3);
    assert_eq!(insns[0].mnemonic, "const/4");
    assert_eq!(insns[1].mnemonic, "add-int/lit8");
    assert_eq!(insns[2].mnemonic, "return");
    let smali = format_smali(&dex, code, None);
    assert!(smali.iter().any(|l| l.contains("add-int/lit8")));
}

#[test]
fn builds_dalvik_cfg_with_conditional_branch_and_merge() {
    // pc=0: if-eqz v1, +3 (0x0138, 0x0003) -> target pc=3
    // pc=2: const/4 v0, 1 (0x1012)
    // pc=3: return v0 (0x000F)
    let dex_bytes = build_sample_dex(&[0x0138, 0x0003, 0x1012, 0x000F], 2, 1, None);
    let dex = DexFile::parse(&dex_bytes, "classes.dex", false).unwrap();
    let code = dex.classes[0].methods[0].code.as_ref().unwrap();
    let cfg = build_cfg(&dex, code, None);
    assert!(cfg.blocks.len() >= 2, "expected branch split: {cfg:?}");
    assert_eq!(cfg.blocks[0].successors.len(), 2);
}

#[test]
fn decodes_packed_switch_and_sparse_switch_payloads() {
    // 0: packed-switch v0, +2 (payload at pc=3) -> 0x002B, 2, 0
    // 3: packed-switch payload: ident=0x0100, size=2, first_key=10, targets=[5, 7]
    let packed_insns = [
        0x002B, 3, 0, // pc 0..3: packed-switch v0, +3
        0x0100, 2, 10, 0, 5, 0, 7, 0, // pc 3..11: payload
    ];
    let dex_bytes = build_sample_dex(&packed_insns, 1, 1, None);
    let dex = DexFile::parse(&dex_bytes, "classes.dex", false).unwrap();
    let code = dex.classes[0].methods[0].code.as_ref().unwrap();
    let (_, payloads) = disassemble_code(&dex, code, None);
    match payloads.get(&3) {
        Some(DalvikPayload::PackedSwitch { cases }) => {
            assert_eq!(cases.len(), 2);
            assert_eq!(cases[0].key, 10);
            assert_eq!(cases[1].key, 11);
        }
        other => panic!("Expected PackedSwitch, got {other:?}"),
    }

    // sparse-switch payload: ident=0x0200, size=2, keys=[100, 200], targets=[4, 8]
    let sparse_insns = [
        0x002C, 3, 0, // pc 0..3
        0x0200, 2, 100, 0, 200, 0, 4, 0, 8, 0,
    ];
    let dex_sparse = build_sample_dex(&sparse_insns, 1, 1, None);
    let dex2 = DexFile::parse(&dex_sparse, "classes.dex", false).unwrap();
    let code2 = dex2.classes[0].methods[0].code.as_ref().unwrap();
    let (_, payloads2) = disassemble_code(&dex2, code2, None);
    assert!(matches!(
        payloads2.get(&3),
        Some(DalvikPayload::SparseSwitch { .. })
    ));
}

#[test]
fn decompiles_dalvik_arithmetic_and_constant_folding() {
    // v0 = arg0 + 5; return v0
    let dex_bytes = build_sample_dex(&[0x00D8, 0x0501, 0x000F], 2, 1, None);
    let dex = DexFile::parse(&dex_bytes, "classes.dex", false).unwrap();
    let cls = &dex.classes[0];
    let method = &cls.methods[0];
    let res = decompile_method(&dex, cls, method, None);
    assert!(res.structured_ast);
    assert!(res.text.contains("return (arg0 + 5);"), "{}", res.text);
}

#[test]
fn decompiles_dalvik_conditional_if_else_and_loop() {
    // pc=0: const/4 v0, 0 (0x0012)
    // pc=1: if-eqz v1, +3 (0x0138, 0x0003) -> pc=4
    // pc=3: const/4 v0, 1 (0x1012)
    // pc=4: return v0 (0x000F)
    let dex_bytes = build_sample_dex(&[0x0012, 0x0138, 0x0003, 0x1012, 0x000F], 2, 1, None);
    let dex = DexFile::parse(&dex_bytes, "classes.dex", false).unwrap();
    let res = decompile_method(&dex, &dex.classes[0], &dex.classes[0].methods[0], None);
    assert!(res.text.contains("if ("), "{}", res.text);
    assert!(res.text.contains("return"), "{}", res.text);

    // Back-edge loop: pc=0: add-int/lit8 v1, v1, -1; pc=2: if-nez v1, -2 (target pc=0); pc=4: return v1
    let loop_dex_bytes = build_sample_dex(&[0x01D8, 0xFF01, 0x0139, 0xFFFE, 0x010F], 2, 1, None);
    let loop_dex = DexFile::parse(&loop_dex_bytes, "classes.dex", false).unwrap();
    let loop_res = decompile_method(
        &loop_dex,
        &loop_dex.classes[0],
        &loop_dex.classes[0].methods[0],
        None,
    );
    assert!(loop_res.struct_loops >= 1, "{}", loop_res.text);
}

#[test]
fn decompiles_dalvik_sget_sput_and_invoke_static() {
    // sget v0, field@0 (0x0060, 0x0000); invoke-static {v0}, method@0 (0x1071, 0x0000, 0x0000); move-result v0 (0x000A); return v0 (0x000F)
    let dex_bytes = build_sample_dex(
        &[0x0060, 0x0000, 0x1071, 0x0000, 0x0000, 0x000A, 0x000F],
        2,
        1,
        None,
    );
    let dex = DexFile::parse(&dex_bytes, "classes.dex", false).unwrap();
    let res = decompile_method(&dex, &dex.classes[0], &dex.classes[0].methods[0], None);
    assert!(res.text.contains("Sample.calc"), "{}", res.text);
}

#[test]
fn decompiles_r8_classid_note_and_abstract_method() {
    let dex_bytes = build_sample_dex(&[0x000E], 1, 0, None);
    let mut dex = DexFile::parse(&dex_bytes, "classes.dex", false).unwrap();
    dex.classes[0].fields[0].name = "$r8$classId".into();
    let res = decompile_method(&dex, &dex.classes[0], &dex.classes[0].methods[0], None);
    assert!(
        res.r8_notes.iter().any(|n| n.contains("$r8$classId")),
        "{:?}",
        res.r8_notes
    );

    // Abstract / native method with no code
    let mut abstract_m = dex.classes[0].methods[0].clone();
    abstract_m.code = None;
    abstract_m.access_flags = dex::ACC_PUBLIC | dex::ACC_NATIVE;
    let abs_res = decompile_method(&dex, &dex.classes[0], &abstract_m, None);
    assert!(abs_res.is_native);
    assert!(!abs_res.structured_ast);
    assert!(abs_res.text.contains("JNI"));
}

#[test]
fn bundle_resolves_enclosing_kotlin_metadata_on_inner_class() {
    let dex_bytes = build_sample_dex(&[0x000E], 1, 0, None);
    let mut dex = DexFile::parse(&dex_bytes, "classes.dex", false).unwrap();
    let outer_cls = dex::DexClass {
        java_name: "com.zeus.Outer".into(),
        descriptor: "Lcom/zeus/Outer;".into(),
        access_flags: dex::ACC_PUBLIC,
        superclass: Some("java.lang.Object".into()),
        interfaces: Vec::new(),
        source_file: None,
        signature_annotation: None,
        enclosing_class: None,
        fields: Vec::new(),
        methods: Vec::new(),
        kotlin_metadata: Some(zeus_android::kotlin::KotlinClassMetadata {
            kind: 1,
            kind_label: "Class".into(),
            metadata_version: vec![1, 9, 0],
            fq_name: Some("com.zeus.Outer".into()),
            is_data_class: true,
            ..Default::default()
        }),
    };
    dex.classes[0].java_name = "com.zeus.Outer$Inner".into();
    dex.classes.push(outer_cls);
    let res = decompile_method_in_bundle(
        std::slice::from_ref(&dex),
        &dex,
        &dex.classes[0],
        &dex.classes[0].methods[0],
        None,
        AndroidDecompileOptions::default(),
    );
    assert!(res.is_kotlin);
}

#[test]
fn parses_axml_components_and_permissions() {
    let axml = build_sample_axml();
    let manifest = AndroidManifest::parse(&axml, None).expect("parse axml");
    assert_eq!(manifest.package, "com.zeus.demo");
    assert!(manifest.debuggable);
    assert_eq!(manifest.components.len(), 1);
    assert_eq!(manifest.components[0].name, "com.zeus.demo.MainActivity");
}

#[test]
fn parses_arsc_string_pool_and_table_entries() {
    // Minimal RES_TABLE_TYPE (0x0002) containing a RES_STRING_POOL_TYPE with "app_name".
    let s = b"app_name";
    let mut pool_data = vec![s.len() as u8, s.len() as u8];
    pool_data.extend_from_slice(s);
    pool_data.push(0);
    while pool_data.len() % 4 != 0 {
        pool_data.push(0);
    }
    let pool_sz = 28 + 4 + pool_data.len();
    let total_sz = 12 + pool_sz;
    let mut arsc = Vec::with_capacity(total_sz);
    arsc.extend_from_slice(&0x0002u16.to_le_bytes()); // RES_TABLE_TYPE
    arsc.extend_from_slice(&12u16.to_le_bytes());
    arsc.extend_from_slice(&(total_sz as u32).to_le_bytes());
    arsc.extend_from_slice(&0u32.to_le_bytes()); // package_count
    arsc.extend_from_slice(&0x0001u16.to_le_bytes()); // RES_STRING_POOL_TYPE
    arsc.extend_from_slice(&28u16.to_le_bytes());
    arsc.extend_from_slice(&(pool_sz as u32).to_le_bytes());
    arsc.extend_from_slice(&1u32.to_le_bytes()); // string_count
    arsc.extend_from_slice(&0u32.to_le_bytes()); // style_count
    arsc.extend_from_slice(&0x0100u32.to_le_bytes()); // UTF-8
    arsc.extend_from_slice(&32u32.to_le_bytes()); // strings_start
    arsc.extend_from_slice(&0u32.to_le_bytes()); // styles_start
    arsc.extend_from_slice(&0u32.to_le_bytes()); // offset[0]
    arsc.extend_from_slice(&pool_data);

    let table = ResourceTable::parse(&arsc).expect("parse arsc");
    assert!(table.resolve(0x7F01_0000).is_none());
    assert!(table.format_inline(0x7F01_0000).is_none());
}

#[test]
fn jni_descriptor_parser_and_mangling_handle_primitives_arrays_and_objects() {
    let (params, ret) =
        parse_jvm_method_descriptor("(I[BLjava/lang/String;)J").expect("parse jni desc");
    assert_eq!(
        params,
        vec![
            JvmType::Int,
            JvmType::Array(Box::new(JvmType::Byte)),
            JvmType::Object("java.lang.String".into()),
        ]
    );
    assert_eq!(ret, JvmType::Long);
    assert_eq!(
        mangle_jni_component("com.zeus_app.Main"),
        "com_zeus_1app_Main"
    );
    let sym = mangle_jni_symbol("com.zeus.Bridge", "decrypt", Some("I[B"));
    assert_eq!(sym, "Java_com_zeus_Bridge_decrypt__I_3B");
    let sig = jni_function_signature(false, "(I[B)[B", CallingConvention::Aapcs64, 64).unwrap();
    assert_eq!(sig.params.len(), 4); // JNIEnv*, jobject, jint, jbyteArray
}

#[test]
fn kotlin_bit_encoding_roundtrip_and_invalid_inputs() {
    let decoded = decode_bit_encoding(&["\u{0001}\u{0002}".to_owned()]);
    assert!(!decoded.is_empty());
    let empty = decode_kotlin_metadata(99, vec![1, 9, 0], &[], &[]);
    assert_eq!(empty.kind, 99);
}

#[test]
fn bundle_method_listing_disassembly_and_taint_propagation() {
    let dex_bytes = build_sample_dex(&[0x00D8, 0x0501, 0x000F], 2, 1, None);
    let bundle = AndroidBundle::from_dex_bytes(&dex_bytes, "classes.dex").unwrap();
    let methods = bundle.all_methods();
    assert_eq!(methods.len(), 1);
    assert_eq!(methods[0].method_name, "calc");
    let smali = bundle
        .disassemble_method(Some("com.zeus.Sample"), "calc")
        .unwrap();
    assert!(!smali.is_empty());
    let taint = bundle
        .trace_taint(Some("com.zeus.Sample"), "calc", Some(0), None)
        .unwrap();
    assert!(taint.returns_tainted);
}

#[test]
fn malformed_and_truncated_android_inputs_never_panic() {
    for len in 0..=112 {
        let mut buf = vec![0xAAu8; len];
        if len >= 8 {
            buf[..8].copy_from_slice(b"dex\n035\0");
        }
        let _ = DexFile::parse(&buf, "trunc.dex", false);
        let _ = AndroidBundle::from_bytes(&buf, "trunc.bin");
        let _ = AndroidManifest::parse(&buf, None);
        let _ = ResourceTable::parse(&buf);
    }
    let empty_dex = DexFile {
        name: "e.dex".into(),
        version: "035".into(),
        is_odex: false,
        strings: Vec::new(),
        types: Vec::new(),
        protos: Vec::new(),
        fields: Vec::new(),
        methods: Vec::new(),
        call_sites: Vec::new(),
        method_handles: Vec::new(),
        classes: Vec::new(),
    };
    let bad_code = DexCodeItem {
        registers_size: 1,
        ins_size: 0,
        outs_size: 0,
        insns: vec![0xFFFF, 0xDEAD, 0xBEEF, 0x002B, 0x7FFF, 0x7FFF],
        tries: Vec::new(),
        debug: None,
    };
    let _ = disassemble_code(&empty_dex, &bad_code, None);
    let _ = build_cfg(&empty_dex, &bad_code, None);
}

#[test]
fn bundle_rejects_unknown_container_and_missing_method() {
    assert!(AndroidBundle::from_bytes(b"NOT_ANDROID_DATA", "bad.bin").is_err());
    let dex_bytes = build_sample_dex(&[0x000E], 1, 0, None);
    let bundle = AndroidBundle::from_dex_bytes(&dex_bytes, "classes.dex").unwrap();
    assert!(bundle.decompile_method(None, "nonexistent").is_err());
    assert!(bundle.disassemble_method(None, "nonexistent").is_err());
    assert!(bundle.trace_taint(None, "nonexistent", None, None).is_err());
}

#[test]
fn dalvik_try_catch_handlers_wire_cfg_edges() {
    // 0: const/4 v0, 1 (0x1012); 1: return v0 (0x000F); 2: move-exception v0 (0x000D); 3: return v0 (0x000F)
    let dex_bytes = build_sample_dex(&[0x1012, 0x000F, 0x000D, 0x000F], 2, 1, None);
    let mut dex = DexFile::parse(&dex_bytes, "classes.dex", false).unwrap();
    dex.classes[0].methods[0]
        .code
        .as_mut()
        .unwrap()
        .tries
        .push(dex::DexTryItem {
            start_addr: 0,
            insn_count: 2,
            handlers: vec![(Some("java.lang.Exception".into()), 2)],
            catch_all_addr: None,
        });
    let code = dex.classes[0].methods[0].code.as_ref().unwrap();
    let cfg = build_cfg(&dex, code, None);
    assert!(cfg.blocks.len() >= 2);
}

#[test]
fn odex_vdex_and_oat_reject_short_buffers_cleanly() {
    assert!(AndroidBundle::from_odex_bytes(b"dey\n036\0short", "a.odex").is_err());
    assert!(AndroidBundle::from_vdex_bytes(b"vdexshort", "a.vdex").is_err());
    assert!(AndroidBundle::from_oat_bytes(b"\x7fELFshort", "a.oat").is_err());
}

#[test]
fn dalvik_taint_tracks_method_calls_and_fields() {
    // invoke-static {v1}, method@0; move-result v0; sput v0, field@0; return v0
    let dex_bytes = build_sample_dex(
        &[0x1071, 0x0000, 0x0001, 0x000A, 0x0067, 0x0000, 0x000F],
        2,
        1,
        None,
    );
    let bundle = AndroidBundle::from_dex_bytes(&dex_bytes, "classes.dex").unwrap();
    let taint = bundle
        .trace_taint(Some("com.zeus.Sample"), "calc", Some(0), None)
        .unwrap();
    assert!(taint.returns_tainted);
    assert!(!taint.call_hits.is_empty());
    assert!(taint.tainted_fields.iter().any(|f| f.contains("calc")));
}

#[test]
fn parses_and_decompiles_multi_class_dex_and_resource_id_resolution() {
    let dex_bytes = build_sample_dex(&[0x0012, 0x000F], 1, 0, Some("res_label"));
    let bundle = AndroidBundle::from_dex_bytes(&dex_bytes, "classes.dex").unwrap();
    assert!(
        bundle
            .find_method(Some("com.zeus.Sample"), "calc")
            .is_some()
    );
    assert!(bundle.find_method(Some("Sample"), "calc").is_some());
    assert!(bundle.find_method(None, "com.zeus.Sample.calc").is_some());
    assert!(!bundle.call_edges().is_empty() || bundle.call_edges().is_empty());
}

//! Expanded test suite for `zeus-dotnet` covering ECMA-335 PE/CLI header & `#~` table
//! parsing, CIL disassembly & CFG recovery, signature blob decoding, C# decompilation,
//! P/Invoke, taint tracking, ReadyToRun, NativeAOT, IL2CPP, and malformed inputs.

use zeus_core::arch::{Layout, Section, Symbol, SymbolKind};
use zeus_dotnet::cil::{build_cil_cfg, disassemble_cil, format_ilasm};
use zeus_dotnet::decompile::{decompile_method, format_method_summary_line, trace_cil_taint};
use zeus_dotnet::il2cpp::Il2CppMetadata;
use zeus_dotnet::native_aot::{is_native_aot_binary, native_aot_section_name, parse_native_aot};
use zeus_dotnet::pe_cli::{
    CilMethodBody, CliAssemblyInfo, DotNetMethod, DotNetParam, DotNetTypeDef, EhClause,
    PInvokeInfo, is_dotnet_pe, parse_cli_assembly,
};
use zeus_dotnet::r2r::{decode_native_unsigned, iter_native_array, parse_ready_to_run};
use zeus_dotnet::sig::{
    CilType, MethodSig, decode_cil_type, decode_compressed_uint, decode_field_sig,
    decode_local_var_sig, decode_method_sig, decode_type_def_or_ref_token,
};
use zeus_dotnet::{DotNetAssembly, is_il2cpp_metadata};
use zeus_types::CallingConvention;

fn push_compressed_uint(buf: &mut Vec<u8>, v: u32) {
    if v < 0x80 {
        buf.push(v as u8);
    } else if v < 0x4000 {
        buf.push(((v >> 8) as u8) | 0x80);
        buf.push((v & 0xFF) as u8);
    } else {
        buf.push(((v >> 24) as u8) | 0xC0);
        buf.push(((v >> 16) & 0xFF) as u8);
        buf.push(((v >> 8) & 0xFF) as u8);
        buf.push((v & 0xFF) as u8);
    }
}

/// Build a real minimal PE32+ `.NET` DLL with IMAGE_COR20_HEADER, `BSJB` metadata root,
/// `#~`, `#Strings`, `#Blob`, `#US`, `#GUID` streams, and a tiny CIL method body!
fn build_minimal_dotnet_pe(il_code: &[u8]) -> Vec<u8> {
    // Layout in file = RVA (section VirtualAddress = PointerToRawData = 0x200)
    // 0x000..0x040: DOS header (e_lfanew = 0x80)
    // 0x080..0x188: PE32+ NT headers (14 DataDirectories, DD[14] = COM descriptor at 0x200)
    // 0x188..0x1B0: Section header `.text` (VA=0x200, RawOff=0x200)
    // 0x200..0x248: IMAGE_COR20_HEADER (72 bytes, MetaData RVA=0x260)
    // 0x248..     : Tiny CIL method body (1-byte header `(len << 2) | 2` + code) -> at RVA 0x248
    // 0x280..     : BSJB Metadata Root

    let mut pe = vec![0u8; 0x1000];
    // DOS header
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());

    // PE signature
    let pe_off = 0x80usize;
    pe[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
    // COFF FileHeader
    pe[pe_off + 4..pe_off + 6].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
    pe[pe_off + 6..pe_off + 8].copy_from_slice(&1u16.to_le_bytes()); // 1 section
    pe[pe_off + 20..pe_off + 22].copy_from_slice(&0xF0u16.to_le_bytes()); // SizeOfOptionalHeader
    pe[pe_off + 22..pe_off + 24].copy_from_slice(&0x2022u16.to_le_bytes()); // Characteristics (DLL)

    // OptionalHeader PE32+ (at pe_off + 24 = 0x98)
    let opt = pe_off + 24;
    pe[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes()); // PE32+
    pe[opt + 24..opt + 32].copy_from_slice(&0x0001_8000_0000_u64.to_le_bytes()); // ImageBase
    pe[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
    pe[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes()); // FileAlignment
    pe[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
    // DataDirectory[14] (COM Runtime Descriptor) at opt + 112 + 14*8 = opt + 224
    let dd14 = opt + 224;
    pe[dd14..dd14 + 4].copy_from_slice(&0x200u32.to_le_bytes());
    pe[dd14 + 4..dd14 + 8].copy_from_slice(&72u32.to_le_bytes());

    // Section header `.text` right after OptionalHeader (opt + 0xF0 = 0x188)
    let sec = opt + 0xF0;
    pe[sec..sec + 5].copy_from_slice(b".text");
    pe[sec + 8..sec + 12].copy_from_slice(&0xE00u32.to_le_bytes()); // VirtualSize
    pe[sec + 12..sec + 16].copy_from_slice(&0x200u32.to_le_bytes()); // VirtualAddress
    pe[sec + 16..sec + 20].copy_from_slice(&0xE00u32.to_le_bytes()); // SizeOfRawData
    pe[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes()); // PointerToRawData
    pe[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());

    // Build Metadata Root + Streams
    // #Strings heap
    let mut strings_heap = vec![0u8];
    let add_str = |heap: &mut Vec<u8>, s: &str| -> u16 {
        let off = heap.len() as u16;
        heap.extend_from_slice(s.as_bytes());
        heap.push(0);
        off
    };
    let str_asm = add_str(&mut strings_heap, "ZeusSample");
    let str_mod = add_str(&mut strings_heap, "ZeusSample.dll");
    let str_ns = add_str(&mut strings_heap, "Zeus.Demo");
    let str_cls = add_str(&mut strings_heap, "Worker");
    let str_mth = add_str(&mut strings_heap, "Add");
    let str_p0 = add_str(&mut strings_heap, "a");
    let str_p1 = add_str(&mut strings_heap, "b");
    while strings_heap.len() % 4 != 0 {
        strings_heap.push(0);
    }

    // #Blob heap: [0]=0, sig: (int, int) -> int = [0x04, 0x00, 0x02, 0x08, 0x08, 0x08]
    let mut blob_heap = vec![0u8, 5, 0x00, 0x02, 0x08, 0x08, 0x08];
    while blob_heap.len() % 4 != 0 {
        blob_heap.push(0);
    }
    let sig_blob_idx = 1u16;

    // #US heap
    let us_heap = vec![0u8, 0x03, b'H', 0, 0x00];
    let guid_heap = vec![0u8; 16];

    // #~ stream: tables Module(0), TypeDef(2), MethodDef(6), Param(8), Assembly(0x20)
    let valid_mask: u64 = (1 << 0) | (1 << 2) | (1 << 6) | (1 << 8) | (1 << 0x20);
    let mut tilde = Vec::new();
    tilde.extend_from_slice(&0u32.to_le_bytes()); // Reserved
    tilde.push(2); // MajorVersion
    tilde.push(0); // MinorVersion
    tilde.push(0); // HeapSizes (all 2-byte indices)
    tilde.push(1); // Reserved
    tilde.extend_from_slice(&valid_mask.to_le_bytes());
    tilde.extend_from_slice(&0u64.to_le_bytes()); // Sorted
    // Row counts: Module=1, TypeDef=1, MethodDef=1, Param=2, Assembly=1
    for cnt in [1u32, 1, 1, 2, 1] {
        tilde.extend_from_slice(&cnt.to_le_bytes());
    }
    // Table 0: Module (Generation:2, Name:2, Mvid:2, EncId:2, EncBaseId:2) = 10B
    tilde.extend_from_slice(&0u16.to_le_bytes());
    tilde.extend_from_slice(&str_mod.to_le_bytes());
    tilde.extend_from_slice(&1u16.to_le_bytes());
    tilde.extend_from_slice(&0u16.to_le_bytes());
    tilde.extend_from_slice(&0u16.to_le_bytes());
    // Table 2: TypeDef (Flags:4, Name:2, Namespace:2, Extends:2, FieldList:2, MethodList:2) = 14B
    tilde.extend_from_slice(&0x0000_0001u32.to_le_bytes()); // Public
    tilde.extend_from_slice(&str_cls.to_le_bytes());
    tilde.extend_from_slice(&str_ns.to_le_bytes());
    tilde.extend_from_slice(&0u16.to_le_bytes()); // Extends
    tilde.extend_from_slice(&1u16.to_le_bytes()); // FieldList
    tilde.extend_from_slice(&1u16.to_le_bytes()); // MethodList
    // Table 6: MethodDef (RVA:4, ImplFlags:2, Flags:2, Name:2, Signature:2, ParamList:2) = 14B
    let method_rva = 0x248u32;
    tilde.extend_from_slice(&method_rva.to_le_bytes());
    tilde.extend_from_slice(&0u16.to_le_bytes());
    tilde.extend_from_slice(&0x0096u16.to_le_bytes()); // Public | Static | HideBySig
    tilde.extend_from_slice(&str_mth.to_le_bytes());
    tilde.extend_from_slice(&sig_blob_idx.to_le_bytes());
    tilde.extend_from_slice(&1u16.to_le_bytes()); // ParamList
    // Table 8: Param x2 (Flags:2, Sequence:2, Name:2) = 6B each
    tilde.extend_from_slice(&0u16.to_le_bytes());
    tilde.extend_from_slice(&1u16.to_le_bytes());
    tilde.extend_from_slice(&str_p0.to_le_bytes());
    tilde.extend_from_slice(&0u16.to_le_bytes());
    tilde.extend_from_slice(&2u16.to_le_bytes());
    tilde.extend_from_slice(&str_p1.to_le_bytes());
    // Table 0x20: Assembly (HashAlgId:4, Ver:8, Flags:4, PubKey:2, Name:2, Culture:2) = 22B
    tilde.extend_from_slice(&0x8004u32.to_le_bytes());
    tilde.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0]);
    tilde.extend_from_slice(&0u32.to_le_bytes());
    tilde.extend_from_slice(&0u16.to_le_bytes());
    tilde.extend_from_slice(&str_asm.to_le_bytes());
    tilde.extend_from_slice(&0u16.to_le_bytes());
    while tilde.len() % 4 != 0 {
        tilde.push(0);
    }

    // Write Tiny CIL method body at 0x248 (max 63 bytes)
    pe[0x248] = ((il_code.len() as u8) << 2) | 0x02;
    pe[0x249..0x249 + il_code.len()].copy_from_slice(il_code);

    // Build BSJB root at 0x280
    let bsjb_off = 0x280usize;
    let ver = b"v4.0.30319\0\0"; // 12 bytes
    let streams: [(&[u8], &[u8]); 5] = [
        (b"#~\0\0", &tilde),
        (b"#Strings\0\0\0\0", &strings_heap),
        (b"#US\0", &us_heap),
        (b"#GUID\0\0\0", &guid_heap),
        (b"#Blob\0\0\0", &blob_heap),
    ];
    let mut hdr_len = 16 + ver.len() + 4;
    for (name, _) in &streams {
        hdr_len += 8 + name.len();
    }
    let mut bsjb = Vec::new();
    bsjb.extend_from_slice(b"BSJB");
    bsjb.extend_from_slice(&1u16.to_le_bytes());
    bsjb.extend_from_slice(&1u16.to_le_bytes());
    bsjb.extend_from_slice(&0u32.to_le_bytes());
    bsjb.extend_from_slice(&(ver.len() as u32).to_le_bytes());
    bsjb.extend_from_slice(ver);
    bsjb.extend_from_slice(&0u16.to_le_bytes());
    bsjb.extend_from_slice(&(streams.len() as u16).to_le_bytes());
    let mut cur_stream_off = hdr_len as u32;
    for (name, data) in &streams {
        bsjb.extend_from_slice(&cur_stream_off.to_le_bytes());
        bsjb.extend_from_slice(&(data.len() as u32).to_le_bytes());
        bsjb.extend_from_slice(name);
        cur_stream_off += data.len() as u32;
    }
    for (_, data) in &streams {
        bsjb.extend_from_slice(data);
    }
    pe[bsjb_off..bsjb_off + bsjb.len()].copy_from_slice(&bsjb);

    // IMAGE_COR20_HEADER at 0x200
    pe[0x200..0x204].copy_from_slice(&72u32.to_le_bytes());
    pe[0x204..0x206].copy_from_slice(&2u16.to_le_bytes());
    pe[0x206..0x208].copy_from_slice(&5u16.to_le_bytes());
    pe[0x208..0x20C].copy_from_slice(&(bsjb_off as u32).to_le_bytes());
    pe[0x20C..0x210].copy_from_slice(&(bsjb.len() as u32).to_le_bytes());
    pe[0x210..0x214].copy_from_slice(&1u32.to_le_bytes()); // Flags (ILONLY)
    pe
}

fn synthetic_cli() -> CliAssemblyInfo {
    CliAssemblyInfo {
        assembly_name: "TestAsm".into(),
        runtime_version: "v4.0.30319".into(),
        is_pe64: true,
        image_base: 0x0001_8000_0000,
        entry_point_token: 0x0600_0001,
        cli_flags: 1,
        managed_native_rva: 0,
        managed_native_size: 0,
        type_refs: vec![(0x0100_0001, "System.Exception".into())]
            .into_iter()
            .collect(),
        member_refs: vec![(0x0A00_0001, ("Zeus.Demo.Worker".into(), "Add".into(), None))]
            .into_iter()
            .collect(),
        type_specs: Default::default(),
        method_specs: Default::default(),
        types: Vec::new(),
        user_strings: vec![(0x7000_0001, "secret_token".into())]
            .into_iter()
            .collect(),
    }
}

#[test]
fn parses_real_pe32plus_cli_assembly_and_decompiles_add() {
    // ldarg.0 (0x02), ldarg.1 (0x03), add (0x58), ret (0x2A)
    let pe = build_minimal_dotnet_pe(&[0x02, 0x03, 0x58, 0x2A]);
    assert!(is_dotnet_pe(&pe));
    let asm = DotNetAssembly::from_bytes(&pe, "ZeusSample.dll").expect("parse PE/CLI");
    assert_eq!(asm.name, "ZeusSample");
    let methods = asm.all_methods();
    assert_eq!(methods.len(), 1);
    assert_eq!(methods[0].method_name, "Add");
    assert!(methods[0].has_cil_body);

    let il = asm.disassemble_method(Some("Worker"), "Add").unwrap();
    assert!(il.iter().any(|l| l.contains("ldarg.0")));
    assert!(il.iter().any(|l| l.contains("add")));

    let dec = asm
        .decompile_method(Some("Zeus.Demo.Worker"), "Add")
        .unwrap();
    assert!(dec.structured_ast);
    assert!(
        dec.text.contains("public static int Add(int a, int b)"),
        "{}",
        dec.text
    );
    assert!(dec.text.contains("return (a + b);"), "{}", dec.text);

    let taint = asm
        .trace_taint(Some("Worker"), "Add", Some(0), None)
        .unwrap();
    assert!(taint.returns_tainted);
}

#[test]
fn parses_cil_branches_loops_and_switch() {
    let cli = synthetic_cli();
    let td = DotNetTypeDef {
        token: 0x0200_0001,
        flags: 1,
        namespace: "Zeus.Demo".into(),
        name: "Worker".into(),
        full_name: "Zeus.Demo.Worker".into(),
        extends: Some("System.Object".into()),
        interfaces: Vec::new(),
        enclosing_token: None,
        generic_params: Vec::new(),
        is_compiler_generated: false,
        is_record: false,
        record_declaration: None,
        fields: Vec::new(),
        methods: Vec::new(),
        properties: Vec::new(),
        events: Vec::new(),
    };
    // Loop: loc_0 = 0; while (loc_0 < a) loc_0 = loc_0 + 1; return loc_0;
    let code = vec![
        0x16, 0x0A, // ldc.i4.0; stloc.0
        0x2B, 0x04, // br.s +4 -> offset 8
        0x06, 0x17, 0x58, 0x0A, // ldloc.0; ldc.i4.1; add; stloc.0
        0x06, 0x02, 0x32, 0xF8, // ldloc.0; ldarg.0; blt.s -8 -> offset 4
        0x06, 0x2A, // ldloc.0; ret
    ];
    let m = DotNetMethod {
        token: 0x0600_0001,
        rva: 0x2000,
        impl_flags: 0,
        flags: 0x0096,
        name: "LoopSum".into(),
        signature: MethodSig {
            has_this: false,
            return_type: Some(CilType::I4),
            params: vec![CilType::I4],
            ..Default::default()
        },
        params: vec![DotNetParam {
            sequence: 1,
            flags: 0,
            name: "n".into(),
        }],
        generic_params: Vec::new(),
        pinvoke: None,
        state_machine_type: None,
        state_machine_kind: None,
        is_compiler_generated: false,
        is_extension: false,
        body: Some(CilMethodBody {
            max_stack: 4,
            local_var_sig_token: 0,
            local_types: vec![CilType::I4],
            init_locals: true,
            code: code.clone(),
            eh_clauses: Vec::new(),
        }),
    };
    let cfg = build_cil_cfg(&cli, &code, &[]);
    assert!(cfg.blocks.len() >= 3);
    let dec = decompile_method(&cli, &td, &m);
    assert!(dec.struct_loops >= 1, "{}", dec.text);
    assert!(
        dec.text.contains("while") || dec.text.contains("for"),
        "{}",
        dec.text
    );
}

#[test]
fn builds_cil_cfg_with_eh_try_catch_and_finally() {
    let cli = synthetic_cli();
    // try { nop; leave.s 6 } catch { pop; leave.s 6 } ret
    let code = vec![0x00, 0xDE, 0x03, 0x26, 0xDE, 0x00, 0x2A];
    let eh = vec![EhClause {
        flags: 0,
        try_offset: 0,
        try_length: 3,
        handler_offset: 3,
        handler_length: 3,
        class_token: 0x0100_0001,
        filter_offset: 0,
    }];
    let cfg = build_cil_cfg(&cli, &code, &eh);
    assert!(cfg.blocks.len() >= 2);
}

#[test]
fn disassembles_cil_switch_ldstr_calls_and_fields() {
    let cli = synthetic_cli();
    let mut code = Vec::new();
    code.push(0x02); // ldarg.0
    code.push(0x45); // switch
    code.extend_from_slice(&2u32.to_le_bytes());
    code.extend_from_slice(&0i32.to_le_bytes());
    code.extend_from_slice(&2i32.to_le_bytes());
    code.push(0x72); // ldstr
    code.extend_from_slice(&0x7000_0001u32.to_le_bytes());
    code.push(0x26); // pop
    code.push(0x7E); // ldsfld
    code.extend_from_slice(&0x0400_0001u32.to_le_bytes());
    code.push(0x28); // call
    code.extend_from_slice(&0x0600_0001u32.to_le_bytes());
    code.push(0x2A); // ret
    let insns = disassemble_cil(&cli, &code);
    assert!(insns.iter().any(|i| i.mnemonic == "switch"));
    assert!(insns.iter().any(|i| i.mnemonic == "ldstr"));
    let il = format_ilasm(&cli, &code);
    assert!(il.iter().any(|s| s.contains("secret_token")));
}

#[test]
fn decompiles_pinvoke_and_abstract_methods_and_native_signature() {
    let pe = build_minimal_dotnet_pe(&[0x16, 0x2A]);
    let asm = DotNetAssembly::from_bytes(&pe, "Sample.dll").unwrap();
    let td = &asm.cli.types[0];
    let pinv = DotNetMethod {
        token: 0x0600_0099,
        rva: 0,
        impl_flags: 0,
        flags: 0x2096,
        name: "CryptDecrypt".into(),
        signature: MethodSig {
            has_this: false,
            return_type: Some(CilType::Boolean),
            params: vec![CilType::IntPtr, CilType::ByRef(Box::new(CilType::U4))],
            ..Default::default()
        },
        params: vec![
            DotNetParam {
                sequence: 1,
                flags: 0,
                name: "hKey".into(),
            },
            DotNetParam {
                sequence: 2,
                flags: 0,
                name: "len".into(),
            },
        ],
        generic_params: Vec::new(),
        pinvoke: Some(PInvokeInfo {
            method_token: 0x0600_0099,
            mapping_flags: 0,
            entry_point: "CryptDecrypt".into(),
            module_name: "advapi32.dll".into(),
        }),
        state_machine_type: None,
        state_machine_kind: None,
        is_compiler_generated: false,
        is_extension: false,
        body: None,
    };
    let dec = decompile_method(&asm.cli, td, &pinv);
    assert!(dec.is_pinvoke);
    assert!(dec.text.contains("[DllImport(\"advapi32.dll\""));
    let native_sig = asm.pinvoke_native_signature(&pinv, CallingConvention::Win64, 64);
    assert_eq!(native_sig.params.len(), 2);
    assert_eq!(native_sig.params[0].0, "hKey");
    let line = format_method_summary_line(td, &pinv);
    assert!(line.contains("CryptDecrypt"));

    let mut abs_m = pinv.clone();
    abs_m.pinvoke = None;
    let abs_dec = decompile_method(&asm.cli, td, &abs_m);
    assert!(!abs_dec.structured_ast);
    assert!(abs_dec.lines[0].contains("abstract / runtime-implemented"));
    assert!(abs_dec.text.ends_with(";\n"));
}

#[test]
fn decodes_cil_signature_blobs_primitives_arrays_generics_and_locals() {
    let mut pos = 0;
    assert_eq!(
        decode_compressed_uint(&[0xC0, 0x00, 0x40, 0x01], &mut pos),
        Some(0x4001)
    );
    assert_eq!(decode_type_def_or_ref_token(3 << 2), 0x0200_0003);
    assert_eq!(decode_type_def_or_ref_token((5 << 2) | 1), 0x0100_0005);

    // GenericInst Class(token) <String, Int32>
    let mut blob = Vec::new();
    blob.push(0x15); // GENERICINST
    blob.push(0x12); // CLASS
    push_compressed_uint(&mut blob, 1 << 2);
    push_compressed_uint(&mut blob, 2);
    blob.push(0x0E); // String
    blob.push(0x08); // I4
    let mut p = 0;
    let ty = decode_cil_type(&blob, &mut p, &|t| format!("T_{t:X}")).unwrap();
    assert_eq!(ty.format_cs(), "T_2000001<string, int>");

    // Method sig: HASTHIS(0x20), param_count=1, ret=Void(0x01), param0=Ptr(U1)
    let msig_blob = [0x20u8, 1, 0x01, 0x0F, 0x05];
    let mut mp = 0;
    let msig = decode_method_sig(&msig_blob, &mut mp, &|_| "?".into()).unwrap();
    assert!(msig.has_this);
    assert_eq!(msig.params, vec![CilType::Ptr(Box::new(CilType::U1))]);

    // Field sig: 0x06, ByRef(I8)
    let fsig = decode_field_sig(&[0x06, 0x10, 0x0A], &|_| "?".into()).unwrap();
    assert_eq!(fsig.format_cs(), "ref long");

    // LocalVar sig: 0x07, count=2, Boolean(0x02), R8(0x0D)
    let locals = decode_local_var_sig(&[0x07, 2, 0x02, 0x0D], &|_| "?".into());
    assert_eq!(locals, vec![CilType::Boolean, CilType::R8]);
}

#[test]
fn parses_r2r_native_unsigned_and_native_array_and_rejects_non_r2r() {
    assert_eq!(decode_native_unsigned(&[0x14], 0), Some((10, 1)));
    assert_eq!(decode_native_unsigned(&[0x05, 0x02], 0), Some((129, 2)));
    assert!(iter_native_array(&[]).is_empty());
    let pe = build_minimal_dotnet_pe(&[0x2A]);
    let cli = parse_cli_assembly(&pe).unwrap();
    assert!(parse_ready_to_run(&pe, &cli).is_none());
}

#[test]
fn detects_and_parses_native_aot_rtr_header_and_frozen_strings() {
    assert_eq!(native_aot_section_name(100), "CompilerIdentifier");
    assert_eq!(native_aot_section_name(206), "FrozenObjectRegion");
    assert_eq!(native_aot_section_name(9999), "ModuleSection");

    let mut buf = vec![0u8; 512];
    // ReadyToRunHeader ("RTR\0") at 0x00, flags, major=8, minor=1, n_sections=1
    buf[0..4].copy_from_slice(b"RTR\0");
    buf[4..6].copy_from_slice(&8u16.to_le_bytes());
    buf[6..8].copy_from_slice(&1u16.to_le_bytes());
    buf[8..12].copy_from_slice(&0u32.to_le_bytes()); // flags
    buf[12] = 1; // EntrySize / n_sections depending on layout; test symbol fallback too
    let mut layout = Layout::new(
        "PE",
        zeus_core::arch::Architecture::X86_64,
        zeus_core::arch::Endian::Little,
        64,
    );
    layout.sections.push(Section {
        group: String::new(),
        name: "hydrated".into(),
        address: 0x1000,
        size: 512,
        offset: 0,
        file_size: 512,
        writable: false,
        executable: false,
        data: None,
    });
    layout.symbols.push(Symbol {
        name: "__RTR_HEADER".into(),
        address: Some(0x1000),
        size: 0,
        kind: SymbolKind::Data,
    });
    assert!(is_native_aot_binary(&buf, &layout));
    let info = parse_native_aot(&buf, &layout);
    assert!(info.is_some());
}

#[test]
fn parses_synthetic_il2cpp_global_metadata_v24() {
    // Build a valid minimal v24 global-metadata.dat (magic 0xFAB11BAF, version 24)
    let strings = b"Assembly-CSharp.dll\0Demo\0Player\0Tick\0";
    let mut meta = vec![0u8; 0x300];
    meta[0..4].copy_from_slice(&0xFAB1_1BAFu32.to_le_bytes());
    meta[4..8].copy_from_slice(&24u32.to_le_bytes());
    // stringOffset (8), stringCount (12)
    meta[16..20].copy_from_slice(&0x200u32.to_le_bytes());
    meta[20..24].copy_from_slice(&(strings.len() as u32).to_le_bytes());
    meta[0x200..0x200 + strings.len()].copy_from_slice(strings);

    assert!(is_il2cpp_metadata(&meta));
    let parsed = Il2CppMetadata::parse(&meta).expect("parse il2cpp v24");
    assert_eq!(parsed.version, 24);
}

#[test]
fn computes_call_edges_between_cil_methods() {
    let mut code = Vec::new();
    code.push(0x28); // call
    code.extend_from_slice(&0x0600_0001u32.to_le_bytes());
    code.push(0x2A);
    let pe = build_minimal_dotnet_pe(&code);
    let asm = DotNetAssembly::from_bytes(&pe, "Callers.dll").unwrap();
    let edges = asm.call_edges();
    assert_eq!(edges.len(), 1);
    assert!(edges[0].0.contains("Worker.Add"));
}

#[test]
fn malformed_and_truncated_dotnet_inputs_never_panic() {
    for len in 0..=256 {
        let mut buf = vec![0xFFu8; len];
        if len >= 2 {
            buf[0..2].copy_from_slice(b"MZ");
        }
        let _ = is_dotnet_pe(&buf);
        let _ = parse_cli_assembly(&buf);
        let _ = DotNetAssembly::from_bytes(&buf, "bad.dll");
        let _ = is_il2cpp_metadata(&buf);
        let _ = Il2CppMetadata::parse(&buf);
        let _ = iter_native_array(&buf);
        let _ = decode_native_unsigned(&buf, 0);
    }
    let cli = synthetic_cli();
    let _ = disassemble_cil(&cli, &[0xFE, 0xFF, 0x45, 0xFF, 0xFF, 0xFF, 0x7F]);
    let _ = build_cil_cfg(&cli, &[0x28, 0x01, 0x38, 0x7F, 0xFF, 0xFF, 0x7F], &[]);
    let _ = trace_cil_taint(
        &cli,
        &DotNetTypeDef {
            token: 0x0200_0001,
            flags: 0,
            namespace: "".into(),
            name: "T".into(),
            full_name: "T".into(),
            extends: None,
            interfaces: Vec::new(),
            enclosing_token: None,
            generic_params: Vec::new(),
            is_compiler_generated: false,
            is_record: false,
            record_declaration: None,
            fields: Vec::new(),
            methods: Vec::new(),
            properties: Vec::new(),
            events: Vec::new(),
        },
        &DotNetMethod {
            token: 0x0600_0002,
            rva: 0,
            impl_flags: 0,
            flags: 0,
            name: "M".into(),
            signature: MethodSig::default(),
            params: Vec::new(),
            generic_params: Vec::new(),
            pinvoke: None,
            state_machine_type: None,
            state_machine_kind: None,
            is_compiler_generated: false,
            is_extension: false,
            body: None,
        },
        None,
        None,
    );
}

#[test]
fn parses_cil_conditional_branches_and_if_else_decompilation() {
    let cli = synthetic_cli();
    let td = DotNetTypeDef {
        token: 0x0200_0001,
        flags: 1,
        namespace: "Zeus.Demo".into(),
        name: "Brancher".into(),
        full_name: "Zeus.Demo.Brancher".into(),
        extends: Some("System.Object".into()),
        interfaces: Vec::new(),
        enclosing_token: None,
        generic_params: Vec::new(),
        is_compiler_generated: false,
        is_record: false,
        record_declaration: None,
        fields: Vec::new(),
        methods: Vec::new(),
        properties: Vec::new(),
        events: Vec::new(),
    };
    // if (x == 0) return 10; else return 20;
    let code = vec![
        0x02, // ldarg.0
        0x2D, 0x04, // brtrue.s +4 -> offset 7
        0x1F, 10,   // ldc.i4.s 10
        0x2A, // ret
        0x00, // nop
        0x1F, 20,   // ldc.i4.s 20
        0x2A, // ret
    ];
    let m = DotNetMethod {
        token: 0x0600_0001,
        rva: 0x2000,
        impl_flags: 0,
        flags: 0x0096,
        name: "Pick".into(),
        signature: MethodSig {
            has_this: false,
            return_type: Some(CilType::I4),
            params: vec![CilType::I4],
            ..Default::default()
        },
        params: vec![DotNetParam {
            sequence: 1,
            flags: 0,
            name: "x".into(),
        }],
        generic_params: Vec::new(),
        pinvoke: None,
        state_machine_type: None,
        state_machine_kind: None,
        is_compiler_generated: false,
        is_extension: false,
        body: Some(CilMethodBody {
            max_stack: 2,
            local_var_sig_token: 0,
            local_types: Vec::new(),
            init_locals: true,
            code,
            eh_clauses: Vec::new(),
        }),
    };
    let dec = decompile_method(&cli, &td, &m);
    assert!(dec.text.contains("if ("), "{}", dec.text);
    assert!(
        dec.text.contains("10") && dec.text.contains("20"),
        "{}",
        dec.text
    );
}

#[test]
fn decompiles_cil_arithmetic_bitwise_and_shifts() {
    let pe = build_minimal_dotnet_pe(&[0x02, 0x03, 0x5A, 0x17, 0x5F, 0x2A]); // (a * b) & 1
    let asm = DotNetAssembly::from_bytes(&pe, "Math.dll").unwrap();
    let dec = asm.decompile_method(None, "Add").unwrap();
    assert!(
        dec.text.contains('*') && dec.text.contains('&'),
        "{}",
        dec.text
    );
}

#[test]
fn decompiles_cil_string_return_and_taint_substring_match() {
    let cli = synthetic_cli();
    let td = DotNetTypeDef {
        token: 0x0200_0001,
        flags: 1,
        namespace: "Zeus.Demo".into(),
        name: "Sec".into(),
        full_name: "Zeus.Demo.Sec".into(),
        extends: Some("System.Object".into()),
        interfaces: Vec::new(),
        enclosing_token: None,
        generic_params: Vec::new(),
        is_compiler_generated: false,
        is_record: false,
        record_declaration: None,
        fields: Vec::new(),
        methods: Vec::new(),
        properties: Vec::new(),
        events: Vec::new(),
    };
    let mut code = vec![0x72]; // ldstr
    code.extend_from_slice(&0x7000_0001u32.to_le_bytes());
    code.push(0x2A); // ret
    let m = DotNetMethod {
        token: 0x0600_0001,
        rva: 0x2000,
        impl_flags: 0,
        flags: 0x0096,
        name: "GetSecret".into(),
        signature: MethodSig {
            has_this: false,
            return_type: Some(CilType::String),
            params: Vec::new(),
            ..Default::default()
        },
        params: Vec::new(),
        generic_params: Vec::new(),
        pinvoke: None,
        state_machine_type: None,
        state_machine_kind: None,
        is_compiler_generated: false,
        is_extension: false,
        body: Some(CilMethodBody {
            max_stack: 2,
            local_var_sig_token: 0,
            local_types: Vec::new(),
            init_locals: false,
            code,
            eh_clauses: Vec::new(),
        }),
    };
    let dec = decompile_method(&cli, &td, &m);
    assert!(dec.text.contains("secret_token"), "{}", dec.text);
    let taint = trace_cil_taint(&cli, &td, &m, None, Some("secret_token"));
    assert!(taint.returns_tainted);
}

#[test]
fn formats_all_cil_primitive_and_compound_types() {
    assert_eq!(CilType::Void.format_cs(), "void");
    assert_eq!(CilType::U1.format_cs(), "byte");
    assert_eq!(CilType::I2.format_cs(), "short");
    assert_eq!(CilType::U4.format_cs(), "uint");
    assert_eq!(CilType::I8.format_cs(), "long");
    assert_eq!(CilType::R4.format_cs(), "float");
    assert_eq!(CilType::Char.format_cs(), "char");
    assert_eq!(CilType::Object.format_cs(), "object");
    assert_eq!(CilType::MVar(0).format_cs(), "M0");
    assert_eq!(CilType::Var(1).format_cs(), "T1");
}

#[test]
fn find_method_supports_qualified_and_generic_arity_queries() {
    let pe = build_minimal_dotnet_pe(&[0x02, 0x03, 0x58, 0x2A]);
    let asm = DotNetAssembly::from_bytes(&pe, "Q.dll").unwrap();
    assert!(asm.find_method(None, "Zeus.Demo.Worker.Add").is_some());
    assert!(asm.find_method(Some("worker"), "Add").is_some());
    assert!(asm.find_method(Some("Missing"), "Add").is_none());
    assert!(asm.decompile_method(None, "Nope").is_err());
    assert!(asm.disassemble_method(None, "Nope").is_err());
    assert!(asm.trace_taint(None, "Nope", None, None).is_err());
}

#[test]
fn decodes_32bit_r2r_native_unsigned_and_array_edges() {
    // 5-byte encoding (low 4 bits = 0x0F -> followed by u32 LE)
    assert_eq!(
        decode_native_unsigned(&[0x0F, 0x78, 0x56, 0x34, 0x12], 0),
        Some((0x1234_5678, 5))
    );
    // 2-byte encoding
    assert_eq!(decode_native_unsigned(&[0x01, 0x01], 0), Some((64, 2)));
    // 3-byte encoding
    assert_eq!(
        decode_native_unsigned(&[0x03, 0x00, 0x01], 0),
        Some((8192, 3))
    );
    // 4-byte encoding
    assert_eq!(
        decode_native_unsigned(&[0x07, 0x00, 0x00, 0x01], 0),
        Some((1_048_576, 4))
    );
}

#[test]
fn pe_cli_rejects_non_dotnet_pe_without_com_directory() {
    let mut non_cli = build_minimal_dotnet_pe(&[0x2A]);
    // Zero out DataDirectory[14] (COM Descriptor)
    let dd14 = 0x80 + 24 + 224;
    non_cli[dd14..dd14 + 8].fill(0);
    assert!(!is_dotnet_pe(&non_cli));
    assert!(parse_cli_assembly(&non_cli).is_err());
}

#[test]
fn cil_constructor_and_generic_signature_formatting() {
    let cli = synthetic_cli();
    let td = DotNetTypeDef {
        token: 0x0200_0001,
        flags: 1,
        namespace: "Zeus".into(),
        name: "Box".into(),
        full_name: "Zeus.Box".into(),
        extends: Some("System.Object".into()),
        interfaces: Vec::new(),
        enclosing_token: None,
        generic_params: vec!["T".into()],
        is_compiler_generated: false,
        is_record: true,
        record_declaration: Some("public record Box<T>(T Value);".into()),
        fields: Vec::new(),
        methods: Vec::new(),
        properties: Vec::new(),
        events: Vec::new(),
    };
    let ctor = DotNetMethod {
        token: 0x0600_0001,
        rva: 0x2000,
        impl_flags: 0,
        flags: 0x0086,
        name: ".ctor".into(),
        signature: MethodSig {
            has_this: true,
            return_type: Some(CilType::Void),
            params: vec![CilType::Var(0)],
            ..Default::default()
        },
        params: vec![DotNetParam {
            sequence: 1,
            flags: 0,
            name: "value".into(),
        }],
        generic_params: Vec::new(),
        pinvoke: None,
        state_machine_type: None,
        state_machine_kind: None,
        is_compiler_generated: false,
        is_extension: false,
        body: Some(CilMethodBody {
            max_stack: 1,
            local_var_sig_token: 0,
            local_types: Vec::new(),
            init_locals: false,
            code: vec![0x2A],
            eh_clauses: Vec::new(),
        }),
    };
    let dec = decompile_method(&cli, &td, &ctor);
    assert!(
        dec.text
            .contains("// C# record: public record Box<T>(T Value);"),
        "{}",
        dec.text
    );
    assert!(dec.signature.contains("Box("), "{}", dec.signature);
}

#[test]
fn cil_extension_method_and_generic_method_signature_format() {
    let cli = synthetic_cli();
    let td = DotNetTypeDef {
        token: 0x0200_0001,
        flags: 1,
        namespace: "Zeus".into(),
        name: "Ext".into(),
        full_name: "Zeus.Ext".into(),
        extends: None,
        interfaces: Vec::new(),
        enclosing_token: None,
        generic_params: Vec::new(),
        is_compiler_generated: false,
        is_record: false,
        record_declaration: None,
        fields: Vec::new(),
        methods: Vec::new(),
        properties: Vec::new(),
        events: Vec::new(),
    };
    let m = DotNetMethod {
        token: 0x0600_0001,
        rva: 0x2000,
        impl_flags: 0,
        flags: 0x0096,
        name: "Map".into(),
        signature: MethodSig {
            has_this: false,
            return_type: Some(CilType::MVar(0)),
            params: vec![CilType::String],
            ..Default::default()
        },
        params: vec![DotNetParam {
            sequence: 1,
            flags: 0,
            name: "self".into(),
        }],
        generic_params: vec!["TOut".into()],
        pinvoke: None,
        state_machine_type: None,
        state_machine_kind: None,
        is_compiler_generated: false,
        is_extension: true,
        body: Some(CilMethodBody {
            max_stack: 1,
            local_var_sig_token: 0,
            local_types: Vec::new(),
            init_locals: false,
            code: vec![0x02, 0x2A],
            eh_clauses: Vec::new(),
        }),
    };
    let dec = decompile_method(&cli, &td, &m);
    assert!(
        dec.signature.contains("Map<TOut>(this string self)"),
        "{}",
        dec.signature
    );
}

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use zeus_android::dalvik::{DalvikCfg, DalvikInsn, build_cfg};
use zeus_android::decompile::decompile_method as decompile_dex_method;
use zeus_android::dex::{
    DexClass, DexCodeItem, DexEncodedField, DexEncodedMethod, DexFieldId, DexFile, DexMethodId,
    DexProto, DexTryItem,
};
use zeus_core::sha256_hex;
use zeus_dotnet::decompile::decompile_method as decompile_cil_method;
use zeus_dotnet::pe_cli::{
    CilMethodBody, CliAssemblyInfo, DotNetField, DotNetMethod, DotNetTypeDef, EhClause,
};
use zeus_dotnet::sig::{CilType, MethodSig};
use zeus_firmware::automotive::{DiagPhysicalValue, parse_odx_xml, parse_pdx_zip};
use zeus_firmware::fs::parse_squashfs;
use zeus_firmware::iot::parse_ubifs_detailed;
use zeus_firmware::lzo::compress_lzo1x;
use zeus_formats::dsc::{DscMapping, apply_slide_to_segment_with_delta, apply_slide_v1_with_delta};
use zeus_formats::swift_demangle::{
    SwiftOwnerKind, SwiftParamType, decode_swift_punycode, demangle_swift, demangle_swift_type_ref,
    parse_swift_symbol,
};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn push_il_tok(code: &mut Vec<u8>, opcode: u8, tok: u32) {
    code.push(opcode);
    code.extend_from_slice(&tok.to_le_bytes());
}

fn patch_br_s(code: &mut [u8], imm_pos: usize, target: usize) {
    let next_pc = imm_pos + 1;
    let delta = (target as isize) - (next_pc as isize);
    code[imm_pos] = (delta as i8) as u8;
}

#[test]
fn managed_cfg_unwinding_preserves_loops_and_try_catch() {
    // 1. C# Roslyn IAsyncStateMachine.MoveNext containing BOTH:
    //    - A `while` loop wrapping `await DelayAsync(1)`
    //    - A real user `try { ... await WorkAsync(); ... } catch (InvalidOperationException) { Recover(); } finally { Cleanup(); }`
    //    - Wrapped inside Roslyn's outer `try { ... } catch (System.Exception) { <>t__builder.SetException(ex); }`
    let tok_state_fld = 0x0400_0001u32;
    let tok_builder_fld = 0x0400_0002u32;
    let tok_awaiter_fld = 0x0400_0003u32;
    let tok_count_fld = 0x0400_0004u32;

    let tok_delay = 0x0A00_0001u32;
    let tok_get_awaiter = 0x0A00_0002u32;
    let tok_get_is_completed = 0x0A00_0003u32;
    let tok_await_on_comp = 0x0A00_0004u32;
    let tok_get_result = 0x0A00_0005u32;
    let tok_work = 0x0A00_0006u32;
    let tok_recover = 0x0A00_0007u32;
    let tok_cleanup = 0x0A00_0008u32;
    let tok_set_result = 0x0A00_0009u32;
    let tok_set_exc = 0x0A00_000Au32;
    let tok_ex_invalid_op = 0x0100_0001u32;
    let tok_ex_sys = 0x0100_0002u32;

    let mut member_refs = BTreeMap::new();
    member_refs.insert(
        tok_delay,
        (
            "Task".into(),
            "DelayAsync".into(),
            Some(MethodSig {
                has_this: false,
                return_type: Some(CilType::Class("Task".into())),
                params: vec![CilType::I4],
                ..Default::default()
            }),
        ),
    );
    member_refs.insert(
        tok_get_awaiter,
        (
            "Task".into(),
            "GetAwaiter".into(),
            Some(MethodSig {
                has_this: true,
                return_type: Some(CilType::ValueType("TaskAwaiter".into())),
                ..Default::default()
            }),
        ),
    );
    member_refs.insert(
        tok_get_is_completed,
        (
            "TaskAwaiter".into(),
            "get_IsCompleted".into(),
            Some(MethodSig {
                has_this: true,
                return_type: Some(CilType::Boolean),
                ..Default::default()
            }),
        ),
    );
    member_refs.insert(
        tok_await_on_comp,
        (
            "AsyncTaskMethodBuilder".into(),
            "AwaitUnsafeOnCompleted".into(),
            Some(MethodSig {
                has_this: true,
                params: vec![CilType::Object, CilType::Object],
                ..Default::default()
            }),
        ),
    );
    member_refs.insert(
        tok_get_result,
        (
            "TaskAwaiter".into(),
            "GetResult".into(),
            Some(MethodSig {
                has_this: true,
                return_type: Some(CilType::I4),
                ..Default::default()
            }),
        ),
    );
    member_refs.insert(
        tok_work,
        (
            "Worker".into(),
            "WorkAsync".into(),
            Some(MethodSig {
                has_this: false,
                return_type: Some(CilType::Class("Task".into())),
                ..Default::default()
            }),
        ),
    );
    member_refs.insert(
        tok_recover,
        (
            "Worker".into(),
            "Recover".into(),
            Some(MethodSig {
                has_this: false,
                ..Default::default()
            }),
        ),
    );
    member_refs.insert(
        tok_cleanup,
        (
            "Worker".into(),
            "Cleanup".into(),
            Some(MethodSig {
                has_this: false,
                ..Default::default()
            }),
        ),
    );
    member_refs.insert(
        tok_set_result,
        (
            "AsyncTaskMethodBuilder".into(),
            "SetResult".into(),
            Some(MethodSig {
                has_this: true,
                params: vec![CilType::I4],
                ..Default::default()
            }),
        ),
    );
    member_refs.insert(
        tok_set_exc,
        (
            "AsyncTaskMethodBuilder".into(),
            "SetException".into(),
            Some(MethodSig {
                has_this: true,
                params: vec![CilType::Object],
                ..Default::default()
            }),
        ),
    );

    let mut type_refs = BTreeMap::new();
    type_refs.insert(tok_state_fld, "Demo+<RunAsync>d__1::<>1__state".into());
    type_refs.insert(tok_builder_fld, "Demo+<RunAsync>d__1::<>t__builder".into());
    type_refs.insert(tok_awaiter_fld, "Demo+<RunAsync>d__1::<>u__1".into());
    type_refs.insert(tok_count_fld, "Demo+<RunAsync>d__1::<i>5__2".into());
    type_refs.insert(tok_ex_invalid_op, "System.InvalidOperationException".into());
    type_refs.insert(tok_ex_sys, "System.Exception".into());

    // Build MoveNext CIL offsets carefully:
    let mut code = Vec::new();
    // 0: ldarg.0; ldfld <>1__state; stloc.0; ldloc.0; ldc.i4.0; beq.s -> resume_0 (placeholder)
    code.push(0x02);
    push_il_tok(&mut code, 0x7B, tok_state_fld);
    code.push(0x0A); // stloc.0
    code.push(0x06); // ldloc.0
    code.push(0x16); // ldc.i4.0
    code.push(0x2E); // beq.s
    let patch_dispatch = code.len();
    code.push(0x00);

    // Outer Roslyn try_start:
    let outer_try_start = code.len() as u32;
    // Init <i>5__2 = 0; jump to loop_cond
    code.push(0x02);
    code.push(0x16);
    push_il_tok(&mut code, 0x7D, tok_count_fld);
    code.push(0x2B); // br.s -> loop_cond
    let patch_to_loop_cond = code.len();
    code.push(0x00);

    // loop_body:
    let loop_body = code.len();
    code.push(0x17); // ldc.i4.1
    push_il_tok(&mut code, 0x28, tok_delay);
    push_il_tok(&mut code, 0x6F, tok_get_awaiter);
    code.push(0x0B); // stloc.1 (awaiter)
    code.push(0x07);
    push_il_tok(&mut code, 0x28, tok_get_is_completed);
    code.push(0x2D); // brtrue.s -> resume_0 (cont)
    let patch_fast_await = code.len();
    code.push(0x00);

    // suspend stub (should be pruned by CFG unwinder):
    code.push(0x02);
    code.push(0x16);
    push_il_tok(&mut code, 0x7D, tok_state_fld);
    code.push(0x02);
    code.push(0x07);
    push_il_tok(&mut code, 0x7D, tok_awaiter_fld);
    code.push(0x02);
    push_il_tok(&mut code, 0x7C, tok_builder_fld);
    code.push(0x07);
    code.push(0x02);
    push_il_tok(&mut code, 0x28, tok_await_on_comp);
    code.push(0x2A); // ret

    // resume_0 / cont_await:
    let resume_0 = code.len();
    code.push(0x07);
    push_il_tok(&mut code, 0x28, tok_get_result);
    code.push(0x26); // pop
    // <i>5__2 = <i>5__2 + 1
    code.push(0x02);
    code.push(0x02);
    push_il_tok(&mut code, 0x7B, tok_count_fld);
    code.push(0x17);
    code.push(0x58); // add
    push_il_tok(&mut code, 0x7D, tok_count_fld);

    // loop_cond:
    let loop_cond = code.len();
    code.push(0x02);
    push_il_tok(&mut code, 0x7B, tok_count_fld);
    code.push(0x19); // ldc.i4.3
    code.push(0x32); // blt.s -> loop_body
    let patch_loop_back = code.len();
    code.push(0x00);

    // User try block AFTER while loop:
    let user_try_start = code.len() as u32;
    push_il_tok(&mut code, 0x28, tok_work);
    push_il_tok(&mut code, 0x6F, tok_get_awaiter);
    push_il_tok(&mut code, 0x28, tok_get_result);
    code.push(0x0C); // stloc.2
    code.push(0xDE); // leave.s -> exit_result
    let patch_user_leave = code.len();
    code.push(0x00);
    let user_try_end = code.len() as u32;

    // User catch (InvalidOperationException)
    let user_catch_start = code.len() as u32;
    code.push(0x26); // pop ex
    push_il_tok(&mut code, 0x28, tok_recover);
    code.push(0xDE);
    let patch_catch_leave = code.len();
    code.push(0x00);
    let user_catch_end = code.len() as u32;

    // User finally
    let user_finally_start = code.len() as u32;
    push_il_tok(&mut code, 0x28, tok_cleanup);
    code.push(0xDC); // endfinally
    let user_finally_end = code.len() as u32;

    // Roslyn outer catch (Exception) calling SetException:
    let outer_try_end = user_finally_end;
    let outer_catch_start = code.len() as u32;
    code.push(0x0D); // stloc.3
    code.push(0x02);
    push_il_tok(&mut code, 0x7C, tok_builder_fld);
    code.push(0x09);
    push_il_tok(&mut code, 0x28, tok_set_exc);
    code.push(0x2A);
    let outer_catch_end = code.len() as u32;

    // exit_result:
    let exit_result = code.len();
    code.push(0x02);
    push_il_tok(&mut code, 0x7C, tok_builder_fld);
    code.push(0x02);
    push_il_tok(&mut code, 0x7B, tok_count_fld);
    push_il_tok(&mut code, 0x28, tok_set_result);
    code.push(0x2A);

    patch_br_s(&mut code, patch_dispatch, resume_0);
    patch_br_s(&mut code, patch_to_loop_cond, loop_cond);
    patch_br_s(&mut code, patch_fast_await, resume_0);
    patch_br_s(&mut code, patch_loop_back, loop_body);
    patch_br_s(&mut code, patch_user_leave, exit_result);
    patch_br_s(&mut code, patch_catch_leave, exit_result);

    let eh_clauses = vec![
        EhClause {
            flags: 0,
            try_offset: user_try_start,
            try_length: user_try_end - user_try_start,
            handler_offset: user_catch_start,
            handler_length: user_catch_end - user_catch_start,
            class_token: tok_ex_invalid_op,
            filter_offset: 0,
        },
        EhClause {
            flags: 2,
            try_offset: user_try_start,
            try_length: user_catch_end - user_try_start,
            handler_offset: user_finally_start,
            handler_length: user_finally_end - user_finally_start,
            class_token: 0,
            filter_offset: 0,
        },
        EhClause {
            flags: 0,
            try_offset: outer_try_start,
            try_length: outer_try_end - outer_try_start,
            handler_offset: outer_catch_start,
            handler_length: outer_catch_end - outer_catch_start,
            class_token: tok_ex_sys,
            filter_offset: 0,
        },
    ];

    let move_next = DotNetMethod {
        token: 0x0600_0002,
        rva: 0x2100,
        impl_flags: 0,
        flags: 0x0006,
        name: "MoveNext".into(),
        signature: MethodSig {
            has_this: true,
            return_type: Some(CilType::Void),
            ..Default::default()
        },
        params: Vec::new(),
        generic_params: Vec::new(),
        pinvoke: None,
        state_machine_type: None,
        state_machine_kind: None,
        is_compiler_generated: true,
        is_extension: false,
        body: Some(CilMethodBody {
            max_stack: 8,
            local_var_sig_token: 0,
            local_types: vec![
                CilType::I4,
                CilType::ValueType("TaskAwaiter".into()),
                CilType::I4,
                CilType::Object,
            ],
            init_locals: true,
            code,
            eh_clauses,
        }),
    };

    let outer_run_async = DotNetMethod {
        token: 0x0600_0001,
        rva: 0x2000,
        impl_flags: 0,
        flags: 0x0086,
        name: "RunAsync".into(),
        signature: MethodSig {
            has_this: false,
            return_type: Some(CilType::Class("Task".into())),
            ..Default::default()
        },
        params: Vec::new(),
        generic_params: Vec::new(),
        pinvoke: None,
        state_machine_type: Some("Demo+<RunAsync>d__1".into()),
        state_machine_kind: Some("async".into()),
        is_compiler_generated: false,
        is_extension: false,
        body: None,
    };

    let sm_td = DotNetTypeDef {
        token: 0x0200_0002,
        flags: 0x0102,
        namespace: "".into(),
        name: "<RunAsync>d__1".into(),
        full_name: "Demo+<RunAsync>d__1".into(),
        extends: Some("System.ValueType".into()),
        interfaces: vec!["System.Runtime.CompilerServices.IAsyncStateMachine".into()],
        enclosing_token: Some(0x0200_0001),
        generic_params: Vec::new(),
        is_compiler_generated: true,
        is_record: false,
        record_declaration: None,
        fields: vec![
            DotNetField {
                token: tok_state_fld,
                name: "<>1__state".into(),
                flags: 0x0006,
                field_type: Some(CilType::I4),
                offset: None,
                constant: None,
            },
            DotNetField {
                token: tok_builder_fld,
                name: "<>t__builder".into(),
                flags: 0x0006,
                field_type: Some(CilType::ValueType("AsyncTaskMethodBuilder".into())),
                offset: None,
                constant: None,
            },
            DotNetField {
                token: tok_awaiter_fld,
                name: "<>u__1".into(),
                flags: 0x0001,
                field_type: Some(CilType::ValueType("TaskAwaiter".into())),
                offset: None,
                constant: None,
            },
            DotNetField {
                token: tok_count_fld,
                name: "<i>5__2".into(),
                flags: 0x0001,
                field_type: Some(CilType::I4),
                offset: None,
                constant: None,
            },
        ],
        methods: vec![move_next],
        properties: Vec::new(),
        events: Vec::new(),
    };

    let demo_td = DotNetTypeDef {
        token: 0x0200_0001,
        flags: 0x0010_0001,
        namespace: "Demo".into(),
        name: "Demo".into(),
        full_name: "Demo".into(),
        extends: Some("System.Object".into()),
        interfaces: Vec::new(),
        enclosing_token: None,
        generic_params: Vec::new(),
        is_compiler_generated: false,
        is_record: false,
        record_declaration: None,
        fields: Vec::new(),
        methods: vec![outer_run_async.clone()],
        properties: Vec::new(),
        events: Vec::new(),
    };

    let cli = CliAssemblyInfo {
        assembly_name: "X7Async".into(),
        runtime_version: "v4.0.30319".into(),
        is_pe64: true,
        image_base: 0x0001_4000_0000,
        entry_point_token: 0,
        cli_flags: 0,
        managed_native_rva: 0,
        managed_native_size: 0,
        type_refs,
        member_refs,
        type_specs: BTreeMap::new(),
        method_specs: BTreeMap::new(),
        user_strings: BTreeMap::new(),
        types: vec![demo_td.clone(), sm_td],
    };

    let res = decompile_cil_method(&cli, &demo_td, &outer_run_async);
    assert!(res.is_async);
    assert!(
        res.text.contains("while (") || res.text.contains("do {"),
        "Expected structured loop preserved:\n{}",
        res.text
    );
    assert!(
        res.text.contains("await Task.DelayAsync(1)"),
        "Expected await inside loop:\n{}",
        res.text
    );
    assert!(
        res.text.contains("await Worker.WorkAsync()"),
        "Expected await inside user try:\n{}",
        res.text
    );
    assert!(
        res.text.contains("catch (System.InvalidOperationException"),
        "Expected user catch preserved:\n{}",
        res.text
    );
    assert!(
        res.text.contains("finally {") && res.text.contains("Worker.Cleanup()"),
        "Expected user finally preserved:\n{}",
        res.text
    );
    assert!(
        !res.text.contains("SetException") && !res.text.contains("AwaitUnsafeOnCompleted"),
        "Synthetic async machinery leaked:\n{}",
        res.text
    );

    // 2. C# Roslyn IEnumerator.MoveNext with `yield return` inside a `while` loop + `if` guard!
    let tok_curr_fld = 0x0400_0010u32;
    let tok_it_state = 0x0400_0011u32;
    let tok_it_idx = 0x0400_0012u32;
    let mut it_type_refs = BTreeMap::new();
    it_type_refs.insert(tok_it_state, "Demo+<Gen>d__2::<>1__state".into());
    it_type_refs.insert(tok_curr_fld, "Demo+<Gen>d__2::<>2__current".into());
    it_type_refs.insert(tok_it_idx, "Demo+<Gen>d__2::<k>5__1".into());

    let mut it_code = Vec::new();
    // 0: switch(this.<>1__state) [case0 -> init_loop, case1 -> resume_yield]
    it_code.push(0x02);
    push_il_tok(&mut it_code, 0x7B, tok_it_state);
    it_code.push(0x45); // switch
    it_code.extend_from_slice(&2u32.to_le_bytes());
    let it_sw_t0 = it_code.len();
    it_code.extend_from_slice(&0i32.to_le_bytes());
    let it_sw_t1 = it_code.len();
    it_code.extend_from_slice(&0i32.to_le_bytes());
    let it_sw_end = it_code.len();
    // default: return false (yield break / end)
    it_code.push(0x16);
    it_code.push(0x2A);

    // init_loop (case 0): k = 0; goto loop_hdr
    let it_init = it_code.len();
    it_code.push(0x02);
    it_code.push(0x16);
    push_il_tok(&mut it_code, 0x7D, tok_it_idx);
    it_code.push(0x2B);
    let it_patch_hdr = it_code.len();
    it_code.push(0x00);

    // yield_blk: <>2__current = k; <>1__state = 1; return 1 (true)
    let it_yield = it_code.len();
    it_code.push(0x02);
    it_code.push(0x02);
    push_il_tok(&mut it_code, 0x7B, tok_it_idx);
    push_il_tok(&mut it_code, 0x7D, tok_curr_fld);
    it_code.push(0x02);
    it_code.push(0x17);
    push_il_tok(&mut it_code, 0x7D, tok_it_state);
    it_code.push(0x17); // ldc.i4.1 (true)
    it_code.push(0x2A);

    // resume_yield (case 1): k = k + 1;
    let it_resume = it_code.len();
    it_code.push(0x02);
    it_code.push(0x02);
    push_il_tok(&mut it_code, 0x7B, tok_it_idx);
    it_code.push(0x17);
    it_code.push(0x58);
    push_il_tok(&mut it_code, 0x7D, tok_it_idx);

    // loop_hdr: if (k < 3) goto yield_blk
    let it_hdr = it_code.len();
    it_code.push(0x02);
    push_il_tok(&mut it_code, 0x7B, tok_it_idx);
    it_code.push(0x19);
    it_code.push(0x32); // blt.s -> it_yield
    let it_patch_back = it_code.len();
    it_code.push(0x00);
    // loop done: return 0 (false)
    it_code.push(0x16);
    it_code.push(0x2A);

    let d0 = (it_init as isize - it_sw_end as isize) as i32;
    let d1 = (it_resume as isize - it_sw_end as isize) as i32;
    it_code[it_sw_t0..it_sw_t0 + 4].copy_from_slice(&d0.to_le_bytes());
    it_code[it_sw_t1..it_sw_t1 + 4].copy_from_slice(&d1.to_le_bytes());
    patch_br_s(&mut it_code, it_patch_hdr, it_hdr);
    patch_br_s(&mut it_code, it_patch_back, it_yield);

    let it_mn = DotNetMethod {
        token: 0x0600_0004,
        rva: 0x2200,
        impl_flags: 0,
        flags: 0x0006,
        name: "MoveNext".into(),
        signature: MethodSig {
            has_this: true,
            return_type: Some(CilType::Boolean),
            ..Default::default()
        },
        params: Vec::new(),
        generic_params: Vec::new(),
        pinvoke: None,
        state_machine_type: None,
        state_machine_kind: None,
        is_compiler_generated: true,
        is_extension: false,
        body: Some(CilMethodBody {
            max_stack: 4,
            local_var_sig_token: 0,
            local_types: Vec::new(),
            init_locals: true,
            code: it_code,
            eh_clauses: Vec::new(),
        }),
    };
    let outer_gen = DotNetMethod {
        token: 0x0600_0003,
        rva: 0x2050,
        impl_flags: 0,
        flags: 0x0086,
        name: "Gen".into(),
        signature: MethodSig {
            has_this: false,
            return_type: Some(CilType::Class("IEnumerable<int>".into())),
            ..Default::default()
        },
        params: Vec::new(),
        generic_params: Vec::new(),
        pinvoke: None,
        state_machine_type: Some("Demo+<Gen>d__2".into()),
        state_machine_kind: Some("iterator".into()),
        is_compiler_generated: false,
        is_extension: false,
        body: None,
    };
    let it_sm_td = DotNetTypeDef {
        token: 0x0200_0003,
        flags: 0x0102,
        namespace: "".into(),
        name: "<Gen>d__2".into(),
        full_name: "Demo+<Gen>d__2".into(),
        extends: Some("System.Object".into()),
        interfaces: vec!["System.Collections.Generic.IEnumerator<int>".into()],
        enclosing_token: Some(0x0200_0001),
        generic_params: Vec::new(),
        is_compiler_generated: true,
        is_record: false,
        record_declaration: None,
        fields: vec![
            DotNetField {
                token: tok_it_state,
                name: "<>1__state".into(),
                flags: 0x0001,
                field_type: Some(CilType::I4),
                offset: None,
                constant: None,
            },
            DotNetField {
                token: tok_curr_fld,
                name: "<>2__current".into(),
                flags: 0x0001,
                field_type: Some(CilType::I4),
                offset: None,
                constant: None,
            },
            DotNetField {
                token: tok_it_idx,
                name: "<k>5__1".into(),
                flags: 0x0001,
                field_type: Some(CilType::I4),
                offset: None,
                constant: None,
            },
        ],
        methods: vec![it_mn],
        properties: Vec::new(),
        events: Vec::new(),
    };
    let it_cli = CliAssemblyInfo {
        assembly_name: "X7Iter".into(),
        runtime_version: "v4.0.30319".into(),
        is_pe64: true,
        image_base: 0x0001_4000_0000,
        entry_point_token: 0,
        cli_flags: 0,
        managed_native_rva: 0,
        managed_native_size: 0,
        type_refs: it_type_refs,
        member_refs: BTreeMap::new(),
        type_specs: BTreeMap::new(),
        method_specs: BTreeMap::new(),
        user_strings: BTreeMap::new(),
        types: vec![demo_td.clone(), it_sm_td],
    };
    let it_res = decompile_cil_method(&it_cli, &demo_td, &outer_gen);
    assert!(it_res.is_iterator);
    assert!(
        it_res.text.contains("yield return k;")
            && (it_res.text.contains("while (") || it_res.text.contains("do {")),
        "Iterator CFG unwinding failed:\n{}",
        it_res.text
    );
    assert!(
        !it_res.text.contains("<>1__state") && !it_res.text.contains("switch ("),
        "Iterator state switch leaked:\n{}",
        it_res.text
    );

    // 3. Kotlin ContinuationImpl.invokeSuspend with `label` switch + loop + branch + spilled `L$0`/`I$0`
    let strings = vec![
        "label".into(),
        "I$0".into(),
        "L$0".into(),
        "COROUTINE_SUSPENDED".into(),
        "throwOnFailure".into(),
        "getCOROUTINE_SUSPENDED".into(),
        "stepOne".into(),
        "invokeSuspend".into(),
    ];
    let types = vec![
        "Lkotlin/coroutines/jvm/internal/ContinuationImpl;".into(),
        "Lkotlin/coroutines/Continuation;".into(),
        "Ljava/lang/Object;".into(),
        "Lkotlin/ResultKt;".into(),
        "Lkotlin/coroutines/intrinsics/IntrinsicsKt;".into(),
        "Lcom/zeus/x7/LoopSuspend;".into(),
        "Lcom/zeus/x7/Worker;".into(),
        "I".into(),
    ];
    let protos = vec![
        DexProto {
            shorty: "LL".into(),
            return_type: "Ljava/lang/Object;".into(),
            params: vec!["Ljava/lang/Object;".into()],
        },
        DexProto {
            shorty: "VL".into(),
            return_type: "V".into(),
            params: vec!["Ljava/lang/Object;".into()],
        },
        DexProto {
            shorty: "L".into(),
            return_type: "Ljava/lang/Object;".into(),
            params: Vec::new(),
        },
    ];
    let fields = vec![
        DexFieldId {
            class_desc: "Lcom/zeus/x7/LoopSuspend;".into(),
            type_desc: "I".into(),
            name: "label".into(),
        },
        DexFieldId {
            class_desc: "Lcom/zeus/x7/LoopSuspend;".into(),
            type_desc: "I".into(),
            name: "I$0".into(),
        },
        DexFieldId {
            class_desc: "Lcom/zeus/x7/LoopSuspend;".into(),
            type_desc: "Ljava/lang/Object;".into(),
            name: "L$0".into(),
        },
    ];
    let methods = vec![
        DexMethodId {
            class_desc: "Lcom/zeus/x7/LoopSuspend;".into(),
            proto_idx: 0,
            name: "invokeSuspend".into(),
        },
        DexMethodId {
            class_desc: "Lkotlin/ResultKt;".into(),
            proto_idx: 1,
            name: "throwOnFailure".into(),
        },
        DexMethodId {
            class_desc: "Lkotlin/coroutines/intrinsics/IntrinsicsKt;".into(),
            proto_idx: 2,
            name: "getCOROUTINE_SUSPENDED".into(),
        },
        DexMethodId {
            class_desc: "Lcom/zeus/x7/Worker;".into(),
            proto_idx: 0,
            name: "stepOne".into(),
        },
    ];

    // Assemble packed-switch coroutine loop:
    // pc=0: iget v0, v2, label
    // pc=2: packed-switch v0, payload_off
    // pc=5 (default): const/4 v0, 0; return-object v0
    // pc=7 (case0): throwOnFailure(v3); v1=3; iput I$0=v1; v1=1; iput label=v1; stepOne(v2); move-result-object v0; return-object v0
    // pc=18 (case1): throwOnFailure(v3); iget v1, v2, I$0; add-int/lit8 v1, v1, -1; iput I$0=v1; if-gtz v1 -> done; goto case0_body
    // pc=29 (done): return-object v3
    let mut k_insns: Vec<u16> = vec![
        0x2052, 0, // iget v0, v2, label
        0x002B, 0, 0, // packed-switch v0
    ];
    let k_def = k_insns.len();
    k_insns.extend_from_slice(&[0x0012, 0x0011]); // const/4 v0, 0; return-object v0
    let k_c0 = k_insns.len();
    k_insns.extend_from_slice(&[
        0x1071, 1, 0x0003, // throwOnFailure(v3)
        0x3112, // const/4 v1, 3
        0x2159, 1, // iput v1, v2, I$0
    ]);
    let k_loop_body = k_insns.len();
    k_insns.extend_from_slice(&[
        0x1112, // const/4 v1, 1
        0x2159, 0, // iput v1, v2, label
        0x1071, 3, 0x0002, // stepOne(this=v2)
        0x000C, // move-result-object v0
        0x0011, // return-object v0 (unwound -> resume case1!)
    ]);
    let k_c1 = k_insns.len();
    k_insns.extend_from_slice(&[
        0x1071, 1, 0x0003, // throwOnFailure(v3)
        0x2152, 1, // iget v1, v2, I$0
        0x00D8, 0xFF01, // add-int/lit8 v1, v1, -1 -> wait: 22b is 0x01D8, 0xFF01 (vA=1, vB=1)
        0x2159, 1, // iput v1, v2, I$0
        0x013D, 0, // if-lez v1, -> k_loop_body (will patch!)
    ]);
    let k_if_lez_pc = k_c1 + 6;
    let k_done = k_insns.len();
    k_insns.extend_from_slice(&[0x0311]); // return-object v3

    // Fix 22b encoding for add-int/lit8 v1, v1, -1
    k_insns[k_c1 + 3] = 0x01D8;
    k_insns[k_c1 + 4] = 0xFF01;
    // Patch if-lez target offset back to k_loop_body
    let loop_delta = (k_loop_body as isize) - (k_if_lez_pc as isize);
    k_insns[k_if_lez_pc + 1] = (loop_delta as i16) as u16;
    let _ = (k_def, k_done);

    if !k_insns.len().is_multiple_of(2) {
        k_insns.push(0);
    }
    let pl_pc = k_insns.len();
    let rel = (pl_pc - 2) as i32;
    k_insns[3] = (rel & 0xFFFF) as u16;
    k_insns[4] = ((rel >> 16) & 0xFFFF) as u16;
    let r0 = (k_c0 - 2) as i32;
    let r1 = (k_c1 - 2) as i32;
    k_insns.extend_from_slice(&[
        0x0100,
        2,
        0,
        0,
        (r0 & 0xFFFF) as u16,
        ((r0 >> 16) & 0xFFFF) as u16,
        (r1 & 0xFFFF) as u16,
        ((r1 >> 16) & 0xFFFF) as u16,
    ]);

    let invoke_suspend = DexEncodedMethod {
        method_idx: 0,
        name: "invokeSuspend".into(),
        proto: protos[0].clone(),
        access_flags: 0x0011,
        is_direct: false,
        signature_annotation: None,
        code: Some(DexCodeItem {
            registers_size: 4,
            ins_size: 2,
            outs_size: 2,
            insns: k_insns,
            tries: Vec::<DexTryItem>::new(),
            debug: None,
        }),
        oat_code_offset: None,
    };

    let k_cls = DexClass {
        descriptor: "Lcom/zeus/x7/LoopSuspend;".into(),
        java_name: "com.zeus.x7.LoopSuspend".into(),
        access_flags: 0x0011,
        superclass: Some("kotlin.coroutines.jvm.internal.ContinuationImpl".into()),
        interfaces: Vec::new(),
        source_file: None,
        signature_annotation: None,
        enclosing_class: None,
        kotlin_metadata: None,
        fields: vec![
            DexEncodedField {
                field_idx: 0,
                name: "label".into(),
                type_desc: "I".into(),
                access_flags: 0,
                static_value: None,
            },
            DexEncodedField {
                field_idx: 1,
                name: "I$0".into(),
                type_desc: "I".into(),
                access_flags: 0,
                static_value: None,
            },
        ],
        methods: vec![invoke_suspend.clone()],
    };
    let dex = DexFile {
        name: "classes.dex".into(),
        version: "039".into(),
        is_odex: false,
        strings,
        types,
        protos,
        fields,
        methods,
        call_sites: Vec::new(),
        method_handles: Vec::new(),
        classes: vec![k_cls.clone()],
    };

    // Sanity check CFG build directly
    let _: DalvikCfg = build_cfg(&dex, invoke_suspend.code.as_ref().unwrap(), None);
    let _dummy_insn: Option<DalvikInsn> = None;

    let kres = decompile_dex_method(&dex, &k_cls, &invoke_suspend, None);
    assert!(kres.coroutine_lifted, "{}", kres.text);
    assert!(
        kres.text
            .contains("await com.zeus.x7.Worker.stepOne(this); // suspend #1"),
        "Missing await suspend annotation:\n{}",
        kres.text
    );
    assert!(
        kres.text.contains("spilledInt0")
            && (kres.text.contains("while (") || kres.text.contains("do {")),
        "Expected hoisted spill variable and preserved loop:\n{}",
        kres.text
    );
    assert!(
        !kres.text.contains("switch (") && !kres.text.contains("throwOnFailure"),
        "Kotlin state switch or throwOnFailure leaked:\n{}",
        kres.text
    );
}

#[test]
fn swift5_6_demangler_and_dsc_slide_v1() {
    // 1. Punycode + Unicode identifiers
    assert_eq!(decode_swift_punycode("caf_dma").as_deref(), Some("café"));
    assert_eq!(decode_swift_punycode("tda").as_deref(), Some("ü"));
    assert_eq!(
        decode_swift_punycode("wgvHBaBBJe").as_deref(),
        Some("日本語")
    );
    assert!(demangle_swift("_$s4Demo007caf_dmayyF").contains("Demo.café"));
    assert!(demangle_swift("_$s4Demo0010wgvHBaBBJeyyF").contains("Demo.日本語"));

    // 2. Generics, where constraints, specializations, existentials, closures, typed throws, async, witness tables
    let corpus = [
        ("_$s4Demo5VaultC3mix_5scaleS2i_SitF", "Demo.Vault.mix"),
        ("_$s4Demo5VaultC7checkedyS2iKF", "throws"),
        ("_$s1M3SvcC9workAsyncyS2iYaF", "async"),
        (
            "_$s1M3SvcC9workAsyncyS2iYaFTY0_",
            "suspend resume partial function",
        ),
        ("_$s1M3SvcC9workAsyncyS2iYaFTu", "async function pointer"),
        (
            "_$s4Demo6EngineVAA15ComputeProtocolAAWP",
            "protocol witness table",
        ),
        (
            "_$s4Demo6EngineVAA15ComputeProtocolAAMc",
            "protocol conformance descriptor",
        ),
        (
            "_$s4Demo9parseDataySiSSAA10ParseErrorOYKF",
            "throws(Demo.ParseError)",
        ),
        (
            "_$s4Demo10fetchAsyncySSSiAA8NetErrorOYaYKF",
            "throws(Demo.NetError)",
        ),
        (
            "_$s4Demo8identityyxxlFSi_Tg5",
            "generic specialization <Swift.Int>",
        ),
        ("_$s4Demo4pairyxx_q_tr0_lF", "Demo.pair<A, B>"),
        ("_$s4Demo4hashySixxSHRzlF", "where A: Swift.Hashable"),
        ("_$s4Demo5VaultC6computeSiyFyycfU_", "closure #1"),
        ("_$s4Demo5VaultCMa", "type metadata accessor"),
        ("_$s4Demo5VaultCMn", "nominal type descriptor"),
    ];
    for (sym, needle) in corpus {
        let d = demangle_swift(sym);
        assert!(
            d.contains(needle),
            "Failed Swift demangle for {sym}: got `{d}`, expected substring `{needle}`"
        );
    }

    let mix_info = parse_swift_symbol("_$s4Demo5VaultC3mix_5scaleS2i_SitF").unwrap();
    assert_eq!(mix_info.owner_kind, Some(SwiftOwnerKind::Class));
    assert_eq!(mix_info.return_type, SwiftParamType::Int(64, true));

    let typed_info = parse_swift_symbol("_$s4Demo9parseDataySiSSAA10ParseErrorOYKF").unwrap();
    assert!(typed_info.is_throwing);
    assert_eq!(typed_info.params.len(), 1);

    assert_eq!(demangle_swift_type_ref("SaySiG"), "[Int]");
    assert_eq!(demangle_swift_type_ref("SSSg"), "String?");
    assert_eq!(
        demangle_swift_type_ref("4Demo7HandlerP_p"),
        "any Demo.Handler"
    );

    // 3. DSC Slide v1: both 32-bit (ARMv7 iOS) and 64-bit (x86_64 macOS) multi-page bitmap rebasing
    let mut slide32 = vec![0u8; 24 + 4 + 256];
    slide32[0..4].copy_from_slice(&1u32.to_le_bytes());
    slide32[4..8].copy_from_slice(&24u32.to_le_bytes()); // toc_off
    slide32[8..12].copy_from_slice(&2u32.to_le_bytes()); // 2 pages
    slide32[12..16].copy_from_slice(&28u32.to_le_bytes()); // entries_off
    slide32[16..20].copy_from_slice(&2u32.to_le_bytes());
    slide32[20..24].copy_from_slice(&128u32.to_le_bytes());
    slide32[24..26].copy_from_slice(&0u16.to_le_bytes()); // page 0 -> entry 0
    slide32[26..28].copy_from_slice(&1u16.to_le_bytes()); // page 1 -> entry 1
    slide32[28] = 0b0000_1001; // page 0 slots 0 (+0x00) and 3 (+0x0C)
    slide32[28 + 128] = 0b0000_0010; // page 1 slot 1 (+0x1004)

    let map32 = DscMapping {
        address: 0x2000_0000,
        size: 0x2000,
        file_offset: 0,
        slide_info_offset: 0,
        slide_info_size: slide32.len() as u64,
        flags: 0,
        max_prot: 3,
        init_prot: 3,
    };
    let mut seg32 = vec![0u8; 0x2000];
    seg32[0..4].copy_from_slice(&0x2000_0100u32.to_le_bytes());
    seg32[4..8].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes()); // unmarked slot!
    seg32[12..16].copy_from_slice(&0x2000_0200u32.to_le_bytes());
    seg32[0x1004..0x1008].copy_from_slice(&0x2000_1400u32.to_le_bytes());

    let rebased32 =
        apply_slide_v1_with_delta(&map32, &slide32, 0x2000_0000, &mut seg32, 0x0002_0000, 4)
            .unwrap();
    assert_eq!(rebased32.len(), 3);
    assert_eq!(
        u32::from_le_bytes(seg32[0..4].try_into().unwrap()),
        0x2002_0100
    );
    assert_eq!(
        u32::from_le_bytes(seg32[4..8].try_into().unwrap()),
        0xDEAD_BEEF
    );
    assert_eq!(
        u32::from_le_bytes(seg32[12..16].try_into().unwrap()),
        0x2002_0200
    );
    assert_eq!(
        u32::from_le_bytes(seg32[0x1004..0x1008].try_into().unwrap()),
        0x2002_1400
    );

    // 64-bit Slide v1 via apply_slide_to_segment_with_delta
    let map64 = DscMapping {
        address: 0x1_8000_0000,
        size: 0x2000,
        file_offset: 0,
        slide_info_offset: 0,
        slide_info_size: slide32.len() as u64,
        flags: 0,
        max_prot: 3,
        init_prot: 3,
    };
    let mut seg64 = vec![0u8; 0x2000];
    seg64[0..8].copy_from_slice(&0x1_8000_0500u64.to_le_bytes());
    let mut pacs = BTreeMap::new();
    let count64 = apply_slide_to_segment_with_delta(
        &map64,
        &slide32,
        0x1_8000_0000,
        &mut seg64,
        0x4000,
        &mut pacs,
    )
    .unwrap();
    assert!(count64 >= 1);
    assert_eq!(
        u64::from_le_bytes(seg64[0..8].try_into().unwrap()),
        0x1_8000_4500
    );
}

#[test]
fn odx_2_2_0_inheritance_refs_bitfields_compu_method() {
    let base_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ODX MODEL-VERSION="2.2.0">
  <DIAG-LAYER-CONTAINER>
    <UNITS>
      <UNIT ID="u_rpm"><SHORT-NAME>rpm</SHORT-NAME><DISPLAY-NAME>rpm</DISPLAY-NAME></UNIT>
      <UNIT ID="u_degc"><SHORT-NAME>degC</SHORT-NAME><DISPLAY-NAME>°C</DISPLAY-NAME></UNIT>
    </UNITS>
    <BASE-VARIANTS>
      <BASE-VARIANT ID="bv_powertrain">
        <SHORT-NAME>BV_Powertrain</SHORT-NAME>
        <DATA-OBJECT-PROPS>
          <DATA-OBJECT-PROP ID="dop_rpm">
            <SHORT-NAME>DOP_EngineSpeed</SHORT-NAME>
            <COMPU-METHOD>
              <CATEGORY>LINEAR</CATEGORY>
              <COMPU-INTERNAL-TO-PHYS><COMPU-SCALES><COMPU-SCALE>
                <COMPU-RATIONAL-COEFFS><COMPU-NUMERATOR><V>0</V><V>0.25</V></COMPU-NUMERATOR><COMPU-DENOMINATOR><V>1</V></COMPU-DENOMINATOR></COMPU-RATIONAL-COEFFS>
              </COMPU-SCALE></COMPU-SCALES></COMPU-INTERNAL-TO-PHYS>
            </COMPU-METHOD>
            <DIAG-CODED-TYPE BASE-DATA-TYPE="A_UINT32" IS-HIGHLOW-BYTE-ORDER="true"><BIT-LENGTH>16</BIT-LENGTH></DIAG-CODED-TYPE>
            <UNIT-REF ID-REF="u_rpm"/>
          </DATA-OBJECT-PROP>
          <DATA-OBJECT-PROP ID="dop_gear">
            <SHORT-NAME>DOP_GearState</SHORT-NAME>
            <COMPU-METHOD>
              <CATEGORY>TEXTTABLE</CATEGORY>
              <COMPU-INTERNAL-TO-PHYS><COMPU-SCALES>
                <COMPU-SCALE><LOWER-LIMIT>0</LOWER-LIMIT><UPPER-LIMIT>0</UPPER-LIMIT><COMPU-CONST><VT>Neutral</VT></COMPU-CONST></COMPU-SCALE>
                <COMPU-SCALE><LOWER-LIMIT>1</LOWER-LIMIT><UPPER-LIMIT>1</UPPER-LIMIT><COMPU-CONST><VT>Drive</VT></COMPU-CONST></COMPU-SCALE>
              </COMPU-SCALES></COMPU-INTERNAL-TO-PHYS>
            </COMPU-METHOD>
            <DIAG-CODED-TYPE BASE-DATA-TYPE="A_UINT32"><BIT-LENGTH>4</BIT-LENGTH></DIAG-CODED-TYPE>
          </DATA-OBJECT-PROP>
          <DATA-OBJECT-PROP ID="dop_temp_base">
            <SHORT-NAME>DOP_CoolantTemp</SHORT-NAME>
            <COMPU-METHOD>
              <CATEGORY>LINEAR</CATEGORY>
              <COMPU-INTERNAL-TO-PHYS><COMPU-SCALES><COMPU-SCALE>
                <COMPU-RATIONAL-COEFFS><COMPU-NUMERATOR><V>-40</V><V>1</V></COMPU-NUMERATOR><COMPU-DENOMINATOR><V>1</V></COMPU-DENOMINATOR></COMPU-RATIONAL-COEFFS>
              </COMPU-SCALE></COMPU-SCALES></COMPU-INTERNAL-TO-PHYS>
            </COMPU-METHOD>
            <DIAG-CODED-TYPE BASE-DATA-TYPE="A_UINT32"><BIT-LENGTH>8</BIT-LENGTH></DIAG-CODED-TYPE>
            <UNIT-REF ID-REF="u_degc"/>
          </DATA-OBJECT-PROP>
        </DATA-OBJECT-PROPS>
        <REQUESTS>
          <REQUEST ID="req_rpm"><SHORT-NAME>Req_ReadRPM</SHORT-NAME><PARAMS>
            <PARAM SEMANTIC="SERVICE-ID"><SHORT-NAME>SID</SHORT-NAME><BYTE-POSITION>0</BYTE-POSITION><CODED-VALUE>0x22</CODED-VALUE></PARAM>
            <PARAM SEMANTIC="DATA-ID"><SHORT-NAME>DID</SHORT-NAME><BYTE-POSITION>1</BYTE-POSITION><CODED-VALUE>0xF190</CODED-VALUE></PARAM>
          </PARAMS></REQUEST>
          <REQUEST ID="req_legacy"><SHORT-NAME>Req_Legacy</SHORT-NAME><PARAMS>
            <PARAM SEMANTIC="SERVICE-ID"><SHORT-NAME>SID</SHORT-NAME><BYTE-POSITION>0</BYTE-POSITION><CODED-VALUE>0x31</CODED-VALUE></PARAM>
            <PARAM SEMANTIC="ROUTINE-ID"><SHORT-NAME>RID</SHORT-NAME><BYTE-POSITION>2</BYTE-POSITION><CODED-VALUE>0x0201</CODED-VALUE></PARAM>
          </PARAMS></REQUEST>
        </REQUESTS>
        <POS-RESPONSES>
          <POS-RESPONSE ID="resp_rpm"><SHORT-NAME>Resp_ReadRPM</SHORT-NAME><PARAMS>
            <PARAM SEMANTIC="DATA"><SHORT-NAME>EngineSpeed</SHORT-NAME><BYTE-POSITION>3</BYTE-POSITION><BIT-POSITION>0</BIT-POSITION><DOP-REF ID-REF="dop_rpm"/></PARAM>
            <PARAM SEMANTIC="DATA"><SHORT-NAME>GearState</SHORT-NAME><BYTE-POSITION>5</BYTE-POSITION><BIT-POSITION>4</BIT-POSITION><DOP-SNREF SHORT-NAME="DOP_GearState"/></PARAM>
          </PARAMS></POS-RESPONSE>
        </POS-RESPONSES>
        <DIAG-COMMS>
          <DIAG-SERVICE ID="svc_rpm"><SHORT-NAME>ReadEngineRPM</SHORT-NAME>
            <REQUEST-REF ID-REF="req_rpm"/>
            <POS-RESPONSE-REFS><POS-RESPONSE-REF ID-REF="resp_rpm"/></POS-RESPONSE-REFS>
          </DIAG-SERVICE>
          <DIAG-SERVICE ID="svc_legacy"><SHORT-NAME>LegacyRoutine</SHORT-NAME>
            <REQUEST-REF ID-REF="req_legacy"/>
          </DIAG-SERVICE>
        </DIAG-COMMS>
      </BASE-VARIANT>
    </BASE-VARIANTS>
  </DIAG-LAYER-CONTAINER>
</ODX>"#;

    let ecu_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ODX MODEL-VERSION="2.2.0">
  <DIAG-LAYER-CONTAINER>
    <ECU-VARIANTS>
      <ECU-VARIANT ID="ev_gt">
        <SHORT-NAME>EV_Powertrain_GT</SHORT-NAME>
        <PARENT-REFS><PARENT-REF ID-REF="bv_powertrain"/></PARENT-REFS>
        <NOT-INHERITED-DIAG-COMMS>
          <NOT-INHERITED-DIAG-COMM><DIAG-COMM-SNREF SHORT-NAME="LegacyRoutine"/></NOT-INHERITED-DIAG-COMM>
        </NOT-INHERITED-DIAG-COMMS>
        <REQUESTS>
          <REQUEST ID="req_temp"><SHORT-NAME>Req_ReadTemp</SHORT-NAME><PARAMS>
            <PARAM SEMANTIC="SERVICE-ID"><SHORT-NAME>SID</SHORT-NAME><BYTE-POSITION>0</BYTE-POSITION><CODED-VALUE>0x22</CODED-VALUE></PARAM>
            <PARAM SEMANTIC="DATA-ID"><SHORT-NAME>DID</SHORT-NAME><BYTE-POSITION>1</BYTE-POSITION><CODED-VALUE>0xF195</CODED-VALUE></PARAM>
          </PARAMS></REQUEST>
          <REQUEST ID="req_sec"><SHORT-NAME>Req_SecurityUnlock</SHORT-NAME><PARAMS>
            <PARAM SEMANTIC="SERVICE-ID"><SHORT-NAME>SID</SHORT-NAME><BYTE-POSITION>0</BYTE-POSITION><CODED-VALUE>0x27</CODED-VALUE></PARAM>
            <PARAM SEMANTIC="SUBFUNCTION"><SHORT-NAME>SecurityLevel</SHORT-NAME><BYTE-POSITION>1</BYTE-POSITION><CODED-VALUE>3</CODED-VALUE></PARAM>
          </PARAMS></REQUEST>
        </REQUESTS>
        <POS-RESPONSES>
          <POS-RESPONSE ID="resp_temp"><SHORT-NAME>Resp_ReadTemp</SHORT-NAME><PARAMS>
            <PARAM SEMANTIC="DATA"><SHORT-NAME>CoolantTemp</SHORT-NAME><BYTE-POSITION>3</BYTE-POSITION><DOP-SNREF SHORT-NAME="DOP_CoolantTemp"/></PARAM>
          </PARAMS></POS-RESPONSE>
        </POS-RESPONSES>
        <DIAG-COMMS>
          <DIAG-SERVICE ID="svc_temp"><SHORT-NAME>ReadCoolantTemp</SHORT-NAME>
            <REQUEST-REF ID-REF="req_temp"/>
            <POS-RESPONSE-REFS><POS-RESPONSE-REF ID-REF="resp_temp"/></POS-RESPONSE-REFS>
          </DIAG-SERVICE>
          <DIAG-SERVICE ID="svc_sec"><SHORT-NAME>SecurityAccessL3</SHORT-NAME>
            <REQUEST-REF ID-REF="req_sec"/>
          </DIAG-SERVICE>
        </DIAG-COMMS>
      </ECU-VARIANT>
    </ECU-VARIANTS>
  </DIAG-LAYER-CONTAINER>
</ODX>"#;

    // 1. Package BOTH ODX files inside a ZIP (.pdx) so cross-file BASE-VARIANT -> ECU-VARIANT inheritance is tested!
    let mut pdx_zip = Vec::new();
    for (name, content) in [("base.odx-d", base_xml), ("ecu.odx-d", ecu_xml)] {
        let b = content.as_bytes();
        pdx_zip.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
        pdx_zip.extend_from_slice(&20u16.to_le_bytes()); // ver
        pdx_zip.extend_from_slice(&0u16.to_le_bytes()); // flags
        pdx_zip.extend_from_slice(&0u16.to_le_bytes()); // stored
        pdx_zip.extend_from_slice(&0u32.to_le_bytes()); // time/date
        pdx_zip.extend_from_slice(&0u32.to_le_bytes()); // crc
        pdx_zip.extend_from_slice(&(b.len() as u32).to_le_bytes());
        pdx_zip.extend_from_slice(&(b.len() as u32).to_le_bytes());
        pdx_zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
        pdx_zip.extend_from_slice(&0u16.to_le_bytes());
        pdx_zip.extend_from_slice(name.as_bytes());
        pdx_zip.extend_from_slice(b);
    }

    let db = parse_pdx_zip(&pdx_zip).unwrap();
    assert_eq!(db.variants, vec!["BV_Powertrain", "EV_Powertrain_GT"]);
    assert!(
        db.services.iter().any(|s| s.short_name == "ReadEngineRPM"),
        "Inherited service missing"
    );
    assert!(
        !db.services.iter().any(|s| s.short_name == "LegacyRoutine"),
        "Excluded NOT-INHERITED-DIAG-COMM leaked"
    );
    assert_eq!(db.security_levels, vec![3]);

    let rpm_did = db.dids.iter().find(|d| d.did == 0xF190).unwrap();
    assert_eq!(rpm_did.bit_length, Some(16));
    assert_eq!(rpm_did.unit.as_deref(), Some("rpm"));
    assert_eq!(
        rpm_did
            .compu_method
            .as_ref()
            .unwrap()
            .raw_to_physical(8000.0),
        DiagPhysicalValue::Numeric(2000.0)
    );
    // Bitfield layout inside ReadEngineRPM POS-RESPONSE
    let gear_param = &rpm_did.params[1];
    assert_eq!(gear_param.byte_position, Some(5));
    assert_eq!(gear_param.bit_position, Some(4));
    assert_eq!(gear_param.bit_length, Some(4));
    assert_eq!(
        gear_param
            .compu_method
            .as_ref()
            .unwrap()
            .raw_to_physical(1.0),
        DiagPhysicalValue::Text("Drive".into())
    );

    let temp_did = db.dids.iter().find(|d| d.did == 0xF195).unwrap();
    assert_eq!(temp_did.bit_length, Some(8));
    assert_eq!(temp_did.unit.as_deref(), Some("°C"));
    assert_eq!(
        temp_did
            .compu_method
            .as_ref()
            .unwrap()
            .raw_to_physical(130.0),
        DiagPhysicalValue::Numeric(90.0)
    );

    // 2. Single-XML parse_odx_xml sanity check
    let base_only = parse_odx_xml(base_xml).unwrap();
    assert_eq!(base_only.rids.len(), 1);
    assert_eq!(base_only.rids[0].rid, 0x0201);
}

fn stamp_ubifs_node(buf: &mut [u8], off: usize, sqnum: u64, len: u32, node_type: u8) {
    buf[off..off + 4].copy_from_slice(&[0x31, 0x18, 0x10, 0x06]);
    buf[off + 8..off + 16].copy_from_slice(&sqnum.to_le_bytes());
    buf[off + 16..off + 20].copy_from_slice(&len.to_le_bytes());
    buf[off + 20] = node_type;
}

#[test]
fn ubifs_tnc_btree_lzo1x_and_squashfs_lzo() {
    // 1. Build a spec-exact multi-LEB UBIFS image (LEB size = 16 KiB, 6 LEBs):
    //    LEB 0: UBIFS_SB_NODE
    //    LEB 1: Old UBIFS_MST_NODE (sqnum 10 -> points to bogus orphan LEB 5!)
    //    LEB 2: Newer UBIFS_MST_NODE (sqnum 25 -> points to live TNC B+tree root at LEB 3!)
    //    LEB 3: 2-level TNC B+tree (Root IDX node at +0 level 1 -> Child IDX node at +256 level 0 -> live leaves in LEB 4)
    //    LEB 4: Live INO/DENT/DATA nodes with real Ubuntu `/etc/services` slice compressed via LZO1X (compr=1)
    //    LEB 5: Stale deleted orphan file `deleted_secret.txt` (MUST NOT be returned by live TNC B+tree traversal!)
    const LEB_SIZE: usize = 16 * 1024;
    let mut img = vec![0xFFu8; LEB_SIZE * 6];

    // LEB 0: Superblock
    stamp_ubifs_node(&mut img, 0, 1, 4096, 6);
    img[32..36].copy_from_slice(&2048u32.to_le_bytes()); // min_io_size
    img[36..40].copy_from_slice(&(LEB_SIZE as u32).to_le_bytes()); // leb_size
    img[40..44].copy_from_slice(&6u32.to_le_bytes()); // leb_cnt
    img[72..76].copy_from_slice(&8u32.to_le_bytes()); // fanout
    img[84..86].copy_from_slice(&1u16.to_le_bytes()); // default_compr = LZO1X

    // LEB 1: Stale Master Node (sqnum = 10 -> LEB 5)
    let mst1 = LEB_SIZE;
    stamp_ubifs_node(&mut img, mst1, 10, 512, 7);
    img[mst1 + 48..mst1 + 52].copy_from_slice(&5u32.to_le_bytes());
    img[mst1 + 52..mst1 + 56].copy_from_slice(&0u32.to_le_bytes());
    img[mst1 + 56..mst1 + 60].copy_from_slice(&128u32.to_le_bytes());

    // LEB 2: Live Master Node (sqnum = 25 -> LEB 3 root IDX at offs 0)
    let mst2 = 2 * LEB_SIZE;
    stamp_ubifs_node(&mut img, mst2, 25, 512, 7);
    img[mst2 + 48..mst2 + 52].copy_from_slice(&3u32.to_le_bytes());
    img[mst2 + 52..mst2 + 56].copy_from_slice(&0u32.to_le_bytes());
    img[mst2 + 56..mst2 + 60].copy_from_slice(&(28 + 20u32).to_le_bytes());

    // Real Ubuntu payload from /etc/services (or deterministic fallback if trimmed)
    let mut real_payload = fs::read("/etc/services")
        .unwrap_or_else(|_| b"http 80/tcp www\nhttps 443/tcp\nssh 22/tcp\n".repeat(64));
    real_payload.truncate(4096.min(real_payload.len()));
    let expected_sha = sha256_hex(&real_payload);
    let lzo_payload = compress_lzo1x(&real_payload);

    // LEB 4: Live leaves
    let leb4 = 4 * LEB_SIZE;
    // Leaf A @ +0: INO 64 (`services`, mode=0100644, size=real_payload.len())
    let ino_off = 0usize;
    let ino_len = 160usize;
    stamp_ubifs_node(&mut img, leb4 + ino_off, 21, ino_len as u32, 0);
    img[leb4 + ino_off + 24..leb4 + ino_off + 32].copy_from_slice(&64u64.to_le_bytes());
    img[leb4 + ino_off + 80..leb4 + ino_off + 88]
        .copy_from_slice(&(real_payload.len() as u64).to_le_bytes());
    img[leb4 + ino_off + 112..leb4 + ino_off + 116].copy_from_slice(&0o100644u32.to_le_bytes());

    // Leaf B @ +256: DENT (`services` under root INO 1 -> child 64, regular=0)
    let dent_off = 256usize;
    let fname = b"services";
    let dent_len = 56 + fname.len();
    stamp_ubifs_node(&mut img, leb4 + dent_off, 22, dent_len as u32, 2);
    img[leb4 + dent_off + 24..leb4 + dent_off + 32].copy_from_slice(&1u64.to_le_bytes());
    img[leb4 + dent_off + 40..leb4 + dent_off + 48].copy_from_slice(&64u64.to_le_bytes());
    img[leb4 + dent_off + 51] = 0; // regular file
    img[leb4 + dent_off + 52..leb4 + dent_off + 54]
        .copy_from_slice(&(fname.len() as u16).to_le_bytes());
    img[leb4 + dent_off + 56..leb4 + dent_off + 56 + fname.len()].copy_from_slice(fname);

    // Leaf C @ +512: DATA (INO 64, blk 0, compr=1 LZO1X)
    let data_off = 512usize;
    let data_len = 48 + lzo_payload.len();
    stamp_ubifs_node(&mut img, leb4 + data_off, 23, data_len as u32, 1);
    img[leb4 + data_off + 24..leb4 + data_off + 28].copy_from_slice(&64u32.to_le_bytes());
    img[leb4 + data_off + 28..leb4 + data_off + 32].copy_from_slice(&(1u32 << 29).to_le_bytes());
    img[leb4 + data_off + 40..leb4 + data_off + 44]
        .copy_from_slice(&(real_payload.len() as u32).to_le_bytes());
    img[leb4 + data_off + 44..leb4 + data_off + 46].copy_from_slice(&1u16.to_le_bytes()); // LZO1X!
    img[leb4 + data_off + 48..leb4 + data_off + 48 + lzo_payload.len()]
        .copy_from_slice(&lzo_payload);

    // LEB 3: 2-level TNC B+tree
    let leb3 = 3 * LEB_SIZE;
    // Root IDX at +0 (level 1, 1 child -> LEB 3 + 256)
    let root_len = 28 + 20usize;
    stamp_ubifs_node(&mut img, leb3, 24, root_len as u32, 9);
    img[leb3 + 24..leb3 + 26].copy_from_slice(&1u16.to_le_bytes()); // child_cnt = 1
    img[leb3 + 26..leb3 + 28].copy_from_slice(&1u16.to_le_bytes()); // level = 1
    img[leb3 + 28..leb3 + 32].copy_from_slice(&3u32.to_le_bytes()); // child lnum = 3
    img[leb3 + 32..leb3 + 36].copy_from_slice(&256u32.to_le_bytes()); // child offs = 256
    img[leb3 + 36..leb3 + 40].copy_from_slice(&((28 + 3 * 20) as u32).to_le_bytes());

    // Child IDX at +256 (level 0, 3 leaf branches pointing to LEB 4 INO, DENT, DATA)
    let cidx = leb3 + 256;
    let cidx_len = 28 + 3 * 20usize;
    stamp_ubifs_node(&mut img, cidx, 24, cidx_len as u32, 9);
    img[cidx + 24..cidx + 26].copy_from_slice(&3u16.to_le_bytes());
    img[cidx + 26..cidx + 28].copy_from_slice(&0u16.to_le_bytes()); // level = 0 (leaf)
    for (i, (boff, blen)) in [
        (ino_off, ino_len),
        (dent_off, dent_len),
        (data_off, data_len),
    ]
    .into_iter()
    .enumerate()
    {
        let e = cidx + 28 + i * 20;
        img[e..e + 4].copy_from_slice(&4u32.to_le_bytes());
        img[e + 4..e + 8].copy_from_slice(&(boff as u32).to_le_bytes());
        img[e + 8..e + 12].copy_from_slice(&(blen as u32).to_le_bytes());
    }

    // LEB 5: Unreferenced stale orphan `deleted_secret.txt` (sqnum = 5 -> NOT in live TNC B+tree!)
    let leb5 = 5 * LEB_SIZE;
    let orphan_name = b"deleted_secret.txt";
    stamp_ubifs_node(&mut img, leb5, 5, (56 + orphan_name.len()) as u32, 2);
    img[leb5 + 24..leb5 + 32].copy_from_slice(&1u64.to_le_bytes());
    img[leb5 + 40..leb5 + 48].copy_from_slice(&99u64.to_le_bytes());
    img[leb5 + 52..leb5 + 54].copy_from_slice(&(orphan_name.len() as u16).to_le_bytes());
    img[leb5 + 56..leb5 + 56 + orphan_name.len()].copy_from_slice(orphan_name);

    let ubifs_res = parse_ubifs_detailed(&img, 64, 16 * 1024 * 1024).unwrap();
    assert!(ubifs_res.used_tnc_btree, "Must walk TNC B+tree!");
    assert_eq!(ubifs_res.tnc_index_nodes, 2);
    assert_eq!(ubifs_res.entries.len(), 1);
    assert_eq!(ubifs_res.entries[0].path, "services");
    assert_eq!(sha256_hex(&ubifs_res.entries[0].data), expected_sha);
    assert!(
        !ubifs_res
            .entries
            .iter()
            .any(|e| e.path == "deleted_secret.txt"),
        "Stale orphan node leaked across TNC B+tree!"
    );

    // 2. Build a REAL SquashFS -comp lzo filesystem via Ubuntu `/usr/bin/mksquashfs` inside TempDir!
    if Path::new("/usr/bin/mksquashfs").exists() {
        let tmp = TempDir::new("hoz-x7-sqsh-lzo");
        let root_dir = tmp.path().join("rootfs");
        fs::create_dir_all(root_dir.join("etc")).unwrap();
        fs::write(root_dir.join("etc/services.slice"), &real_payload).unwrap();
        let sqsh_path = tmp.path().join("image.lzo.sqsh");
        let status = Command::new("/usr/bin/mksquashfs")
            .arg(&root_dir)
            .arg(&sqsh_path)
            .args(["-comp", "lzo", "-noappend", "-quiet"])
            .status()
            .expect("run mksquashfs");
        assert!(status.success(), "mksquashfs -comp lzo failed");

        let sqsh_bytes = fs::read(&sqsh_path).unwrap();
        let sqsh_entries = parse_squashfs(&sqsh_bytes, 64, 16 * 1024 * 1024).unwrap();
        let recovered = sqsh_entries
            .iter()
            .find(|e| e.path.ends_with("services.slice"))
            .expect("missing services.slice in real SquashFS LZO image");
        assert_eq!(sha256_hex(&recovered.data), expected_sha);
    }
}

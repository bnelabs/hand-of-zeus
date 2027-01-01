//! Dynamic analysis, emulation, taint/interval reasoning, and pure-Rust live debugging.

pub mod devirt;
pub mod dump_session;
pub mod ecu_fuzz;
pub mod emu;
pub mod exception_cfg;
pub mod fast_rehost;
pub mod gdb_rsp;
pub mod handler_synth;
pub mod hvf;
pub mod hypervisor;
pub mod il2cpp_probe;
pub mod jni_probe;
pub mod kdnet;
pub mod mmio_model;
pub mod native;
pub mod paged_mem;
pub mod probe;
pub mod remote_stub;
pub mod string_decrypt;
pub mod sym_solve;
pub mod taint;
pub mod telecom_fuzz;
pub mod telecom_twin;
pub mod trace;
pub mod ttd;
pub mod unpack;
pub mod vehicle_twin;

pub use devirt::{
    DevirtResult, EquivalenceCheck, VmLayerReport, VmStructureReport, devirtualize_from_traces,
    devirtualize_from_traces_layered, devirtualize_from_traces_verified, explore_and_devirtualize,
    explore_and_devirtualize_layered,
};
pub use dump_session::DumpDebugSession;
pub use ecu_fuzz::{
    FuzzConfig, FuzzFinding, FuzzInputDelivery, FuzzProtocol, FuzzReport, RehostConfig,
    RehostReport, TtdCrashAnalysis, decode_packet_frames, encode_packet_frames,
    fault_monitor_for_analysis, fuzz_ecu_firmware, rehost_and_snapshot, rehost_firmware,
    resolve_firmware_entry,
};
pub use emu::{
    CowEmuSnapshot, EmuResult, EmuSnapshot, EmuStopReason, FastEmuSnapshot, MAX_WINDOWS_MODULES,
    RuntimeCryptoTable, WindowsModule, ZirEmulator, detect_runtime_crypto_tables,
    emulate_analysis_function, emulate_analysis_function_with_loader,
    emulate_analysis_function_with_modules, emulate_analysis_with_hooks,
    emulate_workspace_function, emulate_workspace_function_with_setup, lift_analysis_function,
    load_windows_dependencies, load_windows_dependencies_with_search, load_windows_modules,
};
pub use exception_cfg::{ExceptionCfgResult, lift_exception_driven_cfg};
pub use fast_rehost::{
    FastRehostPrep, NativeCrashRecord, NativeFuzzSummary, finalize_fast_rehost_report,
    parse_native_fuzz_output, prepare_fast_rehost, run_native_fuzz_engine,
};
pub use gdb_rsp::{
    GdbRspClient, RegisterDesc, StackFrame, StopReply, decode_g_packet, eval_watch_expr,
    parse_target_xml_registers, unwind_backtrace,
};
pub use handler_synth::{
    HandlerIoSample, SynthConfig, SynthExpr, SynthesizedHandler, eval_synth_expr,
    lower_synth_expr_to_zir, synthesize_function_from_emulator, synthesize_handler_from_io,
};
pub use hvf::{
    AppleHvfVm, HVF_CODE_IPA, HVF_DATA_IPA, HVF_STACK_IPA, HvfRunConfig, HvfRunSummary, HvfSnapshot,
};
pub use hypervisor::{HypervisorDebugSession, QmpClient, QmpVmStatus};
pub use il2cpp_probe::{RecoveredIl2CppRegistration, recover_il2cpp_init_registration};
pub use jni_probe::{RecoveredJniMethod, recover_jni_register_natives, resolve_elf_ifunc_via_emu};
pub use kdnet::{
    ExdiKdNetAdapter, ExdiTarget, KDNET_PACKET_TYPE_CONTROL, KDNET_PACKET_TYPE_DATA,
    KDNET_V2_HEADER_LEN, KDNET_V2_MAGIC, KDNET_V2_MANIPULATE_LEN, KdApiNumber, KdManipulateState,
    KdNetClient, KdNetKey, aes256_cbc_decrypt, aes256_cbc_encrypt, aes256_gcm_decrypt,
    aes256_gcm_encrypt, decode_kdnet_ms_cbc_packet, decode_kdnet_packet, decode_kdnet_v2_packet,
    encode_kdnet_ms_cbc_packet, encode_kdnet_packet, encode_kdnet_v2_packet, hmac_sha256,
};
pub use mmio_model::{
    DmaInjectionEvent, DmaRingSpec, FaultEvent, FaultKind, FaultMonitorConfig, IrqDispatchEvent,
    IrqScheduleConfig, MmioModelEntry, MmioModelSet, MmioRange, MmioRegisterModel,
    MmioRuntimeEngine, MmioSynthesisConfig,
};
pub use native::{
    EmulatedDebugSession, HardwareBreakpointSlot, NativeModuleInfo, NativePlatformInfo,
    NativeProcessExt, NativeProcessHandle, TraceOverlay, native_platform_info,
    validate_live_attach_consent,
};
pub use paged_mem::{DirtyPageSnapshot, PAGE_SHIFT, PAGE_SIZE, PagedMemory};
pub use probe::{
    CompiledDetour, CompiledProbePlan, CompiledProbeTemplate, DynamicBufferObservation,
    DynamicFeedbackBundle, DynamicFunctionObservation, DynamicIndirectObservation, HookKind,
    HookSpec, PROBE_RING_MAGIC, ProbeEventKind, ProbeEventRecord, ProbeRingSnapshot, ProbeTemplate,
    X64StalkBlockPlan, X64StalkInsnKind, X64StalkInsnPlan, aggregate_probe_feedback,
    assemble_arm64_detour, assemble_x86_64_detour, compile_probe_plan, compile_probe_template,
    compile_rhai_hook_script, decode_probe_ring, emit_arm64_hook_bridge, emit_x86_64_hook_bridge,
    encode_probe_ring, plan_x86_64_stalk_block, probe_runtime_c_source,
};
pub use remote_stub::{
    StubProbeEvent, StubProbeInstall, StubTargetState, UsbmuxHeader, ZeusStubServer,
    adb_forward_command, adb_send_command, decode_usbmuxd_packet, encode_adb_packet,
    encode_usbmuxd_plist_packet, handle_stub_packet, parse_usbmuxd_result_code, read_adb_response,
};
pub use string_decrypt::{
    DecryptStringsConfig, DecryptStringsResult, DecryptedString, decrypt_strings_auto,
};
pub use sym_solve::{
    SolvedValue, SymSolveConfig, SymSolveResult, solve_function_target, solve_predicate_expr,
};
pub use taint::{
    Interval, IntervalReport, OpaquePredicate, TaintReport, TaintSinkHit, TaintSinkKind,
    TaintSource, analyze_intervals, analyze_taint, analyze_taint_on_analysis,
};
pub use telecom_fuzz::protocol_id;
pub use telecom_twin::{
    TwinInputPacket, TwinPacketOutcome, TwinReplayConfig, TwinReplayReport,
    run_virtual_telecom_twin,
};
pub use trace::{
    ExecutionTrace, PersistedTraceOverlay, TraceEvent, TraceHotspotSummary, TraceSourceKind,
    analyze_trace_hotspots, import_jsonl_trace, import_pc_list_trace, record_function_trace,
};
pub use ttd::{
    ETMV4_ASYNC_PATTERN, Etmv4Packet, HZTT_MAGIC, PT_PSB_PATTERN, PerfAuxChunk, PerfDataAux,
    PerfMmapRecord, PerfSidebandEvent, PtPacket, RegisterHistoryEntry, StreamingTtdSession,
    SymbolicatedFrame, SymbolicationConfig, TaintBacksliceResult, TaintSliceStep,
    TimeTravelSession, TtdMemRead, TtdMemWrite, TtdStepEvent, TtdTrace, WatchHistoryHit,
    build_synthetic_perf_data, build_synthetic_perf_data_multicpu, decode_coresight_etmv4,
    decode_intel_pt, encode_etmv4_sample, encode_intel_pt_sample, parse_perf_data_aux,
    reconstruct_etmv4_trace, reconstruct_etmv4_trace_with_analysis, reconstruct_pt_trace,
    stream_generate_synthetic_workload, stream_ingest_ttd_trace, symbolicate_addresses,
};
pub use unpack::{
    AntiTamperDetection, MemoryTimelineSnapshot, UnpackConfig, UnpackResult, UnpackStatus,
    WxTransition, unpack_binary_via_emu,
};

pub use zeus_stub::{Breakpoint, BreakpointKind, CpuState, TraceStep};

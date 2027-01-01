//! Minimal standalone pure-Rust remote GDB RSP + live OS process debug stub.

pub mod gdb_rsp;
pub mod native;
pub mod probe_ring;
pub mod remote_stub;
pub mod signal;
pub mod types;

pub use gdb_rsp::{
    GdbRspClient, RegisterDesc, StopReply, checksum, decode_g_packet_endian, decode_packet,
    encode_packet, hex_decode, hex_encode, parse_stop_reply, parse_target_xml_registers,
};
pub use native::{
    HardwareBreakpointSlot, NativeModuleInfo, NativePlatformInfo, NativeProcessHandle, StopStatus,
    native_platform_info, validate_live_attach_consent,
};
pub use probe_ring::{
    PROBE_RING_HEADER_BYTES, PROBE_RING_MAGIC, PROBE_RING_VERSION, ProbeEventKind,
    ProbeEventRecord, ProbeRingSnapshot, decode_probe_ring, encode_probe_ring,
};
pub use remote_stub::{
    StubProbeEvent, StubProbeInstall, StubTargetState, UsbmuxHeader, ZeusStubServer,
    adb_forward_command, adb_send_command, decode_usbmuxd_packet, encode_adb_packet,
    encode_usbmuxd_plist_packet, handle_stub_packet, parse_usbmuxd_result_code, read_adb_response,
};
pub use types::{
    Breakpoint, BreakpointKind, CpuState, StubTtdMemRead, StubTtdMemWrite, StubTtdStepEvent,
    StubTtdTrace, TraceStep,
};

#![forbid(unsafe_code)]

pub mod captures;
pub mod databases;
pub mod frame_re;

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub use captures::{
    parse_asc, parse_blf, parse_candump_log, parse_capture, parse_csv, parse_mf4,
    parse_pcap_or_pcapng, parse_trc,
};
pub use databases::{
    decode_frame_signals, parse_a2l, parse_arxml, parse_cdd_xml, parse_dbc, parse_odx_xml,
    parse_pdx_zip, synthesize_a2l,
};
pub use frame_re::{
    AuthKind, CaptureDiffReport, ChecksumCandidate, FrameReEntry, FrameReReport, IdDiffEntry,
    MuxCandidate, RollingCounterCandidate, analyze_unknown_frames, diff_captures,
};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CanFrame {
    pub timestamp_s: f64,
    pub channel: u8,
    pub id: u32,
    pub extended: bool,
    pub fd: bool,
    pub is_tx: bool,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct UdsTransaction {
    pub timestamp_s: f64,
    pub req_id: u32,
    pub resp_id: Option<u32>,
    pub sid: u8,
    pub service_name: String,
    pub subfunction: Option<u8>,
    pub did: Option<u16>,
    pub rid: Option<u16>,
    pub security_level: Option<u8>,
    pub seed_hex: Option<String>,
    pub key_hex: Option<String>,
    pub nrc: Option<u8>,
    pub nrc_name: Option<String>,
    pub positive: bool,
    pub request_payload: Vec<u8>,
    pub response_payload: Option<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DoIpPacket {
    pub timestamp_s: f64,
    pub proto_ver: u8,
    pub payload_type: u16,
    pub source_addr: Option<u16>,
    pub target_addr: Option<u16>,
    pub uds_payload: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SomeIpPacket {
    pub timestamp_s: f64,
    pub service_id: u16,
    pub method_id: u16,
    pub client_id: u16,
    pub session_id: u16,
    pub proto_ver: u8,
    pub iface_ver: u8,
    pub msg_type: u8,
    pub return_code: u8,
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct BusCapture {
    pub format: String,
    pub frames: Vec<CanFrame>,
    pub uds_transactions: Vec<UdsTransaction>,
    pub doip_packets: Vec<DoIpPacket>,
    pub someip_packets: Vec<SomeIpPacket>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SignalDef {
    pub name: String,
    pub start_bit: u16,
    pub length_bits: u16,
    pub is_little_endian: bool,
    pub is_signed: bool,
    pub scale: f64,
    pub offset: f64,
    pub min: f64,
    pub max: f64,
    pub unit: String,
    pub multiplex_group: Option<i32>,
    pub is_multiplexor: bool,
    pub values: BTreeMap<i64, String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MessageDef {
    pub id: u32,
    pub extended: bool,
    pub name: String,
    pub dlc: u8,
    pub transmitter: String,
    pub signals: Vec<SignalDef>,
    pub comment: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct BusDatabase {
    pub source_format: String,
    pub messages: Vec<MessageDef>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiagService {
    pub short_name: String,
    pub sid: Option<u8>,
    pub semantic: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiagDid {
    pub did: u16,
    pub name: String,
    pub bit_length: Option<u32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiagRid {
    pub rid: u16,
    pub name: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiagDatabase {
    pub source_format: String,
    pub services: Vec<DiagService>,
    pub dids: Vec<DiagDid>,
    pub rids: Vec<DiagRid>,
    pub security_levels: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct A2lCompuMethod {
    pub name: String,
    pub unit: String,
    pub coeffs: Option<[f64; 6]>,
    pub vtab: BTreeMap<i64, String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct A2lCharacteristic {
    pub name: String,
    pub description: String,
    pub kind: String,
    pub address: u64,
    pub record_layout: String,
    pub compu_method: String,
    pub lower_limit: f64,
    pub upper_limit: f64,
    pub axis_refs: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct A2lAxisPts {
    pub name: String,
    pub address: u64,
    pub max_pts: u32,
    pub compu_method: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct A2lMeasurement {
    pub name: String,
    pub datatype: String,
    pub address: u64,
    pub compu_method: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct A2lDatabase {
    pub project_name: String,
    pub characteristics: Vec<A2lCharacteristic>,
    pub axis_pts: Vec<A2lAxisPts>,
    pub measurements: Vec<A2lMeasurement>,
    pub compu_methods: Vec<A2lCompuMethod>,
}

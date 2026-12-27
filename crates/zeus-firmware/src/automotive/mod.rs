#![forbid(unsafe_code)]

mod a2l;
pub mod adaptive;
mod calibration_capture;
pub mod canopen;
pub mod canxl;
pub mod captures;
pub mod crypto;
pub mod databases;
pub mod eth_automotive;
pub mod fibex;
pub mod flexray;
pub mod frame_re;
pub mod hil;
pub mod j1939;
pub mod lin;
pub mod mdf4;
pub mod secoc;
pub mod someip_sd;
pub mod tls_decrypt;

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub use a2l::{
    A2lAxisDescription, A2lAxisPts, A2lCharacteristic, A2lCompuMethod, A2lCompuTab, A2lCompuVtab,
    A2lDataType, A2lDatabase, A2lExportAxis, A2lExportMap, A2lFixedAxis, A2lLayoutField,
    A2lMeasurement, A2lModuleDefaults, A2lPhysicalValue, A2lRecordLayout, convert_raw_to_physical,
    convert_raw_to_physical_in, render_ported_a2l, synthesize_typed_a2l,
};
pub use adaptive::{
    AdaptiveCryptoSlot, AdaptiveEventDef, AdaptiveExecConfig, AdaptiveIamGrant, AdaptiveManifest,
    AdaptiveMethodDef, AdaptiveServiceDef, parse_adaptive_manifest_json,
};
pub use calibration_capture::{
    CalibrationCanIds, CalibrationCaptureOptions, CalibrationDaqSample, CalibrationEvent,
    CalibrationLink, CalibrationStatus, CalibrationTransport, CcpDaqSample, CcpEvent, XcpDaqSample,
    XcpDownloadFragment, XcpEvent,
};
pub use canopen::{
    CanopenDictionary, CanopenEvent, CanopenFrame, CanopenSdo, decode_canopen, parse_eds,
};
pub use canxl::{
    CanXlFrame, SocketCanDecoded, canxl_sdt_name, parse_socketcan_packet, unwrap_canxl_ethernet,
};
pub use captures::{
    BusSecurityOptions, FibexSignalAggregate, StreamingBusAuditReport, audit_capture_file,
    parse_asc, parse_blf, parse_candump_log, parse_capture, parse_capture_p6,
    parse_capture_with_options, parse_csv, parse_mf4, parse_pcap_or_pcapng, parse_trc,
};
pub use databases::{
    ArxmlBswExtract, ArxmlComSignal, ArxmlCryIfJob, ArxmlDcmDid, ArxmlDemEvent, ArxmlFeeBlock,
    ArxmlNvMBlock, ArxmlOsTask, ArxmlPduRRoute, ArxmlRteRunnable, ArxmlSecOcPdu,
    decode_can_signals, decode_frame_signals, enrich_can_frames, parse_a2l, parse_arxml,
    parse_arxml_bsw, parse_cdd_xml, parse_dbc, parse_odx_xml, parse_odx_xml_bundle, parse_pdx_zip,
    synthesize_a2l,
};
pub use eth_automotive::{AvtpPacket, EthernetTimestamp, GptpPacket, SequenceCheck};
pub use fibex::{
    DecodedFibexSignal, FibexCluster, FibexDatabase, FibexPduDef, FibexSignalDef, FibexTriggering,
    decode_flexray_frame_signals, parse_fibex,
};
pub use flexray::{
    FlexRayChannel, FlexRayDiagnostic, FlexRayFrame, FlexRayScheduleReport, FlexRayScheduleTracker,
    FlexRaySegment, FlexRaySlotSchedule, analyze_flexray_frames, flexray_frame_crc,
    flexray_header_crc, parse_asc_flexray_line, parse_flexray_linktype_210, parse_flexray_raw,
};
pub use frame_re::{
    AuthKind, CaptureDiffReport, ChecksumCandidate, E2eAuditReport, E2eFault, E2eProfileKind,
    E2eStreamSummary, FrameReEntry, FrameReReport, IdDiffEntry, MuxCandidate,
    RollingCounterCandidate, StreamingE2eAuditor, analyze_unknown_frames,
    analyze_unknown_frames_with_databases, crc8_h2f, crc8_sae_j1850, crc32_p4_compute,
    crc64_ecma_compute, diff_captures,
};

pub use j1939::{J1939Event, J1939Id, J1939Message, J1939Transfer, decode_j1939};
pub use lin::{
    LinChecksumModel, LinDatabase, LinFrame, LinTecmp, LinUdsTransaction, enrich_lin_frames,
    parse_ldf, parse_ldf_bytes,
};
pub use mdf4::{
    Mdf4ChannelGroup, Mdf4ChannelSummary, Mdf4File, Mdf4Report, Mdf4Sample, Mdf4SampleWindow,
    Mdf4Source, Mdf4Value,
};
pub use secoc::{
    SecOcAlert, SecOcAuditReport, SecOcStreamSpec, SecOcStreamSummary, SecOcStreamVerifier,
    SecOcVerdict, compute_secoc_mac, decode_hex_16, try_match_candidate_keys,
};
pub use someip_sd::{
    SomeIpEndpointMeta, SomeIpSdActiveOffer, SomeIpSdAnomaly, SomeIpSdDetailedEntry,
    SomeIpSdMessage, SomeIpSdOption, SomeIpSdReport, SomeIpSdSubscription, analyze_someip_sd,
    parse_someip_sd_message,
};
pub use tls_decrypt::{
    DoIpPacketMeta, SslKeyLog, TlsDecryptedChunk, TlsSessionSummary, TlsStreamCollector,
    dissect_decrypted_stream_chunks,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CanSignalRaw {
    Unsigned(u64),
    Signed(i64),
}

impl CanSignalRaw {
    pub fn as_i64(self) -> Option<i64> {
        match self {
            Self::Unsigned(v) => i64::try_from(v).ok(),
            Self::Signed(v) => Some(v),
        }
    }

    pub fn as_u64(self) -> Option<u64> {
        match self {
            Self::Unsigned(v) => Some(v),
            Self::Signed(v) => u64::try_from(v).ok(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DecodedCanSignal {
    pub name: String,
    pub raw: CanSignalRaw,
    pub value: f64,
    pub unit: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CanFrame {
    pub timestamp_s: f64,
    pub channel: u8,
    pub id: u32,
    pub extended: bool,
    pub fd: bool,
    pub is_tx: bool,
    pub data: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub decoded_signals: Vec<DecodedCanSignal>,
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

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SomeIpSdEntry {
    pub timestamp_s: f64,
    pub entry_type: u8,
    pub entry_type_name: String,
    pub service_id: u16,
    pub instance_id: u16,
    pub major_version: u8,
    pub ttl: u32,
    pub minor_version_or_eventgroup: u32,
    pub ipv4_endpoint: Option<String>,
    pub port: Option<u16>,
    pub l4_proto: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct BusCapture {
    pub format: String,
    pub frames: Vec<CanFrame>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub untimestamped_frames: Option<usize>,
    pub uds_transactions: Vec<UdsTransaction>,
    pub doip_packets: Vec<DoIpPacket>,
    pub someip_packets: Vec<SomeIpPacket>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub someip_sd_entries: Vec<SomeIpSdEntry>,
    #[serde(default)]
    pub xcp_events: Vec<XcpEvent>,
    #[serde(default)]
    pub xcp_daq_samples: Vec<XcpDaqSample>,
    #[serde(default)]
    pub ccp_events: Vec<CcpEvent>,
    #[serde(default)]
    pub ccp_daq_samples: Vec<CcpDaqSample>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mdf4: Option<Mdf4Report>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lin_frames: Vec<LinFrame>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lin_uds_transactions: Vec<LinUdsTransaction>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gptp_packets: Vec<GptpPacket>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub avtp_packets: Vec<AvtpPacket>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flexray_frames: Vec<FlexRayFrame>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flexray_schedule: Option<FlexRayScheduleReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub canxl_frames: Vec<CanXlFrame>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub someip_sd_messages: Vec<SomeIpSdMessage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub someip_sd_report: Option<SomeIpSdReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub someip_endpoints: Vec<SomeIpEndpointMeta>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub doip_meta: Vec<DoIpPacketMeta>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tls_sessions: Vec<TlsSessionSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secoc_audit: Option<SecOcAuditReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub e2e_audit: Option<E2eAuditReport>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalValueType {
    #[default]
    Integer,
    Float32,
    Float64,
}

impl SignalValueType {
    pub fn is_integer(&self) -> bool {
        matches!(self, Self::Integer)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SignalMuxSelector {
    pub multiplexor: String,
    pub ranges: Vec<(i64, i64)>,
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
    #[serde(default, skip_serializing_if = "SignalValueType::is_integer")]
    pub value_type: SignalValueType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multiplex_selector: Option<SignalMuxSelector>,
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
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub j1939: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct BusDatabase {
    pub source_format: String,
    pub messages: Vec<MessageDef>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum DiagPhysicalValue {
    Numeric(f64),
    Text(String),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DiagCompuScale {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lower_limit: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upper_limit: Option<f64>,
    pub offset: f64,
    pub numerator: f64,
    pub denominator: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text_value: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DiagCompuMethod {
    pub category: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scales: Vec<DiagCompuScale>,
}

impl DiagCompuMethod {
    /// Convert a raw diagnostic integer/float value to physical value using `COMPU-SCALE` intervals.
    pub fn raw_to_physical(&self, raw: f64) -> DiagPhysicalValue {
        for sc in &self.scales {
            let ge_lo = sc.lower_limit.is_none_or(|lo| raw >= lo);
            let le_hi = sc.upper_limit.is_none_or(|hi| raw <= hi);
            if ge_lo && le_hi {
                if let Some(ref vt) = sc.text_value {
                    return DiagPhysicalValue::Text(vt.clone());
                }
                let denom = if sc.denominator.abs() < f64::EPSILON {
                    1.0
                } else {
                    sc.denominator
                };
                return DiagPhysicalValue::Numeric((sc.offset + sc.numerator * raw) / denom);
            }
        }
        DiagPhysicalValue::Numeric(raw)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DiagParam {
    pub short_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semantic: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub byte_position: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bit_position: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bit_length: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coded_value: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dop_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compu_method: Option<DiagCompuMethod>,
    #[serde(default)]
    pub is_signed: bool,
    #[serde(default)]
    pub is_big_endian: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DiagService {
    pub short_name: String,
    pub sid: Option<u8>,
    pub semantic: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub request_params: Vec<DiagParam>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub response_params: Vec<DiagParam>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DiagDid {
    pub did: u16,
    pub name: String,
    pub bit_length: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub params: Vec<DiagParam>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compu_method: Option<DiagCompuMethod>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiagRid {
    pub rid: u16,
    pub name: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DiagDatabase {
    pub source_format: String,
    pub services: Vec<DiagService>,
    pub dids: Vec<DiagDid>,
    pub rids: Vec<DiagRid>,
    pub security_levels: Vec<u8>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub variants: Vec<String>,
}

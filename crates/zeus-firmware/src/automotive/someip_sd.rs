#![forbid(unsafe_code)]

use super::SomeIpPacket;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SomeIpSdOption {
    Configuration {
        pairs: Vec<String>,
    },
    LoadBalancing {
        priority: u16,
        weight: u16,
    },
    Ipv4Endpoint {
        ip: String,
        l4_proto: String,
        port: u16,
    },
    Ipv6Endpoint {
        ip: String,
        l4_proto: String,
        port: u16,
    },
    Ipv4Multicast {
        ip: String,
        l4_proto: String,
        port: u16,
    },
    Ipv6Multicast {
        ip: String,
        l4_proto: String,
        port: u16,
    },
    Other {
        opt_type: u8,
        length: usize,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SomeIpSdDetailedEntry {
    pub entry_type: u8,
    pub action_name: String,
    pub service_id: u16,
    pub instance_id: u16,
    pub major_version: u8,
    pub ttl: u32,
    pub minor_version_or_eventgroup: u32,
    pub resolved_endpoints: Vec<String>,
    pub options: Vec<SomeIpSdOption>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SomeIpSdMessage {
    pub timestamp_s: f64,
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: u16,
    pub dst_port: u16,
    pub session_id: u16,
    pub reboot_flag: bool,
    pub unicast_flag: bool,
    #[serde(default)]
    pub transport_source: String,
    pub entries: Vec<SomeIpSdDetailedEntry>,
    pub options: Vec<SomeIpSdOption>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SomeIpEndpointMeta {
    pub index: usize,
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: u16,
    pub dst_port: u16,
    pub transport_source: String,
    pub tls_decrypted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_session_id: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SomeIpSdActiveOffer {
    pub service_id: u16,
    pub instance_id: u16,
    pub major_version: u8,
    pub ttl: u32,
    pub offered_at_s: f64,
    pub src_ip: String,
    pub endpoints: Vec<String>,
    pub rogue: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SomeIpSdSubscription {
    pub service_id: u16,
    pub instance_id: u16,
    pub eventgroup_id: u16,
    pub subscriber_ip: String,
    pub endpoint: Option<String>,
    pub status: String,
    pub ttl: u32,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SomeIpSdAnomaly {
    pub timestamp_s: f64,
    pub kind: String,
    pub severity: String,
    pub service_id: u16,
    pub instance_id: u16,
    pub src_ip: String,
    pub endpoint: Option<String>,
    pub detail: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SomeIpSdReport {
    pub messages_count: usize,
    pub entries_count: usize,
    pub active_offers: Vec<SomeIpSdActiveOffer>,
    pub subscriptions: Vec<SomeIpSdSubscription>,
    pub reboot_resets: usize,
    pub ttl_expirations: usize,
    pub anomalies: Vec<SomeIpSdAnomaly>,
}

fn l4_name(proto: u8) -> String {
    match proto {
        0x06 => "tcp".into(),
        0x11 => "udp".into(),
        other => format!("proto_{other}"),
    }
}

fn parse_sd_options(opts: &[u8]) -> Vec<SomeIpSdOption> {
    let mut out = Vec::new();
    let mut p = 0usize;
    while p + 4 <= opts.len() {
        let opt_len = usize::from(u16::from_be_bytes([opts[p], opts[p + 1]]));
        let opt_type = opts[p + 2];
        let next = p + 3 + opt_len;
        if next > opts.len() || opt_len < 1 {
            break;
        }
        let body = &opts[p + 4..next];
        let parsed = match opt_type {
            0x01 => {
                let mut pairs = Vec::new();
                let mut c = 0usize;
                while c < body.len() {
                    let slen = usize::from(body[c]);
                    c += 1;
                    if slen == 0 || c + slen > body.len() {
                        break;
                    }
                    pairs.push(String::from_utf8_lossy(&body[c..c + slen]).into_owned());
                    c += slen;
                }
                SomeIpSdOption::Configuration { pairs }
            }
            0x02 if body.len() >= 4 => SomeIpSdOption::LoadBalancing {
                priority: u16::from_be_bytes([body[0], body[1]]),
                weight: u16::from_be_bytes([body[2], body[3]]),
            },
            0x04 | 0x14 if body.len() >= 8 => {
                let ip = Ipv4Addr::new(body[0], body[1], body[2], body[3]).to_string();
                let l4_proto = l4_name(body[5]);
                let port = u16::from_be_bytes([body[6], body[7]]);
                if opt_type == 0x04 {
                    SomeIpSdOption::Ipv4Endpoint { ip, l4_proto, port }
                } else {
                    SomeIpSdOption::Ipv4Multicast { ip, l4_proto, port }
                }
            }
            0x06 | 0x16 if body.len() >= 20 => {
                let raw16: [u8; 16] = body[..16].try_into().unwrap();
                let ip = Ipv6Addr::from(raw16).to_string();
                let l4_proto = l4_name(body[17]);
                let port = u16::from_be_bytes([body[18], body[19]]);
                if opt_type == 0x06 {
                    SomeIpSdOption::Ipv6Endpoint { ip, l4_proto, port }
                } else {
                    SomeIpSdOption::Ipv6Multicast { ip, l4_proto, port }
                }
            }
            _ => SomeIpSdOption::Other {
                opt_type,
                length: opt_len,
            },
        };
        out.push(parsed);
        p = next;
    }
    out
}

fn option_endpoint_string(opt: &SomeIpSdOption) -> Option<String> {
    match opt {
        SomeIpSdOption::Ipv4Endpoint { ip, l4_proto, port }
        | SomeIpSdOption::Ipv4Multicast { ip, l4_proto, port } => {
            Some(format!("{ip}:{port}/{l4_proto}"))
        }
        SomeIpSdOption::Ipv6Endpoint { ip, l4_proto, port }
        | SomeIpSdOption::Ipv6Multicast { ip, l4_proto, port } => {
            Some(format!("[{ip}]:{port}/{l4_proto}"))
        }
        _ => None,
    }
}

fn option_endpoint_ip(opt: &SomeIpSdOption) -> Option<&str> {
    match opt {
        SomeIpSdOption::Ipv4Endpoint { ip, .. } | SomeIpSdOption::Ipv6Endpoint { ip, .. } => {
            Some(ip.as_str())
        }
        _ => None,
    }
}

/// Parse a full `SOME/IP-SD` (`0xFFFF:0x8100`) payload into structured message & options.
#[allow(clippy::too_many_arguments)]
pub fn parse_someip_sd_message(
    timestamp_s: f64,
    src_ip: &str,
    dst_ip: &str,
    src_port: u16,
    dst_port: u16,
    session_id: u16,
    transport_source: &str,
    payload: &[u8],
) -> Option<SomeIpSdMessage> {
    if payload.len() < 8 {
        return None;
    }
    let flags = payload[0];
    let reboot_flag = (flags & 0x80) != 0;
    let unicast_flag = (flags & 0x40) != 0;
    let entries_len = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]) as usize;
    let entries_end = 8usize.checked_add(entries_len)?;
    if entries_end > payload.len() {
        return None;
    }
    let options = if entries_end + 4 <= payload.len() {
        let opts_len = u32::from_be_bytes([
            payload[entries_end],
            payload[entries_end + 1],
            payload[entries_end + 2],
            payload[entries_end + 3],
        ]) as usize;
        let opts_start = entries_end + 4;
        let opts_end = opts_start.saturating_add(opts_len).min(payload.len());
        parse_sd_options(&payload[opts_start..opts_end])
    } else {
        Vec::new()
    };

    let mut entries = Vec::new();
    for e in payload[8..entries_end].as_chunks::<16>().0 {
        let entry_type = e[0];
        let idx1 = usize::from(e[1]);
        let idx2 = usize::from(e[2]);
        let num1 = usize::from(e[3] >> 4);
        let num2 = usize::from(e[3] & 0x0F);
        let service_id = u16::from_be_bytes([e[4], e[5]]);
        let instance_id = u16::from_be_bytes([e[6], e[7]]);
        let major_version = e[8];
        let ttl = u32::from_be_bytes([0, e[9], e[10], e[11]]);
        let minor_version_or_eventgroup = u32::from_be_bytes([e[12], e[13], e[14], e[15]]);
        let action_name = match (entry_type, ttl) {
            (0x00, _) => "FindService",
            (0x01, 0) => "StopOfferService",
            (0x01, _) => "OfferService",
            (0x06, 0) => "StopSubscribeEventgroup",
            (0x06, _) => "SubscribeEventgroup",
            (0x07, 0) => "SubscribeEventgroupNack",
            (0x07, _) => "SubscribeEventgroupAck",
            _ => "Other",
        }
        .to_owned();

        let mut resolved_opts = Vec::new();
        for i in 0..num1 {
            if let Some(opt) = options.get(idx1 + i) {
                resolved_opts.push(opt.clone());
            }
        }
        for i in 0..num2 {
            if let Some(opt) = options.get(idx2 + i) {
                resolved_opts.push(opt.clone());
            }
        }
        let resolved_endpoints = resolved_opts
            .iter()
            .filter_map(option_endpoint_string)
            .collect();
        entries.push(SomeIpSdDetailedEntry {
            entry_type,
            action_name,
            service_id,
            instance_id,
            major_version,
            ttl,
            minor_version_or_eventgroup,
            resolved_endpoints,
            options: resolved_opts,
        });
    }

    Some(SomeIpSdMessage {
        timestamp_s,
        src_ip: src_ip.to_owned(),
        dst_ip: dst_ip.to_owned(),
        src_port,
        dst_port,
        session_id,
        reboot_flag,
        unicast_flag,
        transport_source: transport_source.to_owned(),
        entries,
        options,
    })
}

/// Reconstruct the live `SOME/IP-SD` topology & state machine and detect rogue/spoofed offers,
/// version mismatches, TTL expirations, and hijacked/unoffered RPC traffic.
pub fn analyze_someip_sd(
    messages: &[SomeIpSdMessage],
    rpc_packets: &[SomeIpPacket],
    rpc_meta: &[SomeIpEndpointMeta],
) -> SomeIpSdReport {
    let mut report = SomeIpSdReport {
        messages_count: messages.len(),
        ..Default::default()
    };
    let mut peer_state: BTreeMap<String, (bool, u16)> = BTreeMap::new();
    let mut active_offers: BTreeMap<(u16, u16), SomeIpSdActiveOffer> = BTreeMap::new();
    let mut rogue_endpoints: BTreeMap<(u16, String), SomeIpSdActiveOffer> = BTreeMap::new();
    let mut subscriptions: BTreeMap<(u16, u16, u16, String), SomeIpSdSubscription> =
        BTreeMap::new();

    for msg in messages {
        if let Some((prev_reboot, prev_sess)) = peer_state.get(&msg.src_ip).copied()
            && ((!prev_reboot && msg.reboot_flag)
                || (msg.reboot_flag && msg.session_id <= prev_sess))
        {
            report.reboot_resets += 1;
            active_offers.retain(|_, off| off.src_ip != msg.src_ip);
        }
        peer_state.insert(msg.src_ip.clone(), (msg.reboot_flag, msg.session_id));

        for e in &msg.entries {
            report.entries_count += 1;
            match e.entry_type {
                0x01 => {
                    let key = (e.service_id, e.instance_id);
                    if e.ttl == 0 {
                        if let Some(prev) = active_offers.get(&key)
                            && prev.src_ip == msg.src_ip
                        {
                            active_offers.remove(&key);
                        }
                        continue;
                    }
                    // Check if any offered IPv4/v6 endpoint mismatches sender src_ip
                    let ep_ip_mismatch =
                        e.options.iter().filter_map(option_endpoint_ip).find(|&ip| {
                            !msg.src_ip.is_empty() && ip != msg.src_ip && ip != "0.0.0.0"
                        });
                    if let Some(spoof_ip) = ep_ip_mismatch {
                        report.anomalies.push(SomeIpSdAnomaly {
                            timestamp_s: msg.timestamp_s,
                            kind: "spoofed_endpoint_offer".into(),
                            severity: "critical".into(),
                            service_id: e.service_id,
                            instance_id: e.instance_id,
                            src_ip: msg.src_ip.clone(),
                            endpoint: e.resolved_endpoints.first().cloned(),
                            detail: format!(
                                "SOME/IP-SD OfferService 0x{:04X}:0x{:04X} from {} advertises mismatched endpoint IP {spoof_ip}",
                                e.service_id, e.instance_id, msg.src_ip
                            ),
                        });
                    }
                    let offer = SomeIpSdActiveOffer {
                        service_id: e.service_id,
                        instance_id: e.instance_id,
                        major_version: e.major_version,
                        ttl: e.ttl,
                        offered_at_s: msg.timestamp_s,
                        src_ip: msg.src_ip.clone(),
                        endpoints: e.resolved_endpoints.clone(),
                        rogue: false,
                    };
                    if let Some(existing) = active_offers.get(&key) {
                        let expired = existing.ttl < 0xFF_FFFF
                            && msg.timestamp_s > existing.offered_at_s + f64::from(existing.ttl);
                        if expired {
                            report.ttl_expirations += 1;
                            active_offers.insert(key, offer);
                        } else if existing.src_ip != msg.src_ip
                            || (!e.resolved_endpoints.is_empty()
                                && !existing.endpoints.is_empty()
                                && existing.endpoints != e.resolved_endpoints)
                        {
                            let mut rogue_offer = offer.clone();
                            rogue_offer.rogue = true;
                            for ep in &e.resolved_endpoints {
                                rogue_endpoints
                                    .insert((e.service_id, ep.clone()), rogue_offer.clone());
                            }
                            if existing.major_version != e.major_version {
                                report.anomalies.push(SomeIpSdAnomaly {
                                    timestamp_s: msg.timestamp_s,
                                    kind: "version_mismatch_offer".into(),
                                    severity: "high".into(),
                                    service_id: e.service_id,
                                    instance_id: e.instance_id,
                                    src_ip: msg.src_ip.clone(),
                                    endpoint: e.resolved_endpoints.first().cloned(),
                                    detail: format!(
                                        "SOME/IP-SD conflicting version {} (vs active {}) for 0x{:04X}:0x{:04X} from {}",
                                        e.major_version,
                                        existing.major_version,
                                        e.service_id,
                                        e.instance_id,
                                        msg.src_ip
                                    ),
                                });
                            }
                            report.anomalies.push(SomeIpSdAnomaly {
                                timestamp_s: msg.timestamp_s,
                                kind: "rogue_offer_service".into(),
                                severity: "critical".into(),
                                service_id: e.service_id,
                                instance_id: e.instance_id,
                                src_ip: msg.src_ip.clone(),
                                endpoint: e.resolved_endpoints.first().cloned(),
                                detail: format!(
                                    "Rogue OfferService for 0x{:04X}:0x{:04X} from {} ({:?}) conflicts with active provider {} ({:?})",
                                    e.service_id,
                                    e.instance_id,
                                    msg.src_ip,
                                    e.resolved_endpoints,
                                    existing.src_ip,
                                    existing.endpoints
                                ),
                            });
                        } else {
                            active_offers.insert(key, offer);
                        }
                    } else {
                        active_offers.insert(key, offer);
                    }
                }
                0x06 => {
                    let eg = (e.minor_version_or_eventgroup & 0xFFFF) as u16;
                    let skey = (e.service_id, e.instance_id, eg, msg.src_ip.clone());
                    if e.ttl == 0 {
                        if let Some(sub) = subscriptions.get_mut(&skey) {
                            sub.status = "stopped".into();
                            sub.ttl = 0;
                        }
                    } else {
                        subscriptions.insert(
                            skey,
                            SomeIpSdSubscription {
                                service_id: e.service_id,
                                instance_id: e.instance_id,
                                eventgroup_id: eg,
                                subscriber_ip: msg.src_ip.clone(),
                                endpoint: e.resolved_endpoints.first().cloned(),
                                status: "subscribed_pending_ack".into(),
                                ttl: e.ttl,
                            },
                        );
                    }
                }
                0x07 => {
                    let eg = (e.minor_version_or_eventgroup & 0xFFFF) as u16;
                    for ((sid, iid, reg, _), sub) in subscriptions.iter_mut() {
                        if *sid == e.service_id && *iid == e.instance_id && *reg == eg {
                            sub.status = if e.ttl == 0 {
                                "nack".into()
                            } else {
                                "acked".into()
                            };
                        }
                    }
                }
                _ => {}
            }
        }
    }

    // Cross-check RPC packets against active SD topology
    for (idx, pkt) in rpc_packets.iter().enumerate() {
        if pkt.service_id == 0xFFFF && pkt.method_id == 0x8100 {
            continue;
        }
        let meta = rpc_meta.iter().find(|m| m.index == idx);
        if let Some(m) = meta {
            let dst_tcp = format!("{}:{}/tcp", m.dst_ip, m.dst_port);
            let dst_udp = format!("{}:{}/udp", m.dst_ip, m.dst_port);
            if let Some(rogue) = rogue_endpoints
                .get(&(pkt.service_id, dst_udp.clone()))
                .or_else(|| rogue_endpoints.get(&(pkt.service_id, dst_tcp.clone())))
            {
                report.anomalies.push(SomeIpSdAnomaly {
                    timestamp_s: pkt.timestamp_s,
                    kind: "hijacked_rpc_to_rogue_endpoint".into(),
                    severity: "critical".into(),
                    service_id: pkt.service_id,
                    instance_id: rogue.instance_id,
                    src_ip: m.src_ip.clone(),
                    endpoint: Some(dst_udp),
                    detail: format!(
                        "SOME/IP RPC 0x{:04X}:0x{:04X} from {} targets rogue endpoint {}",
                        pkt.service_id, pkt.method_id, m.src_ip, rogue.src_ip
                    ),
                });
            }
        }
        if let Some(offer) = active_offers
            .values()
            .find(|o| o.service_id == pkt.service_id)
            && pkt.iface_ver != offer.major_version
        {
            report.anomalies.push(SomeIpSdAnomaly {
                timestamp_s: pkt.timestamp_s,
                kind: "rpc_interface_version_mismatch".into(),
                severity: "medium".into(),
                service_id: pkt.service_id,
                instance_id: offer.instance_id,
                src_ip: meta.map_or_else(String::new, |m| m.src_ip.clone()),
                endpoint: offer.endpoints.first().cloned(),
                detail: format!(
                    "SOME/IP RPC 0x{:04X}:0x{:04X} iface_ver={} differs from offered major_version={}",
                    pkt.service_id, pkt.method_id, pkt.iface_ver, offer.major_version
                ),
            });
        }
    }

    report.active_offers = active_offers.into_values().collect();
    report.subscriptions = subscriptions.into_values().collect();
    report
}

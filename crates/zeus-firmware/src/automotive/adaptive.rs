#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct AdaptiveExecConfig {
    pub process_name: String,
    pub executable: Option<String>,
    pub function_groups: Vec<String>,
    pub dependencies: Vec<String>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub reporting_behavior: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AdaptiveMethodDef {
    pub method_id: u16,
    pub name: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AdaptiveEventDef {
    pub event_id: u16,
    pub eventgroup_id: Option<u16>,
    pub name: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct AdaptiveServiceDef {
    pub name: String,
    pub service_id: u16,
    pub instance_id: u16,
    pub major_version: u8,
    pub minor_version: u32,
    pub port: Option<u16>,
    pub role: String,
    pub methods: Vec<AdaptiveMethodDef>,
    pub events: Vec<AdaptiveEventDef>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct AdaptiveIamGrant {
    pub process: String,
    pub service_id: u16,
    pub instance_id: Option<u16>,
    pub method_ids: Vec<u16>,
    pub allowed_clients: Vec<u16>,
    pub capability: String,
    pub role: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct AdaptiveCryptoSlot {
    pub slot_uid: String,
    pub algorithm: String,
    pub key_usage: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct AdaptiveManifest {
    pub exec_configs: Vec<AdaptiveExecConfig>,
    pub services: Vec<AdaptiveServiceDef>,
    pub iam_grants: Vec<AdaptiveIamGrant>,
    pub crypto_slots: Vec<AdaptiveCryptoSlot>,
}

impl AdaptiveManifest {
    pub fn merge(&mut self, other: Self) {
        self.exec_configs.extend(other.exec_configs);
        self.services.extend(other.services);
        self.iam_grants.extend(other.iam_grants);
        self.crypto_slots.extend(other.crypto_slots);
    }
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
enum JsonVal {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Num(n) if *n >= 0.0 => Some(*n as u64),
            Self::Str(s) => parse_int_u64(s),
            _ => None,
        }
    }

    fn as_u16(&self) -> Option<u16> {
        self.as_u64().and_then(|v| u16::try_from(v).ok())
    }

    fn as_u32(&self) -> Option<u32> {
        self.as_u64().and_then(|v| u32::try_from(v).ok())
    }

    fn as_u8(&self) -> Option<u8> {
        self.as_u64().and_then(|v| u8::try_from(v).ok())
    }

    fn as_arr(&self) -> Option<&[JsonVal]> {
        match self {
            Self::Arr(a) => Some(a),
            _ => None,
        }
    }

    fn as_obj(&self) -> Option<&BTreeMap<String, JsonVal>> {
        match self {
            Self::Obj(o) => Some(o),
            _ => None,
        }
    }

    fn get(&self, key: &str) -> Option<&JsonVal> {
        self.as_obj()?.get(key)
    }
}

fn parse_int_u64(s: &str) -> Option<u64> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

struct JsonParser<'a> {
    src: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.src.len() && self.src[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonVal, String> {
        if depth > 64 {
            return Err("Adaptive manifest JSON nesting too deep.".into());
        }
        self.skip_ws();
        let ch = *self
            .src
            .get(self.pos)
            .ok_or("Unexpected end of JSON manifest.")?;
        match ch {
            b'{' => self.parse_obj(depth + 1),
            b'[' => self.parse_arr(depth + 1),
            b'"' => self.parse_str().map(JsonVal::Str),
            b't' => {
                if self.src[self.pos..].starts_with(b"true") {
                    self.pos += 4;
                    Ok(JsonVal::Bool(true))
                } else {
                    Err("Invalid JSON token.".into())
                }
            }
            b'f' => {
                if self.src[self.pos..].starts_with(b"false") {
                    self.pos += 5;
                    Ok(JsonVal::Bool(false))
                } else {
                    Err("Invalid JSON token.".into())
                }
            }
            b'n' => {
                if self.src[self.pos..].starts_with(b"null") {
                    self.pos += 4;
                    Ok(JsonVal::Null)
                } else {
                    Err("Invalid JSON token.".into())
                }
            }
            b'-' | b'0'..=b'9' => self.parse_num().map(JsonVal::Num),
            other => Err(format!("Unexpected JSON byte 0x{other:02x}.")),
        }
    }

    fn parse_str(&mut self) -> Result<String, String> {
        if self.src.get(self.pos) != Some(&b'"') {
            return Err("Expected JSON string.".into());
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                let esc = *self.src.get(self.pos).ok_or("Unterminated JSON escape.")?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hex = std::str::from_utf8(
                            self.src
                                .get(self.pos..self.pos + 4)
                                .ok_or("Invalid JSON unicode escape.")?,
                        )
                        .map_err(|_| "Invalid JSON unicode escape.")?;
                        let code = u32::from_str_radix(hex, 16)
                            .map_err(|_| "Invalid JSON unicode hex.")?;
                        self.pos += 4;
                        if let Some(c) = char::from_u32(code) {
                            out.push(c);
                        }
                    }
                    _ => out.push(char::from(esc)),
                }
            } else {
                let start = self.pos - 1;
                while self.pos < self.src.len()
                    && self.src[self.pos] != b'"'
                    && self.src[self.pos] != b'\\'
                {
                    self.pos += 1;
                }
                let chunk = std::str::from_utf8(&self.src[start..self.pos])
                    .map_err(|_| "Invalid UTF-8 in JSON string.")?;
                out.push_str(chunk);
            }
        }
        Err("Unterminated JSON string.".into())
    }

    fn parse_num(&mut self) -> Result<f64, String> {
        let start = self.pos;
        while self.pos < self.src.len()
            && matches!(
                self.src[self.pos],
                b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'
            )
        {
            self.pos += 1;
        }
        let s =
            std::str::from_utf8(&self.src[start..self.pos]).map_err(|_| "Invalid JSON number.")?;
        s.parse::<f64>()
            .map_err(|_| format!("Invalid JSON number '{s}'."))
    }

    fn parse_arr(&mut self, depth: usize) -> Result<JsonVal, String> {
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            if self.src.get(self.pos) == Some(&b']') {
                self.pos += 1;
                return Ok(JsonVal::Arr(items));
            }
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.src.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Arr(items));
                }
                _ => return Err("Expected ',' or ']' in JSON array.".into()),
            }
        }
    }

    fn parse_obj(&mut self, depth: usize) -> Result<JsonVal, String> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws();
            if self.src.get(self.pos) == Some(&b'}') {
                self.pos += 1;
                return Ok(JsonVal::Obj(map));
            }
            let key = self.parse_str()?;
            self.skip_ws();
            if self.src.get(self.pos) != Some(&b':') {
                return Err("Expected ':' after JSON key.".into());
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.src.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Obj(map));
                }
                _ => return Err("Expected ',' or '}' in JSON object.".into()),
            }
        }
    }
}

fn parse_service_obj(obj: &JsonVal) -> Option<AdaptiveServiceDef> {
    let service_id = obj
        .get("service_id")
        .or_else(|| obj.get("service"))
        .and_then(JsonVal::as_u16)?;
    let instance_id = obj
        .get("instance_id")
        .or_else(|| obj.get("instance"))
        .and_then(JsonVal::as_u16)
        .unwrap_or(1);
    let name = obj
        .get("name")
        .or_else(|| obj.get("service_name"))
        .and_then(JsonVal::as_str)
        .unwrap_or("AdaptiveService")
        .to_owned();
    let major_version = obj
        .get("major_version")
        .and_then(JsonVal::as_u8)
        .unwrap_or(1);
    let minor_version = obj
        .get("minor_version")
        .and_then(JsonVal::as_u32)
        .unwrap_or(0);
    let port = obj
        .get("port")
        .or_else(|| obj.get("unreliable"))
        .or_else(|| obj.get("reliable").and_then(|r| r.get("port")))
        .and_then(JsonVal::as_u16);
    let role = obj
        .get("role")
        .and_then(JsonVal::as_str)
        .unwrap_or("skeleton")
        .to_owned();

    let mut methods = Vec::new();
    if let Some(arr) = obj.get("methods").and_then(JsonVal::as_arr) {
        for m in arr {
            if let Some(mid) = m
                .get("method_id")
                .or_else(|| m.get("id"))
                .and_then(JsonVal::as_u16)
            {
                methods.push(AdaptiveMethodDef {
                    method_id: mid,
                    name: m
                        .get("name")
                        .and_then(JsonVal::as_str)
                        .unwrap_or("method")
                        .to_owned(),
                });
            }
        }
    }
    let mut events = Vec::new();
    if let Some(arr) = obj.get("events").and_then(JsonVal::as_arr) {
        for e in arr {
            if let Some(eid) = e
                .get("event_id")
                .or_else(|| e.get("id"))
                .and_then(JsonVal::as_u16)
            {
                events.push(AdaptiveEventDef {
                    event_id: eid,
                    eventgroup_id: e.get("eventgroup_id").and_then(JsonVal::as_u16),
                    name: e
                        .get("name")
                        .and_then(JsonVal::as_str)
                        .unwrap_or("event")
                        .to_owned(),
                });
            }
        }
    }
    Some(AdaptiveServiceDef {
        name,
        service_id,
        instance_id,
        major_version,
        minor_version,
        port,
        role,
        methods,
        events,
    })
}

fn parse_exec_obj(obj: &JsonVal) -> Option<AdaptiveExecConfig> {
    let process_name = obj
        .get("process_name")
        .or_else(|| obj.get("name"))
        .and_then(JsonVal::as_str)?
        .to_owned();
    let executable = obj
        .get("executable")
        .and_then(JsonVal::as_str)
        .map(str::to_owned);
    let function_groups = obj
        .get("function_groups")
        .or_else(|| obj.get("startup_configs"))
        .and_then(JsonVal::as_arr)
        .map(|a| {
            a.iter()
                .filter_map(|v| {
                    v.as_str().map(str::to_owned).or_else(|| {
                        v.get("function_group")
                            .and_then(JsonVal::as_str)
                            .map(str::to_owned)
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let dependencies = obj
        .get("dependencies")
        .and_then(JsonVal::as_arr)
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    Some(AdaptiveExecConfig {
        process_name,
        executable,
        function_groups,
        dependencies,
        uid: obj.get("uid").and_then(JsonVal::as_u32),
        gid: obj.get("gid").and_then(JsonVal::as_u32),
        reporting_behavior: obj
            .get("reporting_behavior")
            .and_then(JsonVal::as_str)
            .map(str::to_owned),
    })
}

fn parse_iam_obj(obj: &JsonVal) -> Option<AdaptiveIamGrant> {
    let service_id = obj.get("service_id").and_then(JsonVal::as_u16)?;
    let process = obj
        .get("process")
        .and_then(JsonVal::as_str)
        .unwrap_or("unknown")
        .to_owned();
    let instance_id = obj.get("instance_id").and_then(JsonVal::as_u16);
    let method_ids = obj
        .get("method_ids")
        .and_then(JsonVal::as_arr)
        .map(|a| a.iter().filter_map(JsonVal::as_u16).collect())
        .unwrap_or_default();
    let allowed_clients = obj
        .get("allowed_clients")
        .and_then(JsonVal::as_arr)
        .map(|a| a.iter().filter_map(JsonVal::as_u16).collect())
        .unwrap_or_default();
    let capability = obj
        .get("capability")
        .and_then(JsonVal::as_str)
        .unwrap_or("")
        .to_owned();
    let role = obj
        .get("role")
        .and_then(JsonVal::as_str)
        .unwrap_or("allow")
        .to_owned();
    Some(AdaptiveIamGrant {
        process,
        service_id,
        instance_id,
        method_ids,
        allowed_clients,
        capability,
        role,
    })
}

/// Parse Adaptive AUTOSAR JSON manifests (`exec_config.json`, `com_config.json` / `vsomeip.json`,
/// `service_instance_manifest`, `iam_grant.json`, `crypto_manifest.json`) in pure Rust.
pub fn parse_adaptive_manifest_json(text: &str) -> Result<AdaptiveManifest, String> {
    let mut parser = JsonParser {
        src: text.as_bytes(),
        pos: 0,
    };
    let root = parser.parse_value(0)?;
    let mut out = AdaptiveManifest::default();

    // Exec configs
    if let Some(arr) = root.get("exec_configs").and_then(JsonVal::as_arr) {
        for item in arr {
            if let Some(ec) = parse_exec_obj(item) {
                out.exec_configs.push(ec);
            }
        }
    } else if (root.get("function_groups").is_some()
        || root.get("reporting_behavior").is_some()
        || (root.get("process_name").is_some() && root.get("service_id").is_none()))
        && let Some(ec) = parse_exec_obj(&root)
    {
        out.exec_configs.push(ec);
    }

    // Services (`services`, `service_instances`, vsomeip `services`, or single service object)
    for key in ["services", "service_instances", "service_instance_manifest"] {
        if let Some(arr) = root.get(key).and_then(JsonVal::as_arr) {
            for item in arr {
                if let Some(svc) = parse_service_obj(item) {
                    out.services.push(svc);
                }
            }
        }
    }
    if root.get("service_id").is_some()
        && root.get("capability").is_none()
        && let Some(svc) = parse_service_obj(&root)
    {
        out.services.push(svc);
    }

    // IAM grants
    for key in ["iam_grants", "grants", "policies"] {
        if let Some(arr) = root.get(key).and_then(JsonVal::as_arr) {
            for item in arr {
                if let Some(g) = parse_iam_obj(item) {
                    out.iam_grants.push(g);
                }
            }
        }
    }
    if (root.get("capability").is_some() || root.get("allowed_clients").is_some())
        && let Some(g) = parse_iam_obj(&root)
    {
        out.iam_grants.push(g);
    }

    // Crypto manifest slots
    for key in ["crypto_slots", "key_slots", "slots"] {
        if let Some(arr) = root.get(key).and_then(JsonVal::as_arr) {
            for item in arr {
                if let Some(slot_uid) = item
                    .get("slot_uid")
                    .or_else(|| item.get("uid"))
                    .and_then(JsonVal::as_str)
                {
                    out.crypto_slots.push(AdaptiveCryptoSlot {
                        slot_uid: slot_uid.to_owned(),
                        algorithm: item
                            .get("algorithm")
                            .and_then(JsonVal::as_str)
                            .unwrap_or("ECDSA_P256")
                            .to_owned(),
                        key_usage: item
                            .get("key_usage")
                            .and_then(JsonVal::as_str)
                            .unwrap_or("sign_verify")
                            .to_owned(),
                    });
                }
            }
        }
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_adaptive_exec_com_iam_and_crypto_manifests() {
        let json = r#"{
          "exec_configs": [
            {
              "process_name": "zonal_ctrl",
              "executable": "/opt/zonal_ctrl",
              "function_groups": ["DrivingFG", "ChargingFG"],
              "dependencies": ["someipd"],
              "uid": 1002,
              "reporting_behavior": "ReportsExecutionState"
            }
          ],
          "services": [
            {
              "name": "TorqueControl",
              "service_id": "0x1234",
              "instance_id": 1,
              "port": 30501,
              "role": "skeleton",
              "methods": [
                { "method_id": "0x0001", "name": "SetTorque" },
                { "method_id": 2, "name": "GetTorqueLimit" }
              ],
              "events": [
                { "event_id": "0x8001", "eventgroup_id": 1, "name": "TorqueStateChanged" }
              ]
            }
          ],
          "iam_grants": [
            {
              "process": "zonal_ctrl",
              "service_id": "0x1234",
              "instance_id": 1,
              "method_ids": ["0x0001"],
              "allowed_clients": ["0x0101"],
              "capability": "ara::com::TorqueControl::Set",
              "role": "allow"
            }
          ],
          "crypto_slots": [
            { "slot_uid": "sec_ota_key", "algorithm": "ECDSA_P256", "key_usage": "verify" }
          ]
        }"#;
        let m = parse_adaptive_manifest_json(json).unwrap();
        assert_eq!(m.exec_configs.len(), 1);
        assert_eq!(m.exec_configs[0].process_name, "zonal_ctrl");
        assert_eq!(m.services.len(), 1);
        assert_eq!(m.services[0].service_id, 0x1234);
        assert_eq!(m.services[0].methods.len(), 2);
        assert_eq!(m.services[0].events[0].event_id, 0x8001);
        assert_eq!(m.iam_grants.len(), 1);
        assert_eq!(m.iam_grants[0].allowed_clients, vec![0x0101]);
        assert_eq!(m.crypto_slots.len(), 1);
    }
}

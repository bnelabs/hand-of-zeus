#![forbid(unsafe_code)]

use super::{DiscoveredMap, EcuTriageReport, calibration::calibration_va};
use crate::{Analysis, analysis::ReferenceKind};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeus_core::arch::Endian;
use zeus_firmware::automotive::{
    A2lDataType, A2lDatabase, A2lPhysicalValue, BusCapture, CalibrationLink, CalibrationStatus,
    convert_raw_to_physical,
};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CalibrationA2lMatch {
    pub name: String,
    pub kind: String,
    pub address: u64,
    pub datatype: Option<A2lDataType>,
    pub compu_method: String,
    pub unit: Option<String>,
    pub raw_value: Option<f64>,
    pub physical_value: Option<A2lPhysicalValue>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CalibrationCell {
    pub map_name: String,
    pub map_address: u64,
    pub cell_address: u64,
    pub x_idx: usize,
    pub y_idx: usize,
    pub z_idx: usize,
    pub raw_value: Option<f64>,
    pub physical_value: Option<A2lPhysicalValue>,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct CalibrationFirmwareXref {
    pub instruction_address: u64,
    pub function_address: Option<u64>,
    pub function_name: Option<String>,
    pub access_kind: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CalibrationCorrelation {
    pub timestamp_s: f64,
    pub link: CalibrationLink,
    pub observation: String,
    pub status: CalibrationStatus,
    pub address: u32,
    pub address_extension: u8,
    pub address_granularity: u8,
    pub normalized_va: Option<u64>,
    pub size: Option<usize>,
    pub raw_bytes: Vec<u8>,
    pub a2l_matches: Vec<CalibrationA2lMatch>,
    pub map_cells: Vec<CalibrationCell>,
    pub firmware_xrefs: Vec<CalibrationFirmwareXref>,
}

struct Observation<'a> {
    timestamp_s: f64,
    link: &'a CalibrationLink,
    observation: &'a str,
    status: CalibrationStatus,
    address: u32,
    extension: u8,
    ag: u8,
    endian: Endian,
    size: Option<usize>,
    raw: &'a [u8],
    bit: bool,
}

impl Observation<'_> {
    fn va(&self, analysis: &Analysis) -> Option<u64> {
        (self.extension == 0)
            .then(|| calibration_va(analysis, u64::from(self.address) * u64::from(self.ag)))
    }

    fn raw_at(
        &self,
        address: u64,
        start: u64,
        datatype: A2lDataType,
        endian: Endian,
    ) -> Option<f64> {
        if self.bit || self.status != CalibrationStatus::Acknowledged {
            return None;
        }
        let offset = usize::try_from(address.checked_sub(start)?).ok()?;
        datatype.decode(self.raw.get(offset..)?, endian)
    }
}

struct A2lObject<'a> {
    name: &'a str,
    kind: &'a str,
    address: u64,
    datatype: Option<A2lDataType>,
    compu_method: &'a str,
    limits: Option<[f64; 2]>,
    endian: Option<Endian>,
}

type A2lObjects<'a> = BTreeMap<(u8, u64), Vec<A2lObject<'a>>>;

fn a2l_objects<'a>(analysis: &Analysis, db: &'a A2lDatabase) -> A2lObjects<'a> {
    let mut objects: A2lObjects<'_> = BTreeMap::new();
    let mut insert = |extension: Option<u8>, address, object| {
        let extension = extension.unwrap_or(0);
        let key = if extension == 0 {
            calibration_va(analysis, address)
        } else {
            address
        };
        objects.entry((extension, key)).or_default().push(object);
    };
    for m in &db.measurements {
        if m.address == 0 && !m.address_present {
            continue;
        }
        insert(
            m.address_extension,
            m.address,
            A2lObject {
                name: &m.name,
                kind: "measurement",
                address: m.address,
                datatype: A2lDataType::from_asap2(&m.datatype),
                compu_method: &m.compu_method,
                limits: m.limits,
                endian: m.byte_order.or(db.byte_order),
            },
        );
    }
    for ch in &db.characteristics {
        let datatype = db
            .record_layout(&ch.record_layout)
            .and_then(|layout| {
                layout
                    .fields
                    .iter()
                    .find(|field| field.kind == "FNC_VALUES")
            })
            .map(|field| field.datatype);
        insert(
            ch.address_extension,
            ch.address,
            A2lObject {
                name: &ch.name,
                kind: "characteristic",
                address: ch.address,
                datatype,
                compu_method: &ch.compu_method,
                limits: Some([ch.lower_limit, ch.upper_limit]),
                endian: ch.byte_order.or(db.byte_order),
            },
        );
    }
    objects
}

fn map_range(map: &DiscoveredMap) -> Option<(u64, u64)> {
    let start = map.values_va?;
    let count = map.nx.checked_mul(map.ny)?.checked_mul(map.nz)?;
    Some((
        start,
        start.checked_add(count.checked_mul(map.element_type.width())? as u64)?,
    ))
}

fn match_map<'a>(
    maps: &'a [DiscoveredMap],
    obs: &Observation<'_>,
    start: u64,
    end: u64,
    a2l: Option<&A2lDatabase>,
) -> Vec<(&'a DiscoveredMap, CalibrationCell)> {
    let mut matches = Vec::new();
    for map in maps {
        let Some((lo, hi)) = map_range(map) else {
            continue;
        };
        let (first, last) = (start.max(lo), end.min(hi));
        if first >= last {
            continue;
        }
        let width = map.element_type.width() as u64;
        let first_cell = (first - lo) / width;
        let last_cell = (last - 1 - lo) / width;
        let ch = a2l.and_then(|db| db.characteristics.iter().find(|ch| ch.name == map.name));
        for cell in first_cell..=last_cell {
            let i = cell as usize;
            let (x_idx, y_idx, z_idx) = if map.column_major {
                (i / (map.ny * map.nz), (i / map.nz) % map.ny, i % map.nz)
            } else {
                (i % map.nx, (i / map.nx) % map.ny, i / (map.nx * map.ny))
            };
            let cell_address = lo + cell * width;
            let raw_value = obs.raw_at(
                cell_address,
                start,
                map.element_type,
                map.byte_order.unwrap_or(obs.endian),
            );
            let physical_value = raw_value.and_then(|raw| {
                let ch = ch?;
                convert_raw_to_physical(
                    a2l?,
                    &ch.compu_method,
                    raw,
                    Some([ch.lower_limit, ch.upper_limit]),
                )
            });
            matches.push((
                map,
                CalibrationCell {
                    map_name: map.name.clone(),
                    map_address: map.address,
                    cell_address,
                    x_idx,
                    y_idx,
                    z_idx,
                    raw_value,
                    physical_value,
                },
            ));
        }
    }
    matches
}

fn a2l_match(
    db: &A2lDatabase,
    object: &A2lObject<'_>,
    raw_value: Option<f64>,
) -> CalibrationA2lMatch {
    let physical_value = raw_value
        .and_then(|raw| convert_raw_to_physical(db, object.compu_method, raw, object.limits));
    CalibrationA2lMatch {
        name: object.name.into(),
        kind: object.kind.into(),
        address: object.address,
        datatype: object.datatype,
        compu_method: object.compu_method.into(),
        unit: db
            .compu_method(object.compu_method)
            .filter(|cm| !cm.unit.is_empty())
            .map(|cm| cm.unit.clone()),
        raw_value,
        physical_value,
    }
}

#[derive(Default)]
struct FirmwareRefs {
    sites: BTreeMap<u64, Vec<(u64, &'static str)>>,
}

impl FirmwareRefs {
    fn lookup(
        &self,
        analysis: &Analysis,
        lo: u64,
        hi: u64,
        maps: &[(&DiscoveredMap, CalibrationCell)],
    ) -> Vec<CalibrationFirmwareXref> {
        let render = |address, kind: &str| {
            let function = analysis.function(address);
            CalibrationFirmwareXref {
                instruction_address: address,
                function_address: function.map(|f| f.start),
                function_name: function.map(|f| f.name.clone()),
                access_kind: kind.into(),
            }
        };
        let mut refs: BTreeSet<_> = self
            .sites
            .range(lo..hi)
            .flat_map(|(_, refs)| refs.iter())
            .map(|&(address, kind)| render(address, kind))
            .collect();
        let mut seen_maps = BTreeSet::new();
        for (map, _) in maps {
            if seen_maps.insert(map.address) {
                for &site in &map.xref_sites {
                    if refs.iter().all(|r| r.instruction_address != site) {
                        refs.insert(render(site, "map_reference"));
                    }
                }
            }
        }
        refs.into_iter().collect()
    }
}

pub(super) fn correlate(
    analysis: &Analysis,
    triage: &EcuTriageReport,
    capture: &BusCapture,
    db: Option<&A2lDatabase>,
) -> Vec<CalibrationCorrelation> {
    let objects = db.map(|db| a2l_objects(analysis, db)).unwrap_or_default();
    let mut fw = FirmwareRefs::default();
    for entry in &triage.sda.xrefs {
        let va = calibration_va(analysis, entry.normalized_va);
        let kind = match entry.access_kind.as_str() {
            "read" => "read",
            "write" => "write",
            _ => "address",
        };
        fw.sites
            .entry(va)
            .or_default()
            .push((entry.insn_address, kind));
    }
    for reference in analysis
        .outgoing(0, u64::MAX)
        .iter()
        .filter(|r| r.kind == ReferenceKind::Data)
    {
        let va = calibration_va(analysis, reference.to);
        let sites = fw.sites.entry(va).or_default();
        if !sites.iter().any(|(address, _)| *address == reference.from) {
            sites.push((reference.from, "data"));
        }
    }
    let commands = capture
        .xcp_events
        .iter()
        .chain(&capture.ccp_events)
        .filter_map(|event| {
            Some(Observation {
                timestamp_s: event.timestamp_s,
                link: &event.link,
                observation: &event.command_name,
                status: event.status,
                address: event.address?,
                extension: event.address_extension.unwrap_or(0),
                ag: event.address_granularity,
                endian: event.byte_order,
                size: event.size,
                raw: &event.raw_bytes,
                bit: event.bit_offset.is_some(),
            })
        });
    let samples = capture
        .xcp_daq_samples
        .iter()
        .chain(&capture.ccp_daq_samples)
        .map(|sample| Observation {
            timestamp_s: sample.timestamp_s,
            link: &sample.link,
            observation: "DAQ",
            status: CalibrationStatus::Acknowledged,
            address: sample.address,
            extension: sample.address_extension,
            ag: sample.address_granularity,
            endian: sample.byte_order,
            size: Some(sample.size),
            raw: &sample.raw_bytes,
            bit: sample.bit_offset.is_some(),
        });
    let mut out = Vec::new();
    for obs in commands.chain(samples) {
        let va = obs.va(analysis);
        let start = va.unwrap_or(u64::from(obs.address));
        let end = start.saturating_add(obs.size.unwrap_or(1).max(1) as u64);
        let mut a2l_matches = Vec::new();
        let maps = if va.is_some() {
            match_map(&triage.calibration.maps, &obs, start, end, db)
        } else {
            Vec::new()
        };
        if let Some(db) = db {
            // Extended addresses are opaque. Resolve them only against an
            // explicitly matching address extension in the description.
            let keys = if obs.extension != 0 {
                (obs.extension, start)..(obs.extension, start + 1)
            } else {
                (obs.extension, start)..(obs.extension, end)
            };
            for (&(_, addr), records) in objects.range(keys) {
                for record in records {
                    let raw = (record.kind == "measurement" || maps.is_empty())
                        .then(|| {
                            obs.raw_at(
                                addr,
                                start,
                                record.datatype?,
                                record.endian.unwrap_or(obs.endian),
                            )
                        })
                        .flatten();
                    a2l_matches.push(a2l_match(db, record, raw));
                }
            }
            for (map, cell) in &maps {
                if let Some(record) = objects
                    .get(&(0, map.address))
                    .into_iter()
                    .flatten()
                    .find(|record| record.kind == "characteristic" && record.name == map.name)
                {
                    if let Some(existing) = a2l_matches.iter_mut().find(|existing| {
                        existing.kind == record.kind && existing.name == record.name
                    }) {
                        if existing.raw_value.is_none() {
                            *existing = a2l_match(db, record, cell.raw_value);
                        }
                    } else {
                        a2l_matches.push(a2l_match(db, record, cell.raw_value));
                    }
                }
            }
            if obs.ag > 1
                && obs.extension == 0
                && a2l_matches.is_empty()
                && let Some(records) = objects.get(&(0, u64::from(obs.address)))
            {
                for record in records {
                    let raw = record.datatype.and_then(|dtype| {
                        obs.raw_at(start, start, dtype, record.endian.unwrap_or(obs.endian))
                    });
                    a2l_matches.push(a2l_match(db, record, raw));
                }
            }
        }
        let firmware_xrefs = if va.is_some() {
            fw.lookup(analysis, start, end, &maps)
        } else {
            Vec::new()
        };
        out.push(CalibrationCorrelation {
            timestamp_s: obs.timestamp_s,
            link: obs.link.clone(),
            observation: obs.observation.into(),
            status: obs.status,
            address: obs.address,
            address_extension: obs.extension,
            address_granularity: obs.ag,
            normalized_va: va,
            size: obs.size,
            raw_bytes: obs.raw.to_vec(),
            a2l_matches,
            map_cells: maps.into_iter().map(|(_, cell)| cell).collect(),
            firmware_xrefs,
        });
    }
    out.sort_by(|a, b| a.timestamp_s.total_cmp(&b.timestamp_s));
    out
}

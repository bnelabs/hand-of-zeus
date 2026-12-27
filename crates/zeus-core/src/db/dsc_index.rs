#![forbid(unsafe_code)]
//! Bounded streaming redb cross-image dyld_shared_cache (DSC) symbol, ObjC selector,
//! Swift protocol/witness, and call-graph index (`dsc_*_v1` tables inside `.zeusdb`).

#[cfg(any(target_os = "linux", target_vendor = "apple", windows))]
use redb::ConcurrencyMode;
use redb::{
    Builder, CompactionMode, Database, Durability, ReadOnlyDatabase, ReadableDatabase,
    ReadableTable, TableDefinition, TableError,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::{Path, PathBuf},
};

pub const DSC_INDEX_SCHEMA_VERSION: u32 = 1;

const DSC_INDEX_META: TableDefinition<&str, &str> = TableDefinition::new("dsc_index_meta_v1");
const DSC_XREF_SYMBOLS: TableDefinition<(&str, u8, u32, u64), &str> =
    TableDefinition::new("dsc_xref_symbols_v1");
const DSC_XREF_SELECTORS: TableDefinition<(&str, u8, u32, u64), &str> =
    TableDefinition::new("dsc_xref_selectors_v1");
const DSC_XREF_EDGES: TableDefinition<(u8, u64, u64, u32, u32, u8), &str> =
    TableDefinition::new("dsc_xref_edges_v1");

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum DscSymbolRole {
    Export = 0,
    Reexport = 1,
    Local = 2,
    SwiftProtocol = 3,
    SwiftConformance = 4,
    SwiftWitness = 5,
    SwiftWitnessCallSite = 6,
}

impl DscSymbolRole {
    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Export,
            1 => Self::Reexport,
            2 => Self::Local,
            3 => Self::SwiftProtocol,
            4 => Self::SwiftConformance,
            5 => Self::SwiftWitness,
            _ => Self::SwiftWitnessCallSite,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Export => "Export",
            Self::Reexport => "Reexport",
            Self::Local => "Local",
            Self::SwiftProtocol => "SwiftProtocol",
            Self::SwiftConformance => "SwiftConformance",
            Self::SwiftWitness => "SwiftWitness",
            Self::SwiftWitnessCallSite => "SwiftWitnessCallSite",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum DscSelectorRole {
    Imp = 0,
    StubCallSite = 1,
    MsgSendCallSite = 2,
    SelRef = 3,
}

impl DscSelectorRole {
    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Imp,
            1 => Self::StubCallSite,
            2 => Self::MsgSendCallSite,
            _ => Self::SelRef,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Imp => "Imp",
            Self::StubCallSite => "StubCallSite",
            Self::MsgSendCallSite => "MsgSendCallSite",
            Self::SelRef => "SelRef",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum DscEdgeDir {
    Outgoing = 0,
    Incoming = 1,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum DscEdgeKind {
    StubCall = 0,
    DirectCall = 1,
    GotBind = 2,
    Reexport = 3,
    ObjcMsgSend = 4,
    SwiftConformance = 5,
    SwiftWitness = 6,
    SwiftWitnessCall = 7,
}

impl DscEdgeKind {
    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::StubCall,
            1 => Self::DirectCall,
            2 => Self::GotBind,
            3 => Self::Reexport,
            4 => Self::ObjcMsgSend,
            5 => Self::SwiftConformance,
            6 => Self::SwiftWitness,
            _ => Self::SwiftWitnessCall,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::StubCall => "StubCall",
            Self::DirectCall => "DirectCall",
            Self::GotBind => "GotBind",
            Self::Reexport => "Reexport",
            Self::ObjcMsgSend => "ObjcMsgSend",
            Self::SwiftConformance => "SwiftConformance",
            Self::SwiftWitness => "SwiftWitness",
            Self::SwiftWitnessCall => "SwiftWitnessCall",
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DscIndexedImage {
    pub id: u32,
    pub basename: String,
    pub path: String,
    pub header_address: u64,
    pub exports_count: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reexports: Vec<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DscIndexMeta {
    pub schema_version: u32,
    pub cache_path: String,
    pub cache_uuid: String,
    pub images: Vec<DscIndexedImage>,
    pub symbols_count: u64,
    pub selectors_count: u64,
    pub edges_count: u64,
}

#[derive(Clone, Debug)]
pub struct DscSymbolRow {
    pub name: String,
    pub role: u8,
    pub image_id: u32,
    pub address: u64,
    pub detail: String,
}

#[derive(Clone, Debug)]
pub struct DscSelectorRow {
    pub selector: String,
    pub role: u8,
    pub image_id: u32,
    pub address: u64,
    pub detail: String,
}

#[derive(Clone, Debug)]
pub struct DscEdgeRow {
    pub from_va: u64,
    pub to_va: u64,
    pub from_image: u32,
    pub to_image: u32,
    pub kind: u8,
    pub label: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DscSymbolMatch {
    pub name: String,
    pub role: String,
    pub image_id: u32,
    pub image: String,
    pub address: u64,
    pub detail: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DscIndexEdge {
    pub from_va: u64,
    pub to_va: u64,
    pub from_image_id: u32,
    pub from_image: String,
    pub to_image_id: u32,
    pub to_image: String,
    pub kind: String,
    pub label: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DscSymbolQueryResult {
    pub query: String,
    pub matches: Vec<DscSymbolMatch>,
    pub callers: Vec<DscIndexEdge>,
    pub callees: Vec<DscIndexEdge>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DscSelectorEntry {
    pub selector: String,
    pub role: String,
    pub image_id: u32,
    pub image: String,
    pub address: u64,
    pub detail: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DscSelectorQueryResult {
    pub selector: String,
    pub imps: Vec<DscSelectorEntry>,
    pub call_sites: Vec<DscSelectorEntry>,
    pub sel_refs: Vec<DscSelectorEntry>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DscProtocolQueryResult {
    pub query: String,
    pub protocols: Vec<DscSymbolMatch>,
    pub conformances: Vec<DscSymbolMatch>,
    pub witnesses: Vec<DscSymbolMatch>,
    pub call_sites: Vec<DscSymbolMatch>,
    pub edges: Vec<DscIndexEdge>,
}

fn dsc_index_builder() -> Builder {
    let mut builder = Database::builder();
    builder.set_cache_size(2 * 1024 * 1024);
    builder
}

fn dsc_index_reader_builder() -> Builder {
    let mut builder = Database::builder();
    builder.set_cache_size(8 * 1024 * 1024);
    #[cfg(any(target_os = "linux", target_vendor = "apple", windows))]
    builder.set_concurrency_mode(ConcurrencyMode::SingleWriter);
    builder
}

fn describe_dsc_err(error: impl std::fmt::Display) -> String {
    format!("DSC cross-image index error: {error}")
}

pub struct DscCrossIndexWriter {
    db: Database,
}

impl DscCrossIndexWriter {
    pub fn open_or_create(path: &Path) -> Result<Self, String> {
        let db = if path.exists() {
            dsc_index_builder().open(path).map_err(describe_dsc_err)?
        } else {
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent).map_err(describe_dsc_err)?;
            }
            dsc_index_builder().create(path).map_err(describe_dsc_err)?
        };
        let write = db.begin_write().map_err(describe_dsc_err)?;
        {
            let _ = write.delete_table(DSC_INDEX_META);
            let _ = write.delete_table(DSC_XREF_SYMBOLS);
            let _ = write.delete_table(DSC_XREF_SELECTORS);
            let _ = write.delete_table(DSC_XREF_EDGES);
            write.open_table(DSC_INDEX_META).map_err(describe_dsc_err)?;
            write
                .open_table(DSC_XREF_SYMBOLS)
                .map_err(describe_dsc_err)?;
            write
                .open_table(DSC_XREF_SELECTORS)
                .map_err(describe_dsc_err)?;
            write.open_table(DSC_XREF_EDGES).map_err(describe_dsc_err)?;
        }
        write.commit().map_err(describe_dsc_err)?;
        Ok(Self { db })
    }

    pub fn write_batch(
        &self,
        symbols: &[DscSymbolRow],
        selectors: &[DscSelectorRow],
        edges: &[DscEdgeRow],
    ) -> Result<(u64, u64, u64), String> {
        let mut write = self.db.begin_write().map_err(describe_dsc_err)?;
        write
            .set_durability(Durability::None)
            .map_err(describe_dsc_err)?;
        let (mut sym_cnt, mut sel_cnt, mut edge_cnt) = (0u64, 0u64, 0u64);
        {
            let mut sym_tab = write
                .open_table(DSC_XREF_SYMBOLS)
                .map_err(describe_dsc_err)?;
            for s in symbols {
                if sym_tab
                    .insert(
                        (s.name.as_str(), s.role, s.image_id, s.address),
                        s.detail.as_str(),
                    )
                    .map_err(describe_dsc_err)?
                    .is_none()
                {
                    sym_cnt += 1;
                }
            }
            let mut sel_tab = write
                .open_table(DSC_XREF_SELECTORS)
                .map_err(describe_dsc_err)?;
            for s in selectors {
                if sel_tab
                    .insert(
                        (s.selector.as_str(), s.role, s.image_id, s.address),
                        s.detail.as_str(),
                    )
                    .map_err(describe_dsc_err)?
                    .is_none()
                {
                    sel_cnt += 1;
                }
            }
            let mut edge_tab = write.open_table(DSC_XREF_EDGES).map_err(describe_dsc_err)?;
            for e in edges {
                let inserted = edge_tab
                    .insert(
                        (
                            DscEdgeDir::Outgoing as u8,
                            e.from_va,
                            e.to_va,
                            e.from_image,
                            e.to_image,
                            e.kind,
                        ),
                        e.label.as_str(),
                    )
                    .map_err(describe_dsc_err)?
                    .is_none();
                edge_tab
                    .insert(
                        (
                            DscEdgeDir::Incoming as u8,
                            e.to_va,
                            e.from_va,
                            e.from_image,
                            e.to_image,
                            e.kind,
                        ),
                        e.label.as_str(),
                    )
                    .map_err(describe_dsc_err)?;
                if inserted {
                    edge_cnt += 1;
                }
            }
        }
        write.commit().map_err(describe_dsc_err)?;
        Ok((sym_cnt, sel_cnt, edge_cnt))
    }

    pub fn finalize(mut self, meta: &DscIndexMeta) -> Result<(), String> {
        let encoded = serde_json::to_string(meta).map_err(describe_dsc_err)?;
        let write = self.db.begin_write().map_err(describe_dsc_err)?;
        {
            let mut table = write.open_table(DSC_INDEX_META).map_err(describe_dsc_err)?;
            table
                .insert("meta", encoded.as_str())
                .map_err(describe_dsc_err)?;
        }
        write.commit().map_err(describe_dsc_err)?;
        let _ = self.db.compact(CompactionMode::Balanced);
        Ok(())
    }
}

/// Handle to a `.zeusdb` cross-image DSC index. Opens `ReadOnlyDatabase` transiently
/// per query so zero persistent write locks or mmap pages are retained between calls.
#[derive(Clone, Debug)]
pub struct DscCrossIndex {
    path: PathBuf,
    meta: DscIndexMeta,
    image_names: BTreeMap<u32, String>,
}

impl DscCrossIndex {
    pub fn open(path: &Path) -> Result<Option<Self>, String> {
        if !path.is_file() {
            return Ok(None);
        }
        let db = dsc_index_reader_builder()
            .open_read_only(path)
            .map_err(describe_dsc_err)?;
        let read = db.begin_read().map_err(describe_dsc_err)?;
        let table = match read.open_table(DSC_INDEX_META) {
            Ok(t) => t,
            Err(TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(e) => return Err(describe_dsc_err(e)),
        };
        let Some(raw) = table.get("meta").map_err(describe_dsc_err)? else {
            return Ok(None);
        };
        let meta: DscIndexMeta = serde_json::from_str(raw.value()).map_err(describe_dsc_err)?;
        let image_names = meta
            .images
            .iter()
            .map(|img| (img.id, img.basename.clone()))
            .collect();
        Ok(Some(Self {
            path: path.to_path_buf(),
            meta,
            image_names,
        }))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn meta(&self) -> &DscIndexMeta {
        &self.meta
    }

    fn open_ro(&self) -> Result<ReadOnlyDatabase, String> {
        dsc_index_reader_builder()
            .open_read_only(&self.path)
            .map_err(describe_dsc_err)
    }

    fn img_name(&self, id: u32) -> String {
        self.image_names
            .get(&id)
            .cloned()
            .unwrap_or_else(|| format!("img_{id}"))
    }

    /// Copy the 4 `dsc_*_v1` tables from `src_path` into `dst_path` in bounded transactions.
    pub fn copy_tables(src_path: &Path, dst_path: &Path) -> Result<bool, String> {
        if src_path == dst_path {
            return Ok(true);
        }
        let Some(src_idx) = Self::open(src_path)? else {
            return Ok(false);
        };
        let src_ro = src_idx.open_ro()?;
        let dst_db = dsc_index_reader_builder()
            .open(dst_path)
            .map_err(describe_dsc_err)?;
        let write = dst_db.begin_write().map_err(describe_dsc_err)?;
        {
            let read = src_ro.begin_read().map_err(describe_dsc_err)?;
            let src_meta = read.open_table(DSC_INDEX_META).map_err(describe_dsc_err)?;
            let mut dst_meta = write.open_table(DSC_INDEX_META).map_err(describe_dsc_err)?;
            for row in src_meta.iter().map_err(describe_dsc_err)? {
                let (k, v) = row.map_err(describe_dsc_err)?;
                dst_meta
                    .insert(k.value(), v.value())
                    .map_err(describe_dsc_err)?;
            }

            if let Ok(src_sym) = read.open_table(DSC_XREF_SYMBOLS) {
                let mut dst_sym = write
                    .open_table(DSC_XREF_SYMBOLS)
                    .map_err(describe_dsc_err)?;
                for row in src_sym.iter().map_err(describe_dsc_err)? {
                    let (k, v) = row.map_err(describe_dsc_err)?;
                    dst_sym
                        .insert(k.value(), v.value())
                        .map_err(describe_dsc_err)?;
                }
            }

            if let Ok(src_sel) = read.open_table(DSC_XREF_SELECTORS) {
                let mut dst_sel = write
                    .open_table(DSC_XREF_SELECTORS)
                    .map_err(describe_dsc_err)?;
                for row in src_sel.iter().map_err(describe_dsc_err)? {
                    let (k, v) = row.map_err(describe_dsc_err)?;
                    dst_sel
                        .insert(k.value(), v.value())
                        .map_err(describe_dsc_err)?;
                }
            }

            if let Ok(src_edge) = read.open_table(DSC_XREF_EDGES) {
                let mut dst_edge = write.open_table(DSC_XREF_EDGES).map_err(describe_dsc_err)?;
                for row in src_edge.iter().map_err(describe_dsc_err)? {
                    let (k, v) = row.map_err(describe_dsc_err)?;
                    dst_edge
                        .insert(k.value(), v.value())
                        .map_err(describe_dsc_err)?;
                }
            }
        }
        write.commit().map_err(describe_dsc_err)?;
        Ok(true)
    }

    pub fn query_symbol(&self, query: &str, limit: usize) -> Result<DscSymbolQueryResult, String> {
        let q = query.trim();
        let cap = limit.clamp(1, 500);
        let db = self.open_ro()?;
        let read = db.begin_read().map_err(describe_dsc_err)?;
        let sym_tab = read
            .open_table(DSC_XREF_SYMBOLS)
            .map_err(describe_dsc_err)?;
        let edge_tab = read.open_table(DSC_XREF_EDGES).map_err(describe_dsc_err)?;

        let mut matches = Vec::new();
        let mut seen = BTreeSet::new();
        let candidates = if let Some(bare) = q.strip_prefix('_') {
            vec![q.to_owned(), bare.to_owned()]
        } else {
            vec![q.to_owned(), format!("_{q}")]
        };

        // Exact / prefix lookup first
        for cand in &candidates {
            if matches.len() >= cap {
                break;
            }
            for row in sym_tab
                .range((cand.as_str(), 0, 0, 0)..)
                .map_err(describe_dsc_err)?
            {
                let (k, v) = row.map_err(describe_dsc_err)?;
                let (name, role, img_id, addr) = k.value();
                if !name.starts_with(cand.as_str()) {
                    break;
                }
                if seen.insert((name.to_owned(), role, img_id, addr)) {
                    matches.push(DscSymbolMatch {
                        name: name.to_owned(),
                        role: DscSymbolRole::from_u8(role).label().to_owned(),
                        image_id: img_id,
                        image: self.img_name(img_id),
                        address: addr,
                        detail: v.value().to_owned(),
                    });
                    if matches.len() >= cap {
                        break;
                    }
                }
            }
        }

        // Substring fallback if exact/prefix yielded nothing
        if matches.is_empty() && !q.is_empty() {
            let ql = q.to_ascii_lowercase();
            for row in sym_tab.iter().map_err(describe_dsc_err)? {
                let (k, v) = row.map_err(describe_dsc_err)?;
                let (name, role, img_id, addr) = k.value();
                if name.to_ascii_lowercase().contains(&ql)
                    && seen.insert((name.to_owned(), role, img_id, addr))
                {
                    matches.push(DscSymbolMatch {
                        name: name.to_owned(),
                        role: DscSymbolRole::from_u8(role).label().to_owned(),
                        image_id: img_id,
                        image: self.img_name(img_id),
                        address: addr,
                        detail: v.value().to_owned(),
                    });
                    if matches.len() >= cap {
                        break;
                    }
                }
            }
        }

        let mut callers = Vec::new();
        let mut callees = Vec::new();
        let mut target_vas = BTreeSet::new();
        for m in &matches {
            if m.address != 0 {
                target_vas.insert(m.address);
            }
        }
        let per_img_cap = (cap / 8).clamp(2, 16);
        let mut by_image_counts: BTreeMap<u32, usize> = BTreeMap::new();
        let mut overflow = Vec::new();
        for va in target_vas {
            if callers.len() < cap {
                let mut scanned = 0usize;
                for row in edge_tab
                    .range(
                        (DscEdgeDir::Incoming as u8, va, 0, 0, 0, 0)
                            ..=(
                                DscEdgeDir::Incoming as u8,
                                va,
                                u64::MAX,
                                u32::MAX,
                                u32::MAX,
                                u8::MAX,
                            ),
                    )
                    .map_err(describe_dsc_err)?
                {
                    scanned += 1;
                    let (k, v) = row.map_err(describe_dsc_err)?;
                    let (_, to_va, from_va, from_img, to_img, kind) = k.value();
                    let edge = DscIndexEdge {
                        from_va,
                        to_va,
                        from_image_id: from_img,
                        from_image: self.img_name(from_img),
                        to_image_id: to_img,
                        to_image: self.img_name(to_img),
                        kind: DscEdgeKind::from_u8(kind).label().to_owned(),
                        label: v.value().to_owned(),
                    };
                    let cnt = by_image_counts.entry(from_img).or_insert(0);
                    if *cnt < per_img_cap {
                        *cnt += 1;
                        callers.push(edge);
                        if callers.len() >= cap {
                            break;
                        }
                    } else if overflow.len() < cap {
                        overflow.push(edge);
                    }
                    if scanned >= 8_192 {
                        break;
                    }
                }
            }
            if callers.len() < cap && !overflow.is_empty() {
                let need = cap - callers.len();
                callers.extend(overflow.drain(..need.min(overflow.len())));
            }
            if callees.len() < cap {
                for row in edge_tab
                    .range(
                        (DscEdgeDir::Outgoing as u8, va, 0, 0, 0, 0)
                            ..=(
                                DscEdgeDir::Outgoing as u8,
                                va,
                                u64::MAX,
                                u32::MAX,
                                u32::MAX,
                                u8::MAX,
                            ),
                    )
                    .map_err(describe_dsc_err)?
                {
                    let (k, v) = row.map_err(describe_dsc_err)?;
                    let (_, from_va, to_va, from_img, to_img, kind) = k.value();
                    callees.push(DscIndexEdge {
                        from_va,
                        to_va,
                        from_image_id: from_img,
                        from_image: self.img_name(from_img),
                        to_image_id: to_img,
                        to_image: self.img_name(to_img),
                        kind: DscEdgeKind::from_u8(kind).label().to_owned(),
                        label: v.value().to_owned(),
                    });
                    if callees.len() >= cap {
                        break;
                    }
                }
            }
        }

        Ok(DscSymbolQueryResult {
            query: q.to_owned(),
            matches,
            callers,
            callees,
        })
    }

    pub fn query_selector(
        &self,
        selector: &str,
        limit: usize,
    ) -> Result<DscSelectorQueryResult, String> {
        let sel = selector.trim();
        let cap = limit.clamp(1, 500);
        let db = self.open_ro()?;
        let read = db.begin_read().map_err(describe_dsc_err)?;
        let tab = read
            .open_table(DSC_XREF_SELECTORS)
            .map_err(describe_dsc_err)?;

        let mut imps = Vec::new();
        let mut call_sites = Vec::new();
        let mut sel_refs = Vec::new();

        for row in tab.range((sel, 0, 0, 0)..).map_err(describe_dsc_err)? {
            let (k, v) = row.map_err(describe_dsc_err)?;
            let (name, role, img_id, addr) = k.value();
            if name != sel {
                break;
            }
            let entry = DscSelectorEntry {
                selector: name.to_owned(),
                role: DscSelectorRole::from_u8(role).label().to_owned(),
                image_id: img_id,
                image: self.img_name(img_id),
                address: addr,
                detail: v.value().to_owned(),
            };
            match DscSelectorRole::from_u8(role) {
                DscSelectorRole::Imp => {
                    if imps.len() < cap {
                        imps.push(entry);
                    }
                }
                DscSelectorRole::StubCallSite | DscSelectorRole::MsgSendCallSite => {
                    if call_sites.len() < cap {
                        call_sites.push(entry);
                    }
                }
                DscSelectorRole::SelRef => {
                    if sel_refs.len() < cap {
                        sel_refs.push(entry);
                    }
                }
            }
            if imps.len() >= cap && call_sites.len() >= cap && sel_refs.len() >= cap {
                break;
            }
        }

        Ok(DscSelectorQueryResult {
            selector: sel.to_owned(),
            imps,
            call_sites,
            sel_refs,
        })
    }

    pub fn query_protocol(
        &self,
        protocol: &str,
        limit: usize,
    ) -> Result<DscProtocolQueryResult, String> {
        let q = protocol.trim();
        let ql = q.to_ascii_lowercase();
        let cap = limit.clamp(1, 500);
        let db = self.open_ro()?;
        let read = db.begin_read().map_err(describe_dsc_err)?;
        let sym_tab = read
            .open_table(DSC_XREF_SYMBOLS)
            .map_err(describe_dsc_err)?;
        let edge_tab = read.open_table(DSC_XREF_EDGES).map_err(describe_dsc_err)?;

        let mut protocols = Vec::new();
        let mut conformances = Vec::new();
        let mut witnesses = Vec::new();
        let mut call_sites = Vec::new();
        let mut witness_vas = BTreeSet::new();

        for row in sym_tab.iter().map_err(describe_dsc_err)? {
            let (k, v) = row.map_err(describe_dsc_err)?;
            let (name, role_u8, img_id, addr) = k.value();
            let role = DscSymbolRole::from_u8(role_u8);
            if !matches!(
                role,
                DscSymbolRole::SwiftProtocol
                    | DscSymbolRole::SwiftConformance
                    | DscSymbolRole::SwiftWitness
                    | DscSymbolRole::SwiftWitnessCallSite
            ) {
                continue;
            }
            let detail = v.value();
            if !ql.is_empty()
                && !name.to_ascii_lowercase().contains(&ql)
                && !detail.to_ascii_lowercase().contains(&ql)
            {
                continue;
            }
            let item = DscSymbolMatch {
                name: name.to_owned(),
                role: role.label().to_owned(),
                image_id: img_id,
                image: self.img_name(img_id),
                address: addr,
                detail: detail.to_owned(),
            };
            match role {
                DscSymbolRole::SwiftProtocol => {
                    if protocols.len() < cap {
                        protocols.push(item);
                    }
                }
                DscSymbolRole::SwiftConformance => {
                    if conformances.len() < cap {
                        conformances.push(item);
                    }
                }
                DscSymbolRole::SwiftWitness => {
                    if addr != 0 {
                        witness_vas.insert(addr);
                    }
                    if witnesses.len() < cap {
                        witnesses.push(item);
                    }
                }
                DscSymbolRole::SwiftWitnessCallSite if call_sites.len() < cap => {
                    call_sites.push(item);
                }
                _ => {}
            }
        }

        let mut edges = Vec::new();
        for va in witness_vas {
            if edges.len() >= cap {
                break;
            }
            for row in edge_tab
                .range(
                    (DscEdgeDir::Incoming as u8, va, 0, 0, 0, 0)
                        ..=(
                            DscEdgeDir::Incoming as u8,
                            va,
                            u64::MAX,
                            u32::MAX,
                            u32::MAX,
                            u8::MAX,
                        ),
                )
                .map_err(describe_dsc_err)?
            {
                let (k, v) = row.map_err(describe_dsc_err)?;
                let (_, to_va, from_va, from_img, to_img, kind) = k.value();
                edges.push(DscIndexEdge {
                    from_va,
                    to_va,
                    from_image_id: from_img,
                    from_image: self.img_name(from_img),
                    to_image_id: to_img,
                    to_image: self.img_name(to_img),
                    kind: DscEdgeKind::from_u8(kind).label().to_owned(),
                    label: v.value().to_owned(),
                });
                if edges.len() >= cap {
                    break;
                }
            }
        }

        Ok(DscProtocolQueryResult {
            query: q.to_owned(),
            protocols,
            conformances,
            witnesses,
            call_sites,
            edges,
        })
    }

    pub fn edges_for_va(
        &self,
        va: u64,
        incoming: bool,
        limit: usize,
    ) -> Result<Vec<DscIndexEdge>, String> {
        let cap = limit.clamp(1, 500);
        let dir = if incoming {
            DscEdgeDir::Incoming as u8
        } else {
            DscEdgeDir::Outgoing as u8
        };
        let db = self.open_ro()?;
        let read = db.begin_read().map_err(describe_dsc_err)?;
        let edge_tab = read.open_table(DSC_XREF_EDGES).map_err(describe_dsc_err)?;
        let mut out = Vec::new();
        for row in edge_tab
            .range((dir, va, 0, 0, 0, 0)..=(dir, va, u64::MAX, u32::MAX, u32::MAX, u8::MAX))
            .map_err(describe_dsc_err)?
        {
            let (k, v) = row.map_err(describe_dsc_err)?;
            let (_, a, b, from_img, to_img, kind) = k.value();
            let (from_va, to_va) = if incoming { (b, a) } else { (a, b) };
            out.push(DscIndexEdge {
                from_va,
                to_va,
                from_image_id: from_img,
                from_image: self.img_name(from_img),
                to_image_id: to_img,
                to_image: self.img_name(to_img),
                kind: DscEdgeKind::from_u8(kind).label().to_owned(),
                label: v.value().to_owned(),
            });
            if out.len() >= cap {
                break;
            }
        }
        Ok(out)
    }

    pub fn shortest_cross_call_path(
        &self,
        from_va: u64,
        to_va: u64,
        max_depth: usize,
        max_visited: usize,
    ) -> Result<Option<Vec<DscIndexEdge>>, String> {
        if from_va == to_va {
            return Ok(Some(Vec::new()));
        }
        let db = self.open_ro()?;
        let read = db.begin_read().map_err(describe_dsc_err)?;
        let edge_tab = read.open_table(DSC_XREF_EDGES).map_err(describe_dsc_err)?;

        let mut queue = VecDeque::from([(from_va, 0usize)]);
        let mut parent: BTreeMap<u64, DscIndexEdge> = BTreeMap::new();
        let mut visited = BTreeSet::from([from_va]);

        while let Some((cur, depth)) = queue.pop_front() {
            if depth >= max_depth || visited.len() >= max_visited {
                continue;
            }
            for row in edge_tab
                .range(
                    (DscEdgeDir::Outgoing as u8, cur, 0, 0, 0, 0)
                        ..=(
                            DscEdgeDir::Outgoing as u8,
                            cur,
                            u64::MAX,
                            u32::MAX,
                            u32::MAX,
                            u8::MAX,
                        ),
                )
                .map_err(describe_dsc_err)?
            {
                let (k, v) = row.map_err(describe_dsc_err)?;
                let (_, f_va, t_va, f_img, t_img, kind) = k.value();
                if visited.insert(t_va) {
                    let edge = DscIndexEdge {
                        from_va: f_va,
                        to_va: t_va,
                        from_image_id: f_img,
                        from_image: self.img_name(f_img),
                        to_image_id: t_img,
                        to_image: self.img_name(t_img),
                        kind: DscEdgeKind::from_u8(kind).label().to_owned(),
                        label: v.value().to_owned(),
                    };
                    parent.insert(t_va, edge);
                    if t_va == to_va {
                        let mut path = Vec::new();
                        let mut back = to_va;
                        while let Some(e) = parent.remove(&back) {
                            back = e.from_va;
                            path.push(e);
                            if back == from_va {
                                break;
                            }
                        }
                        path.reverse();
                        return Ok(Some(path));
                    }
                    queue.push_back((t_va, depth + 1));
                }
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dsc_cross_index_writes_queries_and_copies_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let db1 = dir.path().join("dsc_idx.zeusdb");
        let db2 = dir.path().join("copied.zeusdb");

        let writer = DscCrossIndexWriter::open_or_create(&db1).unwrap();
        writer
            .write_batch(
                &[
                    DscSymbolRow {
                        name: "_CFDataGetLength".into(),
                        role: DscSymbolRole::Export as u8,
                        image_id: 1,
                        address: 0x180001000,
                        detail: "CoreFoundation".into(),
                    },
                    DscSymbolRow {
                        name: "ComputeProtocol".into(),
                        role: DscSymbolRole::SwiftProtocol as u8,
                        image_id: 2,
                        address: 0x190002000,
                        detail: "Foundation".into(),
                    },
                ],
                &[
                    DscSelectorRow {
                        selector: "length".into(),
                        role: DscSelectorRole::Imp as u8,
                        image_id: 2,
                        address: 0x190003000,
                        detail: "-[NSData length]".into(),
                    },
                    DscSelectorRow {
                        selector: "length".into(),
                        role: DscSelectorRole::StubCallSite as u8,
                        image_id: 3,
                        address: 0x1A0004000,
                        detail: "Security!SecCheck".into(),
                    },
                ],
                &[DscEdgeRow {
                    from_va: 0x1A0004000,
                    to_va: 0x180001000,
                    from_image: 3,
                    to_image: 1,
                    kind: DscEdgeKind::StubCall as u8,
                    label: "_CFDataGetLength".into(),
                }],
            )
            .unwrap();
        let meta = DscIndexMeta {
            schema_version: DSC_INDEX_SCHEMA_VERSION,
            cache_path: "/tmp/dsc".into(),
            cache_uuid: "uuid-1".into(),
            images: vec![
                DscIndexedImage {
                    id: 1,
                    basename: "CoreFoundation".into(),
                    path: "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"
                        .into(),
                    header_address: 0x180000000,
                    exports_count: 1,
                    reexports: Vec::new(),
                },
                DscIndexedImage {
                    id: 2,
                    basename: "Foundation".into(),
                    path: "/System/Library/Frameworks/Foundation.framework/Foundation".into(),
                    header_address: 0x190000000,
                    exports_count: 0,
                    reexports: Vec::new(),
                },
                DscIndexedImage {
                    id: 3,
                    basename: "Security".into(),
                    path: "/System/Library/Frameworks/Security.framework/Security".into(),
                    header_address: 0x1A0000000,
                    exports_count: 0,
                    reexports: Vec::new(),
                },
            ],
            symbols_count: 2,
            selectors_count: 2,
            edges_count: 1,
        };
        writer.finalize(&meta).unwrap();

        let idx = DscCrossIndex::open(&db1).unwrap().unwrap();
        let sym_res = idx.query_symbol("_CFDataGetLength", 20).unwrap();
        assert_eq!(sym_res.matches.len(), 1);
        assert_eq!(sym_res.callers.len(), 1);
        assert_eq!(sym_res.callers[0].from_image, "Security");

        let sel_res = idx.query_selector("length", 20).unwrap();
        assert_eq!(sel_res.imps.len(), 1);
        assert_eq!(sel_res.call_sites.len(), 1);

        let proto_res = idx.query_protocol("ComputeProtocol", 20).unwrap();
        assert_eq!(proto_res.protocols.len(), 1);

        let path = idx
            .shortest_cross_call_path(0x1A0004000, 0x180001000, 4, 100)
            .unwrap()
            .unwrap();
        assert_eq!(path.len(), 1);

        let zeus_dst = crate::db::ZeusDb::create(&db2).unwrap();
        drop(zeus_dst);
        assert!(DscCrossIndex::copy_tables(&db1, &db2).unwrap());
        let idx2 = DscCrossIndex::open(&db2).unwrap().unwrap();
        assert_eq!(
            idx2.query_symbol("_CFDataGetLength", 20)
                .unwrap()
                .callers
                .len(),
            1
        );
    }
}

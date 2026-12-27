#![forbid(unsafe_code)]
//! Pure-Rust serializable binary split-tree dockable workspace layout engine.

use crate::theme::palette;
use eframe::egui::{
    self, CornerRadius, CursorIcon, Frame, Margin, Rect, RichText, Sense, Stroke, StrokeKind, Ui,
    UiBuilder, pos2, vec2,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SplitAxis {
    Horizontal,
    Vertical,
}

#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SyncGroup {
    #[default]
    GroupA,
    GroupB,
    GroupC,
    Unlinked,
}

impl SyncGroup {
    pub fn short_label(self) -> &'static str {
        match self {
            Self::GroupA => "A",
            Self::GroupB => "B",
            Self::GroupC => "C",
            Self::Unlinked => "—",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::GroupA => Self::GroupB,
            Self::GroupB => Self::GroupC,
            Self::GroupC => Self::Unlinked,
            Self::Unlinked => Self::GroupA,
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "a" | "group_a" | "groupa" => Some(Self::GroupA),
            "b" | "group_b" | "groupb" => Some(Self::GroupB),
            "c" | "group_c" | "groupc" => Some(Self::GroupC),
            "unlinked" | "none" | "-" | "—" => Some(Self::Unlinked),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DropZone {
    Center,
    Left,
    Right,
    Top,
    Bottom,
}

impl DropZone {
    pub fn key(self) -> &'static str {
        match self {
            Self::Center => "center",
            Self::Left => "left",
            Self::Right => "right",
            Self::Top => "top",
            Self::Bottom => "bottom",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "center" | "tab" => Some(Self::Center),
            "left" | "l" => Some(Self::Left),
            "right" | "r" => Some(Self::Right),
            "top" | "t" => Some(Self::Top),
            "bottom" | "b" => Some(Self::Bottom),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaneKind {
    Disassembly,
    CfgGraph,
    Pseudocode,
    Hex,
    Functions,
    Inspector,
    StructEditor,
    CrdtDiff,
    BinDiff,
    Debugger,
    Strings,
    Symbols,
    CollabPlugins,
    EcuForensics,
}

impl PaneKind {
    pub const ALL: [Self; 14] = [
        Self::Disassembly,
        Self::CfgGraph,
        Self::Pseudocode,
        Self::Hex,
        Self::Functions,
        Self::Inspector,
        Self::StructEditor,
        Self::CrdtDiff,
        Self::BinDiff,
        Self::Debugger,
        Self::Strings,
        Self::Symbols,
        Self::CollabPlugins,
        Self::EcuForensics,
    ];

    pub fn key(self) -> &'static str {
        match self {
            Self::Disassembly => "disassembly",
            Self::CfgGraph => "cfg_graph",
            Self::Pseudocode => "pseudocode",
            Self::Hex => "hex",
            Self::Functions => "functions",
            Self::Inspector => "inspector",
            Self::StructEditor => "struct_editor",
            Self::CrdtDiff => "crdt_diff",
            Self::BinDiff => "bindiff",
            Self::Debugger => "debugger",
            Self::Strings => "strings",
            Self::Symbols => "symbols",
            Self::CollabPlugins => "collab_plugins",
            Self::EcuForensics => "ecu_forensics",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Disassembly => "Disassembly",
            Self::CfgGraph => "CFG Graph",
            Self::Pseudocode => "Pseudocode",
            Self::Hex => "Hex",
            Self::Functions => "Functions",
            Self::Inspector => "Inspector",
            Self::StructEditor => "Struct Editor",
            Self::CrdtDiff => "CRDT Diff",
            Self::BinDiff => "BinDiff",
            Self::Debugger => "Debugger",
            Self::Strings => "Strings",
            Self::Symbols => "Symbols",
            Self::CollabPlugins => "Collab & Plugins",
            Self::EcuForensics => "ECU & Bus",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "disassembly" | "asm" | "assembly" => Some(Self::Disassembly),
            "cfg" | "cfg_graph" | "graph" | "flow" => Some(Self::CfgGraph),
            "pseudocode" | "decompiler" | "code" => Some(Self::Pseudocode),
            "hex" | "bytes" => Some(Self::Hex),
            "functions" => Some(Self::Functions),
            "inspector" => Some(Self::Inspector),
            "struct_editor" | "struct" | "types" => Some(Self::StructEditor),
            "crdt_diff" | "crdt" => Some(Self::CrdtDiff),
            "bindiff" | "diff" => Some(Self::BinDiff),
            "debugger" | "ttd" => Some(Self::Debugger),
            "strings" => Some(Self::Strings),
            "symbols" | "names" => Some(Self::Symbols),
            "collab_plugins" | "plugins" | "collab" => Some(Self::CollabPlugins),
            "ecu" | "ecu_forensics" | "ecu & bus" | "automotive" => Some(Self::EcuForensics),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LayoutPreset {
    #[default]
    StaticTriage,
    DecompilerFocus,
    LiveDebugTtd,
    MultiplayerReview,
    AutomotiveEcu,
}

impl LayoutPreset {
    pub const ALL: [Self; 5] = [
        Self::StaticTriage,
        Self::DecompilerFocus,
        Self::LiveDebugTtd,
        Self::MultiplayerReview,
        Self::AutomotiveEcu,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::StaticTriage => "Static Triage",
            Self::DecompilerFocus => "Decompiler Focus",
            Self::LiveDebugTtd => "Live Debug + TTD",
            Self::MultiplayerReview => "Multiplayer Review",
            Self::AutomotiveEcu => "Automotive ECU",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "static_triage" | "static triage" | "triage" => Some(Self::StaticTriage),
            "decompiler_focus" | "decompiler focus" | "decompiler" => Some(Self::DecompilerFocus),
            "live_debug_ttd" | "live debug + ttd" | "debug" | "ttd" => Some(Self::LiveDebugTtd),
            "multiplayer_review" | "multiplayer review" | "multiplayer" | "review" => {
                Some(Self::MultiplayerReview)
            }
            "automotive_ecu" | "automotive ecu" | "automotive" | "ecu" => Some(Self::AutomotiveEcu),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "node", rename_all = "snake_case")]
pub enum DockNode {
    Split {
        axis: SplitAxis,
        ratio: f32,
        a: Box<DockNode>,
        b: Box<DockNode>,
    },
    Tabs {
        id: u64,
        tabs: Vec<PaneKind>,
        active: usize,
        #[serde(default)]
        sync_group: SyncGroup,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DockState {
    pub enabled: bool,
    pub preset: LayoutPreset,
    pub root: DockNode,
    pub next_id: u64,
    pub focused_leaf: u64,
    #[serde(default)]
    pub floating_panes: Vec<PaneKind>,
    #[serde(default)]
    pub group_locations: BTreeMap<SyncGroup, (u64, usize)>,
    #[serde(skip)]
    pub drag_tab: Option<(u64, usize, PaneKind)>,
}

impl Default for DockState {
    fn default() -> Self {
        let mut state = Self {
            enabled: true,
            preset: LayoutPreset::StaticTriage,
            root: DockNode::Tabs {
                id: 1,
                tabs: vec![PaneKind::Disassembly, PaneKind::Pseudocode],
                active: 0,
                sync_group: SyncGroup::GroupA,
            },
            next_id: 2,
            focused_leaf: 1,
            floating_panes: Vec::new(),
            group_locations: BTreeMap::new(),
            drag_tab: None,
        };
        state.build_preset_tree(LayoutPreset::StaticTriage);
        state
    }
}

impl DockState {
    pub fn apply_preset(&mut self, preset: LayoutPreset) {
        self.enabled = true;
        self.preset = preset;
        self.floating_panes.clear();
        self.drag_tab = None;
        self.build_preset_tree(preset);
    }

    fn build_preset_tree(&mut self, preset: LayoutPreset) {
        self.next_id = 1;
        let mut alloc = |tabs: Vec<PaneKind>, active: usize| -> Box<DockNode> {
            let id = self.next_id;
            self.next_id += 1;
            Box::new(DockNode::Tabs {
                id,
                tabs,
                active,
                sync_group: SyncGroup::GroupA,
            })
        };
        self.root = match preset {
            LayoutPreset::StaticTriage => {
                let funcs = alloc(vec![PaneKind::Functions], 0);
                let code = alloc(vec![PaneKind::Disassembly, PaneKind::CfgGraph], 0);
                let hex = alloc(vec![PaneKind::Hex, PaneKind::Strings, PaneKind::Symbols], 0);
                let middle = Box::new(DockNode::Split {
                    axis: SplitAxis::Vertical,
                    ratio: 0.66,
                    a: code,
                    b: hex,
                });
                let decomp = alloc(
                    vec![
                        PaneKind::Pseudocode,
                        PaneKind::Inspector,
                        PaneKind::StructEditor,
                    ],
                    0,
                );
                let right = Box::new(DockNode::Split {
                    axis: SplitAxis::Horizontal,
                    ratio: 0.52,
                    a: middle,
                    b: decomp,
                });
                DockNode::Split {
                    axis: SplitAxis::Horizontal,
                    ratio: 0.20,
                    a: funcs,
                    b: right,
                }
            }
            LayoutPreset::DecompilerFocus => {
                let left = alloc(
                    vec![PaneKind::Disassembly, PaneKind::CfgGraph, PaneKind::Hex],
                    0,
                );
                let right = alloc(
                    vec![
                        PaneKind::Pseudocode,
                        PaneKind::StructEditor,
                        PaneKind::Inspector,
                    ],
                    0,
                );
                DockNode::Split {
                    axis: SplitAxis::Horizontal,
                    ratio: 0.42,
                    a: left,
                    b: right,
                }
            }
            LayoutPreset::LiveDebugTtd => {
                let asm = alloc(vec![PaneKind::Disassembly, PaneKind::CfgGraph], 0);
                let decomp = alloc(vec![PaneKind::Pseudocode, PaneKind::Inspector], 0);
                let top = Box::new(DockNode::Split {
                    axis: SplitAxis::Horizontal,
                    ratio: 0.48,
                    a: asm,
                    b: decomp,
                });
                let bottom = alloc(vec![PaneKind::Debugger, PaneKind::Hex], 0);
                DockNode::Split {
                    axis: SplitAxis::Vertical,
                    ratio: 0.62,
                    a: top,
                    b: bottom,
                }
            }
            LayoutPreset::MultiplayerReview => {
                let left = alloc(
                    vec![PaneKind::Pseudocode, PaneKind::Disassembly, PaneKind::Hex],
                    0,
                );
                let diff = alloc(vec![PaneKind::CrdtDiff, PaneKind::BinDiff], 0);
                let collab = alloc(
                    vec![
                        PaneKind::CollabPlugins,
                        PaneKind::StructEditor,
                        PaneKind::Inspector,
                    ],
                    0,
                );
                let right = Box::new(DockNode::Split {
                    axis: SplitAxis::Vertical,
                    ratio: 0.56,
                    a: diff,
                    b: collab,
                });
                DockNode::Split {
                    axis: SplitAxis::Horizontal,
                    ratio: 0.50,
                    a: left,
                    b: right,
                }
            }
            LayoutPreset::AutomotiveEcu => {
                let asm = alloc(vec![PaneKind::Disassembly, PaneKind::CfgGraph], 0);
                let pseudo = alloc(vec![PaneKind::Pseudocode], 0);
                let code = Box::new(DockNode::Split {
                    axis: SplitAxis::Horizontal,
                    ratio: 0.48,
                    a: asm,
                    b: pseudo,
                });
                let hex = alloc(vec![PaneKind::Hex, PaneKind::Inspector], 0);
                let left = Box::new(DockNode::Split {
                    axis: SplitAxis::Vertical,
                    ratio: 0.70,
                    a: code,
                    b: hex,
                });
                DockNode::Split {
                    axis: SplitAxis::Horizontal,
                    ratio: 0.57,
                    a: left,
                    b: alloc(vec![PaneKind::EcuForensics], 0),
                }
            }
        };
        self.focused_leaf = self.first_leaf_id().unwrap_or(1);
    }

    pub fn first_leaf_id(&self) -> Option<u64> {
        first_leaf_in(&self.root)
    }

    pub fn contains_pane(&self, pane: PaneKind) -> bool {
        contains_pane_in(&self.root, pane)
    }

    pub fn active_panes(&self) -> Vec<PaneKind> {
        let mut out = Vec::new();
        collect_active_panes(&self.root, &mut out);
        out
    }

    pub fn split_leaf(&mut self, leaf_id: u64, axis: SplitAxis, new_pane: PaneKind) -> Option<u64> {
        let new_id = self.next_id;
        self.next_id += 1;
        if split_leaf_in(&mut self.root, leaf_id, axis, new_pane, new_id) {
            self.focused_leaf = new_id;
            Some(new_id)
        } else {
            None
        }
    }

    pub fn add_tab(&mut self, leaf_id: u64, pane: PaneKind) -> bool {
        if add_tab_in(&mut self.root, leaf_id, pane) {
            self.focused_leaf = leaf_id;
            true
        } else {
            false
        }
    }

    pub fn close_tab(&mut self, leaf_id: u64, tab_idx: usize) {
        close_tab_in(&mut self.root, leaf_id, tab_idx);
        if self.first_leaf_id().is_some() {
            self.focused_leaf = self.first_leaf_id().unwrap_or(1);
        }
    }

    pub fn focus_or_open_pane(&mut self, pane: PaneKind) {
        if !focus_pane_in(&mut self.root, pane, &mut self.focused_leaf) {
            let target = self.first_leaf_id().unwrap_or(1);
            let _ = self.add_tab(target, pane);
        }
    }

    pub fn replace_pane_in_place(&mut self, from: PaneKind, to: PaneKind) -> bool {
        replace_pane_in(&mut self.root, from, to)
    }

    pub fn resize_first_split(&mut self, ratio: f32) -> bool {
        if let DockNode::Split { ratio: r, .. } = &mut self.root {
            *r = ratio.clamp(0.15, 0.85);
            true
        } else {
            false
        }
    }

    pub fn find_leaf_for_pane(&self, pane: PaneKind) -> Option<u64> {
        find_leaf_for_pane_in(&self.root, pane)
    }

    pub fn leaf_ids(&self) -> Vec<u64> {
        let mut out = Vec::new();
        collect_leaf_ids(&self.root, &mut out);
        out
    }

    pub fn cycle_leaf_sync_group(&mut self, leaf_id: u64) -> Option<SyncGroup> {
        cycle_sync_group_in(&mut self.root, leaf_id)
    }

    pub fn set_leaf_sync_group(&mut self, leaf_id: u64, group: SyncGroup) -> bool {
        set_sync_group_in(&mut self.root, leaf_id, group)
    }

    pub fn leaf_sync_group(&self, leaf_id: u64) -> SyncGroup {
        leaf_sync_group_in(&self.root, leaf_id).unwrap_or(SyncGroup::GroupA)
    }

    pub fn focused_sync_group(&self) -> SyncGroup {
        self.leaf_sync_group(self.focused_leaf)
    }

    pub fn pop_out_tab(&mut self, leaf_id: u64, tab_idx: usize) -> Option<PaneKind> {
        let pane = get_tab_in(&self.root, leaf_id, tab_idx)?;
        if self.leaf_ids().len() > 1 || get_tab_count_in(&self.root, leaf_id) > 1 {
            self.close_tab(leaf_id, tab_idx);
        }
        if !self.floating_panes.contains(&pane) {
            self.floating_panes.push(pane);
        }
        Some(pane)
    }

    pub fn dock_floating_pane(&mut self, pane: PaneKind) {
        self.floating_panes.retain(|&p| p != pane);
        self.focus_or_open_pane(pane);
    }

    pub fn move_or_split_tab(
        &mut self,
        from_leaf: u64,
        from_tab_idx: usize,
        target_leaf: u64,
        zone: DropZone,
    ) -> bool {
        let Some(pane) = get_tab_in(&self.root, from_leaf, from_tab_idx) else {
            return false;
        };
        if from_leaf == target_leaf && zone == DropZone::Center {
            return false;
        }
        if from_leaf == target_leaf && get_tab_count_in(&self.root, from_leaf) <= 1 {
            return false;
        }
        // Remove source tab first unless source == target and splitting away its own tab is fine
        self.close_tab(from_leaf, from_tab_idx);
        // Ensure target still exists (could have collapsed if from_leaf == target_leaf had 1 tab, handled above)
        let eff_target = if leaf_sync_group_in(&self.root, target_leaf).is_some() {
            target_leaf
        } else {
            self.first_leaf_id().unwrap_or(1)
        };
        match zone {
            DropZone::Center => self.add_tab(eff_target, pane),
            DropZone::Left | DropZone::Right => {
                let new_id = self.next_id;
                self.next_id += 1;
                let before = zone == DropZone::Left;
                if split_leaf_directional(
                    &mut self.root,
                    eff_target,
                    SplitAxis::Horizontal,
                    pane,
                    new_id,
                    before,
                ) {
                    self.focused_leaf = new_id;
                    true
                } else {
                    false
                }
            }
            DropZone::Top | DropZone::Bottom => {
                let new_id = self.next_id;
                self.next_id += 1;
                let before = zone == DropZone::Top;
                if split_leaf_directional(
                    &mut self.root,
                    eff_target,
                    SplitAxis::Vertical,
                    pane,
                    new_id,
                    before,
                ) {
                    self.focused_leaf = new_id;
                    true
                } else {
                    false
                }
            }
        }
    }

    pub fn to_json(&self) -> Result<String, String> {
        serde_json::to_string(self).map_err(|e| e.to_string())
    }

    pub fn from_json(raw: &str) -> Result<Self, String> {
        serde_json::from_str(raw).map_err(|e| e.to_string())
    }
}

fn first_leaf_in(node: &DockNode) -> Option<u64> {
    match node {
        DockNode::Tabs { id, .. } => Some(*id),
        DockNode::Split { a, .. } => first_leaf_in(a),
    }
}

fn contains_pane_in(node: &DockNode, pane: PaneKind) -> bool {
    match node {
        DockNode::Tabs { tabs, .. } => tabs.contains(&pane),
        DockNode::Split { a, b, .. } => contains_pane_in(a, pane) || contains_pane_in(b, pane),
    }
}

fn collect_active_panes(node: &DockNode, out: &mut Vec<PaneKind>) {
    match node {
        DockNode::Tabs { tabs, active, .. } => {
            if let Some(&p) = tabs.get(*active).or_else(|| tabs.first()) {
                out.push(p);
            }
        }
        DockNode::Split { a, b, .. } => {
            collect_active_panes(a, out);
            collect_active_panes(b, out);
        }
    }
}

fn collect_leaf_ids(node: &DockNode, out: &mut Vec<u64>) {
    match node {
        DockNode::Tabs { id, .. } => out.push(*id),
        DockNode::Split { a, b, .. } => {
            collect_leaf_ids(a, out);
            collect_leaf_ids(b, out);
        }
    }
}

fn find_leaf_for_pane_in(node: &DockNode, pane: PaneKind) -> Option<u64> {
    match node {
        DockNode::Tabs { id, tabs, .. } => tabs.contains(&pane).then_some(*id),
        DockNode::Split { a, b, .. } => {
            find_leaf_for_pane_in(a, pane).or_else(|| find_leaf_for_pane_in(b, pane))
        }
    }
}

fn get_tab_in(node: &DockNode, leaf_id: u64, tab_idx: usize) -> Option<PaneKind> {
    match node {
        DockNode::Tabs { id, tabs, .. } if *id == leaf_id => tabs.get(tab_idx).copied(),
        DockNode::Tabs { .. } => None,
        DockNode::Split { a, b, .. } => {
            get_tab_in(a, leaf_id, tab_idx).or_else(|| get_tab_in(b, leaf_id, tab_idx))
        }
    }
}

fn get_tab_count_in(node: &DockNode, leaf_id: u64) -> usize {
    match node {
        DockNode::Tabs { id, tabs, .. } if *id == leaf_id => tabs.len(),
        DockNode::Tabs { .. } => 0,
        DockNode::Split { a, b, .. } => {
            get_tab_count_in(a, leaf_id).max(get_tab_count_in(b, leaf_id))
        }
    }
}

fn cycle_sync_group_in(node: &mut DockNode, leaf_id: u64) -> Option<SyncGroup> {
    match node {
        DockNode::Tabs { id, sync_group, .. } if *id == leaf_id => {
            *sync_group = sync_group.next();
            Some(*sync_group)
        }
        DockNode::Tabs { .. } => None,
        DockNode::Split { a, b, .. } => {
            cycle_sync_group_in(a, leaf_id).or_else(|| cycle_sync_group_in(b, leaf_id))
        }
    }
}

fn set_sync_group_in(node: &mut DockNode, leaf_id: u64, group: SyncGroup) -> bool {
    match node {
        DockNode::Tabs { id, sync_group, .. } if *id == leaf_id => {
            *sync_group = group;
            true
        }
        DockNode::Tabs { .. } => false,
        DockNode::Split { a, b, .. } => {
            set_sync_group_in(a, leaf_id, group) || set_sync_group_in(b, leaf_id, group)
        }
    }
}

fn leaf_sync_group_in(node: &DockNode, leaf_id: u64) -> Option<SyncGroup> {
    match node {
        DockNode::Tabs { id, sync_group, .. } if *id == leaf_id => Some(*sync_group),
        DockNode::Tabs { .. } => None,
        DockNode::Split { a, b, .. } => {
            leaf_sync_group_in(a, leaf_id).or_else(|| leaf_sync_group_in(b, leaf_id))
        }
    }
}

fn split_leaf_in(
    node: &mut DockNode,
    leaf_id: u64,
    axis: SplitAxis,
    new_pane: PaneKind,
    new_id: u64,
) -> bool {
    split_leaf_directional(node, leaf_id, axis, new_pane, new_id, false)
}

fn split_leaf_directional(
    node: &mut DockNode,
    leaf_id: u64,
    axis: SplitAxis,
    new_pane: PaneKind,
    new_id: u64,
    insert_before: bool,
) -> bool {
    match node {
        DockNode::Tabs { id, sync_group, .. } if *id == leaf_id => {
            let group = *sync_group;
            let existing = Box::new(node.clone());
            let inserted = Box::new(DockNode::Tabs {
                id: new_id,
                tabs: vec![new_pane],
                active: 0,
                sync_group: group,
            });
            *node = if insert_before {
                DockNode::Split {
                    axis,
                    ratio: 0.5,
                    a: inserted,
                    b: existing,
                }
            } else {
                DockNode::Split {
                    axis,
                    ratio: 0.5,
                    a: existing,
                    b: inserted,
                }
            };
            true
        }
        DockNode::Tabs { .. } => false,
        DockNode::Split { a, b, .. } => {
            split_leaf_directional(a, leaf_id, axis, new_pane, new_id, insert_before)
                || split_leaf_directional(b, leaf_id, axis, new_pane, new_id, insert_before)
        }
    }
}

fn add_tab_in(node: &mut DockNode, leaf_id: u64, pane: PaneKind) -> bool {
    match node {
        DockNode::Tabs {
            id, tabs, active, ..
        } if *id == leaf_id => {
            if let Some(pos) = tabs.iter().position(|&p| p == pane) {
                *active = pos;
            } else {
                tabs.push(pane);
                *active = tabs.len() - 1;
            }
            true
        }
        DockNode::Tabs { .. } => false,
        DockNode::Split { a, b, .. } => {
            add_tab_in(a, leaf_id, pane) || add_tab_in(b, leaf_id, pane)
        }
    }
}

fn close_tab_in(node: &mut DockNode, leaf_id: u64, tab_idx: usize) -> bool {
    match node {
        DockNode::Tabs {
            id, tabs, active, ..
        } if *id == leaf_id => {
            if tab_idx < tabs.len() {
                tabs.remove(tab_idx);
                if *active >= tabs.len() {
                    *active = tabs.len().saturating_sub(1);
                }
            }
            tabs.is_empty()
        }
        DockNode::Tabs { .. } => false,
        DockNode::Split { a, b, .. } => {
            if close_tab_in(a, leaf_id, tab_idx) {
                *node = (**b).clone();
                return false;
            }
            if close_tab_in(b, leaf_id, tab_idx) {
                *node = (**a).clone();
                return false;
            }
            false
        }
    }
}

fn focus_pane_in(node: &mut DockNode, pane: PaneKind, focused_leaf: &mut u64) -> bool {
    match node {
        DockNode::Tabs {
            id, tabs, active, ..
        } => {
            if let Some(pos) = tabs.iter().position(|&p| p == pane) {
                *active = pos;
                *focused_leaf = *id;
                true
            } else {
                false
            }
        }
        DockNode::Split { a, b, .. } => {
            focus_pane_in(a, pane, focused_leaf) || focus_pane_in(b, pane, focused_leaf)
        }
    }
}

fn replace_pane_in(node: &mut DockNode, from: PaneKind, to: PaneKind) -> bool {
    match node {
        DockNode::Tabs { tabs, active, .. } => {
            if let Some(pos) = tabs.iter().position(|&p| p == from) {
                if let Some(existing_to) = tabs.iter().position(|&p| p == to) {
                    *active = existing_to;
                } else {
                    tabs[pos] = to;
                    *active = pos;
                }
                true
            } else {
                false
            }
        }
        DockNode::Split { a, b, .. } => {
            replace_pane_in(a, from, to) || replace_pane_in(b, from, to)
        }
    }
}

#[derive(Clone, Debug)]
pub enum DockAction {
    SplitLeaf(u64, SplitAxis, PaneKind),
    AddTab(u64, PaneKind),
    CloseTab(u64, usize),
    FocusLeaf(u64),
    CycleSyncGroup(u64),
    PopOut(u64, usize),
    DropTab {
        from_leaf: u64,
        from_tab: usize,
        target_leaf: u64,
        zone: DropZone,
    },
}

#[allow(clippy::too_many_arguments)]
pub fn render_dock_node(
    ui: &mut Ui,
    rect: Rect,
    node: &mut DockNode,
    path: &str,
    focused_leaf: u64,
    drag_tab: &mut Option<(u64, usize, PaneKind)>,
    rects_out: &mut BTreeMap<String, Rect>,
    actions: &mut Vec<DockAction>,
    render_pane: &mut impl FnMut(&mut Ui, PaneKind, SyncGroup),
) {
    if rect.width() < 4.0 || rect.height() < 4.0 {
        return;
    }
    match node {
        DockNode::Split { axis, ratio, a, b } => {
            let splitter_thickness = 5.0_f32;
            *ratio = ratio.clamp(0.15, 0.85);
            let (rect_a, splitter_rect, rect_b) = match axis {
                SplitAxis::Horizontal => {
                    let usable = (rect.width() - splitter_thickness).max(20.0);
                    let w_a = (usable * *ratio).round();
                    let ra = Rect::from_min_max(rect.min, pos2(rect.left() + w_a, rect.bottom()));
                    let sp = Rect::from_min_max(
                        pos2(ra.right(), rect.top()),
                        pos2(ra.right() + splitter_thickness, rect.bottom()),
                    );
                    let rb = Rect::from_min_max(pos2(sp.right(), rect.top()), rect.max);
                    (ra, sp, rb)
                }
                SplitAxis::Vertical => {
                    let usable = (rect.height() - splitter_thickness).max(20.0);
                    let h_a = (usable * *ratio).round();
                    let ra = Rect::from_min_max(rect.min, pos2(rect.right(), rect.top() + h_a));
                    let sp = Rect::from_min_max(
                        pos2(rect.left(), ra.bottom()),
                        pos2(rect.right(), ra.bottom() + splitter_thickness),
                    );
                    let rb = Rect::from_min_max(pos2(rect.left(), sp.bottom()), rect.max);
                    (ra, sp, rb)
                }
            };

            rects_out.insert(format!("dock:splitter:{path}"), splitter_rect);
            let resp = ui.allocate_rect(splitter_rect, Sense::drag());
            if resp.hovered() || resp.dragged() {
                ui.ctx().set_cursor_icon(match axis {
                    SplitAxis::Horizontal => CursorIcon::ResizeHorizontal,
                    SplitAxis::Vertical => CursorIcon::ResizeVertical,
                });
            }
            if resp.dragged() {
                let delta = resp.drag_delta();
                let new_ratio = match axis {
                    SplitAxis::Horizontal => *ratio + delta.x / rect.width().max(1.0),
                    SplitAxis::Vertical => *ratio + delta.y / rect.height().max(1.0),
                };
                *ratio = new_ratio.clamp(0.15, 0.85);
            }
            ui.painter().rect_filled(
                splitter_rect,
                0,
                if resp.hovered() || resp.dragged() {
                    palette().accent
                } else {
                    palette().rule
                },
            );

            let path_a = format!("{path}a");
            let path_b = format!("{path}b");
            render_dock_node(
                ui,
                rect_a,
                a,
                &path_a,
                focused_leaf,
                drag_tab,
                rects_out,
                actions,
                render_pane,
            );
            render_dock_node(
                ui,
                rect_b,
                b,
                &path_b,
                focused_leaf,
                drag_tab,
                rects_out,
                actions,
                render_pane,
            );
        }
        DockNode::Tabs {
            id,
            tabs,
            active,
            sync_group,
        } => {
            if tabs.is_empty() {
                return;
            }
            if *active >= tabs.len() {
                *active = 0;
            }
            let leaf_id = *id;
            let leaf_group = *sync_group;
            let focused = focused_leaf == leaf_id;
            let border = if focused {
                palette().accent
            } else {
                palette().rule
            };
            ui.scope_builder(UiBuilder::new().max_rect(rect), |ui| {
                ui.set_clip_rect(rect);
                Frame::NONE
                    .fill(palette().canvas)
                    .stroke(Stroke::new(1.0_f32, border))
                    .show(ui, |ui| {
                        ui.set_min_size(vec2(
                            (rect.width() - 2.0).max(0.0),
                            (rect.height() - 2.0).max(0.0),
                        ));
                        ui.set_max_size(vec2(
                            (rect.width() - 2.0).max(0.0),
                            (rect.height() - 2.0).max(0.0),
                        ));

                        // Tab header bar
                        Frame::NONE
                            .fill(palette().header)
                            .inner_margin(Margin::symmetric(6, 3))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 4.0;
                                    for (idx, &pane) in tabs.iter().enumerate() {
                                        let is_active = idx == *active;
                                        let label = RichText::new(pane.label()).size(11.5).color(
                                            if is_active {
                                                palette().accent
                                            } else {
                                                palette().soft
                                            },
                                        );
                                        let resp = ui.add(
                                            egui::Button::new(label)
                                                .selected(is_active)
                                                .frame(is_active)
                                                .sense(Sense::click_and_drag()),
                                        );
                                        rects_out.insert(
                                            format!("dock:tab:{}", pane.key()),
                                            resp.rect,
                                        );
                                        if resp.drag_started() {
                                            *drag_tab = Some((leaf_id, idx, pane));
                                        }
                                        if resp.clicked() {
                                            *active = idx;
                                            actions.push(DockAction::FocusLeaf(leaf_id));
                                        }
                                        if tabs.len() > 1 {
                                            let close_resp = ui
                                                .small_button("×")
                                                .on_hover_text("Close tab");
                                            rects_out.insert(
                                                format!("dock:close:{}", pane.key()),
                                                close_resp.rect,
                                            );
                                            if close_resp.clicked() {
                                                actions.push(DockAction::CloseTab(leaf_id, idx));
                                            }
                                        }
                                    }
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            ui.menu_button("+", |ui| {
                                                for pane in PaneKind::ALL {
                                                    if ui.button(pane.label()).clicked() {
                                                        actions.push(DockAction::AddTab(
                                                            leaf_id, pane,
                                                        ));
                                                        ui.close();
                                                    }
                                                }
                                            });
                                            let pop_resp = ui
                                                .small_button("↗")
                                                .on_hover_text("Pop out active tab into floating window");
                                            rects_out.insert(
                                                format!("dock:popout:{leaf_id}"),
                                                pop_resp.rect,
                                            );
                                            if pop_resp.clicked() {
                                                actions.push(DockAction::PopOut(leaf_id, *active));
                                            }
                                            let v_resp = ui
                                                .small_button("—")
                                                .on_hover_text("Split vertically");
                                            rects_out.insert(
                                                format!("dock:split_v:{leaf_id}"),
                                                v_resp.rect,
                                            );
                                            if v_resp.clicked() {
                                                actions.push(DockAction::SplitLeaf(
                                                    leaf_id,
                                                    SplitAxis::Vertical,
                                                    PaneKind::Hex,
                                                ));
                                            }
                                            let h_resp = ui
                                                .small_button("|")
                                                .on_hover_text("Split horizontally");
                                            rects_out.insert(
                                                format!("dock:split_h:{leaf_id}"),
                                                h_resp.rect,
                                            );
                                            if h_resp.clicked() {
                                                actions.push(DockAction::SplitLeaf(
                                                    leaf_id,
                                                    SplitAxis::Horizontal,
                                                    PaneKind::Pseudocode,
                                                ));
                                            }
                                            let sync_resp = ui
                                                .small_button(format!("[{}]", leaf_group.short_label()))
                                                .on_hover_text("Cycle independent pane Sync Group (A/B/C/Unlinked)");
                                            rects_out.insert(
                                                format!("dock:sync:{leaf_id}"),
                                                sync_resp.rect,
                                            );
                                            if sync_resp.clicked() {
                                                actions.push(DockAction::CycleSyncGroup(leaf_id));
                                            }
                                        },
                                    );
                                });
                            });
                        ui.painter().hline(
                            rect.x_range(),
                            ui.cursor().top(),
                            Stroke::new(1.0_f32, palette().rule),
                        );
                        let active_pane = tabs[*active];
                        let body_rect = ui.available_rect_before_wrap();
                        rects_out.insert(format!("dock:body:{leaf_id}"), body_rect);
                        let zone_rects = [
                            (
                                DropZone::Left,
                                "left",
                                Rect::from_min_max(
                                    body_rect.min,
                                    pos2(body_rect.left() + body_rect.width() * 0.25, body_rect.bottom()),
                                ),
                            ),
                            (
                                DropZone::Right,
                                "right",
                                Rect::from_min_max(
                                    pos2(body_rect.right() - body_rect.width() * 0.25, body_rect.top()),
                                    body_rect.max,
                                ),
                            ),
                            (
                                DropZone::Top,
                                "top",
                                Rect::from_min_max(
                                    pos2(body_rect.left() + body_rect.width() * 0.25, body_rect.top()),
                                    pos2(body_rect.right() - body_rect.width() * 0.25, body_rect.top() + body_rect.height() * 0.25),
                                ),
                            ),
                            (
                                DropZone::Bottom,
                                "bottom",
                                Rect::from_min_max(
                                    pos2(body_rect.left() + body_rect.width() * 0.25, body_rect.bottom() - body_rect.height() * 0.25),
                                    pos2(body_rect.right() - body_rect.width() * 0.25, body_rect.bottom()),
                                ),
                            ),
                            (
                                DropZone::Center,
                                "center",
                                Rect::from_min_max(
                                    pos2(body_rect.left() + body_rect.width() * 0.25, body_rect.top() + body_rect.height() * 0.25),
                                    pos2(body_rect.right() - body_rect.width() * 0.25, body_rect.bottom() - body_rect.height() * 0.25),
                                ),
                            ),
                        ];
                        for &(_, zname, zrect) in &zone_rects {
                            rects_out.insert(
                                format!("dock:leaf:{leaf_id}:zone:{zname}"),
                                zrect,
                            );
                            rects_out.insert(
                                format!("dock:pane:{}:zone:{zname}", active_pane.key()),
                                zrect,
                            );
                        }

                        ui.scope_builder(UiBuilder::new().max_rect(body_rect), |ui| {
                            ui.set_clip_rect(body_rect.intersect(rect));
                            render_pane(ui, active_pane, leaf_group);
                        });

                        if let Some((from_leaf, from_tab, _drag_pane)) = *drag_tab
                            && let Some(pointer_pos) = ui.input(|i| i.pointer.latest_pos())
                            && let Some(&(zone, _, zrect)) =
                                zone_rects.iter().find(|&&(_, _, zr)| zr.contains(pointer_pos))
                        {
                            ui.painter().rect(
                                zrect,
                                CornerRadius::same(4),
                                palette().selected.linear_multiply(0.5),
                                Stroke::new(2.0_f32, palette().accent),
                                StrokeKind::Inside,
                            );
                            if ui.input(|i| i.pointer.any_released()) {
                                actions.push(DockAction::DropTab {
                                    from_leaf,
                                    from_tab,
                                    target_leaf: leaf_id,
                                    zone,
                                });
                            }
                        }
                    });
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dock_presets_split_resize_and_json_roundtrip() {
        let mut dock = DockState::default();
        assert!(dock.enabled);
        for preset in LayoutPreset::ALL {
            dock.apply_preset(preset);
            assert!(dock.enabled);
            assert_eq!(dock.preset, preset);
            assert!(!dock.active_panes().is_empty());
            let json = dock.to_json().unwrap();
            let restored = DockState::from_json(&json).unwrap();
            assert_eq!(restored, dock);
        }

        dock.apply_preset(LayoutPreset::DecompilerFocus);
        let first = dock.first_leaf_id().unwrap();
        let new_id = dock
            .split_leaf(first, SplitAxis::Vertical, PaneKind::Hex)
            .unwrap();
        assert!(dock.contains_pane(PaneKind::Hex));
        assert!(dock.resize_first_split(0.35));
        assert!(dock.add_tab(new_id, PaneKind::Strings));
        dock.close_tab(new_id, 1);
        assert!(!dock.contains_pane(PaneKind::Strings));

        // Sync groups + tear-off floating panes + drag/drop reparenting
        assert_eq!(dock.cycle_leaf_sync_group(first), Some(SyncGroup::GroupB));
        let popped = dock.pop_out_tab(first, 0);
        assert!(popped.is_some());
        assert_eq!(dock.floating_panes.len(), 1);
        if let Some(p) = popped {
            dock.dock_floating_pane(p);
            assert!(dock.floating_panes.is_empty());
        }
    }
}

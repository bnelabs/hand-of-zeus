#![forbid(unsafe_code)]
//! Pure-Rust Sugiyama layered CFG layout with DFS back-edge reversal, longest-path layering,
//! dummy vertices for multi-rank edges, iterative barycenter + transpose crossing minimization,
//! Brandes–Köpf-style bounded coordinate compaction, and orthogonal channel/gutter routing.

use std::collections::{BTreeMap, VecDeque};
use zeus_analysis::analysis::{EdgeKind, Graph};

const DUMMY_WIDTH: f32 = 16.0;
const DUMMY_GAP: f32 = 18.0;
const TOP_MARGIN: f32 = 28.0;
const LEFT_MARGIN: f32 = 24.0;
const RIGHT_MARGIN: f32 = 24.0;
const BOTTOM_MARGIN: f32 = 32.0;

#[derive(Clone, Copy, Debug)]
pub struct LayoutConfig {
    pub node_width: f32,
    pub column_gap: f32,
    pub row_gap: f32,
    pub channel_spacing: f32,
    pub back_edge_gutter: f32,
}

impl Default for LayoutConfig {
    fn default() -> Self {
        Self {
            node_width: 305.0,
            column_gap: 62.0,
            row_gap: 36.0,
            channel_spacing: 7.0,
            back_edge_gutter: 24.0,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RoutedEdgeKind {
    TrueBranch,
    FalseBranch,
    Unconditional,
    BackEdge,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LayoutRect {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}

impl LayoutRect {
    pub fn right(self) -> f32 {
        self.x + self.width
    }

    pub fn bottom(self) -> f32 {
        self.y + self.height
    }

    pub fn center_x(self) -> f32 {
        self.x + self.width * 0.5
    }

    pub fn intersects(self, other: Self) -> bool {
        let eps = 0.01;
        self.x + eps < other.right()
            && self.right() > other.x + eps
            && self.y + eps < other.bottom()
            && self.bottom() > other.y + eps
    }
}

#[derive(Clone, Debug)]
pub struct RoutedEdge {
    pub from: usize,
    pub to: usize,
    pub kind: RoutedEdgeKind,
    pub points: Vec<(f32, f32)>,
    pub tip: (f32, f32),
    pub arrow: (f32, f32),
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CfgLayoutMetrics {
    pub node_count: usize,
    pub edge_count: usize,
    pub back_edge_count: usize,
    pub dummy_node_count: usize,
    pub overlap_count: usize,
    pub sugiyama_crossings: usize,
    pub naive_crossings: usize,
    pub back_edge_node_intersections: usize,
}

#[derive(Clone, Debug)]
pub struct CfgLayout {
    pub width: f32,
    pub height: f32,
    pub nodes: Vec<LayoutRect>,
    pub edges: Vec<RoutedEdge>,
    pub metrics: CfgLayoutMetrics,
}

#[derive(Clone, Copy)]
struct SubEdge {
    u: usize,
    v: usize,
}

#[derive(Clone)]
struct ForwardChain {
    orig_edge: usize,
    from: usize,
    to: usize,
    kind: RoutedEdgeKind,
    vertices: Vec<usize>,
}

pub fn compute_sugiyama_layout(
    graph: &Graph,
    node_heights: &[f32],
    cfg: &LayoutConfig,
) -> CfgLayout {
    let n = graph.nodes.len();
    if n == 0 {
        return CfgLayout {
            width: cfg.node_width + LEFT_MARGIN + RIGHT_MARGIN,
            height: 120.0,
            nodes: Vec::new(),
            edges: Vec::new(),
            metrics: CfgLayoutMetrics::default(),
        };
    }

    let heights: Vec<f32> = (0..n)
        .map(|i| node_heights.get(i).copied().unwrap_or(64.0).max(24.0))
        .collect();

    // 1. Iterative DFS back-edge detection (mark tree back-edges & self-loops)
    let is_back_edge = detect_back_edges(n, &graph.edges);
    let back_edge_count = is_back_edge.iter().filter(|&&b| b).count();

    // 2. Longest-path layering on the acyclic working DAG + slack tightening to curb excess dummies
    let mut ranks = assign_longest_path_ranks(n, &graph.edges, &is_back_edge);
    tighten_ranks(n, &graph.edges, &is_back_edge, &mut ranks);
    let num_layers = ranks.iter().copied().max().unwrap_or(0) + 1;

    // 3. Create dummy vertices for multi-rank forward edges
    let mut vert_rank: Vec<usize> = ranks.clone();
    let mut is_dummy: Vec<bool> = vec![false; n];
    let mut forward_chains: Vec<ForwardChain> = Vec::new();
    let mut layer_edges: Vec<SubEdge> = Vec::new();

    for (edge_idx, edge) in graph.edges.iter().enumerate() {
        let kind = if is_back_edge[edge_idx] {
            RoutedEdgeKind::BackEdge
        } else {
            map_edge_kind(edge.kind)
        };
        if is_back_edge[edge_idx] {
            continue;
        }
        let r_from = ranks[edge.from];
        let r_to = ranks[edge.to];
        if r_to <= r_from {
            continue;
        }
        let mut verts = Vec::with_capacity(r_to - r_from + 1);
        verts.push(edge.from);
        for r in (r_from + 1)..r_to {
            let d = vert_rank.len();
            vert_rank.push(r);
            is_dummy.push(true);
            verts.push(d);
        }
        verts.push(edge.to);
        for w in verts.windows(2) {
            layer_edges.push(SubEdge { u: w[0], v: w[1] });
        }
        forward_chains.push(ForwardChain {
            orig_edge: edge_idx,
            from: edge.from,
            to: edge.to,
            kind,
            vertices: verts,
        });
    }

    let total_verts = vert_rank.len();
    let dummy_node_count = total_verts - n;

    // Initial layer orderings
    let mut initial_layers: Vec<Vec<usize>> = vec![Vec::new(); num_layers];
    for (v, &r) in vert_rank.iter().enumerate() {
        initial_layers[r].push(v);
    }

    // Compute legacy naive rank-grid 2D crossing count for apples-to-apples comparison
    let naive_crossings = count_legacy_naive_crossings(graph, &heights, cfg);

    // 4. Barycenter sweeps + adjacent-swap transpose minimization
    let best_layers = minimize_crossings(
        total_verts,
        &vert_rank,
        &layer_edges,
        initial_layers,
        num_layers,
    );
    let _layered_inversions = count_total_crossings(total_verts, &best_layers, &layer_edges);

    // Build vertical & edge incidence lookup for compaction
    let mut layer_pos = vec![0usize; total_verts];
    for layer in &best_layers {
        for (pos, &v) in layer.iter().enumerate() {
            layer_pos[v] = pos;
        }
    }

    let mut widths = vec![DUMMY_WIDTH; total_verts];
    let mut vert_heights = vec![0.0_f32; total_verts];
    for i in 0..n {
        widths[i] = cfg.node_width;
        vert_heights[i] = heights[i];
    }

    // 5. Brandes-Kopf-style compaction (clamped strictly to neighbor bounds -> 0 overlaps)
    let x_pos = compact_x_coordinates(
        total_verts,
        &best_layers,
        &widths,
        &layer_edges,
        &is_dummy,
        cfg,
    );

    // Allocate non-overlapping horizontal channels per inter-layer corridor
    let mut fwd_seg_tracks: BTreeMap<(usize, usize), (usize, usize)> = BTreeMap::new();
    let mut layer_max_tracks = vec![0usize; num_layers.saturating_sub(1)];
    for (r, max_track) in layer_max_tracks
        .iter_mut()
        .enumerate()
        .take(num_layers.saturating_sub(1))
    {
        let mut intervals: Vec<(usize, usize, f32, f32)> = Vec::new();
        for (c_idx, chain) in forward_chains.iter().enumerate() {
            for w in chain.vertices.windows(2) {
                if vert_rank[w[0]] == r {
                    let x0 = x_pos[w[0]]
                        + widths[w[0]] * 0.5
                        + port_offset(chain.kind, w[0] == chain.from);
                    let x1 = x_pos[w[1]] + widths[w[1]] * 0.5;
                    let lo = x0.min(x1);
                    let hi = x0.max(x1);
                    intervals.push((c_idx, w[0], lo, hi));
                }
            }
        }
        intervals.sort_by(|a, b| a.2.total_cmp(&b.2).then_with(|| a.3.total_cmp(&b.3)));
        let mut lane_ends: Vec<f32> = Vec::new();
        for (c_idx, v_from, lo, hi) in intervals {
            let mut chosen = None;
            for (lane, end_x) in lane_ends.iter_mut().enumerate() {
                if *end_x + 4.0 <= lo {
                    *end_x = hi;
                    chosen = Some(lane);
                    break;
                }
            }
            let lane = chosen.unwrap_or_else(|| {
                let l = lane_ends.len();
                lane_ends.push(hi);
                l
            });
            fwd_seg_tracks.insert((c_idx, v_from), (r, lane));
        }
        *max_track = lane_ends.len();
    }

    // Back-edge exit / entry track allocation (grouped into upper/lower corridors around nodes)
    let back_edges_list: Vec<(usize, usize, usize)> = graph
        .edges
        .iter()
        .enumerate()
        .filter(|(idx, _)| is_back_edge[*idx])
        .map(|(idx, e)| (idx, e.from, e.to))
        .collect();
    let back_lanes = assign_back_edge_lanes(&back_edges_list, &ranks);
    let max_back_lanes = back_lanes.iter().copied().max().map_or(0, |m| m + 1);

    // Layer vertical positions (leaving room for forward & back-edge corridors)
    let mut layer_node_max_h = vec![0.0_f32; num_layers];
    for (r, layer) in best_layers.iter().enumerate() {
        for &v in layer {
            layer_node_max_h[r] = layer_node_max_h[r].max(vert_heights[v]);
        }
    }
    let mut layer_top =
        vec![TOP_MARGIN + (max_back_lanes as f32) * cfg.channel_spacing; num_layers];
    for r in 0..num_layers.saturating_sub(1) {
        let fwd_h = (layer_max_tracks[r] + 2) as f32 * cfg.channel_spacing;
        let back_h = (max_back_lanes + 2) as f32 * cfg.channel_spacing;
        let corridor = cfg.row_gap.max(fwd_h + back_h + 8.0);
        layer_top[r + 1] = layer_top[r] + layer_node_max_h[r] + corridor;
    }

    let mut nodes = Vec::with_capacity(n);
    for i in 0..n {
        nodes.push(LayoutRect {
            x: x_pos[i],
            y: layer_top[ranks[i]],
            width: cfg.node_width,
            height: heights[i],
        });
    }

    // Check pairwise overlaps among real node rectangles
    let mut overlap_count = 0usize;
    for i in 0..n {
        for j in (i + 1)..n {
            if nodes[i].intersects(nodes[j]) {
                overlap_count += 1;
            }
        }
    }

    // 6. Construct orthogonal routed polylines
    let mut routed_by_orig: Vec<Option<RoutedEdge>> = vec![None; graph.edges.len()];

    // Forward edges
    for (c_idx, chain) in forward_chains.iter().enumerate() {
        let from_rect = nodes[chain.from];
        let to_rect = nodes[chain.to];
        let start_x = from_rect.center_x() + port_offset(chain.kind, true);
        let mut pts = vec![(start_x, from_rect.bottom())];
        let mut cur_x = start_x;

        for w in chain.vertices.windows(2) {
            let u = w[0];
            let v = w[1];
            let r = vert_rank[u];
            let next_x = if v < n {
                nodes[v].center_x()
            } else {
                x_pos[v] + widths[v] * 0.5
            };
            let (_, lane) = fwd_seg_tracks.get(&(c_idx, u)).copied().unwrap_or((r, 0));
            let corridor_start = layer_top[r] + layer_node_max_h[r] + 6.0;
            let track_y = corridor_start + (lane as f32) * cfg.channel_spacing;

            if (cur_x - next_x).abs() > 0.5 {
                pts.push((cur_x, track_y));
                pts.push((next_x, track_y));
                cur_x = next_x;
            }
            if v >= n {
                // Pass vertically straight through the dummy vertex corridor
                let next_r = vert_rank[v];
                pts.push((cur_x, layer_top[next_r]));
                pts.push((cur_x, layer_top[next_r] + layer_node_max_h[next_r]));
            }
        }
        let tip = (to_rect.center_x(), to_rect.y - 2.0);
        pts.push((tip.0, tip.1 - 8.0));
        routed_by_orig[chain.orig_edge] = Some(RoutedEdge {
            from: chain.from,
            to: chain.to,
            kind: chain.kind,
            points: dedup_points(pts),
            tip,
            arrow: (0.0, 8.0),
        });
    }

    // Back-edges routed through outer right gutter + empty inter-layer corridors
    let global_max_right = nodes.iter().map(|r| r.right()).fold(0.0_f32, f32::max);
    let mut max_canvas_right = global_max_right;
    let bottom_limit = layer_top[num_layers - 1] + layer_node_max_h[num_layers - 1];

    for (b_i, &(orig_idx, from, to)) in back_edges_list.iter().enumerate() {
        let lane = back_lanes[b_i];
        let r_from = ranks[from];
        let r_to = ranks[to];
        let r_min = r_from.min(r_to);
        let r_max = r_from.max(r_to);
        let spanned_right = nodes
            .iter()
            .enumerate()
            .filter(|&(idx, _)| ranks[idx] >= r_min && ranks[idx] <= r_max)
            .map(|(_, rect)| rect.right())
            .fold(nodes[from].right().max(nodes[to].right()), f32::max);
        let gutter_x =
            spanned_right + cfg.back_edge_gutter + (lane as f32) * (cfg.channel_spacing + 2.0);
        max_canvas_right = max_canvas_right.max(gutter_x + 12.0);

        let from_rect = nodes[from];
        let to_rect = nodes[to];
        let exit_x = from_rect.right() - 22.0 - ((lane % 3) as f32 * 8.0);
        let exit_corridor_y = layer_top[r_from]
            + layer_node_max_h[r_from]
            + ((lane + 1) as f32) * cfg.channel_spacing
            + if r_from + 1 < num_layers {
                ((layer_max_tracks[r_from] + 2) as f32) * cfg.channel_spacing
            } else {
                6.0
            };

        let entry_x = to_rect.right() - 28.0 - ((lane % 3) as f32 * 8.0);
        let entry_corridor_y = if r_to == 0 {
            TOP_MARGIN - 8.0 - (lane as f32) * cfg.channel_spacing
        } else {
            layer_top[r_to] - 8.0 - (lane as f32) * cfg.channel_spacing
        };
        let entry_corridor_y = entry_corridor_y.max(8.0);

        let pts = dedup_points(vec![
            (exit_x, from_rect.bottom()),
            (exit_x, exit_corridor_y),
            (gutter_x, exit_corridor_y),
            (gutter_x, entry_corridor_y),
            (entry_x, entry_corridor_y),
            (entry_x, to_rect.y - 8.0),
        ]);
        let tip = (entry_x, to_rect.y - 2.0);
        routed_by_orig[orig_idx] = Some(RoutedEdge {
            from,
            to,
            kind: RoutedEdgeKind::BackEdge,
            points: pts,
            tip,
            arrow: (0.0, 7.0),
        });
    }

    let mut edges = Vec::with_capacity(graph.edges.len());
    let mut back_edge_node_intersections = 0usize;
    for item in routed_by_orig.into_iter().flatten() {
        if item.kind == RoutedEdgeKind::BackEdge {
            back_edge_node_intersections += count_polyline_node_hits(&item.points, &nodes);
        }
        edges.push(item);
    }
    let sugiyama_crossings = count_polyline_edge_crossings(
        &edges
            .iter()
            .map(|e| (e.from, e.to, e.points.as_slice()))
            .collect::<Vec<_>>(),
    );

    let width = max_canvas_right + RIGHT_MARGIN;
    let back_bottom_pad = (max_back_lanes as f32 + 2.0) * cfg.channel_spacing + BOTTOM_MARGIN;
    let height = bottom_limit + back_bottom_pad;

    CfgLayout {
        width,
        height,
        nodes,
        edges,
        metrics: CfgLayoutMetrics {
            node_count: n,
            edge_count: graph.edges.len(),
            back_edge_count,
            dummy_node_count,
            overlap_count,
            sugiyama_crossings,
            naive_crossings,
            back_edge_node_intersections,
        },
    }
}

fn map_edge_kind(kind: EdgeKind) -> RoutedEdgeKind {
    match kind {
        EdgeKind::Taken => RoutedEdgeKind::TrueBranch,
        EdgeKind::Fallthrough => RoutedEdgeKind::FalseBranch,
        EdgeKind::Jump => RoutedEdgeKind::Unconditional,
    }
}

fn port_offset(kind: RoutedEdgeKind, is_source_node: bool) -> f32 {
    if !is_source_node {
        return 0.0;
    }
    match kind {
        RoutedEdgeKind::TrueBranch => -14.0,
        RoutedEdgeKind::FalseBranch => 14.0,
        RoutedEdgeKind::Unconditional | RoutedEdgeKind::BackEdge => 0.0,
    }
}

fn detect_back_edges(n: usize, edges: &[zeus_analysis::analysis::GraphEdge]) -> Vec<bool> {
    let mut adj: Vec<Vec<(usize, usize)>> = vec![Vec::new(); n];
    for (idx, e) in edges.iter().enumerate() {
        if e.from < n && e.to < n {
            adj[e.from].push((e.to, idx));
        }
    }
    let mut state = vec![0u8; n];
    let mut is_back = vec![false; edges.len()];

    for root in 0..n {
        if state[root] != 0 {
            continue;
        }
        let mut stack: Vec<(usize, usize)> = vec![(root, 0)];
        state[root] = 1;
        while let Some((u, next_i)) = stack.last_mut() {
            let cur = *u;
            if *next_i < adj[cur].len() {
                let (v, e_idx) = adj[cur][*next_i];
                *next_i += 1;
                if state[v] == 1 {
                    is_back[e_idx] = true;
                } else if state[v] == 0 {
                    state[v] = 1;
                    stack.push((v, 0));
                }
            } else {
                state[cur] = 2;
                stack.pop();
            }
        }
    }
    is_back
}

fn assign_longest_path_ranks(
    n: usize,
    edges: &[zeus_analysis::analysis::GraphEdge],
    is_back: &[bool],
) -> Vec<usize> {
    let mut dag_succ: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut in_deg = vec![0usize; n];
    for (idx, e) in edges.iter().enumerate() {
        if e.from == e.to || e.from >= n || e.to >= n {
            continue;
        }
        let (u, v) = if is_back[idx] {
            (e.to, e.from)
        } else {
            (e.from, e.to)
        };
        dag_succ[u].push(v);
        in_deg[v] += 1;
    }

    let mut q = VecDeque::new();
    for (i, &deg) in in_deg.iter().enumerate() {
        if deg == 0 {
            q.push_back(i);
        }
    }
    let mut rank = vec![0usize; n];
    let mut visited = 0usize;
    while let Some(u) = q.pop_front() {
        visited += 1;
        for &v in &dag_succ[u] {
            rank[v] = rank[v].max(rank[u] + 1);
            in_deg[v] -= 1;
            if in_deg[v] == 0 {
                q.push_back(v);
            }
        }
    }
    if visited < n {
        // Fallback monotone pass if any degenerate cycle existed
        for _ in 0..n {
            for u in 0..n {
                for &v in &dag_succ[u] {
                    if rank[v] <= rank[u] {
                        rank[v] = rank[u] + 1;
                    }
                }
            }
        }
    }
    rank
}

fn tighten_ranks(
    n: usize,
    edges: &[zeus_analysis::analysis::GraphEdge],
    is_back: &[bool],
    rank: &mut [usize],
) {
    let mut succ: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut pred: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (idx, e) in edges.iter().enumerate() {
        if e.from == e.to || e.from >= n || e.to >= n || is_back[idx] {
            continue;
        }
        succ[e.from].push(e.to);
        pred[e.to].push(e.from);
    }
    // Pull nodes with more outgoing edges than incoming edges downward toward their successors
    // to shorten multi-rank dummy spans without violating DAG ordering.
    for _ in 0..4 {
        let mut changed = false;
        for u in 1..n {
            if succ[u].is_empty() || pred[u].len() >= succ[u].len() {
                continue;
            }
            let min_succ = succ[u].iter().map(|&v| rank[v]).min().unwrap_or(rank[u]);
            if min_succ > rank[u] + 1 {
                rank[u] = min_succ - 1;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
}

fn count_legacy_naive_crossings(graph: &Graph, heights: &[f32], cfg: &LayoutConfig) -> usize {
    let n = graph.nodes.len();
    if n < 2 || graph.edges.is_empty() {
        return 0;
    }
    let ranks = graph.nodes.iter().map(|node| node.rank).max().unwrap_or(0) + 1;
    let mut layers = vec![(0_usize, 0.0_f32); ranks];
    for (i, node) in graph.nodes.iter().enumerate() {
        let (count, h) = &mut layers[node.rank];
        *count += 1;
        *h = h.max(heights[i]);
    }
    let max_columns = layers.iter().map(|&(c, _)| c).max().unwrap_or(1) as f32;
    let width = (max_columns * (cfg.node_width + cfg.column_gap) + 20.0).max(1200.0);
    let mut y = 19.0_f32;
    let layer_tops: Vec<f32> = layers
        .iter()
        .map(|&(_, h)| {
            let top = y;
            y += h + cfg.row_gap;
            top
        })
        .collect();
    let mut slots = vec![0usize; ranks];
    let nodes: Vec<LayoutRect> = graph
        .nodes
        .iter()
        .enumerate()
        .map(|(i, node)| {
            let col = &mut slots[node.rank];
            let lw =
                layers[node.rank].0 as f32 * (cfg.node_width + cfg.column_gap) - cfg.column_gap;
            let x = (width - lw) * 0.5 + (*col as f32) * (cfg.node_width + cfg.column_gap);
            *col += 1;
            LayoutRect {
                x,
                y: layer_tops[node.rank],
                width: cfg.node_width,
                height: heights[i],
            }
        })
        .collect();

    type OwnedPolyline = (usize, usize, Vec<(f32, f32)>);
    let mut polylines: Vec<OwnedPolyline> = Vec::with_capacity(graph.edges.len());
    for edge in &graph.edges {
        if edge.from >= n || edge.to >= n {
            continue;
        }
        let from = nodes[edge.from];
        let to = nodes[edge.to];
        let pts = if from.y >= to.y {
            let start = (from.right(), from.y + from.height * 0.5);
            let tip = (
                to.right() + 2.0,
                to.y + to.height * 0.5 - if from == to { 18.0 } else { 0.0 },
            );
            let track = from.right().max(to.right()) + 18.0;
            vec![
                start,
                (track, start.1),
                (track, tip.1),
                (tip.0 + 9.0, tip.1),
            ]
        } else {
            let port = port_offset(map_edge_kind(edge.kind), true);
            let start = (from.center_x() + port, from.bottom());
            let tip = (to.center_x(), to.y - 2.0);
            let track = (start.1 + tip.1) * 0.5;
            vec![
                start,
                (start.0, track),
                (tip.0, track),
                (tip.0, tip.1 - 9.0),
            ]
        };
        polylines.push((edge.from, edge.to, pts));
    }
    let refs: Vec<PolylineRef<'_>> = polylines
        .iter()
        .map(|(f, t, p)| (*f, *t, p.as_slice()))
        .collect();
    count_polyline_edge_crossings(&refs)
}

type PolylineRef<'a> = (usize, usize, &'a [(f32, f32)]);

fn count_polyline_edge_crossings(edges: &[PolylineRef<'_>]) -> usize {
    let mut crossings = 0usize;
    let eps = 0.5_f32;
    for i in 0..edges.len() {
        let (f1, t1, pts1) = edges[i];
        for &(f2, t2, pts2) in &edges[(i + 1)..] {
            // Edges sharing source or destination may legitimately converge at the block boundary.
            if f1 == f2 || t1 == t2 {
                continue;
            }
            let mut hit = false;
            for w1 in pts1.windows(2) {
                let (a1, a2) = (w1[0], w1[1]);
                let a_horiz = (a1.1 - a2.1).abs() < eps;
                let a_vert = (a1.0 - a2.0).abs() < eps;
                for w2 in pts2.windows(2) {
                    let (b1, b2) = (w2[0], w2[1]);
                    let b_horiz = (b1.1 - b2.1).abs() < eps;
                    let b_vert = (b1.0 - b2.0).abs() < eps;
                    if a_horiz && b_vert {
                        let y = a1.1;
                        let x = b1.0;
                        let ax_lo = a1.0.min(a2.0) + eps;
                        let ax_hi = a1.0.max(a2.0) - eps;
                        let by_lo = b1.1.min(b2.1) + eps;
                        let by_hi = b1.1.max(b2.1) - eps;
                        if x > ax_lo && x < ax_hi && y > by_lo && y < by_hi {
                            hit = true;
                            break;
                        }
                    } else if a_vert && b_horiz {
                        let x = a1.0;
                        let y = b1.1;
                        let bx_lo = b1.0.min(b2.0) + eps;
                        let bx_hi = b1.0.max(b2.0) - eps;
                        let ay_lo = a1.1.min(a2.1) + eps;
                        let ay_hi = a1.1.max(a2.1) - eps;
                        if x > bx_lo && x < bx_hi && y > ay_lo && y < ay_hi {
                            hit = true;
                            break;
                        }
                    }
                }
                if hit {
                    break;
                }
            }
            if hit {
                crossings += 1;
            }
        }
    }
    crossings
}

fn count_between_adjacent_layers(
    upper: &[usize],
    lower: &[usize],
    pos: &[usize],
    adj: &[Vec<usize>],
) -> usize {
    let mut upper_map = BTreeMap::new();
    for (u_idx, &u) in upper.iter().enumerate() {
        upper_map.insert(u, u_idx);
    }
    let _ = upper_map;
    // Collect (upper_pos, lower_pos) sorted by upper_pos ascending, then lower_pos ascending
    let mut pairs: Vec<(usize, usize)> = Vec::new();
    for (u_idx, &u) in upper.iter().enumerate() {
        for &v in &adj[u] {
            if v < pos.len() && lower.get(pos[v]).copied() == Some(v) {
                pairs.push((u_idx, pos[v]));
            }
        }
    }
    pairs.sort_unstable();
    // Inversion count on lower positions
    let mut inv = 0usize;
    for i in 0..pairs.len() {
        for j in (i + 1)..pairs.len() {
            if pairs[i].0 < pairs[j].0 && pairs[i].1 > pairs[j].1 {
                inv += 1;
            }
        }
    }
    inv
}

fn count_total_crossings(total_verts: usize, layers: &[Vec<usize>], edges: &[SubEdge]) -> usize {
    let mut adj = vec![Vec::new(); total_verts];
    for e in edges {
        adj[e.u].push(e.v);
    }
    let mut pos = vec![0usize; total_verts];
    for layer in layers {
        for (i, &v) in layer.iter().enumerate() {
            pos[v] = i;
        }
    }
    let mut total = 0usize;
    for r in 0..layers.len().saturating_sub(1) {
        total += count_between_adjacent_layers(&layers[r], &layers[r + 1], &pos, &adj);
    }
    total
}

fn minimize_crossings(
    total_verts: usize,
    vert_rank: &[usize],
    edges: &[SubEdge],
    mut layers: Vec<Vec<usize>>,
    num_layers: usize,
) -> Vec<Vec<usize>> {
    if num_layers <= 1 {
        return layers;
    }
    let mut succ = vec![Vec::new(); total_verts];
    let mut pred = vec![Vec::new(); total_verts];
    for e in edges {
        succ[e.u].push(e.v);
        pred[e.v].push(e.u);
    }

    let mut pos = vec![0usize; total_verts];
    let update_pos = |layers: &[Vec<usize>], pos: &mut [usize]| {
        for layer in layers {
            for (i, &v) in layer.iter().enumerate() {
                pos[v] = i;
            }
        }
    };
    update_pos(&layers, &mut pos);

    let mut best = layers.clone();
    let mut best_crossings = count_total_crossings(total_verts, &best, edges);

    for iter in 0..8 {
        if iter % 2 == 0 {
            for (r, layer) in layers.iter_mut().enumerate().take(num_layers).skip(1) {
                let mut keyed: Vec<(f32, usize, usize)> = layer
                    .iter()
                    .enumerate()
                    .map(|(old_pos, &v)| {
                        let parents: Vec<f32> = pred[v]
                            .iter()
                            .filter(|&&p| vert_rank[p] + 1 == r)
                            .map(|&p| pos[p] as f32)
                            .collect();
                        let bary = if parents.is_empty() {
                            old_pos as f32
                        } else {
                            parents.iter().sum::<f32>() / parents.len() as f32
                        };
                        (bary, old_pos, v)
                    })
                    .collect();
                keyed.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
                *layer = keyed.into_iter().map(|t| t.2).collect();
                for (i, &v) in layer.iter().enumerate() {
                    pos[v] = i;
                }
            }
        } else {
            for r in (0..num_layers - 1).rev() {
                let mut keyed: Vec<(f32, usize, usize)> = layers[r]
                    .iter()
                    .enumerate()
                    .map(|(old_pos, &v)| {
                        let children: Vec<f32> = succ[v]
                            .iter()
                            .filter(|&&c| vert_rank[c] == r + 1)
                            .map(|&c| pos[c] as f32)
                            .collect();
                        let bary = if children.is_empty() {
                            old_pos as f32
                        } else {
                            children.iter().sum::<f32>() / children.len() as f32
                        };
                        (bary, old_pos, v)
                    })
                    .collect();
                keyed.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
                layers[r] = keyed.into_iter().map(|t| t.2).collect();
                for (i, &v) in layers[r].iter().enumerate() {
                    pos[v] = i;
                }
            }
        }

        // Adjacent pairwise transpose refinement per layer
        let mut improved = true;
        let mut pass = 0usize;
        while improved && pass < 4 {
            improved = false;
            pass += 1;
            for r in 0..num_layers {
                let len = layers[r].len();
                if !(2..=48).contains(&len) {
                    continue;
                }
                for i in 0..(len - 1) {
                    let before = local_layer_crossings(r, &layers, &pos, &succ, num_layers);
                    layers[r].swap(i, i + 1);
                    pos[layers[r][i]] = i;
                    pos[layers[r][i + 1]] = i + 1;
                    let after = local_layer_crossings(r, &layers, &pos, &succ, num_layers);
                    if after < before {
                        improved = true;
                    } else {
                        layers[r].swap(i, i + 1);
                        pos[layers[r][i]] = i;
                        pos[layers[r][i + 1]] = i + 1;
                    }
                }
            }
        }

        let current = count_total_crossings(total_verts, &layers, edges);
        if current < best_crossings {
            best_crossings = current;
            best = layers.clone();
            if best_crossings == 0 {
                break;
            }
        }
    }

    best
}

fn local_layer_crossings(
    r: usize,
    layers: &[Vec<usize>],
    pos: &[usize],
    succ: &[Vec<usize>],
    num_layers: usize,
) -> usize {
    let mut sum = 0usize;
    if r > 0 {
        sum += count_between_adjacent_layers(&layers[r - 1], &layers[r], pos, succ);
    }
    if r + 1 < num_layers {
        sum += count_between_adjacent_layers(&layers[r], &layers[r + 1], pos, succ);
    }
    sum
}

fn compact_x_coordinates(
    total_verts: usize,
    layers: &[Vec<usize>],
    widths: &[f32],
    edges: &[SubEdge],
    is_dummy: &[bool],
    cfg: &LayoutConfig,
) -> Vec<f32> {
    let mut succ = vec![Vec::new(); total_verts];
    let mut pred = vec![Vec::new(); total_verts];
    for e in edges {
        succ[e.u].push(e.v);
        pred[e.v].push(e.u);
    }

    let gap_between = |u: usize, v: usize| -> f32 {
        if is_dummy[u] || is_dummy[v] {
            DUMMY_GAP
        } else {
            cfg.column_gap
        }
    };

    let mut x = vec![0.0_f32; total_verts];
    let mut layer_widths = Vec::with_capacity(layers.len());
    for layer in layers {
        let mut cur = 0.0_f32;
        for (i, &v) in layer.iter().enumerate() {
            if i > 0 {
                cur += gap_between(layer[i - 1], v);
            }
            x[v] = cur;
            cur += widths[v];
        }
        layer_widths.push(cur);
    }
    let widest = layer_widths.iter().copied().fold(0.0_f32, f32::max);
    for (r, layer) in layers.iter().enumerate() {
        let shift = (widest - layer_widths[r]) * 0.5;
        for &v in layer {
            x[v] += shift;
        }
    }

    // Alternating downward/upward median centering passes clamped by neighbor gaps
    for pass in 0..4 {
        if pass % 2 == 0 {
            for layer in layers.iter().skip(1) {
                align_layer(layer, &mut x, widths, &pred, &gap_between);
            }
        } else {
            for layer in layers.iter().rev().skip(1) {
                align_layer(layer, &mut x, widths, &succ, &gap_between);
            }
        }
    }

    let min_x = x.iter().copied().fold(f32::INFINITY, f32::min);
    let shift = if min_x.is_finite() {
        LEFT_MARGIN - min_x
    } else {
        LEFT_MARGIN
    };
    for val in &mut x {
        *val += shift;
    }
    x
}

fn align_layer<F>(
    layer: &[usize],
    x: &mut [f32],
    widths: &[f32],
    neighbors: &[Vec<usize>],
    gap_between: &F,
) where
    F: Fn(usize, usize) -> f32,
{
    let len = layer.len();
    for (i, &v) in layer.iter().enumerate() {
        let mut centers: Vec<f32> = neighbors[v]
            .iter()
            .map(|&n| x[n] + widths[n] * 0.5)
            .collect();
        if centers.is_empty() {
            continue;
        }
        centers.sort_by(|a, b| a.total_cmp(b));
        let mid = centers.len() / 2;
        let target_cx = if centers.len() % 2 == 1 {
            centers[mid]
        } else {
            (centers[mid - 1] + centers[mid]) * 0.5
        };
        let desired_x = target_cx - widths[v] * 0.5;
        let min_x = if i > 0 {
            let prev = layer[i - 1];
            x[prev] + widths[prev] + gap_between(prev, v)
        } else {
            f32::NEG_INFINITY
        };
        let max_x = if i + 1 < len {
            let next = layer[i + 1];
            x[next] - gap_between(v, next) - widths[v]
        } else {
            f32::INFINITY
        };
        if min_x <= max_x {
            x[v] = desired_x.clamp(min_x, max_x);
        }
    }
}

fn assign_back_edge_lanes(back_edges: &[(usize, usize, usize)], ranks: &[usize]) -> Vec<usize> {
    let mut ordered: Vec<(usize, usize, usize)> = back_edges
        .iter()
        .enumerate()
        .map(|(i, &(_, f, t))| (i, ranks[f].min(ranks[t]), ranks[f].max(ranks[t])))
        .collect();
    ordered.sort_by_key(|t| (t.1, t.2));

    let mut lanes = vec![0usize; back_edges.len()];
    let mut lane_ends: Vec<usize> = Vec::new();
    for (orig_pos, lo, hi) in ordered {
        let mut chosen = None;
        for (lane, end_r) in lane_ends.iter_mut().enumerate() {
            if *end_r < lo {
                *end_r = hi;
                chosen = Some(lane);
                break;
            }
        }
        let lane = chosen.unwrap_or_else(|| {
            let l = lane_ends.len();
            lane_ends.push(hi);
            l
        });
        lanes[orig_pos] = lane;
    }
    lanes
}

fn dedup_points(pts: Vec<(f32, f32)>) -> Vec<(f32, f32)> {
    let mut out: Vec<(f32, f32)> = Vec::with_capacity(pts.len());
    for p in pts {
        if let Some(&last) = out.last()
            && (last.0 - p.0).abs() < 0.1
            && (last.1 - p.1).abs() < 0.1
        {
            continue;
        }
        out.push(p);
    }
    out
}

fn count_polyline_node_hits(pts: &[(f32, f32)], nodes: &[LayoutRect]) -> usize {
    let eps = 0.5_f32;
    let mut hits = 0usize;
    for w in pts.windows(2) {
        let (x1, y1) = w[0];
        let (x2, y2) = w[1];
        let seg_min_x = x1.min(x2);
        let seg_max_x = x1.max(x2);
        let seg_min_y = y1.min(y2);
        let seg_max_y = y1.max(y2);
        for node in nodes {
            // Strict interior hit check (endpoints on boundary top/bottom do not count)
            if seg_max_x > node.x + eps
                && seg_min_x < node.right() - eps
                && seg_max_y > node.y + eps
                && seg_min_y < node.bottom() - eps
            {
                hits += 1;
            }
        }
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_analysis::analysis::{GraphEdge, GraphNode};

    #[test]
    fn sugiyama_eliminates_crossings_overlaps_and_back_edge_hits() {
        // Construct a diamond + nested loop where naive node order (1, 2 swapped vs targets 3, 4)
        // creates unnecessary forward crossings unless reordered cleanly.
        let nodes = (0..6)
            .map(|i| GraphNode {
                address: 0x1000 + (i as u64) * 0x10,
                instructions: 0..3,
                rank: match i {
                    0 => 0,
                    1 | 2 => 1,
                    3 | 4 => 2,
                    _ => 3,
                },
            })
            .collect();
        let edges = vec![
            GraphEdge {
                from: 0,
                to: 1,
                kind: EdgeKind::Taken,
            },
            GraphEdge {
                from: 0,
                to: 2,
                kind: EdgeKind::Fallthrough,
            },
            GraphEdge {
                from: 1,
                to: 4,
                kind: EdgeKind::Jump,
            },
            GraphEdge {
                from: 2,
                to: 3,
                kind: EdgeKind::Jump,
            },
            GraphEdge {
                from: 3,
                to: 5,
                kind: EdgeKind::Jump,
            },
            GraphEdge {
                from: 4,
                to: 5,
                kind: EdgeKind::Jump,
            },
            GraphEdge {
                from: 5,
                to: 0,
                kind: EdgeKind::Taken,
            },
        ];
        let graph = Graph { nodes, edges };
        let heights = vec![64.0; 6];
        let layout = compute_sugiyama_layout(&graph, &heights, &LayoutConfig::default());
        assert_eq!(layout.metrics.overlap_count, 0);
        assert_eq!(layout.metrics.back_edge_node_intersections, 0);
        assert_eq!(layout.metrics.back_edge_count, 1);
        assert!(layout.metrics.naive_crossings >= 1);
        assert_eq!(layout.metrics.sugiyama_crossings, 0);
    }
}

#![forbid(unsafe_code)]

use std::path::Path;
use std::process::Command;
use zeus_analysis::analysis::Graph;
use zeus_analysis::document::Document;
use zeus_ui::cfg_layout::{LayoutConfig, compute_sugiyama_layout};

#[cfg(unix)]
#[test]
fn sugiyama_real_gcc_o2_complex_cfg_and_headless_ui() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src_path = dir.path().join("complex_fsm.c");
    let bin_path = dir.path().join("complex_fsm");

    let c_code = r#"
#include <stdint.h>
#include <stdio.h>

__attribute__((noinline))
uint64_t complex_fsm_dispatch(const uint8_t *buf, size_t len, uint64_t seed) {
    uint64_t acc = seed ^ 0x9E3779B97F4A7C15ULL;
    uint32_t state = 0;
    for (size_t i = 0; i < len; ++i) {
        uint8_t b = buf[i];
        switch (state & 7u) {
            case 0:
                if (b == 0xAA) state = 1;
                else if (b == 0x55) state = 2;
                else if ((b & 0xF) == 0x3) { acc += b * 17u; state = 4; }
                else { acc ^= b; }
                break;
            case 1:
                if (b > 128) {
                    for (uint32_t k = 0; k < (b & 7u) + 1u; ++k) {
                        acc = (acc << 3) | (acc >> 61);
                        if ((acc & 0x3u) == 0) acc ^= 0x1111u;
                    }
                    state = 3;
                } else if (b == 0) {
                    state = 5;
                } else {
                    acc -= b;
                    state = 2;
                }
                break;
            case 2:
                if ((b ^ acc) & 1u) state = 4;
                else if (b < 32) state = 6;
                else state = 0;
                acc = acc * 0x100000001b3ULL ^ b;
                break;
            case 3:
                if (b == 0xFF) return acc ^ 0xDEAD;
                if (b == 0xFE) state = 7;
                else state = (uint32_t)(b % 5u);
                break;
            case 4:
                while (b > 10) {
                    acc += b;
                    b >>= 1;
                    if ((acc & 7u) == 5u) break;
                }
                state = (b & 1u) ? 5 : 1;
                break;
            case 5:
                if (acc > 0x100000ULL) acc ^= (acc >> 13);
                else acc += 0x4242u;
                state = (b == 0x7F) ? 7 : 6;
                break;
            case 6:
                if (b & 0x80) { acc += 77u; state = 0; }
                else if (b & 0x40) { acc -= 33u; state = 3; }
                else { acc ^= 99u; state = 2; }
                break;
            case 7:
                if (i + 1 < len && buf[i + 1] == b) {
                    acc ^= 0xCAFEBABEULL;
                    i++;
                    state = 0;
                } else {
                    acc += i;
                    state = 4;
                }
                break;
        }
    }
    return acc ^ state;
}

int main(void) {
    uint8_t msg[32] = {0xAA, 0x90, 0xFF, 0x55, 0x12, 0x7F, 0x10, 0x10};
    printf("%llx\n", (unsigned long long)complex_fsm_dispatch(msg, 32, 42));
    return 0;
}
"#;
    std::fs::write(&src_path, c_code).expect("write C source");
    let status = Command::new("gcc")
        .args([
            "-O2",
            src_path.to_str().unwrap(),
            "-o",
            bin_path.to_str().unwrap(),
        ])
        .status()
        .expect("run gcc -O2");
    assert!(status.success(), "gcc -O2 failed");

    let mut document = Document::open(bin_path.clone(), None, None, None).expect("open elf");
    let func = document
        .analysis
        .functions
        .iter()
        .find(|f| f.name.contains("complex_fsm_dispatch"))
        .cloned()
        .expect("locate complex_fsm_dispatch");
    if document.analysis.is_on_demand() {
        document.analysis.ensure_function_decoded(func.start);
    }
    let graph = Graph::build(&document.analysis, &func).expect("build CFG");
    assert!(
        graph.nodes.len() >= 20,
        "expected complex gcc -O2 CFG with >= 20 basic blocks, got {}",
        graph.nodes.len()
    );

    let metrics = zeus_ui::run_headless_cfg_layout(&bin_path, func.start)
        .expect("run headless UI CFG layout");
    assert_eq!(metrics.overlap_count, 0, "overlapping CFG node rectangles");
    assert_eq!(
        metrics.back_edge_node_intersections, 0,
        "back-edge crossed intermediate node rectangle"
    );
    assert!(metrics.back_edge_count > 0, "loop back-edges must exist");
    assert!(
        metrics.sugiyama_crossings <= metrics.naive_crossings,
        "Sugiyama ({}) should not exceed naive crossings ({})",
        metrics.sugiyama_crossings,
        metrics.naive_crossings
    );
}

#[test]
fn sugiyama_real_usr_bin_tar_complex_cfgs() {
    let tar_path = Path::new("/usr/bin/tar");
    if !tar_path.exists() {
        return;
    }

    let mut document = Document::open(tar_path.to_path_buf(), None, None, None).expect("open tar");
    let fn_starts: Vec<u64> = document
        .analysis
        .functions
        .iter()
        .filter(|f| !f.name.contains("@plt"))
        .map(|f| f.start)
        .take(250)
        .collect();

    let mut complex_graphs = Vec::new();
    for addr in fn_starts {
        if document.analysis.is_on_demand() {
            document.analysis.ensure_function_decoded(addr);
        }
        let Some(func) = document.analysis.function(addr).cloned() else {
            continue;
        };
        let Ok(graph) = Graph::build(&document.analysis, &func) else {
            continue;
        };
        if graph.nodes.len() >= 30 {
            complex_graphs.push((func.start, func.name, graph));
            if complex_graphs.len() >= 10 {
                break;
            }
        }
    }

    assert!(
        !complex_graphs.is_empty(),
        "expected >= 30 basic-block CFGs in /usr/bin/tar"
    );

    let mut total_sugiyama = 0usize;
    let mut total_naive = 0usize;
    let mut largest: Option<(usize, u64)> = None;

    for (addr, name, graph) in &complex_graphs {
        let heights: Vec<f32> = graph
            .nodes
            .iter()
            .map(|n| 26.0 + 16.0 * n.instructions.len() as f32 + 5.0)
            .collect();
        let layout = compute_sugiyama_layout(graph, &heights, &LayoutConfig::default());
        assert_eq!(
            layout.metrics.overlap_count, 0,
            "node overlap in /usr/bin/tar fn {name} (0x{addr:X})"
        );
        assert_eq!(
            layout.metrics.back_edge_node_intersections, 0,
            "back-edge node hit in /usr/bin/tar fn {name} (0x{addr:X})"
        );
        assert!(
            layout.metrics.sugiyama_crossings <= layout.metrics.naive_crossings,
            "Sugiyama ({}) > naive ({}) in {name}",
            layout.metrics.sugiyama_crossings,
            layout.metrics.naive_crossings
        );
        total_sugiyama += layout.metrics.sugiyama_crossings;
        total_naive += layout.metrics.naive_crossings;
        if largest.is_none_or(|(best_n, _)| graph.nodes.len() > best_n) {
            largest = Some((graph.nodes.len(), *addr));
        }
    }

    eprintln!(
        "X9 /usr/bin/tar Sugiyama across {} complex CFGs: sugiyama_crossings={}, naive_crossings={}",
        complex_graphs.len(),
        total_sugiyama,
        total_naive
    );
    assert!(
        total_sugiyama < total_naive,
        "expected strict crossing reduction across /usr/bin/tar CFGs (sugiyama={total_sugiyama}, naive={total_naive})"
    );

    let (_, largest_va) = largest.unwrap();
    let ui_metrics = zeus_ui::run_headless_cfg_layout(tar_path, largest_va)
        .expect("headless UI layout on largest /usr/bin/tar CFG");
    assert_eq!(ui_metrics.overlap_count, 0);
    assert_eq!(ui_metrics.back_edge_node_intersections, 0);
}

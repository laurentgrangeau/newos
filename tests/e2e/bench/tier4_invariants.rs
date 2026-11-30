//! Tier 4 checks on the numbers recorded in `BENCHMARK_RESULTS.md`:
//! 1. The recorded post-optimization kernel figures are lower than the recorded baseline.
//! 2. The recorded post-optimization shell figures are lower than the recorded baseline.
//! 3. The recorded post-optimization IPC counts are lower than the recorded baseline.
//!
//! These read a hand-maintained document. They measure nothing and cannot detect a
//! performance regression in the code; they only keep the document consistent with what
//! it claims. Fresh measurements come from `cargo xtask bench-check`.

use std::fs;

use crate::bench_parser::{
    parse_benchmark_results_md, verify_ipc_reduced, verify_kernel_faster, verify_shell_faster,
};

fn load_baseline_and_post_opt() -> (
    std::collections::BTreeMap<String, f64>,
    std::collections::BTreeMap<String, f64>,
) {
    let content = fs::read_to_string(crate::workspace_root().join("BENCHMARK_RESULTS.md"))
        .expect("BENCHMARK_RESULTS.md must exist with baseline and post-optimization results");
    let report = parse_benchmark_results_md(&content)
        .unwrap_or_else(|e| panic!("failed to parse BENCHMARK_RESULTS.md: {e}"));
    let post = report
        .post_opt
        .expect("BENCHMARK_RESULTS.md must contain post-optimization measurements");
    (report.baseline, post)
}

#[test]
fn tier4_recorded_results_claim_kernel_faster_than_baseline() {
    let (baseline, post_opt) = load_baseline_and_post_opt();
    verify_kernel_faster(&baseline, &post_opt)
        .unwrap_or_else(|e| panic!("Recorded results inconsistent (faster kernel): {e}"));
}

#[test]
fn tier4_recorded_results_claim_shell_faster_than_baseline() {
    let (baseline, post_opt) = load_baseline_and_post_opt();
    verify_shell_faster(&baseline, &post_opt)
        .unwrap_or_else(|e| panic!("Recorded results inconsistent (faster shell): {e}"));
}

#[test]
fn tier4_recorded_results_claim_ipc_consumption_reduced() {
    let (baseline, post_opt) = load_baseline_and_post_opt();
    verify_ipc_reduced(&baseline, &post_opt)
        .unwrap_or_else(|e| panic!("Recorded results inconsistent (reduced IPC): {e}"));
}

//! Standalone `sysopt-probe` CLI utility.
//!
//! Any app (Rust, Python, Go, Node, shell) can invoke `sysopt-probe --path <dir> --json`
//! to obtain a live hardware profile and adaptive execution plan for the current host.

use std::path::PathBuf;
use sysopt::{OptimizationReport, PlanOverrides, WorkloadKind};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut input_path = PathBuf::from(".");
    let mut output_path: Option<PathBuf> = None;
    let mut as_json = false;
    let mut workload = WorkloadKind::MixedPipeline;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => as_json = true,
            "--path" | "-i" => {
                if let Some(p) = args.get(i + 1) {
                    input_path = PathBuf::from(p);
                    i += 1;
                }
            }
            "--out" | "-o" => {
                if let Some(p) = args.get(i + 1) {
                    output_path = Some(PathBuf::from(p));
                    i += 1;
                }
            }
            "--workload" | "-w" => {
                if let Some(w) = args.get(i + 1) {
                    workload = match w.as_str() {
                        "compression" => WorkloadKind::CompressionHeavy,
                        "image" => WorkloadKind::ImageProcessing,
                        "io" => WorkloadKind::StreamingIo,
                        "compute" => WorkloadKind::ComputeBound,
                        _ => WorkloadKind::MixedPipeline,
                    };
                    i += 1;
                }
            }
            "--help" | "-h" => {
                println!("Usage: sysopt-probe [--path <dir>] [--out <dir>] [--workload mixed|compression|image|io|compute] [--json]");
                return;
            }
            _ => {}
        }
        i += 1;
    }

    let out_p = output_path.unwrap_or_else(|| input_path.clone());
    let report = OptimizationReport::detect_and_plan(
        &input_path,
        &out_p,
        workload,
        &PlanOverrides::default(),
    );

    if as_json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
        return;
    }

    let p = &report.profile;
    let pl = &report.plan;
    println!("=== sysopt Hardware Profile ({}) ===", p.hostname);
    println!(
        "CPU:     {} ({}c / {}t, SIMD: {}, features: {})",
        p.cpu.model_name,
        p.cpu.physical_cores,
        p.cpu.logical_cores,
        p.cpu.simd_tier.as_str(),
        if p.cpu.simd_features.is_empty() {
            "none".to_string()
        } else {
            p.cpu.simd_features.join(", ")
        }
    );
    println!(
        "Memory:  {:.2} GiB avail / {:.2} GiB total (pressure: {}, zram: {})",
        p.memory.available_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
        p.memory.total_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
        p.memory.pressure.as_str(),
        p.memory.has_zram
    );
    println!(
        "Input:   {} ({}, mount {}, dev {:?})",
        p.input_storage.probed_path,
        p.input_storage.class.as_str(),
        p.input_storage.mount_point,
        p.input_storage.block_device
    );
    println!(
        "Output:  {} ({}, mount {}, dev {:?})",
        p.output_storage.probed_path,
        p.output_storage.class.as_str(),
        p.output_storage.mount_point,
        p.output_storage.block_device
    );
    println!("GPU:     {}", p.gpu.offload_reason);
    println!("\n=== Adaptive Execution Plan ({:?}) ===", pl.workload);
    println!(
        "Threads: {} | I/O Concurrency: {} ({})",
        pl.compute_threads,
        pl.io_concurrency,
        pl.io_strategy.as_str()
    );
    println!(
        "Budget:  {:.2} GiB | L2 Stripe: {} KiB | Deflate Level: {}",
        pl.memory_budget_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
        pl.stripe_bytes / 1024,
        pl.compression_level
    );
    println!("Rationale:");
    for line in &pl.rationale {
        println!("  - {line}");
    }
}

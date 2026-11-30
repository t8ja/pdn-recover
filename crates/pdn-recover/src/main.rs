//! `pdn-recover` (v2.0) — Native Rust Forensic Recovery & Binary Repair CLI for Paint.NET (`.pdn`) files.
//! Powered by the reusable `sysopt` adaptive hardware optimization engine.
//!
//! Co-authored by **t8ja** & **Neon**.

use clap::{Parser, ValueEnum};
use comfy_table::{presets::UTF8_FULL, Cell, Color, Table};
use indicatif::{ProgressBar, ProgressStyle};
use pdn_recover::benchmark::run_synthetic_benchmark;
use pdn_recover::blend::BlendMode;
use pdn_recover::export::generate_compat_test_pdn;
use pdn_recover::pipeline::{
    discover_targets_with_suffix, process_batch, OutputMode, PdnRecoveryReport, RecoveryOptions,
    DEFAULT_REPAIRED_SUFFIX,
};
use pdn_recover::template::{load_embedded_template, load_reference_template};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use sysopt::{IoStrategy, OptimizationReport, PlanOverrides, WorkloadKind};

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliOutputMode {
    All,
    Pdn,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliIoMode {
    Auto,
    Sequential,
    Bounded,
    Parallel,
}

#[derive(Parser, Debug)]
#[command(
    name = "pdn-recover",
    version,
    about = "Forensic recovery, blend-mode extraction, and high-performance binary repair tool for Paint.NET (.pdn) files.",
    long_about = "Native Rust rewrite of pdn-recover powered by `sysopt` adaptive hardware detection (CPU/SIMD, RAM/zram, NVMe/SSD/HDD, and GPU VRAM contention awareness).\nCo-authored by t8ja & Neon."
)]
struct Cli {
    /// Single .pdn file OR a directory of .pdn files.
    target: Option<PathBuf>,

    /// Destination directory for recovered output [default: ./pdn_recovered_output].
    #[arg(short = 'o', long = "output-dir", conflicts_with = "in_place")]
    output_dir: Option<PathBuf>,

    /// Repair .pdn files directly in each source file's own directory (recursively for trees; defaults to --pdn-only).
    #[arg(long = "in-place", conflicts_with = "output_dir")]
    in_place: bool,

    /// Omit the "_repaired" filename suffix (writes <name>.pdn; with --in-place, atomically replaces originals after self-audit passes).
    #[arg(long = "no-suffix", conflicts_with = "suffix")]
    no_suffix: bool,

    /// Custom suffix appended before .pdn [default: _repaired] (pass "" or use --no-suffix to omit).
    #[arg(long = "suffix", conflicts_with = "no_suffix")]
    suffix: Option<String>,

    /// Optional healthy .pdn file to override the embedded Paint.NET v3.5.11 NRBF schema.
    #[arg(long = "ref")]
    ref_path: Option<PathBuf>,

    /// Generate a 3-layer test .pdn (Normal, Multiply, Overlay) using the embedded or --ref template.
    #[arg(long = "test-compat")]
    test_compat: bool,

    /// Export all formats (.pdn, .ora, .png, .json) or only repaired .pdn files [default: all, or pdn with --in-place].
    #[arg(long = "output-mode", value_enum)]
    output_mode: Option<CliOutputMode>,

    /// Shorthand for --output-mode pdn (writes ONLY repaired .pdn files).
    #[arg(long = "pdn-only")]
    pdn_only: bool,

    /// Prefer keeping the source file's original NRBF bytes if intact instead of rebuilding from template.
    #[arg(long = "keep-orig-nrbf")]
    keep_orig_nrbf: bool,

    /// When target is a directory, only scan top-level .pdn files.
    #[arg(long = "no-recursive")]
    no_recursive: bool,

    /// Print detailed layer blend audit per file.
    #[arg(long = "diag")]
    diag: bool,

    /// Inspect and audit without writing output files.
    #[arg(long = "inspect")]
    inspect: bool,

    /// Print auto-detected hardware profile and adaptive execution plan (from `sysopt`).
    #[arg(long = "sysinfo")]
    sysinfo: bool,

    /// Emit --sysinfo output as machine-readable JSON.
    #[arg(long = "json")]
    json: bool,

    /// Run built-in synthetic 2048x2048 x 6-layer corruption recovery benchmark.
    #[arg(long = "benchmark")]
    benchmark: bool,

    /// Override auto-detected compute worker threads.
    #[arg(long = "threads")]
    threads: Option<usize>,

    /// Override auto-detected storage I/O scheduling strategy.
    #[arg(long = "io-mode", value_enum, default_value_t = CliIoMode::Auto)]
    io_mode: CliIoMode,

    /// Override auto-detected safe working-set memory ceiling in MiB.
    #[arg(long = "memory-budget-mb")]
    memory_budget_mb: Option<u64>,

    /// Override GZip compression level (1..=12, libdeflate).
    #[arg(long = "compression-level")]
    compression_level: Option<u32>,
}

fn print_sysinfo(opt: &OptimizationReport, as_json: bool) {
    if as_json {
        println!("{}", serde_json::to_string_pretty(opt).unwrap());
        return;
    }
    let p = &opt.profile;
    let pl = &opt.plan;
    let mut t = Table::new();
    t.load_preset(UTF8_FULL);
    t.set_header(vec!["Subsystem", "Detected Telemetry & Adaptive Decision"]);
    t.add_row(vec!["Host / OS", &format!("{} — {}", p.hostname, p.os)]);
    t.add_row(vec![
        "CPU & SIMD",
        &format!(
            "{} ({}c / {}t) | SIMD: {} | L2: {} KiB, L3: {} MiB",
            p.cpu.model_name,
            p.cpu.physical_cores,
            p.cpu.logical_cores,
            p.cpu.simd_tier.as_str(),
            p.cpu.l2_cache_bytes.unwrap_or(0) / 1024,
            p.cpu.l3_cache_bytes.unwrap_or(0) / (1024 * 1024),
        ),
    ]);
    t.add_row(vec![
        "RAM / Swap",
        &format!(
            "{:.2} GiB avail / {:.2} GiB total (pressure: {}, zram: {}) -> Budget: {:.2} GiB",
            p.memory.available_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
            p.memory.total_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
            p.memory.pressure.as_str(),
            if p.memory.has_zram { "yes" } else { "no" },
            pl.memory_budget_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
        ),
    ]);
    t.add_row(vec![
        "Input Storage",
        &format!(
            "{} ({}, dev: {:?}, model: {:?})",
            p.input_storage.mount_point,
            p.input_storage.class.as_str(),
            p.input_storage.block_device,
            p.input_storage.device_model,
        ),
    ]);
    t.add_row(vec![
        "Output Storage",
        &format!(
            "{} ({}, dev: {:?})",
            p.output_storage.mount_point,
            p.output_storage.class.as_str(),
            p.output_storage.block_device,
        ),
    ]);
    t.add_row(vec!["GPU Policy", &p.gpu.offload_reason]);
    t.add_row(vec![
        "Execution Plan",
        &format!(
            "Workers: {} | File I/O Concurrency: {} ({}) | Deflate Lvl: {} | L2 Stripe: {} KiB",
            pl.compute_threads,
            pl.io_concurrency,
            pl.io_strategy.as_str(),
            pl.compression_level,
            pl.stripe_bytes / 1024,
        ),
    ]);
    println!("{t}");
}

fn print_diag(r: &PdnRecoveryReport) {
    println!("\n=== PDN Recovery Diagnostics (v2.0 Rust) ===");
    println!(
        "File:           {} ({} B) [{:.1} ms]",
        r.source_path.display(),
        r.file_size,
        r.elapsed_ms
    );
    println!(
        "Canvas:         {}x{} | XML Layers: {} | Magic: {} | HeaderLen: {}",
        r.width,
        r.height,
        r.expected_layers,
        if r.magic_intact { "OK" } else { "CARVED" },
        if r.header_len_intact {
            "OK"
        } else {
            "REPAIRED"
        }
    );
    if r.nrbf_ok {
        println!(
            "Source NRBF:    INTACT (0x{:X} -> 0x{:X})",
            r.nrbf_start_offset.unwrap_or(0),
            r.nrbf_end_offset.unwrap_or(0)
        );
    } else {
        println!(
            "Source NRBF:    DAMAGED at 0x{:X}: {}",
            r.nrbf_error_offset.unwrap_or(0),
            r.nrbf_error
        );
    }
    println!(
        "Build Strategy: {} | Self-Audit: {}",
        r.pdn_build_strategy,
        if r.self_audit_verified {
            "PASS".to_string()
        } else if r.self_audit_error.is_empty() {
            "-".to_string()
        } else {
            format!("FAIL ({})", r.self_audit_error)
        }
    );
    if let Some(ref err) = r.error {
        println!("Error:          {err}");
    }
    if !r.layers.is_empty() {
        let mut lt = Table::new();
        lt.load_preset(UTF8_FULL);
        lt.set_header(vec![
            "#",
            "Name",
            "Extracted Blend",
            "Source Engine",
            "Written in PDN",
            "Opacity",
            "Chunks (OK/Salv/Miss)",
        ]);
        for l in &r.layers {
            lt.add_row(vec![
                Cell::new(l.index),
                Cell::new(&l.name).fg(Color::Cyan),
                Cell::new(l.blend_mode.as_str()).fg(Color::Magenta),
                Cell::new(&l.blend_source),
                Cell::new(&l.written_blend_mode).fg(Color::Green),
                Cell::new(format!("{}/255", l.opacity)),
                Cell::new(format!(
                    "{}/{}/{}",
                    l.intact_chunks, l.salvaged_chunks, l.missing_chunks
                )),
            ]);
        }
        println!("{lt}");
    }
}

fn print_batch_summary(reports: &[PdnRecoveryReport], base_root: &Path) {
    let mut t = Table::new();
    t.load_preset(UTF8_FULL);
    t.set_header(vec![
        "File",
        "Canvas",
        "Strategy",
        "Non-Normal Blends",
        "Chunks (OK/Salv/Miss)",
        "Audit",
        "Time",
        "Output",
    ]);

    for r in reports {
        let dims = if r.width > 0 {
            format!("{}x{}", r.width, r.height)
        } else {
            "Unknown".to_string()
        };
        let modes: BTreeSet<&str> = r
            .layers
            .iter()
            .filter(|l| l.blend_mode != BlendMode::Normal)
            .map(|l| l.blend_mode.as_str())
            .collect();
        let mode_str = if !modes.is_empty() {
            modes.into_iter().collect::<Vec<_>>().join(", ")
        } else if !r.layers.is_empty() {
            "Normal only".to_string()
        } else {
            "-".to_string()
        };
        let ok_c: usize = r.layers.iter().map(|l| l.intact_chunks).sum();
        let salv_c: usize = r.layers.iter().map(|l| l.salvaged_chunks).sum();
        let miss_c: usize = r.layers.iter().map(|l| l.missing_chunks).sum();
        let audit = if r.self_audit_verified {
            "PASS"
        } else {
            "FAIL"
        };
        let out_name = r
            .repaired_pdn_path
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "None".to_string());
        let display_src = r
            .source_path
            .strip_prefix(base_root)
            .ok()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| {
                r.source_path
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_default()
            });

        t.add_row(vec![
            Cell::new(display_src).fg(Color::Cyan),
            Cell::new(dims),
            Cell::new(&r.pdn_build_strategy),
            Cell::new(mode_str).fg(Color::Magenta),
            Cell::new(format!("{ok_c}/{salv_c}/{miss_c}")),
            Cell::new(audit).fg(if r.self_audit_verified {
                Color::Green
            } else {
                Color::Red
            }),
            Cell::new(format!("{:.0} ms", r.elapsed_ms)),
            Cell::new(out_name).fg(Color::Green),
        ]);
    }
    println!("{t}");

    let verified = reports.iter().filter(|r| r.self_audit_verified).count();
    let failed = reports.len().saturating_sub(verified);
    println!(
        "Processed {} file(s): {} verified, {} failed/unrepaired.",
        reports.len(),
        verified,
        failed
    );
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("Error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> anyhow::Result<ExitCode> {
    let cli = Cli::parse();

    let repaired_suffix: String = if cli.no_suffix {
        String::new()
    } else {
        cli.suffix
            .clone()
            .unwrap_or_else(|| DEFAULT_REPAIRED_SUFFIX.to_string())
    };
    if repaired_suffix.contains('/') || repaired_suffix.contains('\\') {
        anyhow::bail!("--suffix must not contain path separators ('/' or '\\\\').");
    }

    let probe_in = cli.target.as_deref().unwrap_or_else(|| Path::new("."));
    let effective_out_dir: PathBuf = if cli.in_place {
        match cli.target.as_deref() {
            Some(t) if t.is_dir() => t.to_path_buf(),
            Some(t) => t
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf(),
            None => PathBuf::from("."),
        }
    } else {
        cli.output_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from("./pdn_recovered_output"))
    };

    let overrides = PlanOverrides {
        threads: cli.threads,
        io_strategy: match cli.io_mode {
            CliIoMode::Auto => None,
            CliIoMode::Sequential => Some(IoStrategy::Sequential),
            CliIoMode::Bounded => Some(IoStrategy::BoundedParallel),
            CliIoMode::Parallel => Some(IoStrategy::Parallel),
        },
        memory_budget_mb: cli.memory_budget_mb,
        compression_level: cli.compression_level,
    };

    let opt = OptimizationReport::detect_and_plan(
        probe_in,
        &effective_out_dir,
        WorkloadKind::MixedPipeline,
        &overrides,
    );

    // Configure global Rayon pool once from sysopt's computed worker thread count
    let _ = rayon::ThreadPoolBuilder::new()
        .num_threads(opt.plan.compute_threads)
        .build_global();

    if cli.sysinfo && cli.target.is_none() && !cli.benchmark && !cli.test_compat {
        print_sysinfo(&opt, cli.json);
        return Ok(ExitCode::SUCCESS);
    }

    if cli.sysinfo {
        print_sysinfo(&opt, cli.json);
    }

    let ref_tpl = match &cli.ref_path {
        Some(p) => load_reference_template(p)?,
        None => load_embedded_template()?,
    };

    if cli.benchmark {
        run_synthetic_benchmark(&ref_tpl, &opt.plan)?;
        return Ok(ExitCode::SUCCESS);
    }

    if cli.test_compat {
        let (out_path, modes) =
            generate_compat_test_pdn(&ref_tpl, &effective_out_dir, opt.plan.compression_level)?;
        println!(
            "Generated {} using template: {}\nSelf-audit read back blend modes: {:?}",
            out_path.display(),
            ref_tpl.source_label,
            modes
        );
        return Ok(ExitCode::SUCCESS);
    }

    let Some(target) = cli.target else {
        println!("No target specified. Run `pdn-recover --help` for usage, or `--sysinfo` / `--benchmark`.");
        return Ok(ExitCode::SUCCESS);
    };

    if !target.exists() {
        eprintln!("Error: Target '{}' does not exist.", target.display());
        return Ok(ExitCode::FAILURE);
    }

    let skip_suffix = (!repaired_suffix.is_empty()).then_some(repaired_suffix.as_str());
    let (base_root, targets) =
        discover_targets_with_suffix(&target, !cli.no_recursive, skip_suffix);
    if targets.is_empty() {
        println!("No .pdn files found in '{}'.", target.display());
        return Ok(ExitCode::SUCCESS);
    }

    if !cli.inspect && !cli.in_place {
        std::fs::create_dir_all(&effective_out_dir)?;
    }

    let out_mode = if cli.pdn_only {
        OutputMode::PdnOnly
    } else {
        match cli.output_mode {
            Some(CliOutputMode::All) => OutputMode::All,
            Some(CliOutputMode::Pdn) => OutputMode::PdnOnly,
            None if cli.in_place => OutputMode::PdnOnly,
            None => OutputMode::All,
        }
    };

    let pb = ProgressBar::new(targets.len() as u64);
    pb.set_style(
        ProgressStyle::with_template(
            "{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {pos}/{len} ({msg})",
        )
        .unwrap()
        .progress_chars("=>-"),
    );

    let opts = RecoveryOptions {
        output_mode: out_mode,
        ref_tpl: &ref_tpl,
        keep_orig_nrbf: cli.keep_orig_nrbf,
        inspect_only: cli.inspect,
        plan: &opt.plan,
        repaired_suffix: &repaired_suffix,
    };

    let reports = process_batch(
        &targets,
        &base_root,
        target.is_dir(),
        &effective_out_dir,
        &opts,
        |rep| {
            if let Some(name) = rep.source_path.file_name() {
                pb.set_message(name.to_string_lossy().to_string());
            }
            pb.inc(1);
        },
    );
    pb.finish_and_clear();

    if cli.diag || reports.len() == 1 {
        for r in &reports {
            print_diag(r);
        }
    } else {
        print_batch_summary(&reports, &base_root);
    }

    Ok(ExitCode::SUCCESS)
}

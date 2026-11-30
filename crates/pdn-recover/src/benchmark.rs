//! Built-in synthetic multi-layer corruption & recovery throughput benchmark.

use crate::blend::BlendMode;
use crate::composite::composite_rgba_layers;
use crate::export::{encode_deferred_pixel_blocks, write_pdn_file};
use crate::nrbf::{synthesize_nrbf_from_template, ReferenceTemplate, SynthLayerSpec};
use crate::pipeline::{process_pdn_file, OutputMode, RecoveryOptions, DEFAULT_REPAIRED_SUFFIX};
use crate::salvage::LayerRecovery;
use crate::xml_header::build_clean_xml_header;
use std::path::Path;
use std::time::Instant;
use sysopt::ExecutionPlan;

/// Run a realistic corrupted multi-layer `.pdn` recovery benchmark (2048×2048 × 6 layers = 96 MiB raw RGBA).
pub fn run_synthetic_benchmark(
    tpl: &ReferenceTemplate,
    plan: &ExecutionPlan,
) -> anyhow::Result<()> {
    let tmp = std::env::temp_dir().join(format!("pdn_recover_bench_{}", std::process::id()));
    std::fs::create_dir_all(&tmp)?;

    let (w, h) = (2048u32, 2048u32);
    let num_layers = 6usize;
    let modes = [
        BlendMode::Normal,
        BlendMode::Multiply,
        BlendMode::Overlay,
        BlendMode::Screen,
        BlendMode::ColorDodge,
        BlendMode::Difference,
    ];

    println!(
        "Generating synthetic {}x{} x {} layers ({:.1} MiB uncompressed RGBA) corrupted .pdn...",
        w,
        h,
        num_layers,
        (w as f64 * h as f64 * 4.0 * num_layers as f64) / (1024.0 * 1024.0)
    );

    let mut rgba_layers = Vec::with_capacity(num_layers);
    let mut metas = Vec::with_capacity(num_layers);
    for (l, &mode) in modes.iter().enumerate().take(num_layers) {
        let mut buf = vec![0u8; (w * h * 4) as usize];
        for y in 0..h {
            for x in 0..w {
                let off = ((y * w + x) * 4) as usize;
                let v =
                    ((x.wrapping_mul(3 + l as u32) ^ y.wrapping_mul(5 + l as u32)) & 0xFF) as u8;
                buf[off] = v;
                buf[off + 1] = ((x + y + (l as u32 * 40)) & 0xFF) as u8;
                buf[off + 2] = (255u32.saturating_sub(v as u32)) as u8;
                buf[off + 3] = if l == 0 { 255 } else { 200 };
            }
        }
        rgba_layers.push(buf);
        metas.push(LayerRecovery {
            index: l,
            name: format!("Bench Layer {l}"),
            width: w,
            height: h,
            opacity: if l == 0 { 255 } else { 215 },
            visible: true,
            is_background: l == 0,
            blend_mode: mode,
            blend_source: "synth".into(),
            written_blend_mode: "-".into(),
            chunk_size: tpl.chunk_size,
            format_version: 0,
            header_offset: None,
            chunks: Default::default(),
            intact_chunks: 0,
            salvaged_chunks: 0,
            missing_chunks: 0,
        });
    }

    let comp = composite_rgba_layers(
        &rgba_layers,
        &metas,
        w,
        h,
        plan.optimal_stripe_rows(w as usize),
    );
    let xml = build_clean_xml_header(w, h, num_layers, &comp)?;
    let specs: Vec<SynthLayerSpec> = metas
        .iter()
        .map(|m| SynthLayerSpec {
            name: m.name.clone(),
            visible: m.visible,
            is_background: m.is_background,
            opacity: m.opacity,
            blend_mode: m.blend_mode,
        })
        .collect();
    let nrbf = synthesize_nrbf_from_template(w, h, &specs, tpl)?;
    let deferred = encode_deferred_pixel_blocks(
        &rgba_layers,
        &metas,
        num_layers,
        &[],
        w,
        h,
        Some(tpl.chunk_size),
        plan.compression_level,
    )?;

    let seed_path = tmp.join("bench_clean.pdn");
    write_pdn_file(
        &seed_path,
        &xml,
        &tpl.body_prefix,
        &nrbf,
        &deferred,
        false,
        plan.compression_level,
    )?;

    // Inject realistic corruption (broken 24-bit XML length prefix + truncated tail)
    let mut raw = std::fs::read(&seed_path)?;
    let orig_len = (raw[4] as usize) | ((raw[5] as usize) << 8) | ((raw[6] as usize) << 16);
    let bad_len = (orig_len + 777) & 0xFF_FFFF;
    raw[4] = (bad_len & 0xFF) as u8;
    raw[5] = ((bad_len >> 8) & 0xFF) as u8;
    raw[6] = ((bad_len >> 16) & 0xFF) as u8;
    raw.truncate(raw.len().saturating_sub(64));

    let corrupt_path = tmp.join("bench_corrupted.pdn");
    std::fs::write(&corrupt_path, &raw)?;

    let out_dir = tmp.join("out");
    let opts = RecoveryOptions {
        output_mode: OutputMode::PdnOnly,
        ref_tpl: tpl,
        keep_orig_nrbf: false,
        inspect_only: false,
        plan,
        repaired_suffix: DEFAULT_REPAIRED_SUFFIX,
    };

    let t0 = Instant::now();
    let rep = process_pdn_file(&corrupt_path, &out_dir, Path::new("."), &opts, None);
    let secs = t0.elapsed().as_secs_f64();

    let raw_mib = (w as f64 * h as f64 * 4.0 * num_layers as f64) / (1024.0 * 1024.0);
    let mpix = (w as f64 * h as f64 * num_layers as f64) / 1_000_000.0;
    println!(
        "\nBenchmark complete ({} threads, SIMD: {}):",
        plan.compute_threads,
        plan.simd_tier.as_str()
    );
    println!(
        "  File size:        {:.2} MiB -> Repaired OK (self-audit: {})",
        raw.len() as f64 / (1024.0 * 1024.0),
        rep.self_audit_verified
    );
    println!("  Elapsed:          {:.1} ms", secs * 1000.0);
    println!(
        "  Throughput:       {:.1} MiB/s uncompressed RGBA ({:.1} MPix/s)",
        raw_mib / secs,
        mpix / secs
    );
    println!(
        "  Blend modes:      {:?}",
        rep.layers
            .iter()
            .map(|l| l.written_blend_mode.as_str())
            .collect::<Vec<_>>()
    );

    let _ = std::fs::remove_dir_all(&tmp);
    Ok(())
}

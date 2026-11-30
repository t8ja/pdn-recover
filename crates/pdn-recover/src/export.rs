//! Parallel deferred GZip pixel encoder (`libdeflater`), `.pdn` writer + self-audit,
//! OpenRaster `.ora` archive exporter, and parallel PNG/JSON exporter.

use crate::blend::BlendMode;
use crate::composite::composite_rgba_layers;
use crate::nrbf::{
    find_nrbf_start, synthesize_nrbf_from_template, NrbfReader, ReferenceTemplate, SynthLayerSpec,
};
use crate::salvage::{
    inflate_full_body_stream, swizzle_bgra_rgba_inplace, LayerRecovery, DEFAULT_CHUNK_SIZE,
};
use crate::xml_header::{
    build_clean_xml_header, encode_rgba_png, make_thumbnail_rgba, parse_or_carve_xml, PDN_MAGIC,
};
use libdeflater::{CompressionLvl, Compressor};
use rayon::prelude::*;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

/// Encode all deferred layer pixel blocks in parallel using `libdeflater` (SIMD GZip)
/// with per-chunk on-the-fly RGBA -> BGRA SIMD swizzling (zero full-layer copies!).
#[allow(clippy::too_many_arguments)]
pub fn encode_deferred_pixel_blocks(
    rgba_layers: &[Vec<u8>],
    layers_meta: &[LayerRecovery],
    req_blocks: usize,
    fallback_lengths: &[usize],
    width: u32,
    height: u32,
    forced_chunk_size: Option<u32>,
    compression_level: u32,
) -> anyhow::Result<Vec<u8>> {
    let default_cs = forced_chunk_size
        .or_else(|| layers_meta.first().map(|l| l.chunk_size))
        .unwrap_or(DEFAULT_CHUNK_SIZE);
    let lvl = CompressionLvl::new(compression_level.clamp(1, 12) as i32)
        .unwrap_or_else(|_| CompressionLvl::default());

    let layer_byte_len = (width as usize) * (height as usize) * 4;

    // Flatten all (block_idx, chunk_idx) jobs across all layers for maximal CPU saturation
    struct ChunkJob<'a> {
        block_idx: usize,
        chunk_idx: u32,
        rgba_slice: Option<&'a [u8]>,
        zero_len: usize,
    }

    let mut block_chunk_sizes = Vec::with_capacity(req_blocks);
    let mut jobs: Vec<ChunkJob<'_>> = Vec::new();

    for b_idx in 0..req_blocks {
        if b_idx < rgba_layers.len() {
            let cs = forced_chunk_size.unwrap_or_else(|| layers_meta[b_idx].chunk_size) as usize;
            block_chunk_sizes.push(cs as u32);
            let data = rgba_layers[b_idx].as_slice();
            for (c_idx, slice) in data.chunks(cs).enumerate() {
                jobs.push(ChunkJob {
                    block_idx: b_idx,
                    chunk_idx: c_idx as u32,
                    rgba_slice: Some(slice),
                    zero_len: 0,
                });
            }
        } else {
            let cs = default_cs as usize;
            block_chunk_sizes.push(default_cs);
            let exp_len = fallback_lengths
                .get(b_idx)
                .copied()
                .unwrap_or(layer_byte_len);
            let num_chunks = exp_len.div_ceil(cs).max(1);
            for c_idx in 0..num_chunks {
                let start = c_idx * cs;
                let len = (exp_len - start).min(cs);
                jobs.push(ChunkJob {
                    block_idx: b_idx,
                    chunk_idx: c_idx as u32,
                    rgba_slice: None,
                    zero_len: len,
                });
            }
        }
    }

    // Compress every chunk in parallel with reusable thread-local Compressor & scratch BGRA buffer
    let compressed: Vec<(usize, u32, Vec<u8>)> = jobs
        .into_par_iter()
        .map_init(
            || (Compressor::new(lvl), Vec::<u8>::new()),
            |(comp, scratch), job| {
                let src_len = job.rgba_slice.map(|s| s.len()).unwrap_or(job.zero_len);
                scratch.clear();
                if let Some(rgba) = job.rgba_slice {
                    scratch.extend_from_slice(rgba);
                    swizzle_bgra_rgba_inplace(scratch);
                } else {
                    scratch.resize(src_len, 0);
                }
                let max_sz = comp.gzip_compress_bound(scratch.len());
                let mut gz = vec![0u8; max_sz];
                let actual = comp
                    .gzip_compress(scratch, &mut gz)
                    .expect("libdeflater gzip_compress failed");
                gz.truncate(actual);
                (job.block_idx, job.chunk_idx, gz)
            },
        )
        .collect();

    // Group chunks back per block in exact order
    let mut per_block: Vec<Vec<(u32, Vec<u8>)>> = vec![Vec::new(); req_blocks];
    for (b_idx, c_idx, gz) in compressed {
        per_block[b_idx].push((c_idx, gz));
    }

    let total_est: usize = per_block
        .iter()
        .map(|v| 5 + v.iter().map(|(_, g)| 8 + g.len()).sum::<usize>())
        .sum();
    let mut out = Vec::with_capacity(total_est);

    for (b_idx, mut chunks) in per_block.into_iter().enumerate() {
        chunks.sort_by_key(|(c, _)| *c);
        out.push(0u8); // formatVersion = 0 (gzipped chunks)
        out.extend_from_slice(&block_chunk_sizes[b_idx].to_be_bytes());
        for (c_idx, gz) in chunks {
            out.extend_from_slice(&c_idx.to_be_bytes());
            out.extend_from_slice(&(gz.len() as u32).to_be_bytes());
            out.extend_from_slice(&gz);
        }
    }

    Ok(out)
}

/// Write a valid Paint.NET `.pdn` file to disk.
pub fn write_pdn_file(
    out_path: &Path,
    xml_bytes: &[u8],
    body_prefix: &[u8],
    nrbf_payload: &[u8],
    deferred_bytes: &[u8],
    wrap_gzip: bool,
    compression_level: u32,
) -> anyhow::Result<()> {
    let mut writer = BufWriter::new(File::create(out_path)?);
    writer.write_all(PDN_MAGIC)?;
    let xml_len = xml_bytes.len();
    writer.write_all(&[
        (xml_len & 0xFF) as u8,
        ((xml_len >> 8) & 0xFF) as u8,
        ((xml_len >> 16) & 0xFF) as u8,
    ])?;
    writer.write_all(xml_bytes)?;

    if wrap_gzip {
        let mut body = Vec::with_capacity(nrbf_payload.len() + deferred_bytes.len());
        body.extend_from_slice(nrbf_payload);
        body.extend_from_slice(deferred_bytes);
        let lvl = CompressionLvl::new(compression_level.clamp(1, 12) as i32)
            .unwrap_or_else(|_| CompressionLvl::default());
        let mut comp = Compressor::new(lvl);
        let max_sz = comp.gzip_compress_bound(body.len());
        let mut gz = vec![0u8; max_sz];
        let actual = comp
            .gzip_compress(&body, &mut gz)
            .map_err(|e| anyhow::anyhow!("gzip_compress failed: {e:?}"))?;
        writer.write_all(&gz[..actual])?;
    } else {
        writer.write_all(body_prefix)?;
        writer.write_all(nrbf_payload)?;
        writer.write_all(deferred_bytes)?;
    }
    writer.flush()?;
    Ok(())
}

/// Read back and independently audit a newly written `.pdn` file (verifies header, NRBF graph,
/// and exact persisted blend modes per layer).
pub fn verify_written_pdn(pdn_path: &Path) -> anyhow::Result<(u32, u32, Vec<BlendMode>)> {
    let raw = std::fs::read(pdn_path)?;
    let hdr = parse_or_carve_xml(&raw);
    if !hdr.magic_intact || !hdr.header_len_intact || !hdr.xml_recovered {
        anyhow::bail!("Written .pdn failed header integrity check");
    }
    let body_slice = raw.get(hdr.body_offset..).unwrap_or(&[]);
    let is_gz = body_slice.len() >= 2 && body_slice[0] == 0x1F && body_slice[1] == 0x8B;
    let body_owned: Vec<u8>;
    let body: &[u8] = if is_gz {
        body_owned = inflate_full_body_stream(body_slice);
        &body_owned
    } else {
        body_slice
    };
    let nrbf_start = find_nrbf_start(body, 0);
    let mut reader = NrbfReader::new(body, nrbf_start);
    if !reader.parse() {
        anyhow::bail!(
            "Written .pdn NRBF self-audit failed at 0x{:X}: {}",
            reader.error_offset.unwrap_or(0),
            reader.error
        );
    }
    let (w, h, layers, _) = reader.extract_document_info();
    let modes = layers
        .into_iter()
        .map(|l| l.blend_mode.unwrap_or(BlendMode::Normal))
        .collect();
    Ok((w, h, modes))
}

/// Export a layered OpenRaster (`.ora`) archive with parallel PNG encoding across layers.
pub fn export_openraster_ora(
    rgba_layers: &[Vec<u8>],
    layers_meta: &[LayerRecovery],
    composite_rgba: &[u8],
    width: u32,
    height: u32,
    out_path: &Path,
) -> anyhow::Result<()> {
    // Encode all layer PNGs + merged + thumbnail in parallel across CPU cores!
    let encoded_layers: Vec<anyhow::Result<(usize, Vec<u8>)>> = rgba_layers
        .par_iter()
        .enumerate()
        .map(|(idx, rgba)| Ok((idx, encode_rgba_png(rgba, width, height, true)?)))
        .collect();

    let mut layer_pngs = vec![Vec::new(); rgba_layers.len()];
    for res in encoded_layers {
        let (idx, bytes) = res?;
        layer_pngs[idx] = bytes;
    }

    let merged_png = encode_rgba_png(composite_rgba, width, height, true)?;
    let (thumb_rgba, tw, th) = make_thumbnail_rgba(composite_rgba, width, height, 256);
    let thumb_png = encode_rgba_png(&thumb_rgba, tw, th, false)?;

    let file = File::create(out_path)?;
    let mut zip = ZipWriter::new(BufWriter::new(file));
    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);

    zip.start_file("mimetype", opts)?;
    zip.write_all(b"image/openraster")?;

    let mut stack_xml = vec![
        r#"<?xml version="1.0" encoding="UTF-8"?>"#.to_string(),
        format!(r#"<image version="0.0.3" w="{width}" h="{height}">"#),
        "  <stack>".to_string(),
    ];

    for idx in (0..rgba_layers.len()).rev() {
        let meta = &layers_meta[idx];
        let rel_png = format!("data/layer_{idx:03}.png");
        zip.start_file(&rel_png, opts)?;
        zip.write_all(&layer_pngs[idx])?;

        let vis = if meta.visible { "visible" } else { "hidden" };
        let op = meta.opacity as f32 / 255.0;
        let ora_op = meta.blend_mode.to_ora_composite();
        let display_name = if meta.blend_mode.is_ora_unsupported() {
            format!("{} [PDN:{}]", meta.name, meta.blend_mode.as_str())
        } else {
            meta.name.clone()
        };
        let safe_name = display_name
            .replace('&', "&amp;")
            .replace('"', "&quot;")
            .replace('<', "&lt;");
        stack_xml.push(format!(
            r#"    <layer name="{safe_name}" src="{rel_png}" x="0" y="0" opacity="{op:.4}" visibility="{vis}" composite-op="{ora_op}"/>"#
        ));
    }

    stack_xml.push("  </stack>".to_string());
    stack_xml.push("</image>".to_string());
    let stack_str = stack_xml.join("\n");

    zip.start_file("stack.xml", opts)?;
    zip.write_all(stack_str.as_bytes())?;

    zip.start_file("mergedimage.png", opts)?;
    zip.write_all(&merged_png)?;

    zip.start_file("Thumbnails/thumbnail.png", opts)?;
    zip.write_all(&thumb_png)?;

    zip.finish()?;
    Ok(())
}

/// Generate a synthetic 3-layer Paint.NET compatibility test file (`Normal`, `Multiply`, `Overlay`).
pub fn generate_compat_test_pdn(
    tpl: &ReferenceTemplate,
    out_dir: &Path,
    compression_level: u32,
) -> anyhow::Result<(std::path::PathBuf, Vec<BlendMode>)> {
    std::fs::create_dir_all(out_dir)?;
    let (tw, th) = (256u32, 256u32);
    let n = (tw * th * 4) as usize;
    let mut l0 = vec![0u8; n];
    for y in 0..th {
        for x in 0..tw {
            let off = ((y * tw + x) * 4) as usize;
            l0[off] = x as u8;
            l0[off + 1] = y as u8;
            l0[off + 2] = 160;
            l0[off + 3] = 255;
        }
    }
    let mut l1 = vec![0u8; n];
    for y in 40..216 {
        for x in 40..216 {
            let off = ((y * tw + x) * 4) as usize;
            l1[off..off + 4].copy_from_slice(&[220, 80, 80, 200]);
        }
    }
    let mut l2 = vec![0u8; n];
    for y in 90..240 {
        for x in 90..240 {
            let off = ((y * tw + x) * 4) as usize;
            l2[off..off + 4].copy_from_slice(&[60, 200, 255, 220]);
        }
    }

    let metas = vec![
        LayerRecovery {
            index: 0,
            name: "Background".into(),
            width: tw,
            height: th,
            opacity: 255,
            visible: true,
            is_background: true,
            blend_mode: BlendMode::Normal,
            blend_source: "synth".into(),
            written_blend_mode: "-".into(),
            chunk_size: tpl.chunk_size,
            format_version: 0,
            header_offset: None,
            chunks: Default::default(),
            intact_chunks: 1,
            salvaged_chunks: 0,
            missing_chunks: 0,
        },
        LayerRecovery {
            index: 1,
            name: "Multiply Red".into(),
            width: tw,
            height: th,
            opacity: 210,
            visible: true,
            is_background: false,
            blend_mode: BlendMode::Multiply,
            blend_source: "synth".into(),
            written_blend_mode: "-".into(),
            chunk_size: tpl.chunk_size,
            format_version: 0,
            header_offset: None,
            chunks: Default::default(),
            intact_chunks: 1,
            salvaged_chunks: 0,
            missing_chunks: 0,
        },
        LayerRecovery {
            index: 2,
            name: "Overlay Cyan".into(),
            width: tw,
            height: th,
            opacity: 255,
            visible: true,
            is_background: false,
            blend_mode: BlendMode::Overlay,
            blend_source: "synth".into(),
            written_blend_mode: "-".into(),
            chunk_size: tpl.chunk_size,
            format_version: 0,
            header_offset: None,
            chunks: Default::default(),
            intact_chunks: 1,
            salvaged_chunks: 0,
            missing_chunks: 0,
        },
    ];

    let rgba_layers = vec![l0, l1, l2];
    let comp = composite_rgba_layers(&rgba_layers, &metas, tw, th, 32);
    let fresh_xml = build_clean_xml_header(tw, th, metas.len(), &comp)?;
    let synth_specs: Vec<SynthLayerSpec> = metas
        .iter()
        .map(|l| SynthLayerSpec {
            name: l.name.clone(),
            visible: l.visible,
            is_background: l.is_background,
            opacity: l.opacity,
            blend_mode: l.blend_mode,
        })
        .collect();
    let nrbf_b = synthesize_nrbf_from_template(tw, th, &synth_specs, tpl)?;
    let def_b = encode_deferred_pixel_blocks(
        &rgba_layers,
        &metas,
        metas.len(),
        &[],
        tw,
        th,
        Some(tpl.chunk_size),
        compression_level,
    )?;

    let out_path = out_dir.join("compat_multilayer_test.pdn");
    write_pdn_file(
        &out_path,
        &fresh_xml,
        &tpl.body_prefix,
        &nrbf_b,
        &def_b,
        tpl.full_body_gzipped,
        compression_level,
    )?;

    let (_, _, verified_modes) = verify_written_pdn(&out_path)?;
    Ok((out_path, verified_modes))
}

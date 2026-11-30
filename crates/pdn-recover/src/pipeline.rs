//! End-to-end `.pdn` forensic recovery pipeline with `sysopt`-driven adaptive I/O
//! scheduling and memory-budgeted backpressure.

use crate::blend::BlendMode;
use crate::composite::composite_rgba_layers;
use crate::export::{
    encode_deferred_pixel_blocks, export_openraster_ora, verify_written_pdn, write_pdn_file,
};
use crate::nrbf::{
    carve_blend_modes_binary, find_nrbf_start, synthesize_nrbf_from_template, NrbfReader,
    ReferenceTemplate, SynthLayerSpec,
};
use crate::salvage::{
    inflate_full_body_stream, locate_and_carve_layers, parallel_reconstruct_layers, LayerRecovery,
};
use crate::xml_header::{
    build_clean_xml_header, encode_rgba_png, extract_thumbnail, parse_or_carve_xml,
};
use memmap2::Mmap;
use rayon::prelude::*;
use serde::Serialize;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
use sysopt::{ExecutionPlan, IoStrategy, MemoryBudget};
use walkdir::WalkDir;

/// Default suffix appended to repaired `.pdn` filenames before the `.pdn` extension.
pub const DEFAULT_REPAIRED_SUFFIX: &str = "_repaired";

static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputMode {
    All,
    PdnOnly,
}

#[derive(Debug, Clone)]
pub struct RecoveryOptions<'a> {
    pub output_mode: OutputMode,
    pub ref_tpl: &'a ReferenceTemplate,
    pub keep_orig_nrbf: bool,
    pub inspect_only: bool,
    pub plan: &'a ExecutionPlan,
    /// Filename suffix appended before `.pdn` (e.g. `"_repaired"` or `""` to omit suffix).
    pub repaired_suffix: &'a str,
}

#[derive(Debug, Clone)]
pub struct PdnRecoveryReport {
    pub source_path: PathBuf,
    pub file_size: u64,
    pub magic_intact: bool,
    pub header_len_intact: bool,
    pub xml_recovered: bool,
    pub thumbnail_extracted: bool,
    pub body_prefix: Vec<u8>,
    pub nrbf_start_offset: Option<usize>,
    pub nrbf_ok: bool,
    pub nrbf_error: String,
    pub nrbf_error_offset: Option<usize>,
    pub nrbf_end_offset: Option<usize>,
    pub nrbf_memblock_lengths: Vec<usize>,
    pub pdn_build_strategy: String,
    pub self_audit_verified: bool,
    pub self_audit_error: String,
    pub width: u32,
    pub height: u32,
    pub expected_layers: usize,
    pub deferred_start: Option<usize>,
    pub full_body_gzipped: bool,
    pub layers: Vec<LayerRecovery>,
    pub repaired_pdn_path: Option<PathBuf>,
    pub ora_path: Option<PathBuf>,
    pub composite_path: Option<PathBuf>,
    pub metadata_json_path: Option<PathBuf>,
    pub elapsed_ms: f64,
    pub error: Option<String>,
}

#[derive(Serialize)]
struct AuditJson<'a> {
    source: String,
    width: u32,
    height: u32,
    orig_nrbf_intact: bool,
    orig_nrbf_error: &'a str,
    pdn_build_strategy: &'a str,
    self_audit_verified: bool,
    elapsed_ms: f64,
    layers_bottom_to_top: Vec<AuditLayerJson<'a>>,
}

#[derive(Serialize)]
struct AuditLayerJson<'a> {
    index: usize,
    name: &'a str,
    extracted_blend_mode: &'static str,
    blend_source: &'a str,
    written_blend_mode: &'a str,
    opacity: u8,
    visible: bool,
    intact_chunks: usize,
    salvaged_chunks: usize,
    missing_chunks: usize,
}

#[cfg(unix)]
fn advise_sequential(file: &File, length: u64) {
    use std::os::unix::io::AsRawFd;
    #[cfg(target_os = "linux")]
    unsafe {
        libc::posix_fadvise(
            file.as_raw_fd(),
            0,
            length as libc::off_t,
            libc::POSIX_FADV_SEQUENTIAL | libc::POSIX_FADV_WILLNEED,
        );
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (file, length);
    }
}

#[cfg(not(unix))]
fn advise_sequential(_file: &File, _length: u64) {}

fn sanitize_filename_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut last_under = false;
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '.' || ch == '-' {
            out.push(ch);
            last_under = false;
        } else if !last_under {
            out.push('_');
            last_under = true;
        }
    }
    out.trim_matches('_').to_string()
}

struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.path {
            let _ = fs::remove_file(p);
        }
    }
}

fn paths_refer_to_same_file(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    if let (Ok(ca), Ok(cb)) = (fs::canonicalize(a), fs::canonicalize(b)) {
        return ca == cb;
    }
    let parent_a = a
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent_b = b
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if let (Ok(pa), Ok(pb)) = (fs::canonicalize(parent_a), fs::canonicalize(parent_b)) {
        if pa == pb {
            return a.file_name() == b.file_name();
        }
    }
    false
}

/// Discover all target `.pdn` files from a single file path or directory,
/// skipping files whose stem already ends with `_repaired`.
pub fn discover_targets(target_path: &Path, recursive: bool) -> (PathBuf, Vec<PathBuf>) {
    discover_targets_with_suffix(target_path, recursive, Some(DEFAULT_REPAIRED_SUFFIX))
}

/// Discover all target `.pdn` files from a single file path or directory,
/// optionally skipping files whose stem already ends with `skip_suffix` (when non-empty).
pub fn discover_targets_with_suffix(
    target_path: &Path,
    recursive: bool,
    skip_suffix: Option<&str>,
) -> (PathBuf, Vec<PathBuf>) {
    if target_path.is_file() {
        let base = target_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        return (base, vec![target_path.to_path_buf()]);
    }

    let active_skip = skip_suffix.filter(|s| !s.is_empty());
    let max_depth = if recursive { usize::MAX } else { 1 };
    let mut found: Vec<PathBuf> = WalkDir::new(target_path)
        .max_depth(max_depth)
        .into_iter()
        .filter_map(|e| e.ok())
        .map(|e| e.into_path())
        .filter(|p| {
            let is_pdn = p.is_file()
                && p.extension()
                    .and_then(|s| s.to_str())
                    .map(|e| e.eq_ignore_ascii_case("pdn"))
                    .unwrap_or(false);
            if !is_pdn {
                return false;
            }
            if let Some(sfx) = active_skip {
                let already_suffixed = p
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .map(|stem| stem.ends_with(sfx))
                    .unwrap_or(false);
                if already_suffixed {
                    return false;
                }
            }
            true
        })
        .collect();
    found.sort();
    (target_path.to_path_buf(), found)
}

/// Process a single `.pdn` file using the provided [`RecoveryOptions`] and optional [`MemoryBudget`].
pub fn process_pdn_file(
    pdn_path: &Path,
    out_root: &Path,
    rel_parent: &Path,
    opts: &RecoveryOptions<'_>,
    mem_budget: Option<&MemoryBudget>,
) -> PdnRecoveryReport {
    let t0 = Instant::now();
    let file_size = fs::metadata(pdn_path).map(|m| m.len()).unwrap_or(0);
    let mut report = PdnRecoveryReport {
        source_path: pdn_path.to_path_buf(),
        file_size,
        magic_intact: false,
        header_len_intact: false,
        xml_recovered: false,
        thumbnail_extracted: false,
        body_prefix: Vec::new(),
        nrbf_start_offset: None,
        nrbf_ok: false,
        nrbf_error: String::new(),
        nrbf_error_offset: None,
        nrbf_end_offset: None,
        nrbf_memblock_lengths: Vec::new(),
        pdn_build_strategy: "none".to_string(),
        self_audit_verified: false,
        self_audit_error: String::new(),
        width: 0,
        height: 0,
        expected_layers: 0,
        deferred_start: None,
        full_body_gzipped: false,
        layers: Vec::new(),
        repaired_pdn_path: None,
        ora_path: None,
        composite_path: None,
        metadata_json_path: None,
        elapsed_ms: 0.0,
        error: None,
    };

    if let Err(err) = process_pdn_inner(
        pdn_path,
        out_root,
        rel_parent,
        opts,
        mem_budget,
        &mut report,
    ) {
        report.error = Some(err.to_string());
    }
    report.elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    report
}

fn process_pdn_inner(
    pdn_path: &Path,
    out_root: &Path,
    rel_parent: &Path,
    opts: &RecoveryOptions<'_>,
    mem_budget: Option<&MemoryBudget>,
    report: &mut PdnRecoveryReport,
) -> anyhow::Result<()> {
    let stem = pdn_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("recovered");

    let base_out = if rel_parent.as_os_str().is_empty() || rel_parent == Path::new(".") {
        out_root.to_path_buf()
    } else {
        out_root.join(rel_parent)
    };
    let target_dir = match opts.output_mode {
        OutputMode::PdnOnly => base_out,
        OutputMode::All => base_out.join(format!("{stem}_recovered")),
    };
    let repaired_pdn = target_dir.join(format!("{stem}{}.pdn", opts.repaired_suffix));

    if !opts.inspect_only {
        fs::create_dir_all(&target_dir)?;
    }

    let file = File::open(pdn_path)?;
    advise_sequential(&file, report.file_size);

    // Zero-copy mmap for files above threshold; direct read for tiny files
    enum InputBacking {
        Mapped(Mmap),
        Owned(Vec<u8>),
    }
    let backing = if report.file_size >= opts.plan.mmap_threshold_bytes {
        // SAFETY: read-only mapping of immutable input file for duration of this function.
        let m = unsafe { Mmap::map(&file)? };
        #[cfg(unix)]
        {
            let _ = m.advise(memmap2::Advice::Sequential);
        }
        InputBacking::Mapped(m)
    } else {
        InputBacking::Owned(fs::read(pdn_path)?)
    };
    let raw_slice: &[u8] = match &backing {
        InputBacking::Mapped(m) => m.as_ref(),
        InputBacking::Owned(v) => v.as_slice(),
    };

    // 1. Parse or carve PDN3 header + XML
    let xml_info = parse_or_carve_xml(raw_slice);
    report.magic_intact = xml_info.magic_intact;
    report.header_len_intact = xml_info.header_len_intact;
    report.xml_recovered = xml_info.xml_recovered;
    report.width = xml_info.width;
    report.height = xml_info.height;
    report.expected_layers = xml_info.expected_layers;

    if !xml_info.xml_bytes.is_empty() && !opts.inspect_only && opts.output_mode == OutputMode::All {
        report.thumbnail_extracted =
            extract_thumbnail(&xml_info.xml_bytes, &target_dir, stem).is_some();
    }

    // 2. Check for full-body GZip wrapping
    let inflated_body: Vec<u8>;
    let (work_buf, work_body_off): (&[u8], usize) = if xml_info.body_offset + 2 <= raw_slice.len()
        && raw_slice[xml_info.body_offset] == 0x1F
        && raw_slice[xml_info.body_offset + 1] == 0x8B
    {
        report.full_body_gzipped = true;
        inflated_body = inflate_full_body_stream(&raw_slice[xml_info.body_offset..]);
        (&inflated_body, 0)
    } else {
        (raw_slice, xml_info.body_offset)
    };

    // 3. Parse MS-NRBF metadata (Engine A + schema-agnostic Engine B fallback)
    let nrbf_start = find_nrbf_start(work_buf, work_body_off);
    report.nrbf_start_offset = Some(nrbf_start);
    report.body_prefix = if report.full_body_gzipped {
        Vec::new()
    } else {
        work_buf[work_body_off..nrbf_start].to_vec()
    };

    let mut nrbf = NrbfReader::new(work_buf, nrbf_start);
    nrbf.parse();
    report.nrbf_ok = nrbf.ok;
    report.nrbf_error = nrbf.error.clone();
    report.nrbf_error_offset = nrbf.error_offset;
    report.nrbf_end_offset = nrbf.message_end_offset;

    let (nw, nh, nrbf_layers, mb_lens) = nrbf.extract_document_info();
    report.nrbf_memblock_lengths = mb_lens;
    if report.width == 0 && nw > 0 {
        report.width = nw;
        report.height = nh;
    }
    if report.expected_layers == 0 && !nrbf_layers.is_empty() {
        report.expected_layers = nrbf_layers.len();
    }

    let search_start = nrbf.message_end_offset.unwrap_or(nrbf_start);
    if report.width == 0 || report.height == 0 {
        return Ok(());
    }

    // 4. Carve deferred MemoryBlocks & GZip chunk offsets
    let (def_start, mut layers) = locate_and_carve_layers(
        work_buf,
        search_start,
        report.width,
        report.height,
        report.expected_layers,
        &nrbf_layers,
        report.nrbf_memblock_lengths.len(),
    );
    report.deferred_start = def_start;

    // 5. Engine C: SIMD raw binary blend-mode carver whenever NRBF missed any blend mode
    let needs_carve = layers.iter().any(|l| l.blend_source == "default")
        || layers.iter().all(|l| l.blend_mode == BlendMode::Normal);
    if needs_carve {
        let nrbf_end = if report.nrbf_ok {
            report.nrbf_end_offset.unwrap_or(work_buf.len())
        } else if let Some(ds) = report.deferred_start {
            if ds > nrbf_start {
                ds
            } else {
                work_buf.len().min(nrbf_start + 512 * 1024)
            }
        } else {
            work_buf.len().min(nrbf_start + 512 * 1024)
        };
        if nrbf_end > nrbf_start {
            let carved = carve_blend_modes_binary(&work_buf[nrbf_start..nrbf_end]);
            for (idx, mode) in carved.into_iter().enumerate() {
                if let Some(lm) = layers.get_mut(idx) {
                    if lm.blend_source == "default"
                        || (lm.blend_mode == BlendMode::Normal && mode != BlendMode::Normal)
                    {
                        lm.blend_mode = mode;
                        lm.blend_source = "binary-carve".to_string();
                    }
                }
            }
        }
    }

    // 6. Acquire memory-budget permit sized to uncompressed RGBA working set (+ composite)
    let estimated_working_bytes = (report.width as u64)
        .saturating_mul(report.height as u64)
        .saturating_mul(4)
        .saturating_mul((layers.len() as u64).saturating_add(2));
    let _mem_permit = mem_budget.map(|b| b.acquire(estimated_working_bytes));

    // 7. Parallel dual-engine chunk salvage + in-place SIMD BGRA->RGBA swizzle
    let rgba_layers = parallel_reconstruct_layers(work_buf, &mut layers);
    report.layers = layers;

    if opts.inspect_only || rgba_layers.is_empty() {
        return Ok(());
    }

    // 8. Cache-tiled parallel 14-mode compositing
    let stripe_rows = opts.plan.optimal_stripe_rows(report.width as usize);
    let comp_rgba = composite_rgba_layers(
        &rgba_layers,
        &report.layers,
        report.width,
        report.height,
        stripe_rows,
    );

    // 9. Synthesize & write repaired .pdn (with native NRBF self-audit!)
    let clean_xml =
        build_clean_xml_header(report.width, report.height, report.layers.len(), &comp_rgba)?;

    let overwriting_source = paths_refer_to_same_file(pdn_path, &repaired_pdn);
    let mut temp_guard: Option<TempFileGuard> = None;
    let write_path = if overwriting_source {
        let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = target_dir.join(format!(
            ".{stem}.pdn-recover.{}.{seq}.tmp",
            std::process::id()
        ));
        temp_guard = Some(TempFileGuard::new(tmp.clone()));
        tmp
    } else {
        repaired_pdn.clone()
    };

    let can_use_orig = opts.keep_orig_nrbf
        && report.nrbf_ok
        && report
            .nrbf_end_offset
            .map(|e| e > nrbf_start)
            .unwrap_or(false)
        && report.nrbf_memblock_lengths.len() == rgba_layers.len();

    let mut wrote_pdn = false;
    if can_use_orig {
        let nrbf_end = report.nrbf_end_offset.unwrap();
        let orig_nrbf = &work_buf[nrbf_start..nrbf_end];
        let deferred = encode_deferred_pixel_blocks(
            &rgba_layers,
            &report.layers,
            report.nrbf_memblock_lengths.len(),
            &report.nrbf_memblock_lengths,
            report.width,
            report.height,
            None,
            opts.plan.compression_level,
        )?;
        write_pdn_file(
            &write_path,
            &clean_xml,
            &report.body_prefix,
            orig_nrbf,
            &deferred,
            report.full_body_gzipped,
            opts.plan.compression_level,
        )?;
        report.pdn_build_strategy = "original-nrbf".to_string();
        match verify_written_pdn(&write_path) {
            Ok((_, _, modes)) => {
                report.self_audit_verified = true;
                for (l, m) in report.layers.iter_mut().zip(modes) {
                    l.written_blend_mode = m.as_str().to_string();
                }
                wrote_pdn = true;
            }
            Err(e) => {
                report.self_audit_error = e.to_string();
            }
        }
    }

    if !wrote_pdn {
        let specs: Vec<SynthLayerSpec> = report
            .layers
            .iter()
            .map(|l| SynthLayerSpec {
                name: l.name.clone(),
                visible: l.visible,
                is_background: l.is_background,
                opacity: l.opacity,
                blend_mode: l.blend_mode,
            })
            .collect();
        let synth_nrbf =
            synthesize_nrbf_from_template(report.width, report.height, &specs, opts.ref_tpl)?;

        let mut self_check = NrbfReader::new(&synth_nrbf, 0);
        if !self_check.parse() {
            anyhow::bail!(
                "NRBF self-check failed at 0x{:X}: {}",
                self_check.error_offset.unwrap_or(0),
                self_check.error
            );
        }

        let deferred = encode_deferred_pixel_blocks(
            &rgba_layers,
            &report.layers,
            rgba_layers.len(),
            &[],
            report.width,
            report.height,
            Some(opts.ref_tpl.chunk_size),
            opts.plan.compression_level,
        )?;
        write_pdn_file(
            &write_path,
            &clean_xml,
            &opts.ref_tpl.body_prefix,
            &synth_nrbf,
            &deferred,
            opts.ref_tpl.full_body_gzipped,
            opts.plan.compression_level,
        )?;
        report.pdn_build_strategy = if opts.ref_tpl.source_label == "<embedded-3.5.11>" {
            "embedded-3.5.11".to_string()
        } else {
            "cloned-from-ref".to_string()
        };

        match verify_written_pdn(&write_path) {
            Ok((_, _, modes)) => {
                report.self_audit_verified = true;
                report.self_audit_error.clear();
                for (l, m) in report.layers.iter_mut().zip(modes) {
                    l.written_blend_mode = m.as_str().to_string();
                }
            }
            Err(e) => {
                report.self_audit_verified = false;
                report.self_audit_error = e.to_string();
            }
        }
    }

    // Release read-only mmap and file handle before atomically replacing the source file.
    drop(backing);
    drop(file);

    if overwriting_source {
        if !report.self_audit_verified {
            anyhow::bail!(
                "Refusing to overwrite '{}' because repaired output failed self-audit: {}",
                pdn_path.display(),
                report.self_audit_error
            );
        }
        if let Ok(meta) = fs::metadata(pdn_path) {
            let _ = fs::set_permissions(&write_path, meta.permissions());
        }
        fs::rename(&write_path, &repaired_pdn)?;
        if let Some(ref mut guard) = temp_guard {
            guard.disarm();
        }
    }
    report.repaired_pdn_path = Some(repaired_pdn);

    // 10. Full-bundle export (all layer PNGs + composite PNG + .ora + JSON audit) in parallel!
    if opts.output_mode == OutputMode::All {
        let layer_write_results: Vec<anyhow::Result<()>> = report
            .layers
            .par_iter()
            .zip(rgba_layers.par_iter())
            .map(|(meta, rgba)| {
                let safe_label = sanitize_filename_component(&meta.name);
                let png_path = target_dir.join(format!(
                    "layer_{:02}_{}_{}.png",
                    meta.index,
                    safe_label,
                    meta.blend_mode.as_str()
                ));
                let png_bytes = encode_rgba_png(rgba, report.width, report.height, true)?;
                fs::write(png_path, png_bytes)?;
                Ok(())
            })
            .collect();
        for r in layer_write_results {
            r?;
        }

        let comp_path = target_dir.join(format!("{stem}_composite.png"));
        let comp_png = encode_rgba_png(&comp_rgba, report.width, report.height, true)?;
        fs::write(&comp_path, comp_png)?;
        report.composite_path = Some(comp_path);

        let ora_path = target_dir.join(format!("{stem}_layered.ora"));
        export_openraster_ora(
            &rgba_layers,
            &report.layers,
            &comp_rgba,
            report.width,
            report.height,
            &ora_path,
        )?;
        report.ora_path = Some(ora_path);

        let meta_json_path = target_dir.join(format!("{stem}_layers_metadata.json"));
        let payload = AuditJson {
            source: pdn_path.display().to_string(),
            width: report.width,
            height: report.height,
            orig_nrbf_intact: report.nrbf_ok,
            orig_nrbf_error: &report.nrbf_error,
            pdn_build_strategy: &report.pdn_build_strategy,
            self_audit_verified: report.self_audit_verified,
            elapsed_ms: report.elapsed_ms,
            layers_bottom_to_top: report
                .layers
                .iter()
                .map(|l| AuditLayerJson {
                    index: l.index,
                    name: &l.name,
                    extracted_blend_mode: l.blend_mode.as_str(),
                    blend_source: &l.blend_source,
                    written_blend_mode: &l.written_blend_mode,
                    opacity: l.opacity,
                    visible: l.visible,
                    intact_chunks: l.intact_chunks,
                    salvaged_chunks: l.salvaged_chunks,
                    missing_chunks: l.missing_chunks,
                })
                .collect(),
        };
        fs::write(&meta_json_path, serde_json::to_string_pretty(&payload)?)?;
        report.metadata_json_path = Some(meta_json_path);
    }

    Ok(())
}

/// Process a batch of `.pdn` files using `sysopt`'s adaptive I/O & memory plan.
///
/// - On spinning HDDs (`IoStrategy::Sequential`): files are read strictly sequentially while
///   all CPU cores saturate chunk decompression, SIMD swizzling, compositing, and re-encoding.
/// - On NVMe/SSD/tmpfs (`IoStrategy::Parallel` / `BoundedParallel`): multiple files pipeline
///   concurrently up to `plan.io_concurrency` bounded by `MemoryBudget`.
pub fn process_batch<F>(
    targets: &[PathBuf],
    base_root: &Path,
    is_dir_target: bool,
    out_root: &Path,
    opts: &RecoveryOptions<'_>,
    on_complete: F,
) -> Vec<PdnRecoveryReport>
where
    F: Fn(&PdnRecoveryReport) + Sync,
{
    let mem_budget = MemoryBudget::new(opts.plan.memory_budget_bytes);

    if opts.plan.io_strategy == IoStrategy::Sequential
        || targets.len() <= 1
        || opts.plan.io_concurrency <= 1
    {
        return targets
            .iter()
            .map(|p| {
                let rel = if is_dir_target {
                    p.parent()
                        .and_then(|par| par.strip_prefix(base_root).ok())
                        .unwrap_or_else(|| Path::new("."))
                } else {
                    Path::new(".")
                };
                let rep = process_pdn_file(p, out_root, rel, opts, Some(&mem_budget));
                on_complete(&rep);
                rep
            })
            .collect();
    }

    // Bounded concurrent file pipeline for NVMe/SSD/tmpfs
    let io_slots = opts.plan.io_concurrency.min(targets.len());
    let io_pool = rayon::ThreadPoolBuilder::new()
        .num_threads(io_slots)
        .build()
        .ok();

    let run_fn = || {
        targets
            .par_iter()
            .map(|p| {
                let rel = if is_dir_target {
                    p.parent()
                        .and_then(|par| par.strip_prefix(base_root).ok())
                        .unwrap_or_else(|| Path::new("."))
                } else {
                    Path::new(".")
                };
                let rep = process_pdn_file(p, out_root, rel, opts, Some(&mem_budget));
                on_complete(&rep);
                rep
            })
            .collect::<Vec<_>>()
    };

    match io_pool {
        Some(pool) => pool.install(run_fn),
        None => run_fn(),
    }
}

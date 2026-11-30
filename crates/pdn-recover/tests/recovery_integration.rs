//! Integration tests for `pdn-recover` v2.0 (Rust) and `sysopt`.

use pdn_recover::blend::BlendMode;
use pdn_recover::composite::composite_rgba_layers;
use pdn_recover::export::{
    encode_deferred_pixel_blocks, generate_compat_test_pdn, verify_written_pdn, write_pdn_file,
};
use pdn_recover::nrbf::{carve_blend_modes_binary, synthesize_nrbf_from_template, SynthLayerSpec};
use pdn_recover::pipeline::{process_pdn_file, OutputMode, RecoveryOptions};
use pdn_recover::salvage::LayerRecovery;
use pdn_recover::template::load_embedded_template;
use pdn_recover::xml_header::{build_clean_xml_header, PDN_MAGIC};
use std::path::{Path, PathBuf};
use sysopt::{OptimizationReport, PlanOverrides, WorkloadKind};

fn make_temp_dir(name: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("pdn_recover_test_{}_{}", name, std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn test_corrupted_header_and_truncated_chunk_roundtrip() {
    let tmp = make_temp_dir("roundtrip");
    let tpl = load_embedded_template().expect("embedded template");
    let opt = OptimizationReport::detect_and_plan(
        &tmp,
        &tmp,
        WorkloadKind::MixedPipeline,
        &PlanOverrides::default(),
    );

    // 1. Generate clean 3-layer test .pdn (Normal, Multiply, Overlay)
    let seed_dir = tmp.join("seed");
    let (clean_pdn, init_modes) = generate_compat_test_pdn(&tpl, &seed_dir, 6).unwrap();
    assert!(clean_pdn.exists());
    assert_eq!(
        init_modes,
        vec![BlendMode::Normal, BlendMode::Multiply, BlendMode::Overlay]
    );

    // 2. Inject real corruption: corrupt 24-bit XML length prefix and truncate trailing 24 bytes
    let mut raw = std::fs::read(&clean_pdn).unwrap();
    assert_eq!(&raw[..4], PDN_MAGIC);
    let orig_xml_len = (raw[4] as usize) | ((raw[5] as usize) << 8) | ((raw[6] as usize) << 16);
    let bad_len = (orig_xml_len + 512) & 0xFF_FFFF;
    raw[4] = (bad_len & 0xFF) as u8;
    raw[5] = ((bad_len >> 8) & 0xFF) as u8;
    raw[6] = ((bad_len >> 16) & 0xFF) as u8;
    raw.truncate(raw.len() - 24);

    let corrupted_pdn = tmp.join("corrupted_sample.pdn");
    std::fs::write(&corrupted_pdn, &raw).unwrap();

    // 3. Repair in --pdn-only mode
    let out_pdn = tmp.join("out_pdn");
    let opts = RecoveryOptions {
        output_mode: OutputMode::PdnOnly,
        ref_tpl: &tpl,
        keep_orig_nrbf: false,
        inspect_only: false,
        plan: &opt.plan,
    };
    let report = process_pdn_file(&corrupted_pdn, &out_pdn, Path::new("."), &opts, None);

    assert!(
        report.error.is_none(),
        "unexpected error: {:?}",
        report.error
    );
    assert!(report.repaired_pdn_path.as_ref().unwrap().exists());
    assert!(report.self_audit_verified);
    assert_eq!(report.width, 256);
    assert_eq!(report.height, 256);
    assert_eq!(
        report
            .layers
            .iter()
            .map(|l| l.blend_mode)
            .collect::<Vec<_>>(),
        vec![BlendMode::Normal, BlendMode::Multiply, BlendMode::Overlay]
    );
    assert_eq!(
        report
            .layers
            .iter()
            .map(|l| l.written_blend_mode.as_str())
            .collect::<Vec<_>>(),
        vec!["Normal", "Multiply", "Overlay"]
    );
    // The last layer's chunk was truncated and must be counted as salvaged!
    assert!(
        report.layers.iter().any(|l| l.salvaged_chunks > 0),
        "expected truncated chunk to be salvaged"
    );

    // 4. Repair in full bundle mode (`OutputMode::All`)
    let out_all = tmp.join("out_all");
    let opts_all = RecoveryOptions {
        output_mode: OutputMode::All,
        ..opts
    };
    let rep_all = process_pdn_file(&corrupted_pdn, &out_all, Path::new("."), &opts_all, None);
    assert!(rep_all.repaired_pdn_path.as_ref().unwrap().exists());
    assert!(rep_all.ora_path.as_ref().unwrap().exists());
    assert!(rep_all.composite_path.as_ref().unwrap().exists());
    assert!(rep_all.metadata_json_path.as_ref().unwrap().exists());

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn test_all_14_blend_modes_roundtrip_and_binary_carver() {
    let tmp = make_temp_dir("all14");
    let tpl = load_embedded_template().unwrap();

    let (w, h) = (32u32, 32u32);
    let mut specs = Vec::new();
    let mut layers_meta = Vec::new();
    let mut rgba_layers = Vec::new();

    for (idx, mode) in BlendMode::ALL.iter().copied().enumerate() {
        specs.push(SynthLayerSpec {
            name: format!("Mode_{}", mode.as_str()),
            visible: true,
            is_background: idx == 0,
            opacity: 230,
            blend_mode: mode,
        });
        layers_meta.push(LayerRecovery {
            index: idx,
            name: format!("Mode_{}", mode.as_str()),
            width: w,
            height: h,
            opacity: 230,
            visible: true,
            is_background: idx == 0,
            blend_mode: mode,
            blend_source: "test".into(),
            written_blend_mode: "-".into(),
            chunk_size: tpl.chunk_size,
            format_version: 0,
            header_offset: None,
            chunks: Default::default(),
            intact_chunks: 1,
            salvaged_chunks: 0,
            missing_chunks: 0,
        });
        let mut buf = vec![0u8; (w * h * 4) as usize];
        for px in buf.as_chunks_mut::<4>().0 {
            px[0] = ((idx * 17) & 0xFF) as u8;
            px[1] = 128;
            px[2] = 200;
            px[3] = 220;
        }
        rgba_layers.push(buf);
    }

    let nrbf = synthesize_nrbf_from_template(w, h, &specs, &tpl).unwrap();

    // Verify Engine C (raw binary carver) recovers all 14 blend modes directly from NRBF bytes!
    let carved = carve_blend_modes_binary(&nrbf);
    assert_eq!(carved, BlendMode::ALL.to_vec());

    // Write full 14-layer .pdn and verify readback
    let comp = composite_rgba_layers(&rgba_layers, &layers_meta, w, h, 16);
    let xml = build_clean_xml_header(w, h, 14, &comp).unwrap();
    let deferred = encode_deferred_pixel_blocks(
        &rgba_layers,
        &layers_meta,
        14,
        &[],
        w,
        h,
        Some(tpl.chunk_size),
        6,
    )
    .unwrap();
    let out_pdn = tmp.join("all_14_modes.pdn");
    write_pdn_file(&out_pdn, &xml, &tpl.body_prefix, &nrbf, &deferred, false, 6).unwrap();

    let (rw, rh, read_modes) = verify_written_pdn(&out_pdn).unwrap();
    assert_eq!((rw, rh), (w, h));
    assert_eq!(read_modes, BlendMode::ALL.to_vec());

    let _ = std::fs::remove_dir_all(&tmp);
}

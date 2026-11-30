//! Cache-tiled, multi-threaded 14-mode Paint.NET RGBA compositor.
//!
//! Instead of allocating full-canvas `float32` intermediate arrays (which explode RAM by 10x+
//! on 4K/8K canvases), each Rayon worker composites L2-cache-hot row stripes directly into
//! the final RGBA8 output buffer.

use crate::blend::BlendMode;
use crate::salvage::LayerRecovery;
use rayon::prelude::*;

#[inline(always)]
fn blend_channel(b: f32, s: f32, mode: BlendMode) -> f32 {
    match mode {
        BlendMode::Normal => s,
        BlendMode::Multiply => b * s,
        BlendMode::Additive => (b + s).min(1.0),
        BlendMode::ColorBurn => {
            if s <= 1e-6 {
                0.0
            } else {
                (1.0 - (1.0 - b) / s).max(0.0)
            }
        }
        BlendMode::ColorDodge => {
            if s >= 1.0 - 1e-6 {
                1.0
            } else {
                (b / (1.0 - s)).min(1.0)
            }
        }
        BlendMode::Reflect => {
            if s >= 1.0 - 1e-6 {
                1.0
            } else {
                ((b * b) / (1.0 - s)).min(1.0)
            }
        }
        BlendMode::Glow => {
            if b >= 1.0 - 1e-6 {
                1.0
            } else {
                ((s * s) / (1.0 - b)).min(1.0)
            }
        }
        BlendMode::Overlay => {
            if b < 0.5 {
                2.0 * b * s
            } else {
                1.0 - 2.0 * (1.0 - b) * (1.0 - s)
            }
        }
        BlendMode::Difference => (b - s).abs(),
        BlendMode::Negation => 1.0 - (1.0 - b - s).abs(),
        BlendMode::Lighten => b.max(s),
        BlendMode::Darken => b.min(s),
        BlendMode::Screen => 1.0 - (1.0 - b) * (1.0 - s),
        BlendMode::Xor => {
            let bu = (b * 255.0 + 0.5).clamp(0.0, 255.0) as u8;
            let su = (s * 255.0 + 0.5).clamp(0.0, 255.0) as u8;
            (bu ^ su) as f32 * (1.0 / 255.0)
        }
    }
}

/// Composite all visible RGBA8 layers bottom-to-top using Paint.NET's 14 blend modes.
///
/// `stripe_rows` is tuned automatically by `sysopt::ExecutionPlan::optimal_stripe_rows(width)`
/// to keep hot scanlines inside L2 cache.
pub fn composite_rgba_layers(
    rgba_layers: &[Vec<u8>],
    layers_meta: &[LayerRecovery],
    width: u32,
    height: u32,
    stripe_rows: usize,
) -> Vec<u8> {
    let w = width as usize;
    let h = height as usize;
    let total_bytes = w * h * 4;
    let mut out = vec![0u8; total_bytes];
    if rgba_layers.is_empty() || total_bytes == 0 {
        return out;
    }

    // Collect only active visible layers with non-zero opacity
    let active: Vec<(&[u8], f32, BlendMode)> = rgba_layers
        .iter()
        .zip(layers_meta.iter())
        .filter(|(_, m)| m.visible && m.opacity > 0)
        .map(|(buf, m)| {
            (
                buf.as_slice(),
                m.opacity as f32 * (1.0 / 255.0),
                m.blend_mode,
            )
        })
        .collect();

    if active.is_empty() {
        return out;
    }

    let row_bytes = w * 4;
    let rows_per_stripe = stripe_rows.max(1);
    let stripe_byte_len = rows_per_stripe * row_bytes;
    const INV_255: f32 = 1.0 / 255.0;

    out.par_chunks_mut(stripe_byte_len)
        .enumerate()
        .for_each(|(stripe_idx, out_stripe)| {
            let base_byte = stripe_idx * stripe_byte_len;
            let num_px = out_stripe.len() / 4;

            // Stack/L2-hot float working buffers for just this stripe (never full canvas!)
            let mut dst_r = vec![0.0f32; num_px];
            let mut dst_g = vec![0.0f32; num_px];
            let mut dst_b = vec![0.0f32; num_px];
            let mut dst_a = vec![0.0f32; num_px];

            for &(layer_buf, layer_op, mode) in &active {
                let src_stripe = &layer_buf[base_byte..base_byte + out_stripe.len()];
                if mode == BlendMode::Normal {
                    for i in 0..num_px {
                        let p = i * 4;
                        let sa_raw = src_stripe[p + 3];
                        if sa_raw == 0 {
                            continue;
                        }
                        let sa = (sa_raw as f32 * INV_255) * layer_op;
                        let da = dst_a[i];
                        let sr = src_stripe[p] as f32 * INV_255;
                        let sg = src_stripe[p + 1] as f32 * INV_255;
                        let sb = src_stripe[p + 2] as f32 * INV_255;

                        if sa >= 1.0 - 1e-6 || da <= 1e-6 {
                            dst_r[i] = sr;
                            dst_g[i] = sg;
                            dst_b[i] = sb;
                            dst_a[i] = sa;
                        } else {
                            let inv_sa = 1.0 - sa;
                            let out_a = sa + da * inv_sa;
                            let inv_out_a = 1.0 / out_a;
                            let w_dst = da * inv_sa;
                            dst_r[i] = (sr * sa + dst_r[i] * w_dst) * inv_out_a;
                            dst_g[i] = (sg * sa + dst_g[i] * w_dst) * inv_out_a;
                            dst_b[i] = (sb * sa + dst_b[i] * w_dst) * inv_out_a;
                            dst_a[i] = out_a;
                        }
                    }
                } else {
                    for i in 0..num_px {
                        let p = i * 4;
                        let sa_raw = src_stripe[p + 3];
                        if sa_raw == 0 {
                            continue;
                        }
                        let sa = (sa_raw as f32 * INV_255) * layer_op;
                        let da = dst_a[i];
                        let sr = src_stripe[p] as f32 * INV_255;
                        let sg = src_stripe[p + 1] as f32 * INV_255;
                        let sb = src_stripe[p + 2] as f32 * INV_255;

                        let out_a = sa + da * (1.0 - sa);
                        if out_a <= 1e-6 {
                            dst_r[i] = 0.0;
                            dst_g[i] = 0.0;
                            dst_b[i] = 0.0;
                            dst_a[i] = 0.0;
                            continue;
                        }
                        let br = blend_channel(dst_r[i], sr, mode);
                        let bg = blend_channel(dst_g[i], sg, mode);
                        let bb = blend_channel(dst_b[i], sb, mode);

                        let w_dst = (1.0 - sa) * da;
                        let w_src = (1.0 - da) * sa;
                        let w_bld = sa * da;
                        let inv_out_a = 1.0 / out_a;

                        dst_r[i] = (w_dst * dst_r[i] + w_src * sr + w_bld * br) * inv_out_a;
                        dst_g[i] = (w_dst * dst_g[i] + w_src * sg + w_bld * bg) * inv_out_a;
                        dst_b[i] = (w_dst * dst_b[i] + w_src * sb + w_bld * bb) * inv_out_a;
                        dst_a[i] = out_a;
                    }
                }
            }

            for i in 0..num_px {
                let p = i * 4;
                out_stripe[p] = (dst_r[i] * 255.0 + 0.5).clamp(0.0, 255.0) as u8;
                out_stripe[p + 1] = (dst_g[i] * 255.0 + 0.5).clamp(0.0, 255.0) as u8;
                out_stripe[p + 2] = (dst_b[i] * 255.0 + 0.5).clamp(0.0, 255.0) as u8;
                out_stripe[p + 3] = (dst_a[i] * 255.0 + 0.5).clamp(0.0, 255.0) as u8;
            }
        });

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_composite_normal_and_multiply() {
        let l0 = vec![200u8, 100, 50, 255, 255, 255, 255, 255];
        let l1 = vec![128u8, 128, 128, 255, 100, 200, 50, 255];
        let meta = vec![
            LayerRecovery {
                index: 0,
                name: "Bg".into(),
                width: 2,
                height: 1,
                opacity: 255,
                visible: true,
                is_background: true,
                blend_mode: BlendMode::Normal,
                blend_source: "test".into(),
                written_blend_mode: "-".into(),
                chunk_size: 65536,
                format_version: 0,
                header_offset: None,
                chunks: Default::default(),
                intact_chunks: 1,
                salvaged_chunks: 0,
                missing_chunks: 0,
            },
            LayerRecovery {
                index: 1,
                name: "Mult".into(),
                width: 2,
                height: 1,
                opacity: 255,
                visible: true,
                is_background: false,
                blend_mode: BlendMode::Multiply,
                blend_source: "test".into(),
                written_blend_mode: "-".into(),
                chunk_size: 65536,
                format_version: 0,
                header_offset: None,
                chunks: Default::default(),
                intact_chunks: 1,
                salvaged_chunks: 0,
                missing_chunks: 0,
            },
        ];
        let out = composite_rgba_layers(&[l0, l1], &meta, 2, 1, 1);
        // Pixel 0: 200 * (128/255) ~= 100
        assert!((out[0] as i32 - 100).abs() <= 1);
        assert_eq!(out[3], 255);
        // Pixel 1: 255 * [100,200,50] = [100,200,50]
        assert_eq!(&out[4..8], &[100, 200, 50, 255]);
    }
}

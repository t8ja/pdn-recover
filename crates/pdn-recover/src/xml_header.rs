//! PDN3 header parser/carver, thumbnail extractor, and clean XML header generator.

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use memchr::memmem;
use std::f32::consts::PI;
use std::path::{Path, PathBuf};

pub const PDN_MAGIC: &[u8; 4] = b"PDN3";

/// Extracted header metadata from a raw `.pdn` buffer.
#[derive(Debug, Clone, Default)]
pub struct XmlHeaderInfo {
    pub magic_intact: bool,
    pub header_len_intact: bool,
    pub xml_recovered: bool,
    pub width: u32,
    pub height: u32,
    pub expected_layers: usize,
    pub xml_bytes: Vec<u8>,
    pub body_offset: usize,
}

/// Fault-tolerant parser and carver for the `PDN3` + 24-bit length + `<pdnImage ...>` header.
pub fn parse_or_carve_xml(buf: &[u8]) -> XmlHeaderInfo {
    let mut info = XmlHeaderInfo::default();
    let size = buf.len();
    if size < 16 {
        return info;
    }

    info.magic_intact = &buf[..4] == PDN_MAGIC;
    let declared_len = if size >= 7 {
        (buf[4] as usize) | ((buf[5] as usize) << 8) | ((buf[6] as usize) << 16)
    } else {
        0
    };

    let xml_start = if info.magic_intact {
        7
    } else {
        let search_limit = size.min(1024 * 1024);
        memmem::find(&buf[..search_limit], b"<pdnImage").unwrap_or(7)
    };

    let end_tag = b"</pdnImage>";
    let end_search_limit = size.min(16 * 1024 * 1024);
    let actual_xml_end = if xml_start < end_search_limit {
        memmem::find(&buf[xml_start..end_search_limit], end_tag)
            .map(|rel| xml_start + rel + end_tag.len())
    } else {
        None
    };

    if let Some(end_off) = actual_xml_end {
        let actual_len = end_off - xml_start;
        info.header_len_intact = xml_start == 7 && declared_len == actual_len;
        info.xml_bytes = buf[xml_start..end_off].to_vec();
        info.body_offset = end_off;
    } else if declared_len > 0 && declared_len <= 16 * 1024 * 1024 && 7 + declared_len <= size {
        info.xml_bytes = buf[7..7 + declared_len].to_vec();
        info.body_offset = 7 + declared_len;
    } else {
        return info;
    }

    if let Some(w) = extract_xml_u32_attr(&info.xml_bytes, "width") {
        info.width = w;
    }
    if let Some(h) = extract_xml_u32_attr(&info.xml_bytes, "height") {
        info.height = h;
    }
    if let Some(l) = extract_xml_u32_attr(&info.xml_bytes, "layers") {
        info.expected_layers = l as usize;
    }
    if info.width > 0 && info.height > 0 {
        info.xml_recovered = true;
    }

    info
}

fn extract_xml_u32_attr(xml: &[u8], attr_name: &str) -> Option<u32> {
    let text = String::from_utf8_lossy(xml);
    // Search within the opening `<pdnImage ...>` tag first, then full XML as fallback.
    let head = match text.find('>') {
        Some(idx) => &text[..=idx],
        None => text.as_ref(),
    };
    find_attr_digits(head, attr_name).or_else(|| find_attr_digits(&text, attr_name))
}

fn find_attr_digits(haystack: &str, attr_name: &str) -> Option<u32> {
    let bytes = haystack.as_bytes();
    let needle = attr_name.as_bytes();
    let mut start = 0;
    while let Some(pos) = memmem::find(&bytes[start..], needle) {
        let idx = start + pos;
        let prev_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        let after = idx + needle.len();
        if prev_ok && after < bytes.len() {
            let mut cur = after;
            while cur < bytes.len() && bytes[cur].is_ascii_whitespace() {
                cur += 1;
            }
            if cur < bytes.len() && bytes[cur] == b'=' {
                cur += 1;
                while cur < bytes.len() && bytes[cur].is_ascii_whitespace() {
                    cur += 1;
                }
                if cur < bytes.len() && (bytes[cur] == b'"' || bytes[cur] == b'\'') {
                    let quote = bytes[cur];
                    cur += 1;
                    let val_start = cur;
                    while cur < bytes.len() && bytes[cur] != quote {
                        cur += 1;
                    }
                    if let Ok(s) = std::str::from_utf8(&bytes[val_start..cur]) {
                        if let Ok(v) = s.trim().parse::<u32>() {
                            return Some(v);
                        }
                    }
                }
            }
        }
        start = idx + 1;
    }
    None
}

/// Carve the base64-encoded PNG preview thumbnail embedded inside `<pdnImage>` XML if present.
pub fn extract_thumbnail(xml_bytes: &[u8], out_dir: &Path, stem: &str) -> Option<PathBuf> {
    let text = String::from_utf8_lossy(xml_bytes);
    let b = text.as_bytes();
    let mut start = 0;
    while let Some(pos) = memmem::find(&b[start..], b"png") {
        let idx = start + pos;
        let prev_ok = idx == 0 || !b[idx - 1].is_ascii_alphanumeric();
        let mut cur = idx + 3;
        if prev_ok {
            while cur < b.len() && b[cur].is_ascii_whitespace() {
                cur += 1;
            }
            if cur < b.len() && b[cur] == b'=' {
                cur += 1;
                while cur < b.len() && b[cur].is_ascii_whitespace() {
                    cur += 1;
                }
                if cur < b.len() && b[cur] == b'"' {
                    cur += 1;
                    let val_start = cur;
                    while cur < b.len() && b[cur] != b'"' {
                        cur += 1;
                    }
                    let cleaned: Vec<u8> = b[val_start..cur]
                        .iter()
                        .copied()
                        .filter(|c| !c.is_ascii_whitespace())
                        .collect();
                    if let Ok(raw_png) = BASE64.decode(&cleaned) {
                        if raw_png.starts_with(b"\x89PNG") {
                            let thumb_path = out_dir.join(format!("{stem}_thumbnail.png"));
                            if std::fs::write(&thumb_path, &raw_png).is_ok() {
                                return Some(thumb_path);
                            }
                        }
                    }
                }
            }
        }
        start = idx + 1;
    }
    None
}

/// Encode an RGBA8 buffer to PNG bytes in memory.
pub fn encode_rgba_png(
    rgba: &[u8],
    width: u32,
    height: u32,
    fast: bool,
) -> anyhow::Result<Vec<u8>> {
    let mut out = Vec::with_capacity((width as usize * height as usize).min(2 * 1024 * 1024));
    {
        let mut encoder = png::Encoder::new(&mut out, width, height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(if fast {
            png::Compression::Fast
        } else {
            png::Compression::Default
        });
        let mut writer = encoder.write_header()?;
        writer.write_image_data(rgba)?;
    }
    Ok(out)
}

/// High-quality Lanczos-3 thumbnail downscaler fitting within `max_dim x max_dim`.
pub fn make_thumbnail_rgba(
    src: &[u8],
    width: u32,
    height: u32,
    max_dim: u32,
) -> (Vec<u8>, u32, u32) {
    if width == 0 || height == 0 {
        return (vec![0, 0, 0, 0], 1, 1);
    }
    if width <= max_dim && height <= max_dim {
        return (src.to_vec(), width, height);
    }
    let scale = (max_dim as f32 / width as f32).min(max_dim as f32 / height as f32);
    let dst_w = ((width as f32 * scale).round() as u32).max(1);
    let dst_h = ((height as f32 * scale).round() as u32).max(1);

    // Separable 2-pass Lanczos-3 resize (horizontal -> vertical)
    let tmp = resize_horiz_lanczos3(src, width as usize, height as usize, dst_w as usize);
    let out = resize_vert_lanczos3(&tmp, dst_w as usize, height as usize, dst_h as usize);
    (out, dst_w, dst_h)
}

#[inline]
fn lanczos3(x: f32) -> f32 {
    let ax = x.abs();
    if ax < 1e-6 {
        1.0
    } else if ax >= 3.0 {
        0.0
    } else {
        let px = PI * ax;
        (px.sin() / px) * ((px / 3.0).sin() / (px / 3.0))
    }
}

fn resize_horiz_lanczos3(src: &[u8], src_w: usize, src_h: usize, dst_w: usize) -> Vec<u8> {
    let mut dst = vec![0u8; dst_w * src_h * 4];
    let ratio = src_w as f32 / dst_w as f32;
    let filter_scale = ratio.max(1.0);
    let support = 3.0 * filter_scale;

    // Precompute tap weights per output x
    let mut taps: Vec<Vec<(usize, f32)>> = Vec::with_capacity(dst_w);
    for dx in 0..dst_w {
        let center = (dx as f32 + 0.5) * ratio - 0.5;
        let left = (center - support).floor().max(0.0) as usize;
        let right = (center + support).ceil().min((src_w - 1) as f32) as usize;
        let mut row_taps = Vec::with_capacity(right - left + 1);
        let mut sum = 0.0f32;
        for sx in left..=right {
            let w = lanczos3((sx as f32 - center) / filter_scale);
            if w != 0.0 {
                row_taps.push((sx, w));
                sum += w;
            }
        }
        if sum > 0.0 {
            for (_, w) in &mut row_taps {
                *w /= sum;
            }
        }
        taps.push(row_taps);
    }

    for y in 0..src_h {
        let src_row = &src[y * src_w * 4..(y + 1) * src_w * 4];
        let dst_row = &mut dst[y * dst_w * 4..(y + 1) * dst_w * 4];
        for (dx, row_taps) in taps.iter().enumerate() {
            let mut acc = [0.0f32; 4];
            for &(sx, w) in row_taps {
                let p = &src_row[sx * 4..sx * 4 + 4];
                acc[0] += p[0] as f32 * w;
                acc[1] += p[1] as f32 * w;
                acc[2] += p[2] as f32 * w;
                acc[3] += p[3] as f32 * w;
            }
            let out_p = &mut dst_row[dx * 4..dx * 4 + 4];
            out_p[0] = acc[0].clamp(0.0, 255.0).round() as u8;
            out_p[1] = acc[1].clamp(0.0, 255.0).round() as u8;
            out_p[2] = acc[2].clamp(0.0, 255.0).round() as u8;
            out_p[3] = acc[3].clamp(0.0, 255.0).round() as u8;
        }
    }
    dst
}

fn resize_vert_lanczos3(src: &[u8], w: usize, src_h: usize, dst_h: usize) -> Vec<u8> {
    let mut dst = vec![0u8; w * dst_h * 4];
    let ratio = src_h as f32 / dst_h as f32;
    let filter_scale = ratio.max(1.0);
    let support = 3.0 * filter_scale;

    for dy in 0..dst_h {
        let center = (dy as f32 + 0.5) * ratio - 0.5;
        let top = (center - support).floor().max(0.0) as usize;
        let bottom = (center + support).ceil().min((src_h - 1) as f32) as usize;
        let mut row_taps = Vec::with_capacity(bottom - top + 1);
        let mut sum = 0.0f32;
        for sy in top..=bottom {
            let weight = lanczos3((sy as f32 - center) / filter_scale);
            if weight != 0.0 {
                row_taps.push((sy, weight));
                sum += weight;
            }
        }
        if sum > 0.0 {
            for (_, weight) in &mut row_taps {
                *weight /= sum;
            }
        }

        let dst_row = &mut dst[dy * w * 4..(dy + 1) * w * 4];
        for x in 0..w {
            let mut acc = [0.0f32; 4];
            for &(sy, weight) in &row_taps {
                let off = (sy * w + x) * 4;
                acc[0] += src[off] as f32 * weight;
                acc[1] += src[off + 1] as f32 * weight;
                acc[2] += src[off + 2] as f32 * weight;
                acc[3] += src[off + 3] as f32 * weight;
            }
            let out_p = &mut dst_row[x * 4..x * 4 + 4];
            out_p[0] = acc[0].clamp(0.0, 255.0).round() as u8;
            out_p[1] = acc[1].clamp(0.0, 255.0).round() as u8;
            out_p[2] = acc[2].clamp(0.0, 255.0).round() as u8;
            out_p[3] = acc[3].clamp(0.0, 255.0).round() as u8;
        }
    }
    dst
}

/// Build a clean `<pdnImage ...>` XML header with embedded 256×256 base64 PNG thumbnail.
pub fn build_clean_xml_header(
    width: u32,
    height: u32,
    layer_count: usize,
    composite_rgba: &[u8],
) -> anyhow::Result<Vec<u8>> {
    let (thumb_rgba, tw, th) = make_thumbnail_rgba(composite_rgba, width, height, 256);
    let thumb_png = encode_rgba_png(&thumb_rgba, tw, th, false)?;
    let b64_thumb = BASE64.encode(&thumb_png);
    let xml = format!(
        r#"<pdnImage width="{width}" height="{height}" layers="{layer_count}"><custom><thumb png="{b64_thumb}" /></custom></pdnImage>"#
    );
    Ok(xml.into_bytes())
}

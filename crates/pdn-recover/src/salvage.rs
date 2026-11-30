//! Deferred memblock carving, dual-engine parallel chunk salvage (`libdeflater` SIMD fast path
//! + `flate2` streaming corrupt-bit salvage), and runtime-dispatched SIMD BGRA<->RGBA swizzling.

use crate::blend::BlendMode;
use crate::nrbf::NrbfLayerInfo;
use flate2::write::{DeflateDecoder, GzDecoder};
use memchr::memmem;
use rayon::prelude::*;
use std::collections::BTreeMap;
use std::io::Write;

pub const GZIP_MAGIC: &[u8; 3] = b"\x1f\x8b\x08";
pub const DEFAULT_CHUNK_SIZE: u32 = 65_536;

/// Metadata for a single carved pixel strip chunk.
#[derive(Debug, Clone)]
pub struct ChunkRecord {
    pub layer_index: usize,
    pub chunk_number: u32,
    pub file_offset: usize,
    pub compressed_size: usize,
    pub expected_uncompressed: usize,
    pub is_gzip: bool,
    pub corrupted: bool,
    pub salvaged_bytes: usize,
}

/// Recovery state and metadata for a single Paint.NET layer.
#[derive(Debug, Clone)]
pub struct LayerRecovery {
    pub index: usize,
    pub name: String,
    pub width: u32,
    pub height: u32,
    pub opacity: u8,
    pub visible: bool,
    pub is_background: bool,
    pub blend_mode: BlendMode,
    pub blend_source: String,
    pub written_blend_mode: String,
    pub chunk_size: u32,
    pub format_version: u8,
    pub header_offset: Option<usize>,
    pub chunks: BTreeMap<u32, ChunkRecord>,
    pub intact_chunks: usize,
    pub salvaged_chunks: usize,
    pub missing_chunks: usize,
}

/// Fault-tolerant full-body GZip inflator (salvages prefix if stream is truncated/damaged).
pub fn inflate_full_body_stream(raw_gz: &[u8]) -> Vec<u8> {
    let mut decoder = GzDecoder::new(Vec::new());
    for chunk in raw_gz.chunks(65_536) {
        if decoder.write_all(chunk).is_err() {
            break;
        }
    }
    let _ = decoder.flush();
    decoder.finish().unwrap_or_else(|_| Vec::new())
}

/// Decompress a chunk directly into `dst` (which must have length `expected_len`).
///
/// - **Fast path**: `libdeflater::Decompressor` (SIMD AVX2/PCLMULQDQ gzip decode, zero-copy).
/// - **Salvage path**: `flate2` streaming 2 KiB GZip decode -> raw Deflate fallback skipping 10B header,
///   zero-padding unrecoverable tail bytes so scanline stride never shifts.
///
/// Returns `(is_corrupt, salvaged_bytes)`.
pub fn decompress_or_salvage_into(
    raw_slice: &[u8],
    dst: &mut [u8],
    is_gzip: bool,
    decompressor: &mut libdeflater::Decompressor,
) -> (bool, usize) {
    let expected_len = dst.len();
    if !is_gzip {
        let salvaged = raw_slice.len().min(expected_len);
        dst[..salvaged].copy_from_slice(&raw_slice[..salvaged]);
        if salvaged < expected_len {
            dst[salvaged..].fill(0);
            return (true, salvaged);
        }
        return (false, expected_len);
    }

    // Fast path: libdeflater SIMD gzip decompression directly into destination buffer
    if let Ok(written) = decompressor.gzip_decompress(raw_slice, dst) {
        if written == expected_len {
            return (false, expected_len);
        }
        if written < expected_len {
            dst[written..].fill(0);
            return (true, written);
        }
        return (false, expected_len);
    }

    // Salvage path 1: streaming GZip decoder in 2 KiB steps up to the exact corrupted deflate bit
    let mut recovered = Vec::with_capacity(expected_len);
    {
        let mut dec = GzDecoder::new(&mut recovered);
        for step in raw_slice.chunks(2048) {
            if dec.write_all(step).is_err() {
                break;
            }
            if dec.get_ref().len() >= expected_len {
                break;
            }
        }
        let _ = dec.flush();
    }

    // Salvage path 2: raw Deflate stream skipping the 10-byte GZip header
    if recovered.is_empty() && raw_slice.len() > 10 {
        let mut dec = DeflateDecoder::new(&mut recovered);
        for step in raw_slice[10..].chunks(2048) {
            if dec.write_all(step).is_err() {
                break;
            }
            if dec.get_ref().len() >= expected_len {
                break;
            }
        }
        let _ = dec.flush();
    }

    let salvaged = recovered.len().min(expected_len);
    dst[..salvaged].copy_from_slice(&recovered[..salvaged]);
    if salvaged < expected_len {
        dst[salvaged..].fill(0);
    }
    (true, salvaged)
}

fn is_valid_memblock_header(buf: &[u8], pos: usize, total_layer_bytes: usize) -> Option<(u8, u32)> {
    let size = buf.len();
    if pos + 5 > size {
        return None;
    }
    let fmt_ver = buf[pos];
    if fmt_ver != 0 && fmt_ver != 1 {
        return None;
    }
    let chunk_size = u32::from_be_bytes(buf[pos + 1..pos + 5].try_into().unwrap());
    if !(1024..=32 * 1024 * 1024).contains(&chunk_size) {
        return None;
    }

    if fmt_ver == 0 {
        if pos + 16 > size || &buf[pos + 13..pos + 16] != GZIP_MAGIC {
            return None;
        }
        let chunk_num = u32::from_be_bytes(buf[pos + 5..pos + 9].try_into().unwrap());
        let comp_size = u32::from_be_bytes(buf[pos + 9..pos + 13].try_into().unwrap()) as usize;
        let num_chunks = total_layer_bytes.div_ceil(chunk_size as usize).max(1) as u32;
        let max_comp = (chunk_size as usize * 2).max(16 * 1024 * 1024);
        if chunk_num < num_chunks && (10..=max_comp).contains(&comp_size) {
            return Some((fmt_ver, chunk_size));
        }
        return None;
    }

    if pos > 0
        && buf[pos - 1] == 0x0B
        && matches!(chunk_size, 65_536 | 131_072 | 262_144 | 524_288 | 1_048_576)
    {
        return Some((fmt_ver, chunk_size));
    }

    None
}

fn find_first_deferred_offset(
    buf: &[u8],
    search_start: usize,
    total_layer_bytes: usize,
) -> Option<usize> {
    if is_valid_memblock_header(buf, search_start, total_layer_bytes).is_some() {
        return Some(search_start);
    }

    let mut pos = search_start;
    while pos < buf.len() {
        let Some(rel) = memmem::find(&buf[pos..], GZIP_MAGIC) else {
            break;
        };
        let gz_pos = pos + rel;
        if gz_pos >= 13 {
            let cand = gz_pos - 13;
            if cand >= search_start
                && is_valid_memblock_header(buf, cand, total_layer_bytes).is_some()
            {
                return Some(cand);
            }
        }
        pos = gz_pos + 1;
    }
    None
}

/// Scan and carve per-layer deferred MemoryBlock headers and GZip pixel strip chunks.
pub fn locate_and_carve_layers(
    buf: &[u8],
    search_start: usize,
    width: u32,
    height: u32,
    expected_layers: usize,
    nrbf_layers: &[NrbfLayerInfo],
    nrbf_memblock_count: usize,
) -> (Option<usize>, Vec<LayerRecovery>) {
    let total_layer_bytes = (width as usize) * (height as usize) * 4;
    let size = buf.len();
    let first_off = find_first_deferred_offset(buf, search_start, total_layer_bytes);

    let target_count = expected_layers
        .max(nrbf_layers.len())
        .max(nrbf_memblock_count);
    let mut layers: Vec<LayerRecovery> = Vec::with_capacity(target_count.max(1));

    let make_layer =
        |idx: usize, chunk_size: u32, fmt_ver: u8, hdr_off: Option<usize>| -> LayerRecovery {
            let meta = nrbf_layers.get(idx);
            let bm = meta.and_then(|m| m.blend_mode);
            LayerRecovery {
                index: idx,
                name: meta
                    .map(|m| m.name.clone())
                    .unwrap_or_else(|| format!("Layer {idx}")),
                width,
                height,
                opacity: meta.map(|m| m.opacity).unwrap_or(255),
                visible: meta.map(|m| m.visible).unwrap_or(true),
                is_background: meta.map(|m| m.is_background).unwrap_or(idx == 0),
                blend_mode: bm.unwrap_or(BlendMode::Normal),
                blend_source: if bm.is_some() {
                    "nrbf".to_string()
                } else {
                    "default".to_string()
                },
                written_blend_mode: "-".to_string(),
                chunk_size,
                format_version: fmt_ver,
                header_offset: hdr_off,
                chunks: BTreeMap::new(),
                intact_chunks: 0,
                salvaged_chunks: 0,
                missing_chunks: 0,
            }
        };

    let mut cur_opt = first_off;
    let max_layers = if target_count > 0 { target_count } else { 256 };

    while let Some(mut cur) = cur_opt {
        if cur >= size || layers.len() >= max_layers {
            break;
        }
        let (fmt_ver, chunk_size) = match is_valid_memblock_header(buf, cur, total_layer_bytes) {
            Some(v) => v,
            None => match find_first_deferred_offset(buf, cur, total_layer_bytes) {
                Some(next) => {
                    cur = next;
                    match is_valid_memblock_header(buf, cur, total_layer_bytes) {
                        Some(v) => v,
                        None => break,
                    }
                }
                None => break,
            },
        };

        let idx = layers.len();
        let mut layer = make_layer(idx, chunk_size, fmt_ver, Some(cur));
        cur += 5;

        let cs = chunk_size as usize;
        let num_chunks = total_layer_bytes.div_ceil(cs).max(1);

        if fmt_ver == 1 {
            for c_idx in 0..num_chunks {
                let exp_b = if c_idx == num_chunks - 1 {
                    total_layer_bytes - c_idx * cs
                } else {
                    cs
                };
                let avail = exp_b.min(size.saturating_sub(cur));
                layer.chunks.insert(
                    c_idx as u32,
                    ChunkRecord {
                        layer_index: idx,
                        chunk_number: c_idx as u32,
                        file_offset: cur,
                        compressed_size: avail,
                        expected_uncompressed: exp_b,
                        is_gzip: false,
                        corrupted: avail < exp_b,
                        salvaged_bytes: 0,
                    },
                );
                cur += avail;
            }
            layers.push(layer);
            cur_opt = Some(cur);
            continue;
        }

        let mut chunks_read = 0usize;
        while chunks_read < num_chunks && cur + 11 <= size {
            if chunks_read > 0 && is_valid_memblock_header(buf, cur, total_layer_bytes).is_some() {
                break;
            }

            let chunk_num = u32::from_be_bytes(buf[cur..cur + 4].try_into().unwrap());
            let mut comp_size =
                u32::from_be_bytes(buf[cur + 4..cur + 8].try_into().unwrap()) as usize;
            let gz_pos = cur + 8;

            if (chunk_num as usize) < num_chunks && &buf[gz_pos..gz_pos + 3] == GZIP_MAGIC {
                let exp_b = if (chunk_num as usize) == num_chunks - 1 {
                    total_layer_bytes - (chunk_num as usize) * cs
                } else {
                    cs
                };
                let mut next_cur = gz_pos.saturating_add(comp_size);
                let mut is_truncated = next_cur > size;

                if !is_truncated && chunks_read + 1 < num_chunks && next_cur + 11 <= size {
                    let n_cnum =
                        u32::from_be_bytes(buf[next_cur..next_cur + 4].try_into().unwrap());
                    let next_is_mb =
                        is_valid_memblock_header(buf, next_cur, total_layer_bytes).is_some();
                    let next_is_chunk = (n_cnum as usize) < num_chunks
                        && &buf[next_cur + 8..next_cur + 11] == GZIP_MAGIC;
                    if !next_is_mb && !next_is_chunk {
                        if let Some(rel) = memmem::find(&buf[gz_pos + 3..], GZIP_MAGIC) {
                            let next_gz = gz_pos + 3 + rel;
                            if next_gz >= 8 && next_gz - 8 > gz_pos {
                                comp_size = (next_gz - 8) - gz_pos;
                                next_cur = next_gz - 8;
                                is_truncated = true;
                            }
                        }
                    }
                }

                layer.chunks.insert(
                    chunk_num,
                    ChunkRecord {
                        layer_index: idx,
                        chunk_number: chunk_num,
                        file_offset: gz_pos,
                        compressed_size: comp_size.min(size - gz_pos),
                        expected_uncompressed: exp_b,
                        is_gzip: true,
                        corrupted: is_truncated,
                        salvaged_bytes: 0,
                    },
                );
                cur = next_cur.min(size);
                chunks_read += 1;
            } else {
                match memmem::find(&buf[cur + 1..], GZIP_MAGIC) {
                    None => {
                        cur = size;
                        break;
                    }
                    Some(rel) => {
                        let next_gz = cur + 1 + rel;
                        if next_gz < 8 {
                            cur = size;
                            break;
                        }
                        if next_gz >= 13
                            && is_valid_memblock_header(buf, next_gz - 13, total_layer_bytes)
                                .is_some()
                        {
                            cur = next_gz - 13;
                            break;
                        }
                        cur = next_gz - 8;
                    }
                }
            }
        }

        layers.push(layer);
        cur_opt = Some(cur);
    }

    let ref_cs = layers
        .first()
        .map(|l| l.chunk_size)
        .unwrap_or(DEFAULT_CHUNK_SIZE);
    while layers.len() < target_count {
        layers.push(make_layer(layers.len(), ref_cs, 0, None));
    }

    (first_off, layers)
}

/// Runtime-dispatched SIMD in-place BGRA <-> RGBA byte swizzle (symmetric operation!).
pub fn swizzle_bgra_rgba_inplace(buf: &mut [u8]) {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 availability verified at runtime.
            unsafe { swizzle_avx2(buf) };
            return;
        }
        if std::arch::is_x86_feature_detected!("ssse3") {
            // SAFETY: SSSE3 availability verified at runtime.
            unsafe { swizzle_ssse3(buf) };
            return;
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("neon") {
            // SAFETY: NEON availability verified at runtime.
            unsafe { swizzle_neon(buf) };
            return;
        }
    }
    swizzle_scalar(buf);
}

#[inline]
fn swizzle_scalar(buf: &mut [u8]) {
    for px in buf.as_chunks_mut::<4>().0 {
        px.swap(0, 2);
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn swizzle_avx2(buf: &mut [u8]) {
    #[cfg(target_arch = "x86")]
    use std::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::*;

    let mask = _mm256_setr_epi8(
        2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15, 2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11,
        14, 13, 12, 15,
    );
    let (chunks, rem) = buf.as_chunks_mut::<32>();
    for chunk in chunks {
        let ptr = chunk.as_mut_ptr() as *mut __m256i;
        let v = _mm256_loadu_si256(ptr);
        let swapped = _mm256_shuffle_epi8(v, mask);
        _mm256_storeu_si256(ptr, swapped);
    }
    swizzle_scalar(rem);
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "ssse3")]
unsafe fn swizzle_ssse3(buf: &mut [u8]) {
    #[cfg(target_arch = "x86")]
    use std::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::*;

    let mask = _mm_setr_epi8(2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15);
    let (chunks, rem) = buf.as_chunks_mut::<16>();
    for chunk in chunks {
        let ptr = chunk.as_mut_ptr() as *mut __m128i;
        let v = _mm_loadu_si128(ptr);
        let swapped = _mm_shuffle_epi8(v, mask);
        _mm_storeu_si128(ptr, swapped);
    }
    swizzle_scalar(rem);
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn swizzle_neon(buf: &mut [u8]) {
    use std::arch::aarch64::*;
    let idx = vld1q_u8([2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15].as_ptr());
    let (chunks, rem) = buf.as_chunks_mut::<16>();
    for chunk in chunks {
        let v = vld1q_u8(chunk.as_ptr());
        let swapped = vqtbl1q_u8(v, idx);
        vst1q_u8(chunk.as_mut_ptr(), swapped);
    }
    swizzle_scalar(rem);
}

/// Decompress, salvage, and SIMD-swizzle all layers in parallel directly into RGBA8 buffers.
pub fn parallel_reconstruct_layers(buf: &[u8], layers: &mut [LayerRecovery]) -> Vec<Vec<u8>> {
    let mut rgba_layers: Vec<Vec<u8>> = layers
        .iter()
        .map(|l| vec![0u8; (l.width as usize) * (l.height as usize) * 4])
        .collect();

    // Process every layer's chunks in parallel using thread-local reusable libdeflater instances
    layers
        .par_iter_mut()
        .zip(rgba_layers.par_iter_mut())
        .for_each(|(layer, rgba_buf)| {
            let total_bytes = rgba_buf.len();
            if total_bytes == 0 {
                return;
            }
            let cs = layer.chunk_size as usize;
            let num_chunks = total_bytes.div_ceil(cs);

            // Split layer buffer into disjoint chunk slices and decompress + SIMD-swizzle in parallel!
            let chunk_slices: Vec<(usize, &mut [u8])> =
                rgba_buf.chunks_mut(cs).enumerate().collect();

            let stats: Vec<(u32, bool, bool, usize)> = chunk_slices
                .into_par_iter()
                .map_init(
                    libdeflater::Decompressor::new,
                    |decomp, (c_idx, dst_slice)| {
                        let c_u32 = c_idx as u32;
                        if let Some(rec) = layer.chunks.get(&c_u32) {
                            let end_off = buf.len().min(rec.file_offset + rec.compressed_size);
                            let raw_slice = &buf[rec.file_offset..end_off];
                            let (is_corrupt, salvaged) = decompress_or_salvage_into(
                                raw_slice,
                                dst_slice,
                                rec.is_gzip,
                                decomp,
                            );
                            // In-place SIMD BGRA -> RGBA swizzle right while chunk is hot in L1/L2 cache!
                            swizzle_bgra_rgba_inplace(dst_slice);
                            (c_u32, true, rec.corrupted || is_corrupt, salvaged)
                        } else {
                            (c_u32, false, false, 0)
                        }
                    },
                )
                .collect();

            let mut intact = 0usize;
            let mut salvaged_c = 0usize;
            let mut missing = 0usize;
            for (c_u32, present, corrupt, salv_b) in stats {
                if !present {
                    missing += 1;
                } else {
                    if let Some(rec) = layer.chunks.get_mut(&c_u32) {
                        rec.corrupted = corrupt;
                        rec.salvaged_bytes = salv_b;
                    }
                    if corrupt {
                        salvaged_c += 1;
                    } else {
                        intact += 1;
                    }
                }
            }
            if num_chunks > intact + salvaged_c + missing {
                missing += num_chunks - (intact + salvaged_c + missing);
            }
            layer.intact_chunks = intact;
            layer.salvaged_chunks = salvaged_c;
            layer.missing_chunks = missing;
        });

    rgba_layers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_simd_swizzle_roundtrip() {
        let mut data: Vec<u8> = (0..260).map(|i| (i & 0xFF) as u8).collect();
        let orig = data.clone();
        swizzle_bgra_rgba_inplace(&mut data);
        assert_eq!(data[0], orig[2]);
        assert_eq!(data[1], orig[1]);
        assert_eq!(data[2], orig[0]);
        assert_eq!(data[3], orig[3]);
        assert_eq!(data[256], orig[258]);
        swizzle_bgra_rgba_inplace(&mut data);
        assert_eq!(data, orig);
    }
}

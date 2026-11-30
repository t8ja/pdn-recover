//! Embedded Paint.NET v3.5.11 pixel-free MS-NRBF metadata template and `--ref` loader.

use crate::nrbf::{build_template_from_nrbf, find_nrbf_start, NrbfReader, ReferenceTemplate};
use crate::salvage::{inflate_full_body_stream, DEFAULT_CHUNK_SIZE};
use crate::xml_header::parse_or_carve_xml;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use flate2::read::ZlibDecoder;
use std::io::Read;
use std::path::Path;

const EMBEDDED_BODY_PREFIX: &[u8] = &[0x00, 0x01];
const EMBEDDED_CHUNK_SIZE: u32 = 262_144;
const EMBEDDED_FULL_BODY_GZIPPED: bool = false;

const EMBEDDED_3511_NRBF_ZLIB_B64: &str = concat!(
    "eNrlV+tOG0cU3sXetRdMY5Km11RyHJK0gRjwBYNUV7LNJaiQ0HBpI4TosDvgCetdd3aX1vnTvkNf",
    "sapUqVKlvgCdby/2muBCUPsLWz67c2bmO3Nuc44lWZKkM/HBE5/MiCCbm4RZ7pLtPqduYYm4ZDq3",
    "S7nDbKtWKlTm5grlxWq1UCyVy9XpXNMzXY/TmkU9lxNzOrfpHZpM/5p2t+0TatUszzQzCYG6ttV1",
    "XNruY5ULs/heDnFYrZKKXpmfWyyV6ezCooLTvj9wSFv32tRyU2JilDlLzOnYDjVUk3SFMOVHZrgt",
    "tUXZccvVHHJKjW+Z28p4DuUb1CVQcSIaGGKwJs7pSElJSiQT8t24oHUArjPHhZ3S6fcCnQqhSsVw",
    "2LRNk+qu4DiFrQ7VGTHZG2oUnpM23SWmR/sLYJnf5Qv2rVKLcqYXhBX8LeIU/Pvi3l64dMvlzDqe",
    "zrUd3eYmO/wPzLo//X+C7+/tw2aSJswq5YTa34mhpoCjgsB1CuYutjdm1A7hwsnZOuekC+bUAYOn",
    "bsUYjjD07dj4NDh4UhkSMYEfQTVElaYJ4vPED5ukcy72z3GwQV7bXDyYhUfDY6ahHbykpwxLJB8y",
    "nYZrkVg/3JGkX/eEdtDzGiECy6RfUmK8sMxu5hlxWpvcPmUG5emm3YZNuNK0PctNCus7qr/bSYXn",
    "lRIJSVUk+SK5TeLQNcuhlsNcdkqB3LQNGqE/uXxLJD9QVtJGQcZgOrxkQMYFAScFNSQ5nEv8diNi",
    "Pvm3uFtvhqpImsQJ7SqnUEeW1Vu4iyfpT+yo4JLjkpoV46UvMc4xo5YvzVbyOVNA5ecW8jm326G1",
    "fDGf83fX8jurK51D6xtv+2R3Z+3Zqzfrr3e8je3lej4385X8lzAqDKveHhBRVkWiSTN9EcXF+VBE",
    "MZJQ6kmoH9drPtqfEdrdAbSK+oEYV2NoC8UQrXfeSg/tVR2fZZAA9Y8I9aMB1Hn14/OopaujZrUo",
    "tT4B+VSQ8ZHk6JBr5ZL0RipmDvQgg9esIzuRC0FWTfsQ1xEBTqHZX6Hdg3xk8zvcDdeVM5GJlEUk",
    "afC1BhdpsGh2PJq8D5IHeQAyCWkPzzcxTZvToU1M+WpNjAKbfxhHbTC3TTp+icLVPtrhdodyl4nb",
    "1/H4EdFp1p+c6nckYwHDb0gywXvQloQr+xBJaJd8OkTeVOx9s7cHOXgnvmMrOAbsIafT99+qrFMX",
    "APi18BHIYyleqj8HCELOj70vQJ4MLJjCgeG5S/2LYqG2DyxR68bbB1s2d0PXpPTAEXJiCEhsbVqd",
    "hvjRnyEWUXDvgpjsdQK+yKBdUPwmIR21BgqqtfY0LE7+D+Hkx1Uhzn0QcWfi3MmIOxvjKrDfu/kO",
    "21KH4iYwXnSSj+Jbd0Rn2ggmnKnnNm8TMxz23DUHmY+HeB+BpDg6sWYHGmHVEWXA8GcHonqDtm3e",
    "bZi2fvIw6GTw0IoxV/8iUlNBPFweUUiMJBx9SbedQu8k1M8wp0H0k2MuGhojZXeIztyunExcr3W6",
    "Sd21LI8gFtQSkqJvQ60M71UQmPKZjLT1c3seDOQvokarnnOujFyGg9UFhKXv01xRW+xBSWfZKGM0",
    "FPZslCkaanA2yhANNTQbZYaG2qcgVq8Y31IY30rxX4IUPk6L9cdua76stYiz6f9LSBv0iHJODb+1",
    "lxHD0vpnwb9cWYZR1MGW1R/VQRrheVOVqGWVbk7LKiMy4CMZQVEcNNviELMtg6yExpqoh+xsI3yZ",
    "WI44K+HL2D8+JJkK"
);

/// Decode and parse the built-in pixel-free Paint.NET v3.5.11 MS-NRBF template.
pub fn load_embedded_template() -> anyhow::Result<ReferenceTemplate> {
    let compressed = BASE64.decode(EMBEDDED_3511_NRBF_ZLIB_B64)?;
    let mut decoder = ZlibDecoder::new(&compressed[..]);
    let mut raw_nrbf = Vec::with_capacity(4300);
    decoder.read_to_end(&mut raw_nrbf)?;

    build_template_from_nrbf(
        raw_nrbf,
        EMBEDDED_BODY_PREFIX.to_vec(),
        EMBEDDED_CHUNK_SIZE,
        EMBEDDED_FULL_BODY_GZIPPED,
        "<embedded-3.5.11>".to_string(),
        Vec::new(),
        0,
        0,
    )
}

/// Extract a schema template from an arbitrary healthy `.pdn` reference file (`--ref`).
pub fn load_reference_template(ref_path: &Path) -> anyhow::Result<ReferenceTemplate> {
    let raw = std::fs::read(ref_path)?;
    let hdr = parse_or_carve_xml(&raw);
    let body_slice = raw.get(hdr.body_offset..).unwrap_or(&[]);
    let is_gz = body_slice.len() >= 2 && body_slice[0] == 0x1F && body_slice[1] == 0x8B;
    let body_owned: Vec<u8>;
    let body: &[u8] = if is_gz {
        body_owned = inflate_full_body_stream(body_slice);
        &body_owned
    } else {
        body_slice
    };

    let nrbf_off = find_nrbf_start(body, 0);
    let body_prefix = if is_gz {
        Vec::new()
    } else {
        body[..nrbf_off].to_vec()
    };

    let mut reader = NrbfReader::new(body, nrbf_off);
    if !reader.parse() {
        anyhow::bail!(
            "Reference .pdn NRBF failed at 0x{:X}: {}",
            reader.error_offset.unwrap_or(0),
            reader.error
        );
    }

    let msg_end = reader.message_end_offset.unwrap_or(body.len());
    let mut chunk_size = DEFAULT_CHUNK_SIZE;
    if msg_end + 5 <= body.len() && (body[msg_end] == 0 || body[msg_end] == 1) {
        let cand_cs = u32::from_be_bytes(body[msg_end + 1..msg_end + 5].try_into().unwrap());
        if (1024..=32 * 1024 * 1024).contains(&cand_cs) {
            chunk_size = cand_cs;
        }
    }

    build_template_from_nrbf(
        body[nrbf_off..msg_end].to_vec(),
        body_prefix,
        chunk_size,
        is_gz,
        ref_path.display().to_string(),
        hdr.xml_bytes,
        hdr.width,
        hdr.height,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_embedded_3511_template_loads() {
        let tpl = load_embedded_template().expect("embedded template must decode");
        assert!(tpl.schemas_by_name.contains_key("PaintDotNet.Document"));
        assert!(tpl.schemas_by_name.contains_key("PaintDotNet.BitmapLayer"));
        assert!(tpl.schemas_by_name.contains_key("PaintDotNet.MemoryBlock"));
        assert_eq!(tpl.chunk_size, 262_144);
    }
}

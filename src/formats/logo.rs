use crate::baseline::{copy_file_fast_verified, sha256_file};
use crate::format::MTK_PART_MAGIC;
use crate::sparse::{ImageSource, read_u32_le};
use anyhow::{Context, Result, anyhow, bail};
use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};
use std::path::Path;
use tracing::info;

const FLAT_HEADER_SIZE: usize = 512;
const PART_HEADER_SIZE: usize = 512;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogoChunkMeta {
    pub index: u32,
    pub file: String,
    pub offset: u32,
    pub compressed_size: u32,
    pub uncompressed_size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogoPartMeta {
    pub index: usize,
    pub name: String,
    pub data_size: u64,
    pub align_size: u32,
    pub image_type: u32,
    pub is_list_end: u32,
    pub header_hex: String,
    pub part_file: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogoMetadata {
    pub format: String,
    pub variant: String,
    pub header_size: u32,
    pub header_hex: Option<String>,
    pub picture_count: u32,
    pub total_size: u32,
    pub chunks: Vec<LogoChunkMeta>,
    pub parts: Vec<LogoPartMeta>,
    pub logo_part_index: Option<usize>,
    pub trailer_file: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LogoBaseline {
    original_sha256: String,
    original_size: u64,
    meta_sha256: String,
    file_hashes: HashMap<String, String>,
}

struct ParsedLogo {
    meta: LogoMetadata,
    chunk_raws: Vec<Vec<u8>>,
    part_datas: Vec<Vec<u8>>,
    trailer: Vec<u8>,
}

fn blake3_hex(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}

fn hex_encode(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() * 2);
    for b in data {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn hex_decode(s: &str) -> Result<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        bail!("invalid odd-length hex string");
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for &[hi_b, lo_b] in bytes.as_chunks::<2>().0 {
        let hi = hex_val(hi_b)?;
        let lo = hex_val(lo_b)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_val(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => bail!("invalid hex byte 0x{b:02x}"),
    }
}

const fn align_up(value: u64, align: u64) -> u64 {
    if align <= 1 {
        value
    } else {
        value.div_ceil(align) * align
    }
}

fn decompress_zlib(data: &[u8]) -> Result<Vec<u8>> {
    let mut decoder = ZlibDecoder::new(data);
    let mut out = Vec::new();
    decoder
        .read_to_end(&mut out)
        .context("failed to decompress zlib logo chunk")?;
    Ok(out)
}

fn compress_zlib(data: &[u8]) -> Result<Vec<u8>> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(data)?;
    encoder
        .finish()
        .context("failed to compress zlib logo chunk")
}

type ParsedLogoPayload = (u32, u32, Vec<Vec<u8>>, Vec<LogoChunkMeta>);
type ChunkUnpackResult = (String, String, Option<(u32, u32)>);

fn parse_chunk_payload(payload: &[u8], chunk_start_index: u32) -> Result<ParsedLogoPayload> {
    if payload.len() < 8 {
        bail!("logo payload too small for header");
    }
    let count = read_u32_le(payload, 0);
    let total_size = read_u32_le(payload, 4);
    if count == 0 || count > 4096 {
        bail!("invalid logo chunk count {count}");
    }
    let map_end = 8usize
        .checked_add(count as usize * 4)
        .ok_or_else(|| anyhow!("logo offset map size overflow"))?;
    if map_end > payload.len()
        || total_size as usize > payload.len()
        || (total_size as usize) < map_end
    {
        bail!(
            "invalid logo payload sizes: count={count} total={total_size} payload={}",
            payload.len()
        );
    }
    let mut offsets = Vec::with_capacity(count as usize);
    for i in 0..count as usize {
        offsets.push(read_u32_le(payload, 8 + i * 4));
    }
    let decoded: Vec<(Vec<u8>, LogoChunkMeta)> = (0..count as usize)
        .into_par_iter()
        .map(|i| {
            let start = offsets[i] as usize;
            let end = if i + 1 < count as usize {
                offsets[i + 1] as usize
            } else {
                total_size as usize
            };
            if start < map_end || end < start || end > total_size as usize {
                bail!("invalid logo chunk {i} range {start}..{end}");
            }
            let blob = &payload[start..end];
            let raw = decompress_zlib(blob)
                .with_context(|| format!("failed to decompress logo chunk {i}"))?;
            let meta = LogoChunkMeta {
                index: chunk_start_index + i as u32,
                file: format!("logo/chunk_{:02}.bgra", chunk_start_index as usize + i),
                offset: offsets[i],
                compressed_size: blob.len() as u32,
                uncompressed_size: raw.len() as u64,
                width: None,
                height: None,
            };
            Ok((raw, meta))
        })
        .collect::<Result<Vec<_>>>()?;

    let mut raws = Vec::with_capacity(decoded.len());
    let mut metas = Vec::with_capacity(decoded.len());
    for (raw, meta) in decoded {
        raws.push(raw);
        metas.push(meta);
    }
    Ok((count, total_size, raws, metas))
}

fn parse_logo_bytes(data: &[u8]) -> Result<ParsedLogo> {
    if data.len() < 12 {
        bail!("image too small to be a MediaTek logo");
    }
    let first_u32 = read_u32_le(data, 0);
    if first_u32 == MTK_PART_MAGIC {
        return parse_part_logo(data);
    }
    if data[8..12].eq_ignore_ascii_case(b"LOGO") {
        return parse_flat_logo(data);
    }
    bail!("unrecognized MediaTek logo header");
}

fn parse_flat_logo(data: &[u8]) -> Result<ParsedLogo> {
    if data.len() < FLAT_HEADER_SIZE + 8 {
        bail!("flat logo image too small");
    }
    let header = data[..FLAT_HEADER_SIZE].to_vec();
    let total = read_u32_le(data, FLAT_HEADER_SIZE + 4);
    let payload_start = FLAT_HEADER_SIZE;
    let payload_end = payload_start
        .checked_add(total as usize)
        .ok_or_else(|| anyhow!("logo payload size overflow"))?;
    if payload_end > data.len() {
        bail!(
            "flat logo payload {payload_end} exceeds image size {}",
            data.len()
        );
    }
    let payload = &data[payload_start..payload_end];
    let (picture_count, total_size, chunk_raws, chunks) = parse_chunk_payload(payload, 0)?;
    let trailer = data[payload_end..].to_vec();
    let meta = LogoMetadata {
        format: "mtk_logo".to_string(),
        variant: "flat".to_string(),
        header_size: FLAT_HEADER_SIZE as u32,
        header_hex: Some(hex_encode(&header)),
        picture_count,
        total_size,
        chunks,
        parts: Vec::new(),
        logo_part_index: None,
        trailer_file: if trailer.is_empty() {
            None
        } else {
            Some("logo/trailer.bin".to_string())
        },
    };
    Ok(ParsedLogo {
        meta,
        chunk_raws,
        part_datas: Vec::new(),
        trailer,
    })
}

fn parse_part_header(header: &[u8], index: usize) -> Result<(String, u64, u32, u32, u32)> {
    if header.len() < 80 {
        bail!("logo part header {index} too small");
    }
    let magic = read_u32_le(header, 0);
    if magic != MTK_PART_MAGIC {
        bail!("invalid logo part magic 0x{magic:08x} at part {index}");
    }
    let data_size = read_u32_le(header, 4) as u64;
    let name = {
        let bytes = &header[8..40];
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        String::from_utf8_lossy(&bytes[..end]).into_owned()
    };
    let is_legacy_ff = read_u32_le(header, 48) == u32::MAX && read_u32_le(header, 68) == u32::MAX;
    let (full_size, align_size, image_type, is_list_end) = if is_legacy_ff {
        (data_size, 1u32, 0u32, 1u32)
    } else {
        let image_type = read_u32_le(header, 60);
        let is_list_end = read_u32_le(header, 64);
        let align_size = read_u32_le(header, 68);
        let data_size_ext = read_u32_le(header, 72) as u64;
        (
            data_size | (data_size_ext << 32),
            align_size,
            image_type,
            is_list_end,
        )
    };
    Ok((name, full_size, align_size, image_type, is_list_end))
}

fn sanitize_part_name(name: &str) -> String {
    let mut s = String::new();
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            s.push(ch);
        } else {
            s.push('_');
        }
    }
    if s.is_empty() { "part".to_string() } else { s }
}

fn parse_part_logo(data: &[u8]) -> Result<ParsedLogo> {
    let mut parts_meta = Vec::new();
    let mut part_datas: Vec<Vec<u8>> = Vec::new();
    let mut offset = 0usize;
    let mut logo_part_index = None;
    let mut logo_payload_chunks = None;
    let mut logo_chunks_meta = Vec::new();
    let mut logo_chunk_raws = Vec::new();
    let mut first_trailer = Vec::new();
    let mut saw_end = false;

    for index in 0..64usize {
        if offset + PART_HEADER_SIZE > data.len() {
            break;
        }
        let header = &data[offset..offset + PART_HEADER_SIZE];
        let magic = read_u32_le(header, 0);
        if magic != MTK_PART_MAGIC {
            bail!("invalid logo part magic 0x{magic:08x} at offset {offset}");
        }
        let (name, data_size, align_size, image_type, is_list_end) =
            parse_part_header(header, index)?;
        if data_size > u32::MAX as u64 {
            bail!("logo part {name} larger than 4 GiB is unsupported");
        }
        let data_offset = offset + PART_HEADER_SIZE;
        let data_end = data_offset
            .checked_add(data_size as usize)
            .ok_or_else(|| anyhow!("logo part {name} size overflow"))?;
        if data_end > data.len() {
            bail!("logo part {name} exceeds image size");
        }
        let part_data = data[data_offset..data_end].to_vec();
        let mut part_file = None;

        if name.eq_ignore_ascii_case("logo") && logo_part_index.is_none() {
            let (count, total_size, raws, chunks) = parse_chunk_payload(&part_data, 0)?;
            logo_part_index = Some(index);
            logo_chunks_meta = chunks;
            logo_chunk_raws = raws;
            logo_payload_chunks = Some((count, total_size));
            // Keep metadata populated below.
            let _ = logo_payload_chunks;
        } else {
            let file = format!("logo/part_{:02}_{}.bin", index, sanitize_part_name(&name));
            part_file = Some(file);
        }
        parts_meta.push(LogoPartMeta {
            index,
            name,
            data_size,
            align_size,
            image_type,
            is_list_end,
            header_hex: hex_encode(&header[..PART_HEADER_SIZE]),
            part_file,
        });
        part_datas.push(part_data);
        offset = data_offset + align_up(data_size, align_size.max(1) as u64) as usize;
        if is_list_end != 0 {
            saw_end = true;
            break;
        }
        if offset <= data_offset {
            break;
        }
    }

    if parts_meta.is_empty() {
        bail!("logo image contains no MKIMG partitions");
    }
    if !saw_end && offset == 0 {
        bail!("logo image contains no complete MKIMG partitions");
    }
    if logo_part_index.is_none() {
        bail!("logo image has no 'logo' partition");
    }
    let (picture_count, total_size) =
        logo_payload_chunks.ok_or_else(|| anyhow!("logo partition has no payload"))?;
    if offset < data.len() {
        first_trailer = data[offset..].to_vec();
    }
    let meta = LogoMetadata {
        format: "mtk_logo".to_string(),
        variant: "mkimg_part".to_string(),
        header_size: PART_HEADER_SIZE as u32,
        header_hex: None,
        picture_count,
        total_size,
        chunks: logo_chunks_meta,
        parts: parts_meta,
        logo_part_index,
        trailer_file: if first_trailer.is_empty() {
            None
        } else {
            Some("logo/trailer.bin".to_string())
        },
    };
    Ok(ParsedLogo {
        meta,
        chunk_raws: logo_chunk_raws,
        part_datas,
        trailer: first_trailer,
    })
}

pub fn inspect_logo(src: &ImageSource) -> Result<serde_json::Value> {
    let mut data = vec![0u8; src.len() as usize];
    src.read_at(0, &mut data)?;
    let parsed = parse_logo_bytes(&data)?;
    serde_json::to_value(parsed.meta).context("failed to serialize logo metadata")
}

const PNG_SIG: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];

fn score_candidate_dim(data: &[u8], w: usize, h: usize) -> f64 {
    let stride = w * 4;
    let mut diff: u64 = 0;
    let mut samples: u64 = 0;
    let step_y = (h / 120).max(1);
    let mut y = 0usize;
    while y + 1 < h {
        let r1 = &data[y * stride..(y + 1) * stride];
        let r2 = &data[(y + 1) * stride..(y + 2) * stride];
        for x in (0..stride).step_by(4) {
            diff += (r1[x] as i32 - r2[x] as i32).unsigned_abs() as u64;
            diff += (r1[x + 1] as i32 - r2[x + 1] as i32).unsigned_abs() as u64;
            diff += (r1[x + 2] as i32 - r2[x + 2] as i32).unsigned_abs() as u64;
            samples += 3;
        }
        y += step_y;
    }
    if samples == 0 {
        f64::MAX
    } else {
        diff as f64 / samples as f64
    }
}

fn byte_diversity(data: &[u8]) -> usize {
    let mut seen = [false; 256];
    let mut count = 0usize;
    for &b in data.iter().step_by(16) {
        if !seen[b as usize] {
            seen[b as usize] = true;
            count += 1;
        }
    }
    count
}

fn candidate_dims_for_size(byte_len: usize) -> Vec<(usize, usize)> {
    if !byte_len.is_multiple_of(4) {
        return Vec::new();
    }
    let px = byte_len / 4;
    if px < 192 {
        return Vec::new();
    }
    let (min_w, min_h, max_w, max_h) = if px >= 360 * 360 {
        (360, 360, 2160, 3840)
    } else if px >= 240 {
        (19, 12, 1440, 3200)
    } else {
        (8, 4, 1440, 3200)
    };
    let mut cands = Vec::new();
    for w in min_w..=px.min(max_w) {
        if !px.is_multiple_of(w) {
            continue;
        }
        let h = px / w;
        if h >= min_h && h <= max_h {
            cands.push((w, h));
        }
    }
    if cands.is_empty() {
        for w in 8..=px.min(max_w) {
            if px.is_multiple_of(w) {
                let h = px / w;
                if h >= 4 && h <= max_h {
                    cands.push((w, h));
                    break;
                }
            }
        }
    }
    cands
}

fn best_dim_for_sample(data: &[u8], cands: &[(usize, usize)]) -> Option<(u32, u32)> {
    if cands.is_empty() {
        return None;
    }
    if cands.len() == 1 {
        return Some((cands[0].0 as u32, cands[0].1 as u32));
    }
    let mut best: Option<(f64, usize, usize)> = None;
    for &(w, h) in cands {
        let score = score_candidate_dim(data, w, h);
        if best.is_none_or(|(b_score, _, _)| score < b_score) {
            best = Some((score, w, h));
        }
    }
    best.map(|(_, w, h)| (w as u32, h as u32))
}

fn detect_logo_dimensions(chunk_raws: &[Vec<u8>]) -> Vec<Option<(u32, u32)>> {
    let mut by_size: HashMap<usize, Vec<&[u8]>> = HashMap::new();
    for raw in chunk_raws {
        by_size.entry(raw.len()).or_default().push(raw.as_slice());
    }
    let mut cands_by_size: HashMap<usize, Vec<(usize, usize)>> =
        HashMap::with_capacity(by_size.len());
    let mut group_default: HashMap<usize, Option<(u32, u32)>> =
        HashMap::with_capacity(by_size.len());
    for (&sz, group) in &by_size {
        let cands = candidate_dims_for_size(sz);
        let rep = group
            .iter()
            .copied()
            .max_by_key(|d| byte_diversity(d))
            .unwrap_or(&[]);
        group_default.insert(sz, best_dim_for_sample(rep, &cands));
        cands_by_size.insert(sz, cands);
    }

    chunk_raws
        .par_iter()
        .map(|raw| {
            let sz = raw.len();
            let px = sz / 4;
            if px >= 360 * 360 && byte_diversity(raw) > 1 {
                let cands = &cands_by_size[&sz];
                best_dim_for_sample(raw, cands)
            } else {
                group_default[&sz]
            }
        })
        .collect()
}

fn write_png_chunk(out: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(tag);
    out.extend_from_slice(data);
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(tag);
    hasher.update(data);
    out.extend_from_slice(&hasher.finalize().to_be_bytes());
}

fn encode_bgra_png(bgra: &[u8], width: u32, height: u32) -> Result<Vec<u8>> {
    let w = width as usize;
    let h = height as usize;
    let expected = w * h * 4;
    if bgra.len() != expected {
        bail!(
            "BGRA buffer length {} does not match {}x{} ({expected} bytes)",
            bgra.len(),
            width,
            height
        );
    }

    let mut raw_scanlines = Vec::with_capacity(h * (1 + w * 4));
    for y in 0..h {
        raw_scanlines.push(0); // Filter type 0 (None)
        let row = &bgra[y * w * 4..(y + 1) * w * 4];
        for px in row.as_chunks::<4>().0 {
            raw_scanlines.push(px[2]); // R
            raw_scanlines.push(px[1]); // G
            raw_scanlines.push(px[0]); // B
            raw_scanlines.push(px[3]); // A
        }
    }

    let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(&raw_scanlines)?;
    let idat = enc.finish()?;

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // bit depth
    ihdr[9] = 6; // color type RGBA
    let mut png = Vec::with_capacity(8 + 25 + 12 + idat.len() + 12);
    png.extend_from_slice(&PNG_SIG);
    write_png_chunk(&mut png, b"IHDR", &ihdr);
    write_png_chunk(&mut png, b"IDAT", &idat);
    write_png_chunk(&mut png, b"IEND", &[]);
    Ok(png)
}

fn paeth_predictor(a: u8, b: u8, c: u8) -> u8 {
    let a = a as i32;
    let b = b as i32;
    let c = c as i32;
    let p = a + b - c;
    let pa = (p - a).abs();
    let pb = (p - b).abs();
    let pc = (p - c).abs();
    if pa <= pb && pa <= pc {
        a as u8
    } else if pb <= pc {
        b as u8
    } else {
        c as u8
    }
}

fn decode_png_to_bgra(png: &[u8]) -> Result<Vec<u8>> {
    if png.len() < 8 || png[..8] != PNG_SIG {
        bail!("invalid PNG signature");
    }
    let mut pos = 8usize;
    let mut width = 0usize;
    let mut height = 0usize;
    let mut color_type = 0u8;
    let mut idat = Vec::new();

    while pos + 12 <= png.len() {
        let len = u32::from_be_bytes(png[pos..pos + 4].try_into().unwrap()) as usize;
        let tag = &png[pos + 4..pos + 8];
        let data_start = pos + 8;
        let data_end = data_start
            .checked_add(len)
            .ok_or_else(|| anyhow!("PNG chunk length overflow"))?;
        if data_end + 4 > png.len() {
            bail!("truncated PNG chunk");
        }
        let chunk_data = &png[data_start..data_end];
        match tag {
            b"IHDR" => {
                if chunk_data.len() != 13 {
                    bail!("invalid PNG IHDR length");
                }
                width = u32::from_be_bytes(chunk_data[0..4].try_into().unwrap()) as usize;
                height = u32::from_be_bytes(chunk_data[4..8].try_into().unwrap()) as usize;
                let bit_depth = chunk_data[8];
                color_type = chunk_data[9];
                let interlace = chunk_data[12];
                if bit_depth != 8 || !matches!(color_type, 2 | 6) || interlace != 0 {
                    bail!(
                        "unsupported PNG format (depth={bit_depth}, color={color_type}, interlace={interlace}); expected 8-bit RGB/RGBA non-interlaced"
                    );
                }
            }
            b"IDAT" => idat.extend_from_slice(chunk_data),
            b"IEND" => break,
            _ => {}
        }
        pos = data_end + 4;
    }

    if width == 0 || height == 0 || idat.is_empty() {
        bail!("PNG missing IHDR or IDAT");
    }
    let bpp = if color_type == 6 { 4usize } else { 3usize };
    let stride = width * bpp;
    let raw = decompress_zlib(&idat).context("failed to decompress PNG IDAT")?;
    if raw.len() != height * (1 + stride) {
        bail!(
            "unexpected PNG scanline length {} (expected {})",
            raw.len(),
            height * (1 + stride)
        );
    }

    let mut prev = vec![0u8; stride];
    let mut cur = vec![0u8; stride];
    let mut bgra = Vec::with_capacity(width * height * 4);

    for y in 0..height {
        let row = &raw[y * (1 + stride)..(y + 1) * (1 + stride)];
        let filter = row[0];
        let src = &row[1..];
        for i in 0..stride {
            let left = if i >= bpp { cur[i - bpp] } else { 0 };
            let up = prev[i];
            let up_left = if i >= bpp { prev[i - bpp] } else { 0 };
            cur[i] = match filter {
                0 => src[i],
                1 => src[i].wrapping_add(left),
                2 => src[i].wrapping_add(up),
                3 => src[i].wrapping_add((((left as u16) + (up as u16)) / 2) as u8),
                4 => src[i].wrapping_add(paeth_predictor(left, up, up_left)),
                other => bail!("unsupported PNG scanline filter {other}"),
            };
        }
        if bpp == 4 {
            for px in cur.as_chunks::<4>().0 {
                bgra.push(px[2]); // B
                bgra.push(px[1]); // G
                bgra.push(px[0]); // R
                bgra.push(px[3]); // A
            }
        } else {
            for px in cur.as_chunks::<3>().0 {
                bgra.push(px[2]); // B
                bgra.push(px[1]); // G
                bgra.push(px[0]); // R
                bgra.push(255); // A
            }
        }
        prev.copy_from_slice(&cur);
    }
    Ok(bgra)
}

pub fn unpack_logo(image_path: &Path, src: &ImageSource, out_dir: &Path) -> Result<()> {
    unpack_logo_with_hash(image_path, src, out_dir, false)
}

pub fn unpack_logo_with_hash(
    image_path: &Path,
    src: &ImageSource,
    out_dir: &Path,
    hash: bool,
) -> Result<()> {
    let mut data = vec![0u8; src.len() as usize];
    src.read_at(0, &mut data)?;
    let mut parsed = parse_logo_bytes(&data)?;
    let config_dir = out_dir.join("config");
    let logo_dir = out_dir.join("logo");
    fs::create_dir_all(&config_dir)?;
    fs::create_dir_all(&logo_dir)?;

    let dims = detect_logo_dimensions(&parsed.chunk_raws);
    let chunk_results: Vec<ChunkUnpackResult> = parsed
        .chunk_raws
        .par_iter()
        .enumerate()
        .map(|(i, raw)| {
            if let Some((w, h)) = dims[i] {
                let png = encode_bgra_png(raw, w, h)?;
                let rel = format!("logo/chunk_{:02}.png", parsed.meta.chunks[i].index);
                let path = out_dir.join(&rel);
                fs::write(&path, &png)?;
                let digest = if hash {
                    blake3_hex(&png)
                } else {
                    String::new()
                };
                Ok((rel, digest, Some((w, h))))
            } else {
                let rel = parsed.meta.chunks[i].file.clone();
                let path = out_dir.join(&rel);
                fs::write(&path, raw)?;
                let digest = if hash { blake3_hex(raw) } else { String::new() };
                Ok((rel, digest, None))
            }
        })
        .collect::<Result<Vec<_>>>()?;

    let mut file_hashes = HashMap::with_capacity(chunk_results.len());
    for (i, (rel, hash, dim)) in chunk_results.into_iter().enumerate() {
        if let Some((w, h)) = dim {
            parsed.meta.chunks[i].file = rel.clone();
            parsed.meta.chunks[i].width = Some(w);
            parsed.meta.chunks[i].height = Some(h);
        }
        file_hashes.insert(rel, hash);
    }
    if let Some(trailer_file) = &parsed.meta.trailer_file {
        let path = out_dir.join(trailer_file);
        fs::write(&path, &parsed.trailer)?;
        if hash {
            file_hashes.insert(trailer_file.clone(), blake3_hex(&parsed.trailer));
        }
    }
    if parsed.meta.variant == "mkimg_part" {
        for (idx, part) in parsed.meta.parts.iter().enumerate() {
            if let Some(rel) = &part.part_file {
                let part_data = &parsed.part_datas[idx];
                let path = out_dir.join(rel);
                fs::write(&path, part_data)?;
                if hash {
                    file_hashes.insert(rel.clone(), blake3_hex(part_data));
                }
            }
        }
    }

    let meta_path = config_dir.join("logo.json");
    let meta_bytes = serde_json::to_vec_pretty(&parsed.meta)?;
    fs::write(&meta_path, &meta_bytes)?;
    if !hash {
        return Ok(());
    }
    let original_sha256 = sha256_file(image_path)?;
    let baseline_img = config_dir.join(".baseline.img");
    copy_file_fast_verified(image_path, &baseline_img, Some(&original_sha256))?;
    let baseline = LogoBaseline {
        original_sha256,
        original_size: src.len(),
        meta_sha256: blake3_hex(&meta_bytes),
        file_hashes,
    };
    serde_json::to_writer_pretty(
        File::create(config_dir.join("logo_baseline.json"))?,
        &baseline,
    )?;
    info!(
        variant = %parsed.meta.variant,
        chunks = parsed.meta.chunks.len(),
        parts = parsed.meta.parts.len(),
        out = %out_dir.display(),
        "logo.unpacked"
    );
    Ok(())
}

fn build_chunk_payload(chunks: &[Vec<u8>]) -> Result<Vec<u8>> {
    let count = chunks.len() as u32;
    let start = 8usize
        .checked_add(chunks.len() * 4)
        .ok_or_else(|| anyhow!("logo offset map overflow"))?;
    let total_size = chunks.iter().try_fold(start, |acc, c| {
        acc.checked_add(c.len())
            .ok_or_else(|| anyhow!("logo payload size overflow"))
    })?;
    if total_size > u32::MAX as usize {
        bail!("logo payload exceeds 4 GiB");
    }
    let mut out = vec![0u8; total_size];
    out[0..4].copy_from_slice(&count.to_le_bytes());
    out[4..8].copy_from_slice(&(total_size as u32).to_le_bytes());
    let mut pos = start;
    for (i, chunk) in chunks.iter().enumerate() {
        out[8 + i * 4..12 + i * 4].copy_from_slice(&(pos as u32).to_le_bytes());
        out[pos..pos + chunk.len()].copy_from_slice(chunk);
        pos += chunk.len();
    }
    Ok(out)
}

fn set_part_data_size(header_hex: &str, new_size: u32) -> Result<Vec<u8>> {
    let mut header = hex_decode(header_hex)?;
    if header.len() < PART_HEADER_SIZE {
        bail!("invalid stored logo part header size {}", header.len());
    }
    header[4..8].copy_from_slice(&new_size.to_le_bytes());
    if read_u32_le(&header, 48) != u32::MAX {
        header[72..76].copy_from_slice(&0u32.to_le_bytes());
    }
    Ok(header)
}

fn rebuild_logo(meta: &LogoMetadata, unpacked_dir: &Path) -> Result<Vec<u8>> {
    let compressed_chunks: Vec<Vec<u8>> = meta
        .chunks
        .par_iter()
        .map(|chunk| {
            let raw_path = unpacked_dir.join(&chunk.file);
            let file_bytes = fs::read(&raw_path)
                .with_context(|| format!("failed to read logo chunk {}", raw_path.display()))?;
            let raw = if file_bytes.starts_with(&PNG_SIG) {
                decode_png_to_bgra(&file_bytes)
                    .with_context(|| format!("failed to decode PNG chunk {}", raw_path.display()))?
            } else {
                file_bytes
            };
            compress_zlib(&raw)
        })
        .collect::<Result<Vec<_>>>()?;
    let payload = build_chunk_payload(&compressed_chunks)?;
    let trailer = if let Some(rel) = &meta.trailer_file {
        fs::read(unpacked_dir.join(rel))?
    } else {
        Vec::new()
    };

    if meta.variant == "flat" {
        let header_hex = meta
            .header_hex
            .as_ref()
            .ok_or_else(|| anyhow!("flat logo metadata missing header_hex"))?;
        let header = hex_decode(header_hex)?;
        if header.len() != FLAT_HEADER_SIZE {
            bail!("invalid stored flat logo header length {}", header.len());
        }
        let mut out = Vec::with_capacity(header.len() + payload.len() + trailer.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&payload);
        out.extend_from_slice(&trailer);
        return Ok(out);
    }

    if meta.variant == "mkimg_part" {
        let logo_part_index = meta
            .logo_part_index
            .ok_or_else(|| anyhow!("MKIMG logo metadata missing logo_part_index"))?;
        let mut out = Vec::new();
        for part in &meta.parts {
            if part.index == logo_part_index {
                if payload.len() > u32::MAX as usize {
                    bail!("logo payload exceeds 4 GiB");
                }
                let header = set_part_data_size(&part.header_hex, payload.len() as u32)?;
                out.extend_from_slice(&header);
                out.extend_from_slice(&payload);
                let align = part.align_size.max(1) as u64;
                let pad = align_up(payload.len() as u64, align) as usize - payload.len();
                out.resize(out.len() + pad, 0);
            } else {
                let rel = part
                    .part_file
                    .as_ref()
                    .ok_or_else(|| anyhow!("logo part {} missing part_file", part.index))?;
                let data = fs::read(unpacked_dir.join(rel))
                    .with_context(|| format!("failed to read logo part file {rel}"))?;
                if data.len() > u32::MAX as usize {
                    bail!("logo part {} exceeds 4 GiB", part.name);
                }
                let header = set_part_data_size(&part.header_hex, data.len() as u32)?;
                out.extend_from_slice(&header);
                out.extend_from_slice(&data);
                let align = part.align_size.max(1) as u64;
                let pad = align_up(data.len() as u64, align) as usize - data.len();
                out.resize(out.len() + pad, 0);
            }
        }
        out.extend_from_slice(&trailer);
        return Ok(out);
    }

    bail!("unsupported logo variant '{}'", meta.variant);
}

pub fn repack_logo(unpacked_dir: &Path, out_path: &Path) -> Result<()> {
    repack_logo_with_hash(unpacked_dir, out_path, false)
}

pub fn repack_logo_with_hash(unpacked_dir: &Path, out_path: &Path, hash: bool) -> Result<()> {
    let config_dir = unpacked_dir.join("config");
    let meta_path = config_dir.join("logo.json");
    let meta_bytes =
        fs::read(&meta_path).with_context(|| format!("failed to read {}", meta_path.display()))?;
    let meta: LogoMetadata = serde_json::from_slice(&meta_bytes)
        .with_context(|| format!("failed to parse {}", meta_path.display()))?;
    let baseline_path = config_dir.join("logo_baseline.json");
    if hash && baseline_path.is_file() {
        let baseline: LogoBaseline = serde_json::from_slice(&fs::read(&baseline_path)?)?;
        let baseline_img = config_dir.join(".baseline.img");
        let mut unchanged = baseline_img.is_file()
            && fs::metadata(&baseline_img)?.len() == baseline.original_size
            && blake3_hex(&meta_bytes) == baseline.meta_sha256;
        if unchanged {
            unchanged = baseline.file_hashes.par_iter().all(|(rel, expected)| {
                let path = unpacked_dir.join(rel);
                path.is_file() && sha256_file(&path).is_ok_and(|h| h == *expected)
            });
        }
        if unchanged {
            if let Some(parent) = out_path.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            copy_file_fast_verified(&baseline_img, out_path, Some(&baseline.original_sha256))?;
            info!(
                out = %out_path.display(),
                sha256 = %baseline.original_sha256,
                "repack.lossless_passthrough"
            );
            return Ok(());
        }
    }
    let bytes = rebuild_logo(&meta, unpacked_dir)?;
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut out = BufWriter::new(File::create(out_path)?);
    out.write_all(&bytes)?;
    out.flush()?;
    info!(
        out = %out_path.display(),
        size = bytes.len(),
        chunks = meta.chunks.len(),
        "repack.complete"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_work(prefix: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("{prefix}_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn build_flat(chunks: &[Vec<u8>], header: &[u8]) -> Vec<u8> {
        let blobs: Vec<Vec<u8>> = chunks.iter().map(|c| compress_zlib(c).unwrap()).collect();
        let payload = build_chunk_payload(&blobs).unwrap();
        let mut out = Vec::new();
        out.extend_from_slice(&header[..512]);
        out.extend_from_slice(&payload);
        out.extend_from_slice(&[0u8; 7]);
        out
    }

    #[test]
    fn logo_flat_unpack_repack_lossless_and_edit() {
        let work = temp_work("opreker_logo_flat_test");
        let mut header = vec![0u8; 512];
        header[8..12].copy_from_slice(b"LOGO");
        let chunk0 = vec![0x11u8; 300];
        let chunk1 = vec![0x22u8; 128];
        let image = build_flat(&[chunk0.clone(), chunk1.clone()], &header);
        let img_path = work.join("logo.bin");
        fs::write(&img_path, &image).unwrap();
        let file = File::open(&img_path).unwrap();
        let src = ImageSource::open(&file).unwrap();
        let out = work.join("unpacked");
        unpack_logo(&img_path, &src, &out).unwrap();
        assert_eq!(fs::read(out.join("logo/chunk_00.bgra")).unwrap(), chunk0);
        assert_eq!(fs::read(out.join("logo/chunk_01.bgra")).unwrap(), chunk1);
        let meta: LogoMetadata =
            serde_json::from_slice(&fs::read(out.join("config/logo.json")).unwrap()).unwrap();
        assert_eq!(meta.variant, "flat");
        assert_eq!(meta.chunks.len(), 2);

        let repacked = work.join("repacked.bin");
        repack_logo(&out, &repacked).unwrap();
        assert_eq!(fs::read(&repacked).unwrap(), image);

        fs::write(out.join("logo/chunk_01.bgra"), vec![0x33u8; 64]).unwrap();
        let edited = work.join("edited.bin");
        repack_logo(&out, &edited).unwrap();
        let edited_bytes = fs::read(&edited).unwrap();
        let parsed = parse_logo_bytes(&edited_bytes).unwrap();
        assert_eq!(parsed.chunk_raws[0], chunk0);
        assert_eq!(parsed.chunk_raws[1], vec![0x33u8; 64]);
        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn logo_mkimg_part_unpack_repack_preserves_cert_parts() {
        let work = temp_work("opreker_logo_part_test");
        let chunk = vec![0x44u8; 256];
        let blob = compress_zlib(&chunk).unwrap();
        let payload = build_chunk_payload(&[blob]).unwrap();
        let make_header = |name: &str, size: usize, image_type: u32, end: u32| {
            let mut h = vec![0u8; 512];
            h[0..4].copy_from_slice(&MTK_PART_MAGIC.to_le_bytes());
            h[4..8].copy_from_slice(&(size as u32).to_le_bytes());
            h[8..8 + name.len()].copy_from_slice(name.as_bytes());
            h[60..64].copy_from_slice(&image_type.to_le_bytes());
            h[64..68].copy_from_slice(&end.to_le_bytes());
            h[68..72].copy_from_slice(&16u32.to_le_bytes());
            h
        };
        let cert = vec![0x5Au8; 40];
        let mut image = Vec::new();
        image.extend_from_slice(&make_header("logo", payload.len(), 0, 0));
        image.extend_from_slice(&payload);
        image.resize(align_up(image.len() as u64, 16) as usize, 0);
        image.extend_from_slice(&make_header("cert2", cert.len(), 0x02000002, 1));
        image.extend_from_slice(&cert);
        image.resize(align_up(image.len() as u64, 16) as usize, 0);

        let img_path = work.join("logo.img");
        fs::write(&img_path, &image).unwrap();
        let file = File::open(&img_path).unwrap();
        let src = ImageSource::open(&file).unwrap();
        let out = work.join("unpacked");
        unpack_logo(&img_path, &src, &out).unwrap();
        let meta: LogoMetadata =
            serde_json::from_slice(&fs::read(out.join("config/logo.json")).unwrap()).unwrap();
        assert_eq!(meta.variant, "mkimg_part");
        assert_eq!(meta.parts.len(), 2);
        assert!(
            out.join(meta.parts[1].part_file.as_ref().unwrap())
                .is_file()
        );

        let repacked = work.join("repacked.img");
        repack_logo(&out, &repacked).unwrap();
        assert_eq!(fs::read(&repacked).unwrap(), image);

        fs::write(out.join("logo/chunk_00.bgra"), vec![0x77u8; 128]).unwrap();
        let edited = work.join("edited.img");
        repack_logo(&out, &edited).unwrap();
        let parsed = parse_logo_bytes(&fs::read(&edited).unwrap()).unwrap();
        assert_eq!(parsed.chunk_raws[0], vec![0x77u8; 128]);
        assert_eq!(parsed.part_datas[1], cert);
        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn logo_png_auto_detect_unpack_repack_and_edit() {
        let work = temp_work("opreker_logo_png_test");
        let mut header = vec![0u8; 512];
        header[8..12].copy_from_slice(b"LOGO");
        let w = 40usize;
        let h = 30usize;
        let mut bgra = vec![0u8; w * h * 4];
        for y in 0..h {
            for x in 0..w {
                let off = (y * w + x) * 4;
                bgra[off] = (x * 6) as u8; // B
                bgra[off + 1] = (y * 8) as u8; // G
                bgra[off + 2] = 200; // R
                bgra[off + 3] = 255; // A
            }
        }
        let image = build_flat(&[bgra.clone()], &header);
        let img_path = work.join("logo.bin");
        fs::write(&img_path, &image).unwrap();
        let file = File::open(&img_path).unwrap();
        let src = ImageSource::open(&file).unwrap();
        let out = work.join("unpacked");
        unpack_logo(&img_path, &src, &out).unwrap();

        let png_path = out.join("logo/chunk_00.png");
        assert!(png_path.is_file());
        let png_bytes = fs::read(&png_path).unwrap();
        assert_eq!(decode_png_to_bgra(&png_bytes).unwrap(), bgra);
        let meta: LogoMetadata =
            serde_json::from_slice(&fs::read(out.join("config/logo.json")).unwrap()).unwrap();
        assert_eq!(meta.chunks[0].width, Some(40));
        assert_eq!(meta.chunks[0].height, Some(30));

        // Lossless passthrough
        let repacked = work.join("repacked.bin");
        repack_logo(&out, &repacked).unwrap();
        assert_eq!(fs::read(&repacked).unwrap(), image);

        // Edit PNG and repack back to BGRA
        let mut edited_bgra = bgra.clone();
        edited_bgra[0] = 42;
        edited_bgra[2] = 99;
        let edited_png = encode_bgra_png(&edited_bgra, w as u32, h as u32).unwrap();
        fs::write(&png_path, edited_png).unwrap();
        let edited = work.join("edited.bin");
        repack_logo(&out, &edited).unwrap();
        let parsed = parse_logo_bytes(&fs::read(&edited).unwrap()).unwrap();
        assert_eq!(parsed.chunk_raws[0], edited_bgra);

        let _ = fs::remove_dir_all(&work);
    }
}

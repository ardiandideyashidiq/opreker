use crate::baseline::{copy_file_fast_verified, sha256_file};
use crate::format::MTK_PART_MAGIC;
use crate::sparse::{ImageSource, read_u32_le};
use anyhow::{Context, Result, anyhow, bail};
use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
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
    for pair in bytes.chunks_exact(2) {
        let hi = hex_val(pair[0])?;
        let lo = hex_val(pair[1])?;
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

fn parse_chunk_payload(
    payload: &[u8],
    chunk_start_index: u32,
) -> Result<(u32, u32, Vec<Vec<u8>>, Vec<LogoChunkMeta>)> {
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
    let mut raws = Vec::with_capacity(count as usize);
    let mut metas = Vec::with_capacity(count as usize);
    for i in 0..count as usize {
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
        metas.push(LogoChunkMeta {
            index: chunk_start_index + i as u32,
            file: format!("logo/chunk_{:02}.bgra", chunk_start_index as usize + i),
            offset: offsets[i],
            compressed_size: blob.len() as u32,
            uncompressed_size: raw.len() as u64,
        });
        raws.push(raw);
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
    let image_type = read_u32_le(header, 60);
    let is_list_end = read_u32_le(header, 64);
    let align_size = read_u32_le(header, 68);
    let data_size_ext = read_u32_le(header, 72) as u64;
    let full_size = data_size | (data_size_ext << 32);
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

        if name == "logo" && logo_part_index.is_none() {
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

pub fn unpack_logo(image_path: &Path, src: &ImageSource, out_dir: &Path) -> Result<()> {
    let mut data = vec![0u8; src.len() as usize];
    src.read_at(0, &mut data)?;
    let parsed = parse_logo_bytes(&data)?;
    let config_dir = out_dir.join("config");
    let logo_dir = out_dir.join("logo");
    fs::create_dir_all(&config_dir)?;
    fs::create_dir_all(&logo_dir)?;

    let mut file_hashes = HashMap::new();
    for (i, raw) in parsed.chunk_raws.iter().enumerate() {
        let rel = &parsed.meta.chunks[i].file;
        let path = out_dir.join(rel);
        fs::write(&path, raw)?;
        file_hashes.insert(rel.clone(), blake3_hex(raw));
    }
    if let Some(trailer_file) = &parsed.meta.trailer_file {
        let path = out_dir.join(trailer_file);
        fs::write(&path, &parsed.trailer)?;
        file_hashes.insert(trailer_file.clone(), blake3_hex(&parsed.trailer));
    }
    if parsed.meta.variant == "mkimg_part" {
        for (idx, part) in parsed.meta.parts.iter().enumerate() {
            if let Some(rel) = &part.part_file {
                let part_data = &parsed.part_datas[idx];
                let path = out_dir.join(rel);
                fs::write(&path, part_data)?;
                file_hashes.insert(rel.clone(), blake3_hex(part_data));
            }
        }
    }

    let meta_path = config_dir.join("logo.json");
    let meta_bytes = serde_json::to_vec_pretty(&parsed.meta)?;
    fs::write(&meta_path, &meta_bytes)?;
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
    header[72..76].copy_from_slice(&0u32.to_le_bytes());
    Ok(header)
}

fn rebuild_logo(meta: &LogoMetadata, unpacked_dir: &Path) -> Result<Vec<u8>> {
    let mut compressed_chunks = Vec::with_capacity(meta.chunks.len());
    for chunk in &meta.chunks {
        let raw_path = unpacked_dir.join(&chunk.file);
        let raw = fs::read(&raw_path)
            .with_context(|| format!("failed to read logo chunk {}", raw_path.display()))?;
        compressed_chunks.push(compress_zlib(&raw)?);
    }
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
    let config_dir = unpacked_dir.join("config");
    let meta_path = config_dir.join("logo.json");
    let meta_bytes =
        fs::read(&meta_path).with_context(|| format!("failed to read {}", meta_path.display()))?;
    let meta: LogoMetadata = serde_json::from_slice(&meta_bytes)
        .with_context(|| format!("failed to parse {}", meta_path.display()))?;
    let baseline_path = config_dir.join("logo_baseline.json");
    if baseline_path.is_file() {
        let baseline: LogoBaseline = serde_json::from_slice(&fs::read(&baseline_path)?)?;
        let baseline_img = config_dir.join(".baseline.img");
        let mut unchanged = baseline_img.is_file()
            && fs::metadata(&baseline_img)?.len() == baseline.original_size
            && blake3_hex(&meta_bytes) == baseline.meta_sha256;
        if unchanged {
            for (rel, expected) in &baseline.file_hashes {
                let path = unpacked_dir.join(rel);
                if !path.is_file() || sha256_file(&path)? != *expected {
                    unchanged = false;
                    break;
                }
            }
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
}

use crate::baseline::{copy_file_fast_verified, sha256_file};
use crate::sparse::{ImageSource, read_u32_le};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::Path;
use tracing::info;

pub const AML_RES_MAGIC: &[u8; 8] = b"AML_RES!";
const AML_RES_HEAD_SZ: usize = 64;
const AML_ITEM_HEAD_SZ: usize = 64;
const IH_MAGIC: u32 = 0x2705_1956;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AmlogicItemMeta {
    pub index: usize,
    pub name: String,
    pub file: String,
    pub size: u32,
    pub start: u32,
    pub end: u32,
    pub dcrc: u32,
    pub nums: u8,
    pub item_type: u8,
    pub comp: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AmlogicMetadata {
    pub version: u32,
    pub img_sz: u32,
    pub align_sz: u32,
    pub items: Vec<AmlogicItemMeta>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AmlogicBaseline {
    original_sha256: String,
    original_size: u64,
    meta_sha256: String,
    file_hashes: HashMap<String, String>,
}

fn blake3_hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

fn align_up(v: usize, align: usize) -> usize {
    if align <= 1 {
        return v;
    }
    v.div_ceil(align) * align
}

fn sanitize_name(name: &str) -> String {
    let mut s = String::new();
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == '.' {
            s.push(ch);
        } else {
            s.push('_');
        }
    }
    if s.is_empty() { "item".to_string() } else { s }
}

fn parse_amlogic(data: &[u8]) -> Result<(AmlogicMetadata, Vec<Vec<u8>>)> {
    if data.len() < AML_RES_HEAD_SZ || &data[8..16] != AML_RES_MAGIC {
        bail!("not an Amlogic resource image: missing AML_RES! magic");
    }
    let version = read_u32_le(data, 4);
    if version == 0 || version > 2 {
        bail!("unsupported Amlogic resource version {version}");
    }
    let img_sz = read_u32_le(data, 16);
    let item_count = read_u32_le(data, 20) as usize;
    let align_sz = read_u32_le(data, 24).max(16);

    let mut items = Vec::with_capacity(item_count);
    let mut payloads = Vec::with_capacity(item_count);
    let mut off = AML_RES_HEAD_SZ;

    for idx in 0..item_count.max(1) {
        if off + AML_ITEM_HEAD_SZ > data.len() {
            break;
        }
        let hdr = &data[off..off + AML_ITEM_HEAD_SZ];
        let magic = read_u32_le(hdr, 0);
        if magic != IH_MAGIC {
            bail!("invalid Amlogic item magic 0x{magic:08x} at offset {off}");
        }
        let size = read_u32_le(hdr, 8);
        let start = read_u32_le(hdr, 12);
        let end = read_u32_le(hdr, 16);
        let next = read_u32_le(hdr, 20);
        let dcrc = read_u32_le(hdr, 24);
        let nums = hdr[29];
        let item_type = hdr[30];
        let comp = hdr[31];
        let name_slice = &hdr[32..64];
        let name_end = name_slice
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(name_slice.len());
        let name = String::from_utf8_lossy(&name_slice[..name_end]).into_owned();

        let p_start = start as usize;
        let p_end = p_start
            .checked_add(size as usize)
            .ok_or_else(|| anyhow::anyhow!("Amlogic item '{name}' size overflow"))?;
        if p_end > data.len() {
            bail!("Amlogic item '{name}' exceeds image size");
        }
        let payload = data[p_start..p_end].to_vec();
        let ext = if payload.starts_with(b"BM") {
            "bmp"
        } else if payload.starts_with(b"\x89PNG") {
            "png"
        } else {
            "bin"
        };
        let file = format!("amlogic/{:02}_{}.{}", idx, sanitize_name(&name), ext);
        items.push(AmlogicItemMeta {
            index: idx,
            name,
            file,
            size,
            start,
            end,
            dcrc,
            nums,
            item_type,
            comp,
        });
        payloads.push(payload);

        if next == 0 {
            break;
        }
        off = next as usize;
    }

    Ok((
        AmlogicMetadata {
            version,
            img_sz,
            align_sz,
            items,
        },
        payloads,
    ))
}

pub fn inspect_amlogic(src: &ImageSource) -> Result<serde_json::Value> {
    let mut data = vec![0u8; src.len() as usize];
    src.read_at(0, &mut data)?;
    let (meta, _) = parse_amlogic(&data)?;
    serde_json::to_value(meta).context("failed to serialize Amlogic metadata")
}

pub fn unpack_amlogic(image_path: &Path, src: &ImageSource, out_dir: &Path) -> Result<()> {
    unpack_amlogic_with_hash(image_path, src, out_dir, false)
}

pub fn unpack_amlogic_with_hash(
    image_path: &Path,
    src: &ImageSource,
    out_dir: &Path,
    hash: bool,
) -> Result<()> {
    let mut data = vec![0u8; src.len() as usize];
    src.read_at(0, &mut data)?;
    let (meta, payloads) = parse_amlogic(&data)?;

    let config_dir = out_dir.join("config");
    let aml_dir = out_dir.join("amlogic");
    fs::create_dir_all(&config_dir)?;
    fs::create_dir_all(&aml_dir)?;

    let mut file_hashes = HashMap::with_capacity(meta.items.len());
    for (item, payload) in meta.items.iter().zip(payloads.iter()) {
        fs::write(out_dir.join(&item.file), payload)?;
        if hash {
            file_hashes.insert(item.file.clone(), blake3_hex(payload));
        }
    }

    let meta_bytes = serde_json::to_vec_pretty(&meta)?;
    fs::write(config_dir.join("amlogic.json"), &meta_bytes)?;

    if !hash {
        return Ok(());
    }
    let original_sha256 = sha256_file(image_path)?;
    copy_file_fast_verified(
        image_path,
        &config_dir.join(".baseline.img"),
        Some(&original_sha256),
    )?;
    let baseline = AmlogicBaseline {
        original_sha256,
        original_size: src.len(),
        meta_sha256: blake3_hex(&meta_bytes),
        file_hashes,
    };
    serde_json::to_writer_pretty(
        File::create(config_dir.join("amlogic_baseline.json"))?,
        &baseline,
    )?;
    info!(
        version = meta.version,
        items = meta.items.len(),
        out = %out_dir.display(),
        "amlogic.unpacked"
    );
    Ok(())
}

pub fn repack_amlogic(unpacked_dir: &Path, out_path: &Path) -> Result<()> {
    repack_amlogic_with_hash(unpacked_dir, out_path, false)
}

pub fn repack_amlogic_with_hash(unpacked_dir: &Path, out_path: &Path, hash: bool) -> Result<()> {
    let config_dir = unpacked_dir.join("config");
    let meta_path = config_dir.join("amlogic.json");
    let meta_bytes =
        fs::read(&meta_path).with_context(|| format!("failed to read {}", meta_path.display()))?;
    let meta: AmlogicMetadata = serde_json::from_slice(&meta_bytes)?;

    let baseline_path = config_dir.join("amlogic_baseline.json");
    if hash && baseline_path.is_file() {
        let baseline: AmlogicBaseline = serde_json::from_slice(&fs::read(&baseline_path)?)?;
        let baseline_img = config_dir.join(".baseline.img");
        let mut unchanged = baseline_img.is_file()
            && fs::metadata(&baseline_img)?.len() == baseline.original_size
            && blake3_hex(&meta_bytes) == baseline.meta_sha256;
        if unchanged {
            for (rel, expected) in &baseline.file_hashes {
                let p = unpacked_dir.join(rel);
                if !p.is_file() || sha256_file(&p)? != *expected {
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

    let align = meta.align_sz.max(16) as usize;
    let table_end = AML_RES_HEAD_SZ + meta.items.len() * AML_ITEM_HEAD_SZ;
    let mut data_pack = Vec::new();
    let mut starts = Vec::with_capacity(meta.items.len());
    let mut payloads = Vec::with_capacity(meta.items.len());

    for item in &meta.items {
        let p = unpacked_dir.join(&item.file);
        let data = fs::read(&p).with_context(|| format!("failed to read {}", p.display()))?;
        let start = table_end + data_pack.len();
        starts.push(start as u32);
        data_pack.extend_from_slice(&data);
        let padded = align_up(data_pack.len(), align);
        data_pack.resize(padded, 0);
        payloads.push(data);
    }

    let mut out = vec![0u8; table_end + data_pack.len()];
    let total_sz = out.len() as u32;
    out[4..8].copy_from_slice(&meta.version.to_le_bytes());
    out[8..16].copy_from_slice(AML_RES_MAGIC);
    out[16..20].copy_from_slice(&total_sz.to_le_bytes());
    out[20..24].copy_from_slice(&(meta.items.len() as u32).to_le_bytes());
    out[24..28].copy_from_slice(&(align as u32).to_le_bytes());

    for (i, (item, data)) in meta.items.iter().zip(payloads.iter()).enumerate() {
        let base = AML_RES_HEAD_SZ + i * AML_ITEM_HEAD_SZ;
        let dcrc = crc32fast::hash(data);
        let next = if i + 1 < meta.items.len() {
            (AML_RES_HEAD_SZ + (i + 1) * AML_ITEM_HEAD_SZ) as u32
        } else {
            0
        };
        out[base..base + 4].copy_from_slice(&IH_MAGIC.to_le_bytes());
        out[base + 8..base + 12].copy_from_slice(&(data.len() as u32).to_le_bytes());
        out[base + 12..base + 16].copy_from_slice(&starts[i].to_le_bytes());
        out[base + 16..base + 20].copy_from_slice(&item.end.to_le_bytes());
        out[base + 20..base + 24].copy_from_slice(&next.to_le_bytes());
        out[base + 24..base + 28].copy_from_slice(&dcrc.to_le_bytes());
        out[base + 28] = i as u8;
        out[base + 29] = item.nums;
        out[base + 30] = item.item_type;
        out[base + 31] = item.comp;
        let nb = item.name.as_bytes();
        let copy_len = nb.len().min(32);
        out[base + 32..base + 32 + copy_len].copy_from_slice(&nb[..copy_len]);
    }
    out[table_end..].copy_from_slice(&data_pack);
    let img_crc = crc32fast::hash(&out[4..]);
    out[0..4].copy_from_slice(&img_crc.to_le_bytes());

    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut w = BufWriter::new(File::create(out_path)?);
    w.write_all(&out)?;
    w.flush()?;
    info!(out = %out_path.display(), size = out.len(), "amlogic.repack.complete");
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

    #[test]
    fn amlogic_v2_unpack_repack_lossless_and_edit() {
        let work = temp_work("opreker_aml_test");
        let bmp0 = b"BM\x10\x00\x00\x00test-bmp-0".to_vec();
        let bmp1 = b"BM\x10\x00\x00\x00test-bmp-1".to_vec();

        let table_end = 64 + 2 * 64;
        let mut raw = vec![0u8; table_end + 32];
        raw[4..8].copy_from_slice(&2u32.to_le_bytes()); // v2
        raw[8..16].copy_from_slice(AML_RES_MAGIC);
        let raw_len = raw.len() as u32;
        raw[16..20].copy_from_slice(&raw_len.to_le_bytes());
        raw[20..24].copy_from_slice(&2u32.to_le_bytes());
        raw[24..28].copy_from_slice(&16u32.to_le_bytes());

        // Item 0
        raw[64..68].copy_from_slice(&IH_MAGIC.to_le_bytes());
        raw[72..76].copy_from_slice(&(bmp0.len() as u32).to_le_bytes());
        raw[76..80].copy_from_slice(&(table_end as u32).to_le_bytes());
        raw[84..88].copy_from_slice(&((64 + 64) as u32).to_le_bytes());
        raw[96..102].copy_from_slice(b"bootup");
        raw[table_end..table_end + bmp0.len()].copy_from_slice(&bmp0);

        // Item 1
        let off1 = table_end + 16;
        raw[128..132].copy_from_slice(&IH_MAGIC.to_le_bytes());
        raw[136..140].copy_from_slice(&(bmp1.len() as u32).to_le_bytes());
        raw[140..144].copy_from_slice(&(off1 as u32).to_le_bytes());
        raw[160..169].copy_from_slice(b"upgrade_0");
        raw[off1..off1 + bmp1.len()].copy_from_slice(&bmp1);

        let img_path = work.join("logo.img");
        fs::write(&img_path, &raw).unwrap();
        let file = File::open(&img_path).unwrap();
        let src = ImageSource::open(&file).unwrap();

        let unpacked = work.join("unpacked");
        unpack_amlogic_with_hash(&img_path, &src, &unpacked, true).unwrap();
        assert_eq!(
            fs::read(unpacked.join("amlogic/00_bootup.bmp")).unwrap(),
            bmp0
        );

        let repacked = work.join("repacked.img");
        repack_amlogic_with_hash(&unpacked, &repacked, true).unwrap();
        assert_eq!(fs::read(&repacked).unwrap(), raw);

        fs::write(unpacked.join("amlogic/00_bootup.bmp"), b"BM-edited-logo").unwrap();
        let edited = work.join("edited.img");
        repack_amlogic(&unpacked, &edited).unwrap();
        let (_, payloads) = parse_amlogic(&fs::read(&edited).unwrap()).unwrap();
        assert_eq!(payloads[0], b"BM-edited-logo");
        assert_eq!(payloads[1], bmp1);
        let _ = fs::remove_dir_all(&work);
    }
}

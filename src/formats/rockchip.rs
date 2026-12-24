use crate::baseline::{copy_file_fast_verified, sha256_file};
use crate::sparse::{ImageSource, read_u16_le, read_u32_le};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::Path;
use tracing::info;

pub const RSCE_MAGIC: &[u8; 4] = b"RSCE";
const ENTR_TAG: &[u8; 4] = b"ENTR";
const BLK_SIZE: usize = 512;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RockchipEntryMeta {
    pub index: usize,
    pub name: String,
    pub file: String,
    pub blk_offset: u32,
    pub size: u32,
    pub hash_size: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RockchipMetadata {
    pub version: u16,
    pub c_version: u16,
    pub blks: u8,
    pub c_offset: u8,
    pub e_blks: u8,
    pub entries: Vec<RockchipEntryMeta>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RockchipBaseline {
    original_sha256: String,
    original_size: u64,
    meta_sha256: String,
    file_hashes: HashMap<String, String>,
}

fn blake3_hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

fn sanitize_rel(name: &str) -> String {
    let mut s = String::new();
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.') {
            s.push(ch);
        } else {
            s.push('_');
        }
    }
    if s.is_empty() { "entry".to_string() } else { s }
}

fn parse_rockchip(data: &[u8]) -> Result<(RockchipMetadata, Vec<Vec<u8>>)> {
    if data.len() < BLK_SIZE || &data[0..4] != RSCE_MAGIC {
        bail!("not a RockChip resource image: missing RSCE magic");
    }
    let version = read_u16_le(data, 4);
    let c_version = read_u16_le(data, 6);
    let blks = data[8].max(1);
    let c_offset = data[9].max(1);
    let e_blks = data[10].max(1);
    let e_nums = read_u32_le(data, 12) as usize;

    let entry_stride = (e_blks as usize) * BLK_SIZE;
    let table_start = (c_offset as usize) * BLK_SIZE;
    let mut entries = Vec::with_capacity(e_nums);
    let mut payloads = Vec::with_capacity(e_nums);

    for i in 0..e_nums {
        let off = table_start + i * entry_stride;
        if off + 268 > data.len() {
            bail!("RockChip resource entry {i} out of bounds");
        }
        let ent = &data[off..off + 268];
        if &ent[0..4] != ENTR_TAG {
            bail!("invalid RockChip entry tag at index {i}");
        }
        let name_bytes = &ent[4..224];
        let name_end = name_bytes
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(name_bytes.len());
        let name = String::from_utf8_lossy(&name_bytes[..name_end]).into_owned();
        let hash_size = read_u32_le(ent, 256);
        let blk_offset = read_u32_le(ent, 260);
        let size = read_u32_le(ent, 264);

        let p_start = (blk_offset as usize) * BLK_SIZE;
        let p_end = p_start
            .checked_add(size as usize)
            .ok_or_else(|| anyhow::anyhow!("RockChip entry '{name}' size overflow"))?;
        if p_end > data.len() {
            bail!("RockChip entry '{name}' exceeds image size");
        }
        let file = format!("resource/{:02}_{}", i, sanitize_rel(&name));
        entries.push(RockchipEntryMeta {
            index: i,
            name,
            file,
            blk_offset,
            size,
            hash_size,
        });
        payloads.push(data[p_start..p_end].to_vec());
    }

    Ok((
        RockchipMetadata {
            version,
            c_version,
            blks,
            c_offset,
            e_blks,
            entries,
        },
        payloads,
    ))
}

pub fn inspect_rockchip(src: &ImageSource) -> Result<serde_json::Value> {
    let mut data = vec![0u8; src.len() as usize];
    src.read_at(0, &mut data)?;
    let (meta, _) = parse_rockchip(&data)?;
    serde_json::to_value(meta).context("failed to serialize RockChip resource metadata")
}

pub fn unpack_rockchip(image_path: &Path, src: &ImageSource, out_dir: &Path) -> Result<()> {
    unpack_rockchip_with_hash(image_path, src, out_dir, false)
}

pub fn unpack_rockchip_with_hash(
    image_path: &Path,
    src: &ImageSource,
    out_dir: &Path,
    hash: bool,
) -> Result<()> {
    let mut data = vec![0u8; src.len() as usize];
    src.read_at(0, &mut data)?;
    let (meta, payloads) = parse_rockchip(&data)?;

    let config_dir = out_dir.join("config");
    let res_dir = out_dir.join("resource");
    fs::create_dir_all(&config_dir)?;
    fs::create_dir_all(&res_dir)?;

    let mut file_hashes = HashMap::with_capacity(meta.entries.len());
    for (ent, payload) in meta.entries.iter().zip(payloads.iter()) {
        fs::write(out_dir.join(&ent.file), payload)?;
        if hash {
            file_hashes.insert(ent.file.clone(), blake3_hex(payload));
        }
    }

    let meta_bytes = serde_json::to_vec_pretty(&meta)?;
    fs::write(config_dir.join("rockchip.json"), &meta_bytes)?;

    if !hash {
        return Ok(());
    }
    let original_sha256 = sha256_file(image_path)?;
    copy_file_fast_verified(
        image_path,
        &config_dir.join(".baseline.img"),
        Some(&original_sha256),
    )?;
    let baseline = RockchipBaseline {
        original_sha256,
        original_size: src.len(),
        meta_sha256: blake3_hex(&meta_bytes),
        file_hashes,
    };
    serde_json::to_writer_pretty(
        File::create(config_dir.join("rockchip_baseline.json"))?,
        &baseline,
    )?;
    info!(
        entries = meta.entries.len(),
        out = %out_dir.display(),
        "rockchip.unpacked"
    );
    Ok(())
}

pub fn repack_rockchip(unpacked_dir: &Path, out_path: &Path) -> Result<()> {
    repack_rockchip_with_hash(unpacked_dir, out_path, false)
}

pub fn repack_rockchip_with_hash(unpacked_dir: &Path, out_path: &Path, hash: bool) -> Result<()> {
    let config_dir = unpacked_dir.join("config");
    let meta_path = config_dir.join("rockchip.json");
    let meta_bytes =
        fs::read(&meta_path).with_context(|| format!("failed to read {}", meta_path.display()))?;
    let meta: RockchipMetadata = serde_json::from_slice(&meta_bytes)?;

    let baseline_path = config_dir.join("rockchip_baseline.json");
    if hash && baseline_path.is_file() {
        let baseline: RockchipBaseline = serde_json::from_slice(&fs::read(&baseline_path)?)?;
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

    let c_offset = meta.c_offset.max(1);
    let e_blks = meta.e_blks.max(1);
    let table_start = (c_offset as usize) * BLK_SIZE;
    let entry_stride = (e_blks as usize) * BLK_SIZE;
    let data_start_blk = (c_offset as usize) + meta.entries.len() * (e_blks as usize);

    let mut cur_blk = data_start_blk;
    let mut payloads = Vec::with_capacity(meta.entries.len());
    let mut blk_offsets = Vec::with_capacity(meta.entries.len());
    for ent in &meta.entries {
        let data = fs::read(unpacked_dir.join(&ent.file))
            .with_context(|| format!("failed to read {}", ent.file))?;
        blk_offsets.push(cur_blk as u32);
        cur_blk += data.len().div_ceil(BLK_SIZE).max(1);
        payloads.push(data);
    }

    let mut out = vec![0u8; cur_blk * BLK_SIZE];
    out[0..4].copy_from_slice(RSCE_MAGIC);
    out[4..6].copy_from_slice(&meta.version.to_le_bytes());
    out[6..8].copy_from_slice(&meta.c_version.to_le_bytes());
    out[8] = meta.blks.max(1);
    out[9] = c_offset;
    out[10] = e_blks;
    out[12..16].copy_from_slice(&(meta.entries.len() as u32).to_le_bytes());

    for (i, (ent, data)) in meta.entries.iter().zip(payloads.iter()).enumerate() {
        let off = table_start + i * entry_stride;
        out[off..off + 4].copy_from_slice(ENTR_TAG);
        let nb = ent.name.as_bytes();
        let copy_len = nb.len().min(220);
        out[off + 4..off + 4 + copy_len].copy_from_slice(&nb[..copy_len]);
        if ent.hash_size == 32 {
            let digest = Sha256::digest(data);
            out[off + 224..off + 256].copy_from_slice(&digest);
            out[off + 256..off + 260].copy_from_slice(&32u32.to_le_bytes());
        } else {
            out[off + 256..off + 260].copy_from_slice(&ent.hash_size.to_le_bytes());
        }
        out[off + 260..off + 264].copy_from_slice(&blk_offsets[i].to_le_bytes());
        out[off + 264..off + 268].copy_from_slice(&(data.len() as u32).to_le_bytes());

        let p_off = (blk_offsets[i] as usize) * BLK_SIZE;
        out[p_off..p_off + data.len()].copy_from_slice(data);
    }

    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut w = BufWriter::new(File::create(out_path)?);
    w.write_all(&out)?;
    w.flush()?;
    info!(out = %out_path.display(), size = out.len(), "rockchip.repack.complete");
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
    fn rockchip_resource_unpack_repack_lossless_and_edit() {
        let work = temp_work("opreker_rk_test");
        let dtb = b"DTB-PAYLOAD-TEST".to_vec();
        let bmp = b"BM-ROCKCHIP-LOGO".to_vec();
        let mut raw = vec![0u8; 5 * 512];
        raw[0..4].copy_from_slice(RSCE_MAGIC);
        raw[8] = 1;
        raw[9] = 1;
        raw[10] = 1;
        raw[12..16].copy_from_slice(&2u32.to_le_bytes());

        // Entry 0 at blk 1
        raw[512..516].copy_from_slice(ENTR_TAG);
        raw[516..529].copy_from_slice(b"rk-kernel.dtb");
        raw[512 + 260..512 + 264].copy_from_slice(&3u32.to_le_bytes());
        raw[512 + 264..512 + 268].copy_from_slice(&(dtb.len() as u32).to_le_bytes());
        raw[3 * 512..3 * 512 + dtb.len()].copy_from_slice(&dtb);

        // Entry 1 at blk 2
        raw[1024..1028].copy_from_slice(ENTR_TAG);
        raw[1028..1036].copy_from_slice(b"logo.bmp");
        raw[1024 + 260..1024 + 264].copy_from_slice(&4u32.to_le_bytes());
        raw[1024 + 264..1024 + 268].copy_from_slice(&(bmp.len() as u32).to_le_bytes());
        raw[4 * 512..4 * 512 + bmp.len()].copy_from_slice(&bmp);

        let img_path = work.join("resource.img");
        fs::write(&img_path, &raw).unwrap();
        let file = File::open(&img_path).unwrap();
        let src = ImageSource::open(&file).unwrap();

        let unpacked = work.join("unpacked");
        unpack_rockchip(&img_path, &src, &unpacked).unwrap();
        assert_eq!(
            fs::read(unpacked.join("resource/00_rk-kernel.dtb")).unwrap(),
            dtb
        );
        assert_eq!(
            fs::read(unpacked.join("resource/01_logo.bmp")).unwrap(),
            bmp
        );

        let repacked = work.join("repacked.img");
        repack_rockchip(&unpacked, &repacked).unwrap();
        assert_eq!(fs::read(&repacked).unwrap(), raw);

        fs::write(unpacked.join("resource/01_logo.bmp"), b"BM-EDITED").unwrap();
        let edited = work.join("edited.img");
        repack_rockchip(&unpacked, &edited).unwrap();
        let (_, payloads) = parse_rockchip(&fs::read(&edited).unwrap()).unwrap();
        assert_eq!(payloads[0], dtb);
        assert_eq!(payloads[1], b"BM-EDITED");
        let _ = fs::remove_dir_all(&work);
    }
}

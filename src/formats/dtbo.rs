use crate::baseline::{copy_file_fast_verified, sha256_file};
use crate::format::DTBO_MAGIC;
use crate::sparse::ImageSource;
use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::Path;
use tracing::info;

const HEADER_SIZE: u32 = 32;
const ENTRY_SIZE: u32 = 32;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DtboEntryMeta {
    pub id: u32,
    pub rev: u32,
    #[serde(default)]
    pub flags: Option<u32>,
    #[serde(default)]
    pub custom: Vec<u32>,
    pub dt_offset: u32,
    pub dt_size: u32,
    pub file: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DtboMetadata {
    pub format: String,
    pub version: u32,
    pub page_size: u32,
    pub header_size: u32,
    pub dt_entry_size: u32,
    pub dt_entries_offset: u32,
    pub total_size: u32,
    pub first_data_offset: u32,
    pub page_aligned: bool,
    pub entries: Vec<DtboEntryMeta>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DtboBaseline {
    original_sha256: String,
    original_size: u64,
    meta_sha256: String,
    entry_hashes: HashMap<String, String>,
}

fn be_u32(buf: &[u8], off: usize) -> Result<u32> {
    let bytes = buf
        .get(off..off + 4)
        .ok_or_else(|| anyhow!("dtbo data too small for u32 at offset {off}"))?;
    Ok(u32::from_be_bytes(bytes.try_into().unwrap()))
}

fn put_be_u32(buf: &mut [u8], off: usize, value: u32) -> Result<()> {
    let dst = buf
        .get_mut(off..off + 4)
        .ok_or_else(|| anyhow!("dtbo header too small for u32 write at offset {off}"))?;
    dst.copy_from_slice(&value.to_be_bytes());
    Ok(())
}

const fn align_up(value: u64, align: u64) -> u64 {
    if align <= 1 {
        value
    } else {
        value.div_ceil(align) * align
    }
}

fn blake3_hex(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}

pub(crate) fn parse_dtbo_bytes(data: &[u8]) -> Result<(DtboMetadata, Vec<Vec<u8>>)> {
    if data.len() < HEADER_SIZE as usize {
        bail!("dtbo image too small for header");
    }
    let magic = be_u32(data, 0)?;
    if magic != DTBO_MAGIC {
        bail!("invalid dtbo magic 0x{magic:08x}");
    }
    let total_size = be_u32(data, 4)?;
    let header_size = be_u32(data, 8)?;
    let dt_entry_size = be_u32(data, 12)?;
    let dt_entry_count = be_u32(data, 16)? as usize;
    let dt_entries_offset = be_u32(data, 20)?;
    let page_size = be_u32(data, 24)?;
    let version = be_u32(data, 28)?;
    if header_size < HEADER_SIZE {
        bail!("invalid dtbo header_size {header_size}");
    }
    if version > 1 {
        bail!("unsupported dtbo table version {version}");
    }
    if dt_entry_size < ENTRY_SIZE {
        bail!("invalid dtbo dt_entry_size {dt_entry_size}");
    }
    if total_size as usize > data.len() {
        bail!(
            "dtbo total_size {total_size} exceeds image size {}",
            data.len()
        );
    }
    let table_end = (dt_entries_offset as u64)
        .checked_add((dt_entry_count as u64) * (dt_entry_size as u64))
        .ok_or_else(|| anyhow!("dtbo entry table size overflow"))?;
    if table_end > total_size as u64 {
        bail!("dtbo entry table exceeds total_size");
    }

    let mut entries = Vec::with_capacity(dt_entry_count);
    let mut blobs = Vec::with_capacity(dt_entry_count);
    let mut first_data_offset = u32::MAX;
    for i in 0..dt_entry_count {
        let entry_off = (dt_entries_offset as usize) + i * dt_entry_size as usize;
        if entry_off + ENTRY_SIZE as usize > data.len() {
            bail!("dtbo entry {i} header out of bounds");
        }
        let e = &data[entry_off..entry_off + ENTRY_SIZE as usize];
        let dt_size = be_u32(e, 0)?;
        let dt_offset = be_u32(e, 4)?;
        let id = be_u32(e, 8)?;
        let rev = be_u32(e, 12)?;
        let (flags, custom) = if version == 0 {
            let mut custom = Vec::with_capacity(4);
            for j in 0..4 {
                custom.push(be_u32(e, 16 + j * 4)?);
            }
            (None, custom)
        } else {
            let flags = be_u32(e, 16)?;
            let mut custom = Vec::with_capacity(3);
            for j in 0..3 {
                custom.push(be_u32(e, 20 + j * 4)?);
            }
            (Some(flags), custom)
        };
        let start = dt_offset as usize;
        let end = start
            .checked_add(dt_size as usize)
            .ok_or_else(|| anyhow!("dtbo entry {i} range overflow"))?;
        if end > data.len() || end > total_size as usize {
            bail!("dtbo entry {i} data range {start}..{end} out of bounds");
        }
        first_data_offset = first_data_offset.min(dt_offset);
        entries.push(DtboEntryMeta {
            id,
            rev,
            flags,
            custom,
            dt_offset,
            dt_size,
            file: format!("dtbo/entry_{i}.dtb"),
        });
        blobs.push(data[start..end].to_vec());
    }
    let first = if entries.is_empty() {
        0
    } else {
        first_data_offset
    };
    let page_aligned = entries
        .iter()
        .all(|e| page_size > 0 && e.dt_offset % page_size == 0 && e.dt_size % page_size == 0);
    let meta = DtboMetadata {
        format: "dtbo".to_string(),
        version,
        page_size,
        header_size,
        dt_entry_size,
        dt_entries_offset,
        total_size,
        first_data_offset: first,
        page_aligned,
        entries,
    };
    Ok((meta, blobs))
}

pub fn inspect_dtbo(src: &ImageSource) -> Result<serde_json::Value> {
    let mut data = vec![0u8; src.len() as usize];
    src.read_at(0, &mut data)?;
    let (meta, _) = parse_dtbo_bytes(&data)?;
    serde_json::to_value(meta).context("failed to serialize dtbo metadata")
}

pub fn unpack_dtbo(image_path: &Path, src: &ImageSource, out_dir: &Path) -> Result<()> {
    unpack_dtbo_with_hash(image_path, src, out_dir, false)
}

pub fn unpack_dtbo_with_hash(
    image_path: &Path,
    src: &ImageSource,
    out_dir: &Path,
    hash: bool,
) -> Result<()> {
    let mut data = vec![0u8; src.len() as usize];
    src.read_at(0, &mut data)?;
    let (meta, blobs) = parse_dtbo_bytes(&data)?;
    let config_dir = out_dir.join("config");
    fs::create_dir_all(&config_dir)?;
    let dtbo_dir = out_dir.join("dtbo");
    fs::create_dir_all(&dtbo_dir)?;
    let mut entry_hashes = HashMap::new();
    for (entry, blob) in meta.entries.iter().zip(blobs.iter()) {
        let path = out_dir.join(&entry.file);
        fs::write(&path, blob)?;
        if hash {
            entry_hashes.insert(entry.file.clone(), blake3_hex(blob));
        }
    }
    let meta_path = config_dir.join("dtbo.json");
    let meta_bytes = serde_json::to_vec_pretty(&meta)?;
    fs::write(&meta_path, &meta_bytes)?;

    if !hash {
        return Ok(());
    }
    let original_sha256 = sha256_file(image_path)?;
    let baseline_img = config_dir.join(".baseline.img");
    copy_file_fast_verified(image_path, &baseline_img, Some(&original_sha256))?;
    let baseline = DtboBaseline {
        original_sha256,
        original_size: src.len(),
        meta_sha256: blake3_hex(&meta_bytes),
        entry_hashes,
    };
    serde_json::to_writer_pretty(
        File::create(config_dir.join("dtbo_baseline.json"))?,
        &baseline,
    )?;
    info!(
        version = meta.version,
        entries = meta.entries.len(),
        page_size = meta.page_size,
        out = %out_dir.display(),
        "dtbo.unpacked"
    );
    Ok(())
}

pub(crate) fn rebuild_dtbo(
    meta: &DtboMetadata,
    built: &HashMap<String, Vec<u8>>,
) -> Result<Vec<u8>> {
    let entry_stride = meta.dt_entry_size.max(ENTRY_SIZE) as usize;
    let table_end = (meta.dt_entries_offset as u64)
        .checked_add((meta.entries.len() as u64) * (entry_stride as u64))
        .ok_or_else(|| anyhow!("dtbo table size overflow"))?;
    let alignment = if meta.page_aligned {
        meta.page_size.max(1) as u64
    } else {
        1
    };
    let mut start = align_up(table_end, alignment);
    if meta.first_data_offset > 0
        && (meta.first_data_offset as u64) >= table_end
        && (meta.first_data_offset as u64).is_multiple_of(alignment)
    {
        start = meta.first_data_offset as u64;
    }
    let mut offsets = Vec::with_capacity(meta.entries.len());
    let mut pos = start;
    for entry in &meta.entries {
        let blob = built
            .get(&entry.file)
            .ok_or_else(|| anyhow!("missing dtbo entry file {}", entry.file))?;
        offsets.push(pos);
        pos = align_up(pos + blob.len() as u64, alignment);
        if pos > u32::MAX as u64 {
            bail!("dtbo image exceeds 4 GiB");
        }
    }
    let mut total_size = pos;
    if !meta.entries.is_empty()
        && (meta.total_size as u64).is_multiple_of(alignment)
        && total_size < meta.total_size as u64
    {
        total_size = meta.total_size as u64;
    }
    let mut out = vec![0u8; total_size as usize];
    put_be_u32(&mut out, 0, DTBO_MAGIC)?;
    put_be_u32(&mut out, 4, total_size as u32)?;
    put_be_u32(&mut out, 8, meta.header_size)?;
    put_be_u32(&mut out, 12, meta.dt_entry_size)?;
    put_be_u32(&mut out, 16, meta.entries.len() as u32)?;
    put_be_u32(&mut out, 20, meta.dt_entries_offset)?;
    put_be_u32(&mut out, 24, meta.page_size)?;
    put_be_u32(&mut out, 28, meta.version)?;
    for (i, entry) in meta.entries.iter().enumerate() {
        let blob = &built[&entry.file];
        let entry_off = meta.dt_entries_offset as usize + i * entry_stride;
        let e = &mut out[entry_off..entry_off + ENTRY_SIZE as usize];
        put_be_u32(e, 0, blob.len() as u32)?;
        put_be_u32(e, 4, offsets[i] as u32)?;
        put_be_u32(e, 8, entry.id)?;
        put_be_u32(e, 12, entry.rev)?;
        if meta.version == 0 {
            for j in 0..4 {
                let v = entry.custom.get(j).copied().unwrap_or(0);
                put_be_u32(e, 16 + j * 4, v)?;
            }
        } else {
            put_be_u32(e, 16, entry.flags.unwrap_or(0))?;
            for j in 0..3 {
                let v = entry.custom.get(j).copied().unwrap_or(0);
                put_be_u32(e, 20 + j * 4, v)?;
            }
        }
        let off = offsets[i] as usize;
        out[off..off + blob.len()].copy_from_slice(blob);
    }
    Ok(out)
}

pub fn repack_dtbo(unpacked_dir: &Path, out_path: &Path) -> Result<()> {
    repack_dtbo_with_hash(unpacked_dir, out_path, false)
}

pub fn repack_dtbo_with_hash(unpacked_dir: &Path, out_path: &Path, hash: bool) -> Result<()> {
    let config_dir = unpacked_dir.join("config");
    let meta_path = config_dir.join("dtbo.json");
    let meta_bytes =
        fs::read(&meta_path).with_context(|| format!("failed to read {}", meta_path.display()))?;
    let meta: DtboMetadata = serde_json::from_slice(&meta_bytes)
        .with_context(|| format!("failed to parse {}", meta_path.display()))?;
    let baseline_path = config_dir.join("dtbo_baseline.json");
    if hash && baseline_path.is_file() {
        let baseline: DtboBaseline = serde_json::from_slice(&fs::read(&baseline_path)?)?;
        let baseline_img = config_dir.join(".baseline.img");
        let mut unchanged = baseline_img.is_file()
            && fs::metadata(&baseline_img)?.len() == baseline.original_size
            && blake3_hex(&meta_bytes) == baseline.meta_sha256;
        if unchanged {
            for (rel, expected) in &baseline.entry_hashes {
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
    let mut built = HashMap::new();
    for entry in &meta.entries {
        let path = unpacked_dir.join(&entry.file);
        let data = fs::read(&path)
            .with_context(|| format!("failed to read dtbo entry {}", path.display()))?;
        built.insert(entry.file.clone(), data);
    }
    let bytes = rebuild_dtbo(&meta, &built)?;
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
        entries = meta.entries.len(),
        "repack.complete"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_dtbo(page: u32, version: u32, entries: &[(&[u8], u32, u32)]) -> Vec<u8> {
        let entry_size = 32usize;
        let entries_offset = 32u32;
        let table_end = entries_offset as u64 + entries.len() as u64 * entry_size as u64;
        let mut offsets = Vec::new();
        let mut pos = align_up(table_end, page as u64);
        for (data, _, _) in entries {
            offsets.push(pos as u32);
            pos = align_up(pos + data.len() as u64, page as u64);
        }
        let total = pos as usize;
        let mut out = vec![0u8; total];
        put_be_u32(&mut out, 0, DTBO_MAGIC).unwrap();
        put_be_u32(&mut out, 4, total as u32).unwrap();
        put_be_u32(&mut out, 8, 32).unwrap();
        put_be_u32(&mut out, 12, entry_size as u32).unwrap();
        put_be_u32(&mut out, 16, entries.len() as u32).unwrap();
        put_be_u32(&mut out, 20, entries_offset).unwrap();
        put_be_u32(&mut out, 24, page).unwrap();
        put_be_u32(&mut out, 28, version).unwrap();
        for (i, (data, id, rev)) in entries.iter().enumerate() {
            let eoff = entries_offset as usize + i * entry_size;
            let e = &mut out[eoff..eoff + entry_size];
            put_be_u32(e, 0, data.len() as u32).unwrap();
            put_be_u32(e, 4, offsets[i]).unwrap();
            put_be_u32(e, 8, *id).unwrap();
            put_be_u32(e, 12, *rev).unwrap();
            if version == 1 {
                put_be_u32(e, 16, 1).unwrap();
            }
            let off = offsets[i] as usize;
            out[off..off + data.len()].copy_from_slice(data);
        }
        out
    }

    #[test]
    fn dtbo_unpack_repack_lossless_and_detects_edits() {
        let work = std::env::temp_dir().join(format!(
            "opreker_dtbo_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&work).unwrap();
        let mut dtb0 = vec![0u8; 300];
        dtb0[..4].copy_from_slice(&[0xd0, 0x0d, 0xfe, 0xed]);
        let mut dtb1 = vec![0u8; 256];
        dtb1[..4].copy_from_slice(&[0xd0, 0x0d, 0xfe, 0xed]);
        let image = make_dtbo(2048, 0, &[(&dtb0, 1, 2), (&dtb1, 3, 4)]);
        let img_path = work.join("dtbo.img");
        fs::write(&img_path, &image).unwrap();
        let file = File::open(&img_path).unwrap();
        let src = ImageSource::open(&file).unwrap();
        let out = work.join("unpacked");
        unpack_dtbo_with_hash(&img_path, &src, &out, true).unwrap();
        let meta: DtboMetadata =
            serde_json::from_slice(&fs::read(out.join("config/dtbo.json")).unwrap()).unwrap();
        assert_eq!(meta.entries.len(), 2);
        assert_eq!(fs::read(out.join("dtbo/entry_0.dtb")).unwrap(), dtb0);
        assert_eq!(fs::read(out.join("dtbo/entry_1.dtb")).unwrap(), dtb1);
        let repacked = work.join("repacked.img");
        repack_dtbo_with_hash(&out, &repacked, true).unwrap();
        assert_eq!(fs::read(&repacked).unwrap(), image);

        let mut edited = dtb1.clone();
        edited[10] = 0x5a;
        fs::write(out.join("dtbo/entry_1.dtb"), &edited).unwrap();
        let repacked2 = work.join("repacked2.img");
        repack_dtbo(&out, &repacked2).unwrap();
        let rebuilt = fs::read(&repacked2).unwrap();
        assert_ne!(rebuilt, image);
        let parsed = parse_dtbo_bytes(&rebuilt).unwrap();
        assert_eq!(parsed.1[1], edited);
        let _ = fs::remove_dir_all(&work);
    }
}

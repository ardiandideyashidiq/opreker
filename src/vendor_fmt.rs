use crate::sparse::{ImageChunk, ImageSource, read_u32_le, read_u64_le};
use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::Path;
use tracing::info;

pub const UPDATE_APP_MAGIC: &[u8; 4] = b"\x55\xAA\x5A\xA5";
pub const IMAGEWTY_MAGIC: &[u8; 8] = b"IMAGEWTY";
pub const GPT_MAGIC: &[u8; 8] = b"EFI PART";

fn write_source_range<W: Write>(
    src: &ImageSource,
    offset: u64,
    len: u64,
    writer: &mut W,
) -> Result<()> {
    const ZEROS: [u8; 65536] = [0u8; 65536];
    src.visit_range(offset, len, |chunk| match chunk {
        ImageChunk::Raw(bytes) => Ok(writer.write_all(bytes)?),
        ImageChunk::Fill { val, phase, len } => {
            let le = val.to_le_bytes();
            let mut pat = [0u8; 4096];
            for (i, b) in pat.iter_mut().enumerate() {
                *b = le[(phase + i) % 4];
            }
            let mut rem = len;
            while rem > 0 {
                let n = (rem as usize).min(pat.len());
                writer.write_all(&pat[..n])?;
                rem -= n as u64;
            }
            Ok(())
        }
        ImageChunk::Zero(mut rem) => {
            while rem > 0 {
                let n = (rem as usize).min(ZEROS.len());
                writer.write_all(&ZEROS[..n])?;
                rem -= n as u64;
            }
            Ok(())
        }
    })
}

fn sanitize_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-' || *c == '.')
        .collect();
    if cleaned.is_empty() {
        "part".to_string()
    } else {
        cleaned
    }
}

// ── Huawei UPDATE.APP ────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize)]
pub struct UpdateAppEntry {
    pub name: String,
    pub data_offset: u64,
    pub size: u64,
}

fn parse_update_app(src: &ImageSource) -> Result<Vec<UpdateAppEntry>> {
    let total = src.len();
    let mut off = 0u64;
    let mut entries = Vec::new();
    let mut counts: HashMap<String, usize> = HashMap::new();

    while off + 4 <= total {
        let mut magic = [0u8; 4];
        src.read_at(off, &mut magic)?;
        if &magic != UPDATE_APP_MAGIC {
            off += 4;
            continue;
        }
        if off + 98 > total {
            break;
        }
        let mut hdr = [0u8; 98];
        src.read_at(off, &mut hdr)?;
        let header_size = read_u32_le(&hdr, 4) as u64;
        let file_size = read_u32_le(&hdr, 24) as u64;
        if header_size < 98 || off + header_size + file_size > total {
            off += 4;
            continue;
        }
        let raw_name = String::from_utf8_lossy(&hdr[60..76]);
        let mut name = sanitize_name(raw_name.trim_end_matches('\0')).to_ascii_lowercase();
        let idx = counts.entry(name.clone()).or_insert(0);
        *idx += 1;
        if *idx > 1 {
            name = format!("{name}_{}", *idx);
        }
        let data_offset = off + header_size;
        entries.push(UpdateAppEntry {
            name,
            data_offset,
            size: file_size,
        });
        let end = data_offset + file_size;
        off = (end + 3) & !3;
    }
    if entries.is_empty() {
        bail!("no UPDATE.APP entries found");
    }
    Ok(entries)
}

pub fn inspect_update_app(src: &ImageSource) -> Result<Value> {
    let entries = parse_update_app(src)?;
    Ok(serde_json::json!({
        "format": "update_app",
        "entries": entries,
    }))
}

pub fn unpack_update_app(src: &ImageSource, out_dir: &Path) -> Result<()> {
    let entries = parse_update_app(src)?;
    fs::create_dir_all(out_dir)?;
    for entry in &entries {
        let path = out_dir.join(format!("{}.img", entry.name));
        let mut w = BufWriter::new(File::create(&path)?);
        write_source_range(src, entry.data_offset, entry.size, &mut w)?;
        w.flush()?;
    }
    info!(count = entries.len(), out = %out_dir.display(), "update_app.unpacked");
    Ok(())
}

// ── Nokia / FIH .nb0 ─────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize)]
pub struct Nb0Entry {
    pub name: String,
    pub data_offset: u64,
    pub size: u64,
}

pub fn is_nb0_source(src: &ImageSource) -> bool {
    parse_nb0(src).is_ok()
}

fn parse_nb0(src: &ImageSource) -> Result<Vec<Nb0Entry>> {
    let total = src.len();
    if total < 68 {
        bail!("file too small for nb0");
    }
    let mut head = [0u8; 4];
    src.read_at(0, &mut head)?;
    let count = read_u32_le(&head, 0) as u64;
    if count == 0 || count > 512 || 4 + count * 64 >= total {
        bail!("invalid nb0 entry count");
    }
    let table_len = (count * 64) as usize;
    let mut table = vec![0u8; table_len];
    src.read_at(4, &mut table)?;

    let mut cur_data_off = 4 + count * 64;
    let mut entries = Vec::with_capacity(count as usize);
    let mut last_hdr_off = 0u64;
    for i in 0..count as usize {
        let row = &table[i * 64..(i + 1) * 64];
        let hdr_off = read_u32_le(row, 0) as u64;
        let size = read_u32_le(row, 4) as u64;
        if hdr_off < last_hdr_off || cur_data_off + size > total {
            bail!("invalid nb0 entry {i}");
        }
        last_hdr_off = hdr_off;
        let raw_name = String::from_utf8_lossy(&row[16..64]);
        let trimmed = raw_name.trim_end_matches(['\0', ' ']);
        if trimmed.is_empty() || !trimmed.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
            bail!("invalid nb0 entry name at {i}");
        }
        entries.push(Nb0Entry {
            name: sanitize_name(trimmed),
            data_offset: cur_data_off,
            size,
        });
        cur_data_off += size;
    }
    Ok(entries)
}

pub fn inspect_nb0(src: &ImageSource) -> Result<Value> {
    let entries = parse_nb0(src)?;
    Ok(serde_json::json!({
        "format": "nb0",
        "entries": entries,
    }))
}

pub fn unpack_nb0(src: &ImageSource, out_dir: &Path) -> Result<()> {
    let entries = parse_nb0(src)?;
    fs::create_dir_all(out_dir)?;
    for entry in &entries {
        let path = out_dir.join(&entry.name);
        let mut w = BufWriter::new(File::create(&path)?);
        write_source_range(src, entry.data_offset, entry.size, &mut w)?;
        w.flush()?;
    }
    info!(count = entries.len(), out = %out_dir.display(), "nb0.unpacked");
    Ok(())
}

// ── GPT Partition Table ──────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize)]
pub struct GptPartition {
    pub name: String,
    pub start_lba: u64,
    pub end_lba: u64,
    pub size_bytes: u64,
    pub lba_size: u64,
}

fn find_gpt_header(src: &ImageSource) -> Option<(u64, u64)> {
    for lba_size in [512u64, 4096u64] {
        if src.len() >= lba_size + 92 {
            let mut sig = [0u8; 8];
            if src.read_at(lba_size, &mut sig).is_ok() && &sig == GPT_MAGIC {
                return Some((lba_size, lba_size));
            }
        }
    }
    if src.len() >= 92 {
        let mut sig = [0u8; 8];
        if src.read_at(0, &mut sig).is_ok() && &sig == GPT_MAGIC {
            return Some((0, 512));
        }
    }
    None
}

pub fn is_gpt_source(src: &ImageSource) -> bool {
    find_gpt_header(src).is_some()
}

fn parse_gpt(src: &ImageSource) -> Result<Vec<GptPartition>> {
    let (hdr_off, lba_size) =
        find_gpt_header(src).ok_or_else(|| anyhow::anyhow!("GPT header not found"))?;
    let mut hdr = [0u8; 92];
    src.read_at(hdr_off, &mut hdr)?;
    let part_lba = read_u64_le(&hdr, 72);
    let num_entries = read_u32_le(&hdr, 80) as u64;
    let entry_size = read_u32_le(&hdr, 84) as u64;
    if entry_size < 128 || num_entries == 0 || num_entries > 4096 {
        bail!("invalid GPT entry table");
    }
    let table_off = if hdr_off == 0 {
        lba_size
    } else {
        part_lba * lba_size
    };
    let table_len = num_entries * entry_size;
    if table_off + table_len > src.len() {
        bail!("GPT entry table exceeds image size");
    }
    let mut table = vec![0u8; table_len as usize];
    src.read_at(table_off, &mut table)?;

    let mut parts = Vec::new();
    for i in 0..num_entries as usize {
        let row = &table[i * entry_size as usize..i * entry_size as usize + 128];
        if row[0..16].iter().all(|&b| b == 0) {
            continue;
        }
        let start_lba = read_u64_le(row, 32);
        let end_lba = read_u64_le(row, 40);
        if end_lba < start_lba {
            continue;
        }
        let u16s: Vec<u16> = row[56..128]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&v| v != 0)
            .collect();
        let name = sanitize_name(&String::from_utf16_lossy(&u16s));
        let size_bytes = (end_lba - start_lba + 1) * lba_size;
        parts.push(GptPartition {
            name,
            start_lba,
            end_lba,
            size_bytes,
            lba_size,
        });
    }
    Ok(parts)
}

pub fn inspect_gpt(src: &ImageSource) -> Result<Value> {
    let parts = parse_gpt(src)?;
    Ok(serde_json::json!({
        "format": "gpt",
        "partitions": parts,
    }))
}

pub fn unpack_gpt(src: &ImageSource, out_dir: &Path) -> Result<()> {
    let parts = parse_gpt(src)?;
    fs::create_dir_all(out_dir)?;
    let mut extracted = 0usize;
    for part in &parts {
        let off = part.start_lba * part.lba_size;
        if off + part.size_bytes > src.len() {
            continue;
        }
        let path = out_dir.join(format!("{}.img", part.name));
        let mut w = BufWriter::new(File::create(&path)?);
        write_source_range(src, off, part.size_bytes, &mut w)?;
        w.flush()?;
        extracted += 1;
    }
    info!(partitions = parts.len(), extracted, out = %out_dir.display(), "gpt.unpacked");
    Ok(())
}

// ── Allwinner IMAGEWTY ───────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize)]
pub struct AllwinnerEntry {
    pub filename: String,
    pub offset: u64,
    pub stored_len: u64,
}

fn parse_allwinner(src: &ImageSource) -> Result<(u32, Vec<AllwinnerEntry>)> {
    if src.len() < 1024 {
        bail!("image too small for IMAGEWTY");
    }
    let mut hdr = [0u8; 1024];
    src.read_at(0, &mut hdr)?;
    if &hdr[0..8] != IMAGEWTY_MAGIC {
        bail!("not an IMAGEWTY image");
    }
    let header_version = read_u32_le(&hdr, 8);
    let num_files = if header_version == 0x0300 || read_u32_le(&hdr, 12) >= 0x60 {
        read_u32_le(&hdr, 0x1C + 28)
    } else {
        read_u32_le(&hdr, 0x1C + 24)
    } as usize;

    let mut entries = Vec::new();
    for i in 0..num_files.min(256) {
        let fh_off = 1024 + (i as u64) * 1024;
        if fh_off + 1024 > src.len() {
            break;
        }
        let mut fh = [0u8; 1024];
        src.read_at(fh_off, &mut fh)?;
        let stored_len = read_u32_le(&fh, 36) as u64;
        let offset = read_u32_le(&fh, 44) as u64;
        let raw_name = String::from_utf8_lossy(&fh[48..308]);
        let filename = sanitize_name(raw_name.trim_end_matches('\0'));
        if stored_len > 0 && offset + stored_len <= src.len() {
            entries.push(AllwinnerEntry {
                filename,
                offset,
                stored_len,
            });
        }
    }
    Ok((header_version, entries))
}

pub fn inspect_allwinner(src: &ImageSource) -> Result<Value> {
    let (header_version, entries) = parse_allwinner(src)?;
    Ok(serde_json::json!({
        "format": "allwinner",
        "header_version": header_version,
        "entries": entries,
    }))
}

pub fn unpack_allwinner(src: &ImageSource, out_dir: &Path) -> Result<()> {
    let (_, entries) = parse_allwinner(src)?;
    fs::create_dir_all(out_dir)?;
    for entry in &entries {
        let path = out_dir.join(&entry.filename);
        let mut w = BufWriter::new(File::create(&path)?);
        write_source_range(src, entry.offset, entry.stored_len, &mut w)?;
        w.flush()?;
    }
    info!(count = entries.len(), out = %out_dir.display(), "allwinner.unpacked");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn update_app_extracts_entries() {
        let work = std::env::temp_dir().join(format!("opreker_uapp_{}", std::process::id()));
        let _ = fs::remove_dir_all(&work);
        fs::create_dir_all(&work).unwrap();

        let mut blob = vec![0u8; 98];
        blob[0..4].copy_from_slice(UPDATE_APP_MAGIC);
        blob[4..8].copy_from_slice(&98u32.to_le_bytes());
        blob[24..28].copy_from_slice(&5u32.to_le_bytes());
        blob[60..64].copy_from_slice(b"BOOT");
        blob.extend_from_slice(b"HELLO");
        blob.resize(104, 0);

        let img = work.join("UPDATE.APP");
        fs::write(&img, &blob).unwrap();
        let f = File::open(&img).unwrap();
        let src = ImageSource::open(&f).unwrap();
        let out = work.join("out");
        unpack_update_app(&src, &out).unwrap();
        assert_eq!(fs::read(out.join("boot.img")).unwrap(), b"HELLO");

        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn nb0_extracts_entries() {
        let work = std::env::temp_dir().join(format!("opreker_nb0_{}", std::process::id()));
        let _ = fs::remove_dir_all(&work);
        fs::create_dir_all(&work).unwrap();

        let mut blob = Vec::new();
        blob.extend_from_slice(&1u32.to_le_bytes());
        let mut entry = [0u8; 64];
        entry[0..4].copy_from_slice(&0u32.to_le_bytes());
        entry[4..8].copy_from_slice(&4u32.to_le_bytes());
        entry[16..24].copy_from_slice(b"boot.img");
        blob.extend_from_slice(&entry);
        blob.extend_from_slice(b"BOOT");

        let img = work.join("fw.nb0");
        fs::write(&img, &blob).unwrap();
        let f = File::open(&img).unwrap();
        let src = ImageSource::open(&f).unwrap();
        let out = work.join("out");
        unpack_nb0(&src, &out).unwrap();
        assert_eq!(fs::read(out.join("boot.img")).unwrap(), b"BOOT");

        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn gpt_extracts_partition() {
        let work = std::env::temp_dir().join(format!("opreker_gpt_{}", std::process::id()));
        let _ = fs::remove_dir_all(&work);
        fs::create_dir_all(&work).unwrap();

        let mut disk = vec![0u8; 512 * 6];
        disk[512..520].copy_from_slice(GPT_MAGIC);
        disk[512 + 72..512 + 80].copy_from_slice(&2u64.to_le_bytes());
        disk[512 + 80..512 + 84].copy_from_slice(&1u32.to_le_bytes());
        disk[512 + 84..512 + 88].copy_from_slice(&128u32.to_le_bytes());
        let p_off = 512 * 2;
        disk[p_off] = 1; // non-zero type GUID
        disk[p_off + 32..p_off + 40].copy_from_slice(&4u64.to_le_bytes());
        disk[p_off + 40..p_off + 48].copy_from_slice(&4u64.to_le_bytes());
        for (i, ch) in "boot_a".encode_utf16().enumerate() {
            disk[p_off + 56 + i * 2..p_off + 58 + i * 2].copy_from_slice(&ch.to_le_bytes());
        }
        disk[512 * 4..512 * 4 + 4].copy_from_slice(b"DATA");

        let img = work.join("gpt.bin");
        fs::write(&img, &disk).unwrap();
        let f = File::open(&img).unwrap();
        let src = ImageSource::open(&f).unwrap();
        let out = work.join("out");
        unpack_gpt(&src, &out).unwrap();
        assert_eq!(&fs::read(out.join("boot_a.img")).unwrap()[..4], b"DATA");

        let _ = fs::remove_dir_all(&work);
    }
}

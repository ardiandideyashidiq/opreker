use crate::sparse::{ImageSource, read_u16_le, read_u32_le};
use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};
use std::path::Path;
use tracing::info;

pub const PAC_MAGIC_OFFSET: u64 = 2116;
pub const PAC_MAGIC: u32 = 0xFFFA_FFFA;
const PAC_HEADER_SIZE: usize = 2124;
const PAC_FILE_HEADER_SIZE: usize = 2580;

#[derive(Debug, Clone, Serialize)]
pub struct PacEntryInfo {
    pub file_id: String,
    pub file_name: String,
    pub size: u64,
    pub offset: u64,
    pub address: u32,
    pub flag: u32,
    pub omit: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct PacMetadata {
    pub version: String,
    pub product_name: String,
    pub product_version: String,
    pub size: u32,
    pub file_count: u32,
    pub header_crc_ok: bool,
    pub entries: Vec<PacEntryInfo>,
}

fn crc16_ibm(data: &[u8], mut crc: u16) -> u16 {
    for &b in data {
        crc ^= b as u16;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xA001;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}

fn decode_utf16le_z(bytes: &[u8]) -> String {
    let mut units = Vec::new();
    for pair in bytes.chunks_exact(2) {
        let u = u16::from_le_bytes([pair[0], pair[1]]);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    String::from_utf16_lossy(&units)
}

fn sanitize_filename(name: &str) -> String {
    let base = Path::new(name)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(name);
    let mut s = String::new();
    for ch in base.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.') {
            s.push(ch);
        } else {
            s.push('_');
        }
    }
    if s.is_empty() {
        "file.bin".to_string()
    } else {
        s
    }
}

fn parse_pac_header(src: &ImageSource) -> Result<PacMetadata> {
    if src.len() < PAC_HEADER_SIZE as u64 {
        bail!("image too small to be a Sprd/Unisoc PAC");
    }
    let mut hdr = [0u8; PAC_HEADER_SIZE];
    src.read_at(0, &mut hdr)?;
    let magic = read_u32_le(&hdr, PAC_MAGIC_OFFSET as usize);
    if magic != PAC_MAGIC {
        bail!("invalid PAC magic: 0x{magic:08x}");
    }
    let crc1 = read_u16_le(&hdr, 2120);
    let header_crc_ok = crc16_ibm(&hdr[..2120], 0) == crc1;

    let version = decode_utf16le_z(&hdr[0..48]);
    let size = read_u32_le(&hdr, 48);
    let product_name = decode_utf16le_z(&hdr[52..564]);
    let product_version = decode_utf16le_z(&hdr[564..1076]);
    let file_count = read_u32_le(&hdr, 1076);
    let file_offset = read_u32_le(&hdr, 1080) as u64;

    let mut entries = Vec::with_capacity(file_count as usize);
    let mut fhdr = [0u8; PAC_FILE_HEADER_SIZE];
    for i in 0..file_count as u64 {
        let off = file_offset + i * PAC_FILE_HEADER_SIZE as u64;
        if off + PAC_FILE_HEADER_SIZE as u64 > src.len() {
            bail!("PAC file header {i} out of bounds");
        }
        src.read_at(off, &mut fhdr)?;
        let file_id = decode_utf16le_z(&fhdr[4..516]);
        let file_name = decode_utf16le_z(&fhdr[516..1028]);
        let data_size = read_u32_le(&fhdr, 1540) as u64;
        let flag = read_u32_le(&fhdr, 1544);
        let data_offset = read_u32_le(&fhdr, 1552) as u64;
        let omit = read_u32_le(&fhdr, 1556);
        let address = read_u32_le(&fhdr, 1564);

        entries.push(PacEntryInfo {
            file_id,
            file_name,
            size: data_size,
            offset: data_offset,
            address,
            flag,
            omit,
        });
    }

    Ok(PacMetadata {
        version,
        product_name,
        product_version,
        size,
        file_count,
        header_crc_ok,
        entries,
    })
}

pub fn inspect_pac(src: &ImageSource) -> Result<serde_json::Value> {
    let meta = parse_pac_header(src)?;
    serde_json::to_value(meta).context("failed to serialize PAC metadata")
}

pub fn unpack_pac(image_path: &Path, src: &ImageSource, out_dir: &Path) -> Result<()> {
    let meta = parse_pac_header(src)?;
    let config_dir = out_dir.join("config");
    fs::create_dir_all(&config_dir)?;
    fs::write(
        config_dir.join("pac.json"),
        serde_json::to_vec_pretty(&meta)?,
    )?;

    let mut file = File::open(image_path)?;
    let mut used_names = HashSet::new();
    let mut buf = vec![0u8; 4 * 1024 * 1024];

    for (idx, ent) in meta.entries.iter().enumerate() {
        if ent.size == 0 || ent.offset == 0 {
            continue;
        }
        if ent.offset + ent.size > src.len() {
            bail!("PAC entry '{}' exceeds image bounds", ent.file_id);
        }
        let raw_name = if !ent.file_name.is_empty() {
            &ent.file_name
        } else {
            &ent.file_id
        };
        let mut fname = sanitize_filename(raw_name);
        if !used_names.insert(fname.clone()) {
            fname = format!("{idx:02}_{fname}");
            used_names.insert(fname.clone());
        }

        use std::io::{Seek, SeekFrom};
        file.seek(SeekFrom::Start(ent.offset))?;
        let mut w = BufWriter::with_capacity(1024 * 1024, File::create(out_dir.join(&fname))?);
        let mut rem = ent.size;
        while rem > 0 {
            let take = rem.min(buf.len() as u64) as usize;
            file.read_exact(&mut buf[..take])?;
            w.write_all(&buf[..take])?;
            rem -= take as u64;
        }
        w.flush()?;
    }

    info!(
        product = %meta.product_name,
        files = meta.file_count,
        out = %out_dir.display(),
        "pac.unpacked"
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

    fn write_utf16le(dst: &mut [u8], s: &str) {
        for (i, u) in s.encode_utf16().enumerate() {
            if i * 2 + 2 > dst.len() {
                break;
            }
            dst[i * 2..i * 2 + 2].copy_from_slice(&u.to_le_bytes());
        }
    }

    #[test]
    fn pac_inspect_and_unpack() {
        let work = temp_work("opreker_pac_test");
        let payload = b"ANDROID!-pac-boot-test";
        let data_off = PAC_HEADER_SIZE + PAC_FILE_HEADER_SIZE;
        let total_len = data_off + payload.len();
        let mut raw = vec![0u8; total_len];

        write_utf16le(&mut raw[0..48], "BP_R1.0.0");
        raw[48..52].copy_from_slice(&(total_len as u32).to_le_bytes());
        write_utf16le(&mut raw[52..564], "ums512_test");
        write_utf16le(&mut raw[564..1076], "1.0");
        raw[1076..1080].copy_from_slice(&1u32.to_le_bytes());
        raw[1080..1084].copy_from_slice(&(PAC_HEADER_SIZE as u32).to_le_bytes());
        raw[2116..2120].copy_from_slice(&PAC_MAGIC.to_le_bytes());
        let crc1 = crc16_ibm(&raw[..2120], 0);
        raw[2120..2122].copy_from_slice(&crc1.to_le_bytes());

        let fbase = PAC_HEADER_SIZE;
        raw[fbase..fbase + 4].copy_from_slice(&(PAC_FILE_HEADER_SIZE as u32).to_le_bytes());
        write_utf16le(&mut raw[fbase + 4..fbase + 516], "Boot");
        write_utf16le(&mut raw[fbase + 516..fbase + 1028], "boot.img");
        raw[fbase + 1540..fbase + 1544].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        raw[fbase + 1552..fbase + 1556].copy_from_slice(&(data_off as u32).to_le_bytes());
        raw[data_off..].copy_from_slice(payload);

        let pac_path = work.join("test.pac");
        fs::write(&pac_path, &raw).unwrap();
        let f = File::open(&pac_path).unwrap();
        let src = ImageSource::open(&f).unwrap();

        let info = inspect_pac(&src).unwrap();
        assert_eq!(info["product_name"], "ums512_test");
        assert_eq!(info["header_crc_ok"], true);

        let out = work.join("out");
        unpack_pac(&pac_path, &src, &out).unwrap();
        assert_eq!(fs::read(out.join("boot.img")).unwrap(), payload);
        let _ = fs::remove_dir_all(&work);
    }
}

use crate::sparse::{ImageSource, read_u32_le};
use anyhow::{Result, bail};
use flate2::read::GzDecoder;
use serde::Serialize;
use serde_json::Value;
use std::fs;
use std::io::Read;
use std::path::Path;
use tracing::info;

pub const QCOM_SPLASH_MAGIC: &[u8; 8] = b"SPLASH!!";
pub const OPPO_SPLASH_MAGIC: &[u8; 12] = b"SPLASH LOGO!";
const OPPO_SPLASH_HDR_OFFSET: u64 = 0x4000;
const OPPO_SPLASH_META_OFFSET: u64 = OPPO_SPLASH_HDR_OFFSET + 0x120;
const OPPO_SPLASH_META_BLOCK: usize = 0x80;
const OPPO_SPLASH_DATA_OFFSET: u64 = 0x8000;

#[derive(Debug, Clone, Serialize)]
pub struct OppoSplashEntry {
    pub name: String,
    pub offset: u32,
    pub realsz: u32,
    pub compsz: u32,
}

pub fn is_splash_source(src: &ImageSource) -> Option<&'static str> {
    if src.len() >= 512 {
        let mut head = [0u8; 8];
        if src.read_at(0, &mut head).is_ok() && &head == QCOM_SPLASH_MAGIC {
            return Some("qcom");
        }
    }
    if src.len() >= OPPO_SPLASH_DATA_OFFSET {
        let mut sig = [0u8; 12];
        if src.read_at(OPPO_SPLASH_HDR_OFFSET, &mut sig).is_ok() && &sig == OPPO_SPLASH_MAGIC {
            return Some("oppo");
        }
    }
    None
}

fn parse_oppo_entries(src: &ImageSource) -> Result<Vec<OppoSplashEntry>> {
    let mut entries = Vec::new();
    let mut off = OPPO_SPLASH_META_OFFSET;
    let mut block = [0u8; OPPO_SPLASH_META_BLOCK];
    while off + OPPO_SPLASH_META_BLOCK as u64 <= OPPO_SPLASH_DATA_OFFSET {
        src.read_at(off, &mut block)?;
        let offset = read_u32_le(&block, 0);
        let realsz = read_u32_le(&block, 4);
        let compsz = read_u32_le(&block, 8);
        let raw_name = String::from_utf8_lossy(&block[12..]);
        let name = raw_name.trim_end_matches('\0').trim().to_string();
        if realsz == 0 && compsz == 0 && name.is_empty() {
            break;
        }
        if !name.is_empty() && compsz > 0 {
            entries.push(OppoSplashEntry {
                name,
                offset,
                realsz,
                compsz,
            });
        }
        off += OPPO_SPLASH_META_BLOCK as u64;
    }
    if entries.is_empty() {
        bail!("no OPPO splash entries found");
    }
    Ok(entries)
}

pub fn inspect_splash(src: &ImageSource) -> Result<Value> {
    match is_splash_source(src) {
        Some("qcom") => {
            let mut hdr = [0u8; 32];
            src.read_at(0, &mut hdr)?;
            let width = read_u32_le(&hdr, 8);
            let height = read_u32_le(&hdr, 12);
            let img_type = read_u32_le(&hdr, 16);
            let blocks = read_u32_le(&hdr, 20);
            Ok(serde_json::json!({
                "format": "qcom_splash",
                "width": width,
                "height": height,
                "compressed": img_type != 0,
                "blocks": blocks,
            }))
        }
        Some("oppo") => {
            let entries = parse_oppo_entries(src)?;
            Ok(serde_json::json!({
                "format": "oppo_splash",
                "entries": entries,
            }))
        }
        _ => bail!("not a recognized splash image"),
    }
}

pub fn unpack_splash(src: &ImageSource, out_dir: &Path) -> Result<()> {
    let splash_dir = out_dir.join("splash");
    fs::create_dir_all(&splash_dir)?;
    match is_splash_source(src) {
        Some("oppo") => {
            let entries = parse_oppo_entries(src)?;
            for entry in &entries {
                let data_off = OPPO_SPLASH_DATA_OFFSET + entry.offset as u64;
                if data_off + entry.compsz as u64 > src.len() {
                    continue;
                }
                let mut raw = vec![0u8; entry.compsz as usize];
                src.read_at(data_off, &mut raw)?;
                let payload = if raw.starts_with(&[0x1F, 0x8B]) {
                    let mut dec = GzDecoder::new(&raw[..]);
                    let mut out = Vec::with_capacity(entry.realsz as usize);
                    dec.read_to_end(&mut out)?;
                    out
                } else {
                    raw
                };
                let safe_name: String = entry
                    .name
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-' || *c == '.')
                    .collect();
                fs::write(splash_dir.join(safe_name), payload)?;
            }
            info!(count = entries.len(), out = %splash_dir.display(), "splash.oppo.unpacked");
            Ok(())
        }
        Some("qcom") => {
            let mut hdr = [0u8; 32];
            src.read_at(0, &mut hdr)?;
            let blocks = read_u32_le(&hdr, 20) as usize;
            let data_len = (blocks * 512).min((src.len().saturating_sub(512)) as usize);
            let mut raw = vec![0u8; data_len];
            src.read_at(512, &mut raw)?;
            fs::write(splash_dir.join("splash_payload.bin"), raw)?;
            info!(bytes = data_len, out = %splash_dir.display(), "splash.qcom.unpacked");
            Ok(())
        }
        _ => bail!("not a recognized splash image"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;

    #[test]
    fn oppo_splash_extracts_gzip_entry() {
        let work = std::env::temp_dir().join(format!("opreker_splash_{}", std::process::id()));
        let _ = fs::remove_dir_all(&work);
        fs::create_dir_all(&work).unwrap();

        let mut img = vec![0u8; OPPO_SPLASH_DATA_OFFSET as usize];
        img[0..4].copy_from_slice(&0x4850_4444u32.to_le_bytes());
        img[OPPO_SPLASH_HDR_OFFSET as usize..OPPO_SPLASH_HDR_OFFSET as usize + 12]
            .copy_from_slice(OPPO_SPLASH_MAGIC);

        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut enc, b"PNG_DATA").unwrap();
        let gz = enc.finish().unwrap();

        let m = OPPO_SPLASH_META_OFFSET as usize;
        img[m..m + 4].copy_from_slice(&0u32.to_le_bytes());
        img[m + 4..m + 8].copy_from_slice(&8u32.to_le_bytes());
        img[m + 8..m + 12].copy_from_slice(&(gz.len() as u32).to_le_bytes());
        img[m + 12..m + 20].copy_from_slice(b"logo.png");
        img.extend_from_slice(&gz);

        let path = work.join("splash.img");
        fs::write(&path, &img).unwrap();
        let f = File::open(&path).unwrap();
        let src = ImageSource::open(&f).unwrap();
        let out = work.join("out");
        unpack_splash(&src, &out).unwrap();
        assert_eq!(fs::read(out.join("splash/logo.png")).unwrap(), b"PNG_DATA");

        let _ = fs::remove_dir_all(&work);
    }
}

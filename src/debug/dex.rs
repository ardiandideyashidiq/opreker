use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize)]
pub struct DexUnitSummary {
    pub name: String,
    pub version: String,
    pub file_size: u32,
    pub string_ids_size: u32,
    pub type_ids_size: u32,
    pub method_ids_size: u32,
    pub class_defs_size: u32,
    pub matched_classes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DexInspectReport {
    pub path: PathBuf,
    pub dex_units: Vec<DexUnitSummary>,
}

fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

fn read_uleb128(b: &[u8], mut pos: usize) -> (u32, usize) {
    let mut result = 0u32;
    let mut shift = 0u32;
    while pos < b.len() && shift < 35 {
        let byte = b[pos];
        pos += 1;
        result |= ((byte & 0x7f) as u32) << shift;
        if (byte & 0x80) == 0 {
            break;
        }
        shift += 7;
    }
    (result, pos)
}

fn parse_dex_unit(name: &str, dex: &[u8], class_filter: Option<&str>) -> Result<DexUnitSummary> {
    if dex.len() < 112 || &dex[0..4] != b"dex\n" {
        bail!("invalid DEX magic in {name}");
    }
    let version = String::from_utf8_lossy(&dex[4..7]).to_string();
    let file_size = read_u32_le(dex, 32);
    let string_ids_size = read_u32_le(dex, 56);
    let string_ids_off = read_u32_le(dex, 60) as usize;
    let type_ids_size = read_u32_le(dex, 64);
    let type_ids_off = read_u32_le(dex, 68) as usize;
    let method_ids_size = read_u32_le(dex, 88);
    let class_defs_size = read_u32_le(dex, 96);
    let class_defs_off = read_u32_le(dex, 100) as usize;

    let read_string = |idx: u32| -> Option<String> {
        let id_off = string_ids_off.checked_add(idx as usize * 4)?;
        if id_off + 4 > dex.len() {
            return None;
        }
        let data_off = read_u32_le(dex, id_off) as usize;
        if data_off >= dex.len() {
            return None;
        }
        let (_utf16_len, start) = read_uleb128(dex, data_off);
        let end = dex[start..]
            .iter()
            .position(|&b| b == 0)
            .map(|p| start + p)
            .unwrap_or(dex.len());
        Some(String::from_utf8_lossy(&dex[start..end]).into_owned())
    };

    let mut matched_classes = Vec::new();
    let max_classes = if class_filter.is_some() { 200 } else { 50 };
    for i in 0..class_defs_size as usize {
        let cd_off = class_defs_off + i * 32;
        if cd_off + 4 > dex.len() {
            break;
        }
        let class_idx = read_u32_le(dex, cd_off) as usize;
        let tid_off = type_ids_off + class_idx * 4;
        if tid_off + 4 > dex.len() {
            continue;
        }
        let desc_str_idx = read_u32_le(dex, tid_off);
        if let Some(cls) = read_string(desc_str_idx) {
            let matches = match class_filter {
                Some(f) => cls.contains(f),
                None => true,
            };
            if matches {
                matched_classes.push(cls);
                if matched_classes.len() >= max_classes {
                    break;
                }
            }
        }
    }

    Ok(DexUnitSummary {
        name: name.to_string(),
        version,
        file_size,
        string_ids_size,
        type_ids_size,
        method_ids_size,
        class_defs_size,
        matched_classes,
    })
}

/// Inspects a `.dex` file or `.jar`/`.apk` archive containing `classes*.dex` in pure Rust.
pub fn run_inspect_dex(path: &Path, class_filter: Option<&str>) -> Result<DexInspectReport> {
    let mut head = [0u8; 4];
    {
        let mut f =
            File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
        f.read_exact(&mut head)?;
    }

    let mut dex_units = Vec::new();
    if &head == b"dex\n" {
        let data = fs::read(path)?;
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("classes.dex");
        dex_units.push(parse_dex_unit(name, &data, class_filter)?);
    } else if &head[0..2] == b"PK" {
        let f = File::open(path)?;
        let mut zip = zip::ZipArchive::new(f)?;
        for i in 0..zip.len() {
            let mut entry = zip.by_index(i)?;
            let name = entry.name()?.to_string();
            if name.ends_with(".dex") {
                let mut data = Vec::new();
                entry.read_to_end(&mut data)?;
                dex_units.push(parse_dex_unit(&name, &data, class_filter)?);
            }
        }
        if dex_units.is_empty() {
            bail!("no .dex entries found in {}", path.display());
        }
    } else {
        bail!(
            "{} is neither a DEX file nor a ZIP/APK/JAR archive",
            path.display()
        );
    }

    Ok(DexInspectReport {
        path: path.to_path_buf(),
        dex_units,
    })
}

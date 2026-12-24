use crate::baseline::{copy_file_fast_verified, sha256_file};
use crate::dtbo::{DtboMetadata, parse_dtbo_bytes, rebuild_dtbo};
use crate::format::{BOOT_MAGIC, DTBO_MAGIC, VENDOR_BOOT_MAGIC};
use crate::ramdisk::{
    Compression, CpioManifest, RamdiskMetadata, cpio_dir_fingerprint, detect_compression,
    is_cpio_blob, repack_ramdisk_from_dir,
};
use crate::sparse::ImageSource;
use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::Path;
use tracing::{info, warn};

const FDT_MAGIC: u32 = 0xD00D_FEED;

const BOOT_HEADER_V0_SIZE: u32 = 1632;
const BOOT_HEADER_V1_SIZE: u32 = 1648;
const BOOT_HEADER_V2_SIZE: u32 = 1660;
const BOOT_HEADER_V3_SIZE: u32 = 1580;
const BOOT_HEADER_V4_SIZE: u32 = 1584;
const VENDOR_BOOT_HEADER_V3_SIZE: u32 = 2112;
const VENDOR_BOOT_HEADER_V4_SIZE: u32 = 2128;
const VENDOR_RAMDISK_ENTRY_SIZE: usize = 108;
const BOOT_PAGE_SIZE_V3: u32 = 4096;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootComponent {
    pub name: String,
    pub file: String,
    pub offset: u64,
    pub size: u64,
    #[serde(default)]
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VendorRamdiskEntryMeta {
    pub name: String,
    pub ramdisk_type: u32,
    pub board_id: Vec<u32>,
    pub component: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RamdiskExtraction {
    pub component: String,
    pub dir_relpath: String,
    pub manifest_relpath: String,
    pub metadata: RamdiskMetadata,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DtbExtraction {
    pub component: String,
    pub kind: String,
    pub dir_relpath: String,
    pub manifest_relpath: String,
    pub dir_fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FdtListManifest {
    format: String,
    entries: Vec<String>,
    #[serde(default)]
    trailing_zeros: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootMetadata {
    pub format: String,
    pub header_version: u32,
    pub page_size: u32,
    pub header_size: u32,
    pub header_region_size: u64,
    pub header_file: String,
    #[serde(default)]
    pub kernel_addr: u32,
    #[serde(default)]
    pub ramdisk_addr: u32,
    #[serde(default)]
    pub second_addr: u32,
    #[serde(default)]
    pub tags_addr: u32,
    #[serde(default)]
    pub os_version: Option<u32>,
    pub name: String,
    pub cmdline: String,
    #[serde(default)]
    pub extra_cmdline: Option<String>,
    #[serde(default)]
    pub dtb_addr: Option<u64>,
    #[serde(default)]
    pub recovery_dtbo_offset: Option<u64>,
    #[serde(default)]
    pub bootconfig_size: Option<u32>,
    pub components: Vec<BootComponent>,
    #[serde(default)]
    pub vendor_ramdisk_entries: Vec<VendorRamdiskEntryMeta>,
    #[serde(default)]
    pub ramdisks: Vec<RamdiskExtraction>,
    #[serde(default)]
    pub dtbs: Vec<DtbExtraction>,
    #[serde(default)]
    pub compression: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BootBaseline {
    original_sha256: String,
    original_size: u64,
    meta_sha256: String,
    component_hashes: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BootInspect {
    pub format: String,
    pub header_version: u32,
    pub page_size: u32,
    pub header_size: u32,
    pub os_version: Option<u32>,
    pub name: String,
    pub cmdline: String,
    pub components: Vec<BootComponent>,
    pub vendor_ramdisk_entries: Vec<VendorRamdiskEntryMeta>,
    pub ramdisk_compression: Option<String>,
}

fn u32_at(buf: &[u8], off: usize) -> Result<u32> {
    let bytes = buf
        .get(off..off + 4)
        .ok_or_else(|| anyhow!("header too small for u32 at offset {off}"))?;
    Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
}

fn u64_at(buf: &[u8], off: usize) -> Result<u64> {
    let bytes = buf
        .get(off..off + 8)
        .ok_or_else(|| anyhow!("header too small for u64 at offset {off}"))?;
    Ok(u64::from_le_bytes(bytes.try_into().unwrap()))
}

fn put_u32(buf: &mut [u8], off: usize, value: u32) -> Result<()> {
    let dst = buf
        .get_mut(off..off + 4)
        .ok_or_else(|| anyhow!("header too small for u32 write at offset {off}"))?;
    dst.copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn put_u64(buf: &mut [u8], off: usize, value: u64) -> Result<()> {
    let dst = buf
        .get_mut(off..off + 8)
        .ok_or_else(|| anyhow!("header too small for u64 write at offset {off}"))?;
    dst.copy_from_slice(&value.to_le_bytes());
    Ok(())
}

const fn align_up(value: u64, align: u64) -> u64 {
    if align <= 1 {
        value
    } else {
        value.div_ceil(align) * align
    }
}

fn cstr(buf: &[u8]) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

fn write_cstr(dst: &mut [u8], value: &str) {
    dst.fill(0);
    let bytes = value.as_bytes();
    let len = bytes.len().min(dst.len().saturating_sub(1));
    dst[..len].copy_from_slice(&bytes[..len]);
}

fn blake3_hex(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}

struct ParsedBoot {
    meta: BootMetadata,
    header: Vec<u8>,
    component_blobs: HashMap<String, Vec<u8>>,
}

fn push_component(
    src: &ImageSource,
    name: &str,
    start: u64,
    size: u64,
    components: &mut Vec<BootComponent>,
    blobs: &mut HashMap<String, Vec<u8>>,
) -> Result<()> {
    if size == 0 {
        return Ok(());
    }
    let end = start
        .checked_add(size)
        .ok_or_else(|| anyhow!("boot component '{name}' range overflow"))?;
    if end > src.len() {
        bail!(
            "boot component '{name}' range {start}..{end} exceeds image size {}",
            src.len()
        );
    }
    let mut data = vec![0u8; size as usize];
    src.read_at(start, &mut data)?;
    components.push(BootComponent {
        name: name.to_string(),
        file: format!("boot/{name}"),
        offset: start,
        size,
        sha256: None,
    });
    blobs.insert(name.to_string(), data);
    Ok(())
}

fn compression_of_blob(blob: Option<&Vec<u8>>) -> Option<String> {
    blob.map(|b| detect_compression(b))
        .filter(|c| *c != Compression::None)
        .map(|c| c.as_str().to_string())
}

fn parse_boot(src: &ImageSource, magic: &[u8; 8]) -> Result<ParsedBoot> {
    if src.len() < 48 {
        bail!("boot image too small");
    }
    let mut head = [0u8; 48];
    src.read_at(0, &mut head)?;
    if head[..8] != magic[..] {
        bail!("missing expected boot image magic");
    }
    if magic == VENDOR_BOOT_MAGIC {
        return parse_vendor_boot(src);
    }
    let version = u32_at(&head, 40)?;
    if version >= 3 {
        return parse_modern_boot(src, version);
    }
    let page_size = u32_at(&head, 36)?;
    let header_size = match version {
        0 => BOOT_HEADER_V0_SIZE,
        1 => BOOT_HEADER_V1_SIZE,
        2 => BOOT_HEADER_V2_SIZE,
        other => bail!("unsupported boot header version {other}"),
    };
    if page_size < header_size || page_size > 1024 * 1024 {
        bail!("invalid legacy boot page_size {page_size}");
    }
    let header_region_size = page_size as u64;
    let mut header = vec![0u8; header_region_size as usize];
    src.read_at(0, &mut header)?;
    let kernel_size = u32_at(&header, 8)? as u64;
    let kernel_addr = u32_at(&header, 12)?;
    let ramdisk_size = u32_at(&header, 16)? as u64;
    let ramdisk_addr = u32_at(&header, 20)?;
    let second_size = u32_at(&header, 24)? as u64;
    let second_addr = u32_at(&header, 28)?;
    let tags_addr = u32_at(&header, 32)?;
    let os_version = u32_at(&header, 44)?;
    let name = cstr(&header[48..64]);
    let cmdline = cstr(&header[64..576]);
    let extra_cmdline = cstr(&header[608..1632]);
    let recovery_dtbo_size = if version >= 1 {
        u32_at(&header, 1632)? as u64
    } else {
        0
    };
    let recovery_dtbo_offset = if version >= 1 {
        Some(u64_at(&header, 1636)?)
    } else {
        None
    };
    let dtb_size = if version >= 2 {
        u32_at(&header, 1648)? as u64
    } else {
        0
    };
    let dtb_addr = if version >= 2 {
        Some(u64_at(&header, 1652)?)
    } else {
        None
    };

    let mut components = Vec::new();
    let mut blobs = HashMap::new();
    let mut offset = header_region_size;
    push_component(
        src,
        "kernel",
        offset,
        kernel_size,
        &mut components,
        &mut blobs,
    )?;
    offset = align_up(offset + kernel_size, page_size as u64);
    push_component(
        src,
        "ramdisk",
        offset,
        ramdisk_size,
        &mut components,
        &mut blobs,
    )?;
    offset = align_up(offset + ramdisk_size, page_size as u64);
    push_component(
        src,
        "second",
        offset,
        second_size,
        &mut components,
        &mut blobs,
    )?;
    offset = align_up(offset + second_size, page_size as u64);
    if version >= 1 {
        push_component(
            src,
            "recovery_dtbo",
            offset,
            recovery_dtbo_size,
            &mut components,
            &mut blobs,
        )?;
        offset = align_up(offset + recovery_dtbo_size, page_size as u64);
    }
    if version >= 2 {
        push_component(src, "dtb", offset, dtb_size, &mut components, &mut blobs)?;
    }
    let compression = compression_of_blob(blobs.get("ramdisk"));
    let meta = BootMetadata {
        format: "boot".to_string(),
        header_version: version,
        page_size,
        header_size,
        header_region_size,
        header_file: "boot/header.bin".to_string(),
        kernel_addr,
        ramdisk_addr,
        second_addr,
        tags_addr,
        os_version: Some(os_version),
        name,
        cmdline,
        extra_cmdline: Some(extra_cmdline),
        dtb_addr,
        recovery_dtbo_offset,
        bootconfig_size: None,
        components,
        vendor_ramdisk_entries: Vec::new(),
        ramdisks: Vec::new(),
        dtbs: Vec::new(),
        compression,
    };
    Ok(ParsedBoot {
        meta,
        header,
        component_blobs: blobs,
    })
}

fn parse_modern_boot(src: &ImageSource, version: u32) -> Result<ParsedBoot> {
    if version != 3 && version != 4 {
        bail!("unsupported modern boot header version {version}");
    }
    let header_region_size = BOOT_PAGE_SIZE_V3 as u64;
    let mut header = vec![0u8; header_region_size as usize];
    src.read_at(0, &mut header)?;
    let kernel_size = u32_at(&header, 8)? as u64;
    let ramdisk_size = u32_at(&header, 12)? as u64;
    let os_version = u32_at(&header, 16)?;
    let declared_header_size = u32_at(&header, 20)?;
    if declared_header_size < 44 {
        bail!("invalid modern boot header size {declared_header_size}");
    }
    let signature_size = if version == 4 {
        u32_at(&header, 1580)? as u64
    } else {
        0
    };
    let cmdline = cstr(&header[44..1580]);
    let mut components = Vec::new();
    let mut blobs = HashMap::new();
    let mut offset = header_region_size;
    let page = BOOT_PAGE_SIZE_V3 as u64;
    push_component(
        src,
        "kernel",
        offset,
        kernel_size,
        &mut components,
        &mut blobs,
    )?;
    offset = align_up(offset + kernel_size, page);
    push_component(
        src,
        "ramdisk",
        offset,
        ramdisk_size,
        &mut components,
        &mut blobs,
    )?;
    offset = align_up(offset + ramdisk_size, page);
    if version == 4 {
        push_component(
            src,
            "signature",
            offset,
            signature_size,
            &mut components,
            &mut blobs,
        )?;
    }
    let compression = compression_of_blob(blobs.get("ramdisk"));
    let meta = BootMetadata {
        format: "boot".to_string(),
        header_version: version,
        page_size: BOOT_PAGE_SIZE_V3,
        header_size: if version == 3 {
            BOOT_HEADER_V3_SIZE
        } else {
            BOOT_HEADER_V4_SIZE
        },
        header_region_size,
        header_file: "boot/header.bin".to_string(),
        kernel_addr: 0,
        ramdisk_addr: 0,
        second_addr: 0,
        tags_addr: 0,
        os_version: Some(os_version),
        name: String::new(),
        cmdline,
        extra_cmdline: None,
        dtb_addr: None,
        recovery_dtbo_offset: None,
        bootconfig_size: None,
        components,
        vendor_ramdisk_entries: Vec::new(),
        ramdisks: Vec::new(),
        dtbs: Vec::new(),
        compression,
    };
    Ok(ParsedBoot {
        meta,
        header,
        component_blobs: blobs,
    })
}

fn parse_vendor_boot(src: &ImageSource) -> Result<ParsedBoot> {
    if src.len() < VENDOR_BOOT_HEADER_V4_SIZE as u64 {
        bail!("vendor_boot image too small for header");
    }
    let mut small = [0u8; VENDOR_BOOT_HEADER_V4_SIZE as usize];
    src.read_at(0, &mut small)?;
    let version = u32_at(&small, 8)?;
    if version != 3 && version != 4 {
        bail!("unsupported vendor_boot header version {version}");
    }
    let page_size = u32_at(&small, 12)?;
    if page_size == 0 || !page_size.is_power_of_two() || page_size > 1024 * 1024 {
        bail!("invalid vendor_boot page_size {page_size}");
    }
    let header_size = if version == 3 {
        VENDOR_BOOT_HEADER_V3_SIZE
    } else {
        VENDOR_BOOT_HEADER_V4_SIZE
    };
    let header_region_size = align_up(header_size as u64, page_size as u64);
    let mut header = vec![0u8; header_region_size as usize];
    src.read_at(0, &mut header)?;
    let kernel_addr = u32_at(&header, 16)?;
    let ramdisk_addr = u32_at(&header, 20)?;
    let vendor_ramdisk_size = u32_at(&header, 24)? as u64;
    let cmdline = cstr(&header[28..2076]);
    let tags_addr = u32_at(&header, 2076)?;
    let name = cstr(&header[2080..2096]);
    let dtb_size = u32_at(&header, 2100)? as u64;
    let dtb_addr = u64_at(&header, 2104)?;
    let page = page_size as u64;
    let vendor_ramdisk_start = header_region_size;
    let dtb_start = align_up(vendor_ramdisk_start + vendor_ramdisk_size, page);

    let mut components = Vec::new();
    let mut blobs = HashMap::new();
    let mut vendor_ramdisk_entries = Vec::new();
    let mut bootconfig_size = None;

    if version == 3 {
        push_component(
            src,
            "vendor_ramdisk",
            vendor_ramdisk_start,
            vendor_ramdisk_size,
            &mut components,
            &mut blobs,
        )?;
        push_component(src, "dtb", dtb_start, dtb_size, &mut components, &mut blobs)?;
    } else {
        let table_size = u32_at(&header, 2112)? as u64;
        let entry_num = u32_at(&header, 2116)? as usize;
        let entry_size = u32_at(&header, 2120)? as usize;
        let bcfg_size = u32_at(&header, 2124)? as u64;
        bootconfig_size = Some(bcfg_size as u32);
        if entry_size < VENDOR_RAMDISK_ENTRY_SIZE {
            bail!("invalid vendor ramdisk table entry size {entry_size}");
        }
        if entry_num > 0 && table_size < (entry_num * entry_size) as u64 {
            bail!("vendor ramdisk table size smaller than entries");
        }
        let table_start = align_up(dtb_start + dtb_size, page);
        if table_start + table_size > src.len() {
            bail!("vendor ramdisk table exceeds image size");
        }
        let mut table = vec![0u8; entry_num * entry_size];
        src.read_at(table_start, &mut table)?;
        for i in 0..entry_num {
            let e = &table[i * entry_size..i * entry_size + VENDOR_RAMDISK_ENTRY_SIZE];
            let ramdisk_size = u32_at(e, 0)? as u64;
            let ramdisk_offset = u32_at(e, 4)? as u64;
            let ramdisk_type = u32_at(e, 8)?;
            let entry_name = cstr(&e[12..44]);
            let mut board_id = Vec::with_capacity(16);
            for j in 0..16 {
                board_id.push(u32_at(e, 44 + j * 4)?);
            }
            if ramdisk_offset + ramdisk_size > vendor_ramdisk_size {
                bail!("vendor ramdisk entry {i} exceeds vendor ramdisk section");
            }
            let comp_name = format!("vendor_ramdisk_{i}");
            push_component(
                src,
                &comp_name,
                vendor_ramdisk_start + ramdisk_offset,
                ramdisk_size,
                &mut components,
                &mut blobs,
            )?;
            vendor_ramdisk_entries.push(VendorRamdiskEntryMeta {
                name: entry_name,
                ramdisk_type,
                board_id,
                component: comp_name,
            });
        }
        push_component(src, "dtb", dtb_start, dtb_size, &mut components, &mut blobs)?;
        let bootconfig_start = align_up(table_start + table_size, page);
        push_component(
            src,
            "bootconfig",
            bootconfig_start,
            bcfg_size,
            &mut components,
            &mut blobs,
        )?;
    }

    let first_ramdisk_blob = components
        .iter()
        .find(|c| c.name.starts_with("vendor_ramdisk"))
        .and_then(|c| blobs.get(&c.name));
    let compression = compression_of_blob(first_ramdisk_blob);
    let meta = BootMetadata {
        format: "vendor_boot".to_string(),
        header_version: version,
        page_size,
        header_size,
        header_region_size,
        header_file: "boot/header.bin".to_string(),
        kernel_addr,
        ramdisk_addr,
        second_addr: 0,
        tags_addr,
        os_version: None,
        name,
        cmdline,
        extra_cmdline: None,
        dtb_addr: Some(dtb_addr),
        recovery_dtbo_offset: None,
        bootconfig_size,
        components,
        vendor_ramdisk_entries,
        ramdisks: Vec::new(),
        dtbs: Vec::new(),
        compression,
    };
    Ok(ParsedBoot {
        meta,
        header,
        component_blobs: blobs,
    })
}

pub fn inspect_boot(src: &ImageSource, format: &str) -> Result<serde_json::Value> {
    let magic = match format {
        "vendor_boot" => VENDOR_BOOT_MAGIC,
        "boot" => BOOT_MAGIC,
        other => bail!("unsupported boot inspect format '{other}'"),
    };
    let parsed = parse_boot(src, magic)?;
    let summary = BootInspect {
        format: parsed.meta.format,
        header_version: parsed.meta.header_version,
        page_size: parsed.meta.page_size,
        header_size: parsed.meta.header_size,
        os_version: parsed.meta.os_version,
        name: parsed.meta.name,
        cmdline: parsed.meta.cmdline,
        components: parsed.meta.components,
        vendor_ramdisk_entries: parsed.meta.vendor_ramdisk_entries,
        ramdisk_compression: parsed.meta.compression,
    };
    serde_json::to_value(summary).context("failed to serialize boot metadata")
}

fn extract_deep_ramdisks(
    out_dir: &Path,
    meta: &mut BootMetadata,
    blobs: &HashMap<String, Vec<u8>>,
    hash: bool,
) -> Result<()> {
    let targets: Vec<(String, String, String)> = if meta.format == "boot" {
        vec![(
            "ramdisk".to_string(),
            "ramdisk".to_string(),
            "config/ramdisk.json".to_string(),
        )]
    } else if meta.header_version == 4 && !meta.vendor_ramdisk_entries.is_empty() {
        meta.vendor_ramdisk_entries
            .iter()
            .enumerate()
            .map(|(i, entry)| {
                (
                    entry.component.clone(),
                    format!("ramdisk/vendor_{i}"),
                    format!("config/ramdisk_{i}.json"),
                )
            })
            .collect()
    } else {
        vec![(
            "vendor_ramdisk".to_string(),
            "ramdisk/vendor".to_string(),
            "config/ramdisk.json".to_string(),
        )]
    };
    for (component, dir_rel, manifest_rel) in targets {
        let Some(blob) = blobs.get(&component) else {
            continue;
        };
        if blob.is_empty() || !is_cpio_blob(blob) {
            warn!(component = %component, "ramdisk.deep.skip_non_cpio");
            continue;
        }
        let dir = out_dir.join(&dir_rel);
        let manifest_path = out_dir.join(&manifest_rel);
        let (mut rmeta, _manifest) =
            crate::ramdisk::extract_ramdisk_with_hash(blob, &dir, &manifest_path, None, hash)?;
        rmeta.dir_relpath = dir_rel.clone();
        rmeta.manifest_relpath = manifest_rel.clone();
        meta.ramdisks.push(RamdiskExtraction {
            component,
            dir_relpath: dir_rel,
            manifest_relpath: manifest_rel,
            metadata: rmeta,
        });
    }
    Ok(())
}

fn parse_fdt_list(blob: &[u8]) -> Option<(Vec<&[u8]>, usize)> {
    let mut entries = Vec::new();
    let mut off = 0usize;
    while off + 8 <= blob.len() {
        let magic = u32::from_be_bytes(blob[off..off + 4].try_into().ok()?);
        if magic != FDT_MAGIC {
            if blob[off..].iter().all(|&b| b == 0) && !entries.is_empty() {
                return Some((entries, blob.len() - off));
            }
            return None;
        }
        let totalsize = u32::from_be_bytes(blob[off + 4..off + 8].try_into().ok()?) as usize;
        if totalsize < 40 || off + totalsize > blob.len() {
            return None;
        }
        entries.push(&blob[off..off + totalsize]);
        off += totalsize;
    }
    if entries.is_empty() || off != blob.len() {
        if !entries.is_empty() && blob[off..].iter().all(|&b| b == 0) {
            return Some((entries, blob.len() - off));
        }
        return None;
    }
    Some((entries, 0))
}

fn hash_dtb_entries(
    unpacked_dir: &Path,
    manifest_bytes: &[u8],
    files: &[String],
) -> Result<String> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(manifest_bytes);
    for rel in files {
        hasher.update(rel.as_bytes());
        let path = unpacked_dir.join(rel);
        if path.is_file() {
            hasher.update(b"file");
            hasher.update(&fs::read(&path)?);
        } else {
            hasher.update(b"missing");
        }
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn dtb_dir_fingerprint(
    unpacked_dir: &Path,
    manifest_path: &Path,
    extraction: &DtbExtraction,
) -> Result<String> {
    let manifest_bytes = fs::read(manifest_path)?;
    let files: Vec<String> = match extraction.kind.as_str() {
        "dtbo" => {
            let meta: DtboMetadata = serde_json::from_slice(&manifest_bytes)?;
            meta.entries.into_iter().map(|e| e.file).collect()
        }
        "fdt" => {
            let manifest: FdtListManifest = serde_json::from_slice(&manifest_bytes)?;
            manifest.entries
        }
        other => bail!("unsupported dtb extraction kind '{other}'"),
    };
    hash_dtb_entries(unpacked_dir, &manifest_bytes, &files)
}

fn repack_dtb_from_dir(
    unpacked_dir: &Path,
    manifest_path: &Path,
    extraction: &DtbExtraction,
) -> Result<Vec<u8>> {
    let manifest_bytes = fs::read(manifest_path)?;
    match extraction.kind.as_str() {
        "dtbo" => {
            let meta: DtboMetadata = serde_json::from_slice(&manifest_bytes)?;
            let mut built = HashMap::new();
            for entry in &meta.entries {
                let path = unpacked_dir.join(&entry.file);
                let data = fs::read(&path)
                    .with_context(|| format!("failed to read dtb entry {}", path.display()))?;
                built.insert(entry.file.clone(), data);
            }
            rebuild_dtbo(&meta, &built)
        }
        "fdt" => {
            let manifest: FdtListManifest = serde_json::from_slice(&manifest_bytes)?;
            let mut out = Vec::new();
            for rel in &manifest.entries {
                let path = unpacked_dir.join(rel);
                let data = fs::read(&path)
                    .with_context(|| format!("failed to read dtb entry {}", path.display()))?;
                out.extend_from_slice(&data);
            }
            if manifest.trailing_zeros > 0 {
                out.resize(out.len() + manifest.trailing_zeros, 0);
            }
            Ok(out)
        }
        other => bail!("unsupported dtb extraction kind '{other}'"),
    }
}

fn extract_deep_dtbs(
    out_dir: &Path,
    meta: &mut BootMetadata,
    blobs: &HashMap<String, Vec<u8>>,
    hash: bool,
) -> Result<()> {
    let targets = [
        ("dtb", "dtb", "config/dtb.json"),
        ("recovery_dtbo", "dtb/recovery", "config/recovery_dtbo.json"),
    ];
    for (component, dir_rel, manifest_rel) in targets {
        let Some(blob) = blobs.get(component) else {
            continue;
        };
        if blob.len() < 8 {
            continue;
        }
        let magic = u32::from_be_bytes(blob[..4].try_into().unwrap());
        let dir = out_dir.join(dir_rel);
        let manifest_path = out_dir.join(manifest_rel);
        if magic == DTBO_MAGIC {
            let (mut dtbo_meta, entries) = parse_dtbo_bytes(blob)?;
            fs::create_dir_all(&dir)?;
            let mut files = Vec::with_capacity(dtbo_meta.entries.len());
            for (i, (entry_meta, entry_bytes)) in
                dtbo_meta.entries.iter_mut().zip(entries.iter()).enumerate()
            {
                let rel = format!("{dir_rel}/entry_{i}.dtb");
                entry_meta.file = rel.clone();
                fs::write(out_dir.join(&rel), entry_bytes)?;
                if let Ok(dts) = crate::boot_artifacts::fdt_to_dts(entry_bytes) {
                    let _ = fs::write(out_dir.join(format!("{dir_rel}/entry_{i}.dts")), dts);
                }
                files.push(rel);
            }
            let manifest_bytes = serde_json::to_vec_pretty(&dtbo_meta)?;
            fs::write(&manifest_path, &manifest_bytes)?;
            let fingerprint = if hash {
                hash_dtb_entries(out_dir, &manifest_bytes, &files)?
            } else {
                String::new()
            };
            meta.dtbs.push(DtbExtraction {
                component: component.to_string(),
                kind: "dtbo".to_string(),
                dir_relpath: dir_rel.to_string(),
                manifest_relpath: manifest_rel.to_string(),
                dir_fingerprint: fingerprint,
            });
        } else if let Some((entries, trailing_zeros)) = parse_fdt_list(blob) {
            fs::create_dir_all(&dir)?;
            let mut files = Vec::with_capacity(entries.len());
            for (i, entry_bytes) in entries.iter().enumerate() {
                let rel = format!("{dir_rel}/entry_{i}.dtb");
                fs::write(out_dir.join(&rel), entry_bytes)?;
                if let Ok(dts) = crate::boot_artifacts::fdt_to_dts(entry_bytes) {
                    let _ = fs::write(out_dir.join(format!("{dir_rel}/entry_{i}.dts")), dts);
                }
                files.push(rel);
            }
            let manifest = FdtListManifest {
                format: "fdt".to_string(),
                entries: files.clone(),
                trailing_zeros,
            };
            let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
            fs::write(&manifest_path, &manifest_bytes)?;
            let fingerprint = if hash {
                hash_dtb_entries(out_dir, &manifest_bytes, &files)?
            } else {
                String::new()
            };
            meta.dtbs.push(DtbExtraction {
                component: component.to_string(),
                kind: "fdt".to_string(),
                dir_relpath: dir_rel.to_string(),
                manifest_relpath: manifest_rel.to_string(),
                dir_fingerprint: fingerprint,
            });
        } else {
            warn!(component = %component, magic = format_args!("0x{magic:08x}"), "dtb.deep.skip_unknown");
        }
    }
    Ok(())
}

pub fn unpack_boot(
    image_path: &Path,
    src: &ImageSource,
    format: &str,
    out_dir: &Path,
    deep: bool,
) -> Result<()> {
    unpack_boot_with_hash(image_path, src, format, out_dir, deep, false)
}

pub fn unpack_boot_with_hash(
    image_path: &Path,
    src: &ImageSource,
    format: &str,
    out_dir: &Path,
    deep: bool,
    hash: bool,
) -> Result<()> {
    let magic = match format {
        "vendor_boot" => VENDOR_BOOT_MAGIC,
        "boot" => BOOT_MAGIC,
        other => bail!("unsupported boot unpack format '{other}'"),
    };
    let ParsedBoot {
        mut meta,
        header,
        component_blobs,
    } = parse_boot(src, magic)?;
    let config_dir = out_dir.join("config");
    fs::create_dir_all(&config_dir)?;
    let boot_dir = out_dir.join("boot");
    fs::create_dir_all(&boot_dir)?;
    let header_path = out_dir.join(&meta.header_file);
    fs::write(&header_path, &header)?;
    let mut component_hashes = HashMap::new();
    if hash {
        component_hashes.insert(meta.header_file.clone(), blake3_hex(&header));
    }
    for comp in &mut meta.components {
        let blob = component_blobs
            .get(&comp.name)
            .ok_or_else(|| anyhow!("missing parsed component '{}'", comp.name))?;
        let path = out_dir.join(&comp.file);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&path, blob)?;
        if hash {
            let digest = blake3_hex(blob);
            comp.sha256 = Some(digest.clone());
            component_hashes.insert(comp.file.clone(), digest);
        }
    }
    if deep {
        extract_deep_ramdisks(out_dir, &mut meta, &component_blobs, hash)?;
        extract_deep_dtbs(out_dir, &mut meta, &component_blobs, hash)?;
        if let Some(kernel) = component_blobs.get("kernel")
            && let Some(ikcfg) = crate::boot_artifacts::extract_ikconfig(kernel)
        {
            let _ = fs::write(out_dir.join("boot/ikconfig"), ikcfg);
        }
        if let Some(avb_info) = crate::avb::parse_avb_footer(src) {
            let _ = fs::write(
                out_dir.join("boot/avb.txt"),
                crate::avb::format_avb_txt(&avb_info),
            );
        }
    }
    let meta_path = config_dir.join("boot.json");
    let meta_bytes = serde_json::to_vec_pretty(&meta)?;
    fs::write(&meta_path, &meta_bytes)?;

    if !hash {
        return Ok(());
    }
    let original_sha256 = sha256_file(image_path)?;
    let baseline_img = config_dir.join(".baseline.img");
    copy_file_fast_verified(image_path, &baseline_img, Some(&original_sha256))?;
    let baseline = BootBaseline {
        original_sha256,
        original_size: src.len(),
        meta_sha256: blake3_hex(&meta_bytes),
        component_hashes,
    };
    serde_json::to_writer_pretty(
        File::create(config_dir.join("boot_baseline.json"))?,
        &baseline,
    )?;
    info!(
        format = %meta.format,
        version = meta.header_version,
        components = meta.components.len(),
        compression = meta.compression.as_deref().unwrap_or("none"),
        deep,
        out = %out_dir.display(),
        "boot.unpacked"
    );
    Ok(())
}

fn component_bytes_map(
    meta: &BootMetadata,
    unpacked_dir: &Path,
    hash: bool,
) -> Result<HashMap<String, Vec<u8>>> {
    let mut built = HashMap::new();
    for comp in &meta.components {
        if let Some(extraction) = meta.ramdisks.iter().find(|r| r.component == comp.name) {
            let dir = unpacked_dir.join(&extraction.dir_relpath);
            let manifest_path = unpacked_dir.join(&extraction.manifest_relpath);
            if manifest_path.is_file() && dir.is_dir() {
                let manifest: CpioManifest = serde_json::from_slice(&fs::read(&manifest_path)?)
                    .with_context(|| {
                        format!(
                            "failed to parse ramdisk manifest {}",
                            manifest_path.display()
                        )
                    })?;
                if hash
                    && !extraction.metadata.dir_fingerprint.is_empty()
                    && cpio_dir_fingerprint(&dir, &manifest)? == extraction.metadata.dir_fingerprint
                {
                    built.insert(comp.name.clone(), fs::read(unpacked_dir.join(&comp.file))?);
                } else {
                    info!(component = %comp.name, "ramdisk.repack.changed");
                    let blob =
                        repack_ramdisk_from_dir(&dir, &manifest, extraction.metadata.compression)?;
                    built.insert(comp.name.clone(), blob);
                }
                continue;
            }
        }
        if let Some(extraction) = meta.dtbs.iter().find(|d| d.component == comp.name) {
            let dir = unpacked_dir.join(&extraction.dir_relpath);
            let manifest_path = unpacked_dir.join(&extraction.manifest_relpath);
            if manifest_path.is_file() && dir.is_dir() {
                if hash
                    && !extraction.dir_fingerprint.is_empty()
                    && dtb_dir_fingerprint(unpacked_dir, &manifest_path, extraction)?
                        == extraction.dir_fingerprint
                {
                    built.insert(comp.name.clone(), fs::read(unpacked_dir.join(&comp.file))?);
                } else {
                    info!(component = %comp.name, kind = %extraction.kind, "dtb.repack.changed");
                    let blob = repack_dtb_from_dir(unpacked_dir, &manifest_path, extraction)?;
                    built.insert(comp.name.clone(), blob);
                }
                continue;
            }
        }
        let path = unpacked_dir.join(&comp.file);
        let data = fs::read(&path)
            .with_context(|| format!("failed to read boot component {}", path.display()))?;
        built.insert(comp.name.clone(), data);
    }
    Ok(built)
}

fn build_table(
    meta: &BootMetadata,
    built: &HashMap<String, Vec<u8>>,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut section = Vec::new();
    let mut table = Vec::new();
    for entry in &meta.vendor_ramdisk_entries {
        let data = built
            .get(&entry.component)
            .ok_or_else(|| anyhow!("missing vendor ramdisk '{}'", entry.component))?;
        let offset = section.len() as u32;
        let size = data.len() as u32;
        section.extend_from_slice(data);
        table.extend_from_slice(&size.to_le_bytes());
        table.extend_from_slice(&offset.to_le_bytes());
        table.extend_from_slice(&entry.ramdisk_type.to_le_bytes());
        let mut name_buf = [0u8; 32];
        write_cstr(&mut name_buf, &entry.name);
        table.extend_from_slice(&name_buf);
        for j in 0..16 {
            let value = entry.board_id.get(j).copied().unwrap_or(0);
            table.extend_from_slice(&value.to_le_bytes());
        }
    }
    Ok((section, table))
}

fn place_chunks(
    header: Vec<u8>,
    page: u64,
    chunks: &[(&str, Vec<u8>)],
) -> Result<(Vec<u8>, HashMap<String, u64>)> {
    let header_len = header.len();
    let mut pos = header_len as u64;
    let mut starts = HashMap::new();
    for (name, data) in chunks {
        starts.insert(name.to_string(), pos);
        if !data.is_empty() {
            pos += data.len() as u64;
            pos = align_up(pos, page);
        }
    }
    let mut out = vec![0u8; pos as usize];
    out[..header_len].copy_from_slice(&header);
    for (name, data) in chunks {
        let start = starts[*name] as usize;
        if !data.is_empty() {
            out[start..start + data.len()].copy_from_slice(data);
        }
    }
    Ok((out, starts))
}

fn rebuild_image_bytes(
    meta: &BootMetadata,
    mut header: Vec<u8>,
    built: &HashMap<String, Vec<u8>>,
) -> Result<Vec<u8>> {
    if header.len() != meta.header_region_size as usize {
        bail!(
            "boot header size mismatch: file has {} bytes, expected {}",
            header.len(),
            meta.header_region_size
        );
    }
    let page = meta.page_size as u64;
    let get = |name: &str| -> Vec<u8> { built.get(name).cloned().unwrap_or_default() };
    match (meta.format.as_str(), meta.header_version) {
        ("boot", v) if v <= 2 => {
            let kernel = get("kernel");
            let ramdisk = get("ramdisk");
            let second = get("second");
            let recovery = get("recovery_dtbo");
            let dtb = get("dtb");
            let chunks = vec![
                ("kernel", kernel),
                ("ramdisk", ramdisk),
                ("second", second),
                ("recovery_dtbo", recovery),
                ("dtb", dtb),
            ];
            let (out, starts) = place_chunks(header.clone(), page, &chunks)?;
            put_u32(&mut header, 8, chunks[0].1.len() as u32)?;
            put_u32(&mut header, 12, meta.kernel_addr)?;
            put_u32(&mut header, 16, chunks[1].1.len() as u32)?;
            put_u32(&mut header, 20, meta.ramdisk_addr)?;
            put_u32(&mut header, 24, chunks[2].1.len() as u32)?;
            put_u32(&mut header, 28, meta.second_addr)?;
            put_u32(&mut header, 32, meta.tags_addr)?;
            put_u32(&mut header, 36, meta.page_size)?;
            put_u32(&mut header, 40, meta.header_version)?;
            if let Some(os) = meta.os_version {
                put_u32(&mut header, 44, os)?;
            }
            write_cstr(&mut header[48..64], &meta.name);
            write_cstr(&mut header[64..576], &meta.cmdline);
            if let Some(extra) = &meta.extra_cmdline {
                write_cstr(&mut header[608..1632], extra);
            }
            if v >= 1 {
                put_u32(&mut header, 1632, chunks[3].1.len() as u32)?;
                put_u64(
                    &mut header,
                    1636,
                    *starts.get("recovery_dtbo").unwrap_or(&0),
                )?;
                put_u32(&mut header, 1644, meta.header_size)?;
            }
            if v >= 2 {
                put_u32(&mut header, 1648, chunks[4].1.len() as u32)?;
                put_u64(&mut header, 1652, meta.dtb_addr.unwrap_or(0))?;
            }
            let mut final_out = out;
            final_out[..header.len()].copy_from_slice(&header);
            Ok(final_out)
        }
        ("boot", _) => {
            let kernel = get("kernel");
            let ramdisk = get("ramdisk");
            let signature = get("signature");
            let chunks = vec![
                ("kernel", kernel),
                ("ramdisk", ramdisk),
                ("signature", signature),
            ];
            let (out, _starts) = place_chunks(header.clone(), page, &chunks)?;
            put_u32(&mut header, 8, chunks[0].1.len() as u32)?;
            put_u32(&mut header, 12, chunks[1].1.len() as u32)?;
            if let Some(os) = meta.os_version {
                put_u32(&mut header, 16, os)?;
            }
            put_u32(&mut header, 20, meta.header_size)?;
            put_u32(&mut header, 40, meta.header_version)?;
            write_cstr(&mut header[44..1580], &meta.cmdline);
            if meta.header_version >= 4 {
                put_u32(&mut header, 1580, chunks[2].1.len() as u32)?;
            }
            let mut final_out = out;
            final_out[..header.len()].copy_from_slice(&header);
            Ok(final_out)
        }
        ("vendor_boot", 3) => {
            let ramdisk = get("vendor_ramdisk");
            let dtb = get("dtb");
            let chunks = vec![("vendor_ramdisk", ramdisk), ("dtb", dtb)];
            let (out, _starts) = place_chunks(header.clone(), page, &chunks)?;
            put_u32(&mut header, 8, meta.header_version)?;
            put_u32(&mut header, 12, meta.page_size)?;
            put_u32(&mut header, 16, meta.kernel_addr)?;
            put_u32(&mut header, 20, meta.ramdisk_addr)?;
            put_u32(&mut header, 24, chunks[0].1.len() as u32)?;
            write_cstr(&mut header[28..2076], &meta.cmdline);
            put_u32(&mut header, 2076, meta.tags_addr)?;
            write_cstr(&mut header[2080..2096], &meta.name);
            put_u32(&mut header, 2096, meta.header_size)?;
            put_u32(&mut header, 2100, chunks[1].1.len() as u32)?;
            put_u64(&mut header, 2104, meta.dtb_addr.unwrap_or(0))?;
            let mut final_out = out;
            final_out[..header.len()].copy_from_slice(&header);
            Ok(final_out)
        }
        ("vendor_boot", 4) => {
            let (section, table) = build_table(meta, built)?;
            let dtb = get("dtb");
            let bootconfig = get("bootconfig");
            let chunks = vec![
                ("vendor_ramdisk_section", section),
                ("dtb", dtb),
                ("vendor_ramdisk_table", table),
                ("bootconfig", bootconfig),
            ];
            let (out, _starts) = place_chunks(header.clone(), page, &chunks)?;
            put_u32(&mut header, 8, meta.header_version)?;
            put_u32(&mut header, 12, meta.page_size)?;
            put_u32(&mut header, 16, meta.kernel_addr)?;
            put_u32(&mut header, 20, meta.ramdisk_addr)?;
            put_u32(&mut header, 24, chunks[0].1.len() as u32)?;
            write_cstr(&mut header[28..2076], &meta.cmdline);
            put_u32(&mut header, 2076, meta.tags_addr)?;
            write_cstr(&mut header[2080..2096], &meta.name);
            put_u32(&mut header, 2096, meta.header_size)?;
            put_u32(&mut header, 2100, chunks[1].1.len() as u32)?;
            put_u64(&mut header, 2104, meta.dtb_addr.unwrap_or(0))?;
            put_u32(&mut header, 2112, chunks[2].1.len() as u32)?;
            put_u32(&mut header, 2116, meta.vendor_ramdisk_entries.len() as u32)?;
            put_u32(&mut header, 2120, VENDOR_RAMDISK_ENTRY_SIZE as u32)?;
            put_u32(&mut header, 2124, chunks[3].1.len() as u32)?;
            let mut final_out = out;
            final_out[..header.len()].copy_from_slice(&header);
            Ok(final_out)
        }
        (fmt, ver) => bail!("unsupported boot rebuild format {fmt} v{ver}"),
    }
}

fn boot_is_unmodified(
    meta_path: &Path,
    unpacked_dir: &Path,
    meta: &BootMetadata,
    baseline: &BootBaseline,
) -> Result<bool> {
    let meta_bytes = fs::read(meta_path)?;
    if blake3_hex(&meta_bytes) != baseline.meta_sha256 {
        return Ok(false);
    }
    for (rel, expected) in &baseline.component_hashes {
        let path = unpacked_dir.join(rel);
        if !path.is_file() || sha256_file(&path)? != *expected {
            return Ok(false);
        }
    }
    for extraction in &meta.ramdisks {
        let dir = unpacked_dir.join(&extraction.dir_relpath);
        let manifest_path = unpacked_dir.join(&extraction.manifest_relpath);
        if !dir.is_dir() || !manifest_path.is_file() {
            return Ok(false);
        }
        let manifest: CpioManifest = serde_json::from_slice(&fs::read(&manifest_path)?)?;
        if cpio_dir_fingerprint(&dir, &manifest)? != extraction.metadata.dir_fingerprint {
            return Ok(false);
        }
    }
    for extraction in &meta.dtbs {
        let dir = unpacked_dir.join(&extraction.dir_relpath);
        let manifest_path = unpacked_dir.join(&extraction.manifest_relpath);
        if !dir.is_dir() || !manifest_path.is_file() {
            return Ok(false);
        }
        if dtb_dir_fingerprint(unpacked_dir, &manifest_path, extraction)?
            != extraction.dir_fingerprint
        {
            return Ok(false);
        }
    }
    Ok(true)
}

pub fn repack_boot(unpacked_dir: &Path, out_path: &Path) -> Result<()> {
    repack_boot_with_hash(unpacked_dir, out_path, false)
}

pub fn repack_boot_with_hash(unpacked_dir: &Path, out_path: &Path, hash: bool) -> Result<()> {
    let config_dir = unpacked_dir.join("config");
    let meta_path = config_dir.join("boot.json");
    let meta_bytes =
        fs::read(&meta_path).with_context(|| format!("failed to read {}", meta_path.display()))?;
    let meta: BootMetadata = serde_json::from_slice(&meta_bytes)
        .with_context(|| format!("failed to parse {}", meta_path.display()))?;
    let baseline_path = config_dir.join("boot_baseline.json");
    if hash && baseline_path.is_file() {
        let baseline: BootBaseline = serde_json::from_slice(&fs::read(&baseline_path)?)?;
        let baseline_img = config_dir.join(".baseline.img");
        if baseline_img.is_file()
            && fs::metadata(&baseline_img)?.len() == baseline.original_size
            && boot_is_unmodified(&meta_path, unpacked_dir, &meta, &baseline)?
        {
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
    let header_path = unpacked_dir.join(&meta.header_file);
    let header = fs::read(&header_path)
        .with_context(|| format!("failed to read {}", header_path.display()))?;
    let built = component_bytes_map(&meta, unpacked_dir, hash)?;
    let bytes = rebuild_image_bytes(&meta, header, &built)?;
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
        format = %meta.format,
        version = meta.header_version,
        "repack.complete"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_boot_v2(path: &Path, kernel: &[u8], ramdisk: &[u8]) {
        let page = 2048usize;
        let mut header = vec![0u8; page];
        header[..8].copy_from_slice(BOOT_MAGIC);
        put_u32(&mut header, 8, kernel.len() as u32).unwrap();
        put_u32(&mut header, 12, 0x1000_8000).unwrap();
        put_u32(&mut header, 16, ramdisk.len() as u32).unwrap();
        put_u32(&mut header, 20, 0x1100_0000).unwrap();
        put_u32(&mut header, 32, 0x1000_0100).unwrap();
        put_u32(&mut header, 36, page as u32).unwrap();
        put_u32(&mut header, 40, 2).unwrap();
        put_u32(&mut header, 44, 0x1234_5678).unwrap();
        write_cstr(&mut header[48..64], "testboard");
        write_cstr(&mut header[64..576], "console=ttyS0");
        put_u32(&mut header, 1644, BOOT_HEADER_V2_SIZE).unwrap();
        let mut img = Vec::new();
        img.extend_from_slice(&header);
        img.extend_from_slice(kernel);
        img.resize(align_up(img.len() as u64, page as u64) as usize, 0);
        img.extend_from_slice(ramdisk);
        img.resize(align_up(img.len() as u64, page as u64) as usize, 0);
        fs::write(path, img).unwrap();
    }

    #[test]
    fn unpack_and_repack_boot_v2_is_lossless_and_detects_changes() {
        let work = std::env::temp_dir().join(format!(
            "opreker_boot_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&work).unwrap();
        let img_path = work.join("boot.img");
        let kernel = b"kernel-payload";
        let manifest = CpioManifest {
            format: "newc".to_string(),
            entries: vec![crate::ramdisk::CpioEntry {
                path: "init".into(),
                ino: 1,
                mode: 0o100755,
                uid: 0,
                gid: 0,
                nlink: 1,
                mtime: 0,
                devmajor: 0,
                devminor: 0,
                rdevmajor: 0,
                rdevminor: 0,
                check: 0,
                data_size: 0,
                sha256: None,
            }],
        };
        let rd_dir = work.join("rd_src");
        fs::create_dir_all(&rd_dir).unwrap();
        fs::write(rd_dir.join("init"), b"echo hi\n").unwrap();
        let cpio = crate::ramdisk::build_cpio(&rd_dir, &manifest).unwrap();
        let ramdisk = crate::ramdisk::compress(&cpio, Compression::Gzip).unwrap();
        write_boot_v2(&img_path, kernel, &ramdisk);

        let file = File::open(&img_path).unwrap();
        let src = ImageSource::open(&file).unwrap();
        let out = work.join("unpacked");
        unpack_boot_with_hash(&img_path, &src, "boot", &out, true, true).unwrap();
        assert_eq!(fs::read(out.join("boot/kernel")).unwrap(), kernel);
        assert!(out.join("config/boot.json").is_file());
        assert!(out.join("config/ramdisk.json").is_file());
        assert_eq!(fs::read(out.join("ramdisk/init")).unwrap(), b"echo hi\n");

        let repacked = work.join("repacked.img");
        repack_boot_with_hash(&out, &repacked, true).unwrap();
        assert_eq!(fs::read(&repacked).unwrap(), fs::read(&img_path).unwrap());

        // Modify deep ramdisk content and check the rebuilt image picks it up.
        fs::write(out.join("ramdisk/init"), b"echo changed\n").unwrap();
        let repacked2 = work.join("repacked2.img");
        repack_boot(&out, &repacked2).unwrap();
        assert_ne!(fs::read(&repacked2).unwrap(), fs::read(&img_path).unwrap());
        assert!(fs::metadata(&repacked2).unwrap().len() >= fs::metadata(&img_path).unwrap().len());
        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn boot_dtb_fdt_extract_and_repack_roundtrip() {
        let mut fdt0 = vec![0u8; 64];
        fdt0[0..4].copy_from_slice(&FDT_MAGIC.to_be_bytes());
        fdt0[4..8].copy_from_slice(&64u32.to_be_bytes());
        let mut fdt1 = vec![0u8; 48];
        fdt1[0..4].copy_from_slice(&FDT_MAGIC.to_be_bytes());
        fdt1[4..8].copy_from_slice(&48u32.to_be_bytes());
        let mut blob = Vec::new();
        blob.extend_from_slice(&fdt0);
        blob.extend_from_slice(&fdt1);

        let (entries, trailing) = parse_fdt_list(&blob).unwrap();
        assert_eq!(trailing, 0);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0], fdt0.as_slice());
        assert_eq!(entries[1], fdt1.as_slice());
    }
}

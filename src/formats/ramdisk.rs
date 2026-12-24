use anyhow::{Context, Result, anyhow, bail};
use flate2::Compression as GzipCompression;
use flate2::read::MultiGzDecoder;
use flate2::write::GzEncoder;
use lz4_flex::frame::{FrameDecoder as Lz4FrameDecoder, FrameEncoder as Lz4FrameEncoder};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};

const LZ4_LEGACY_MAGIC: u32 = 0x184C_2102;
const LZ4_LEGACY_BLOCK_SIZE: usize = 8 * 1024 * 1024;
const CPIO_HEADER_LEN: usize = 110;
const CPIO_MAGIC_NEWC: &[u8; 6] = b"070701";
const CPIO_MAGIC_CRC: &[u8; 6] = b"070702";

const S_IFMT: u32 = 0o170000;
const S_IFREG: u32 = 0o100000;
const S_IFDIR: u32 = 0o040000;
const S_IFLNK: u32 = 0o120000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Compression {
    None,
    Gzip,
    Lz4Legacy,
    Lz4,
    Xz,
    Zstd,
}

impl Compression {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Gzip => "gzip",
            Self::Lz4Legacy => "lz4_legacy",
            Self::Lz4 => "lz4",
            Self::Xz => "xz",
            Self::Zstd => "zstd",
        }
    }
}

pub fn detect_compression(data: &[u8]) -> Compression {
    if data.len() >= 2 && data[0] == 0x1f && data[1] == 0x8b {
        return Compression::Gzip;
    }
    if data.len() >= 4 {
        let magic = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        if magic == LZ4_LEGACY_MAGIC {
            return Compression::Lz4Legacy;
        }
        if magic == 0x184D_2204 {
            return Compression::Lz4;
        }
        if data[..4] == [0xfd, 0x37, 0x7a, 0x58] {
            return Compression::Xz;
        }
        if data[..4] == [0x28, 0xb5, 0x2f, 0xfd] {
            return Compression::Zstd;
        }
    }
    Compression::None
}

pub fn decompress(data: &[u8], compression: Compression) -> Result<Vec<u8>> {
    match compression {
        Compression::None => Ok(data.to_vec()),
        Compression::Gzip => {
            let mut decoder = MultiGzDecoder::new(data);
            let mut out = Vec::new();
            decoder
                .read_to_end(&mut out)
                .context("failed to decompress gzip ramdisk")?;
            Ok(out)
        }
        Compression::Lz4Legacy => decompress_lz4_legacy(data),
        Compression::Lz4 => {
            let mut decoder = Lz4FrameDecoder::new(Cursor::new(data));
            let mut out = Vec::new();
            decoder
                .read_to_end(&mut out)
                .context("failed to decompress lz4 frame ramdisk")?;
            Ok(out)
        }
        Compression::Xz => {
            let mut decoder = lzma_rust2::XzReader::new(Cursor::new(data), false);
            let mut out = Vec::new();
            decoder
                .read_to_end(&mut out)
                .context("failed to decompress xz ramdisk")?;
            Ok(out)
        }
        Compression::Zstd => {
            let mut decoder =
                zstd::stream::read::Decoder::new(Cursor::new(data)).context("zstd decoder")?;
            let mut out = Vec::new();
            decoder
                .read_to_end(&mut out)
                .context("failed to decompress zstd ramdisk")?;
            Ok(out)
        }
    }
}

fn decompress_lz4_legacy(data: &[u8]) -> Result<Vec<u8>> {
    if data.len() < 4 {
        bail!("lz4 legacy ramdisk too small");
    }
    let magic = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    if magic != LZ4_LEGACY_MAGIC {
        bail!("invalid lz4 legacy magic 0x{magic:08x}");
    }
    let mut pos = 4usize;
    let mut out = Vec::new();
    let mut block_buf = vec![0u8; LZ4_LEGACY_BLOCK_SIZE];
    while pos + 4 <= data.len() {
        let comp_len = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if comp_len == 0 {
            break;
        }
        if pos + comp_len > data.len() {
            bail!("truncated lz4 legacy block");
        }
        let n = lz4_flex::block::decompress_into(&data[pos..pos + comp_len], &mut block_buf)
            .context("failed to decompress lz4 legacy block")?;
        out.extend_from_slice(&block_buf[..n]);
        pos += comp_len;
    }
    if pos != data.len() {
        bail!("trailing bytes after lz4 legacy blocks");
    }
    Ok(out)
}

pub fn compress(data: &[u8], compression: Compression) -> Result<Vec<u8>> {
    match compression {
        Compression::None => Ok(data.to_vec()),
        Compression::Gzip => {
            let mut enc = GzEncoder::new(Vec::new(), GzipCompression::new(6));
            enc.write_all(data)
                .context("failed to compress gzip ramdisk")?;
            enc.finish().context("failed to finish gzip ramdisk")
        }
        Compression::Lz4Legacy => {
            let mut out = Vec::with_capacity(data.len() / 2 + 16);
            out.extend_from_slice(&LZ4_LEGACY_MAGIC.to_le_bytes());
            for chunk in data.chunks(LZ4_LEGACY_BLOCK_SIZE) {
                let compressed = lz4_flex::block::compress(chunk);
                out.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
                out.extend_from_slice(&compressed);
            }
            Ok(out)
        }
        Compression::Lz4 => {
            let mut enc = Lz4FrameEncoder::new(Vec::new());
            enc.write_all(data)
                .context("failed to compress lz4 ramdisk")?;
            enc.finish()
                .map_err(|e| anyhow!("failed to finish lz4 ramdisk: {e}"))
        }
        Compression::Xz => {
            let options = lzma_rust2::XzOptions::with_preset(6);
            let mut enc = lzma_rust2::XzWriter::new(Vec::new(), options)
                .map_err(|e| anyhow!("failed to initialize xz writer: {e}"))?;
            enc.write_all(data)
                .map_err(|e| anyhow!("failed to compress xz ramdisk: {e}"))?;
            enc.finish()
                .map_err(|e| anyhow!("failed to finish xz ramdisk: {e}"))
        }
        Compression::Zstd => zstd::stream::encode_all(Cursor::new(data), 3)
            .context("failed to compress zstd ramdisk"),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CpioEntry {
    pub path: String,
    pub ino: u32,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub mtime: u32,
    pub devmajor: u32,
    pub devminor: u32,
    pub rdevmajor: u32,
    pub rdevminor: u32,
    pub check: u32,
    #[serde(default)]
    pub data_size: u32,
    #[serde(default)]
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CpioManifest {
    pub format: String,
    pub entries: Vec<CpioEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RamdiskMetadata {
    pub compression: Compression,
    pub uncompressed_size: u64,
    pub format: String,
    pub entries: usize,
    #[serde(default)]
    pub crc_format: bool,
    #[serde(default)]
    pub manifest_relpath: String,
    #[serde(default)]
    pub dir_relpath: String,
    #[serde(default)]
    pub dir_fingerprint: String,
}

struct CpioHeader {
    magic: [u8; 6],
    fields: [u32; 13],
    name_size: usize,
}

fn parse_hex_field(bytes: &[u8], idx: usize) -> Result<u32> {
    let start = 6 + idx * 8;
    let s = std::str::from_utf8(&bytes[start..start + 8]).context("invalid cpio hex field")?;
    u32::from_str_radix(s, 16).with_context(|| format!("invalid cpio hex field '{s}'"))
}

fn parse_cpio_header(data: &[u8], pos: usize) -> Result<Option<CpioHeader>> {
    if pos + CPIO_HEADER_LEN > data.len() {
        if data[pos..].iter().all(|&b| b == 0) {
            return Ok(None);
        }
        bail!("truncated cpio header at offset {pos}");
    }
    let hdr = &data[pos..pos + CPIO_HEADER_LEN];
    if hdr[..6] != *CPIO_MAGIC_NEWC && hdr[..6] != *CPIO_MAGIC_CRC {
        if data[pos..].iter().all(|&b| b == 0) {
            return Ok(None);
        }
        bail!("invalid cpio magic at offset {pos}");
    }
    let mut fields = [0u32; 13];
    for (i, f) in fields.iter_mut().enumerate() {
        *f = parse_hex_field(hdr, i)?;
    }
    Ok(Some(CpioHeader {
        magic: hdr[..6].try_into().unwrap(),
        fields,
        name_size: fields[11] as usize,
    }))
}

fn sanitize_cpio_path(name: &str) -> Result<String> {
    let trimmed = name.trim_start_matches("./").trim_start_matches('/');
    let path = Path::new(trimmed);
    let mut parts = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(p) => parts.push(
                p.to_str()
                    .ok_or_else(|| anyhow!("non-UTF8 cpio entry path"))?
                    .to_string(),
            ),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!("unsafe cpio entry path '{name}'");
            }
        }
    }
    Ok(parts.join("/"))
}

fn blake3_hex(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}

const fn align4(x: usize) -> usize {
    (x + 3) & !3
}

pub type ParsedCpio = (CpioManifest, Vec<(String, Vec<u8>)>);

pub fn parse_cpio(data: &[u8]) -> Result<ParsedCpio> {
    parse_cpio_with_hash(data, false)
}

fn parse_cpio_with_hash(data: &[u8], hash: bool) -> Result<ParsedCpio> {
    let mut entries = Vec::new();
    let mut payloads = Vec::new();
    let mut pos = 0usize;
    let mut crc_format = false;
    loop {
        let Some(hdr) = parse_cpio_header(data, pos)? else {
            break;
        };
        let name_start = pos + CPIO_HEADER_LEN;
        let name_end = name_start + hdr.name_size;
        if name_end > data.len() {
            bail!("truncated cpio entry name at offset {pos}");
        }
        let name_bytes = &data[name_start..name_end];
        if name_bytes.last() != Some(&0) {
            bail!("cpio entry name is not NUL-terminated");
        }
        let raw_name = std::str::from_utf8(&name_bytes[..name_bytes.len() - 1])
            .context("invalid UTF-8 cpio entry name")?;
        let data_start = align4(name_end);
        let filesize = hdr.fields[6] as usize;
        let data_end = data_start
            .checked_add(filesize)
            .ok_or_else(|| anyhow!("cpio entry size overflow"))?;
        if data_end > data.len() {
            bail!("truncated cpio entry data for '{raw_name}'");
        }
        let payload = &data[data_start..data_end];
        if raw_name == "TRAILER!!!" {
            break;
        }
        let is_crc = hdr.magic == *CPIO_MAGIC_CRC;
        if is_crc {
            crc_format = true;
            let sum = payload
                .iter()
                .fold(0u32, |acc, &b| acc.wrapping_add(b as u32));
            if sum != hdr.fields[12] && filesize > 0 {
                bail!(
                    "cpio CRC mismatch for '{raw_name}': stored {}, computed {sum}",
                    hdr.fields[12]
                );
            }
        }
        let path = sanitize_cpio_path(raw_name)?;
        let mode = hdr.fields[1];
        let sha256 = if hash && mode & S_IFMT == S_IFREG {
            Some(blake3_hex(payload))
        } else {
            None
        };
        entries.push(CpioEntry {
            path: path.clone(),
            ino: hdr.fields[0],
            mode,
            uid: hdr.fields[2],
            gid: hdr.fields[3],
            nlink: hdr.fields[4],
            mtime: hdr.fields[5],
            data_size: hdr.fields[6],
            devmajor: hdr.fields[7],
            devminor: hdr.fields[8],
            rdevmajor: hdr.fields[9],
            rdevminor: hdr.fields[10],
            check: hdr.fields[12],
            sha256,
        });
        payloads.push((path, payload.to_vec()));
        pos = align4(data_end);
    }
    let format = if crc_format {
        "newc_crc".to_string()
    } else {
        "newc".to_string()
    };
    Ok((CpioManifest { format, entries }, payloads))
}

pub fn extract_cpio(data: &[u8], out_dir: &Path) -> Result<(CpioManifest, RamdiskMetadata)> {
    extract_cpio_with_hash(data, out_dir, false)
}

pub fn extract_cpio_with_hash(
    data: &[u8],
    out_dir: &Path,
    hash: bool,
) -> Result<(CpioManifest, RamdiskMetadata)> {
    let (mut manifest, payloads) = parse_cpio_with_hash(data, hash)?;
    fs::create_dir_all(out_dir)?;
    let mut seen_ino: HashMap<u32, PathBuf> = HashMap::new();
    for (entry, (_path, payload)) in manifest.entries.iter_mut().zip(payloads.iter()) {
        let rel = Path::new(&entry.path);
        let dest = out_dir.join(rel);
        let ftype = entry.mode & S_IFMT;
        match ftype {
            S_IFDIR => {
                fs::create_dir_all(&dest)?;
                let _ = crate::util::posix::set_mode(&dest, entry.mode & 0o7777);
            }
            S_IFLNK => {
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)?;
                }
                let target = std::str::from_utf8(payload).context("non-UTF8 symlink target")?;
                if let Ok(meta) = fs::symlink_metadata(&dest) {
                    if meta.file_type().is_dir() {
                        fs::remove_dir_all(&dest)?;
                    } else {
                        fs::remove_file(&dest)?;
                    }
                }
                crate::util::posix::symlink_file_or_dir(Path::new(target), &dest)
                    .with_context(|| format!("failed to create symlink {}", dest.display()))?;
            }
            S_IFREG => {
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)?;
                }
                if entry.nlink > 1
                    && let Some(first) = seen_ino.get(&entry.ino)
                    && entry.data_size == 0
                    && first.exists()
                {
                    let _ = fs::remove_file(&dest);
                    fs::hard_link(first, &dest)
                        .or_else(|_| fs::write(&dest, payload).map(|_| ()))?;
                } else {
                    fs::write(&dest, payload)?;
                    if entry.nlink > 1 {
                        seen_ino.entry(entry.ino).or_insert_with(|| dest.clone());
                    }
                }
                let _ = crate::util::posix::set_mode(&dest, entry.mode & 0o7777);
            }
            _ => {
                // Device nodes and FIFOs are recorded in the manifest only; creating
                // them requires privileges and is not needed for editing ramdisk files.
            }
        }
    }
    let fingerprint = if hash {
        cpio_dir_fingerprint(out_dir, &manifest)?
    } else {
        String::new()
    };
    let meta = RamdiskMetadata {
        compression: Compression::None,
        uncompressed_size: data.len() as u64,
        format: manifest.format.clone(),
        entries: manifest.entries.len(),
        crc_format: manifest.format == "newc_crc",
        manifest_relpath: String::new(),
        dir_relpath: String::new(),
        dir_fingerprint: fingerprint,
    };
    Ok((manifest, meta))
}

pub fn cpio_dir_fingerprint(dir: &Path, manifest: &CpioManifest) -> Result<String> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&serde_json::to_vec(&manifest.entries)?);
    let mut seen = HashSet::with_capacity(manifest.entries.len());
    for entry in &manifest.entries {
        seen.insert(entry.path.clone());
        let dest = dir.join(&entry.path);
        let meta = match fs::symlink_metadata(&dest) {
            Ok(m) => m,
            Err(_) => {
                hasher.update(b"missing");
                continue;
            }
        };
        hasher.update(entry.path.as_bytes());
        let ftype = entry.mode & S_IFMT;
        if meta.file_type().is_symlink() {
            hasher.update(b"link");
            hasher.update(fs::read_link(&dest)?.as_os_str().as_encoded_bytes());
        } else if ftype == S_IFREG && meta.is_file() {
            hasher.update(b"file");
            let data = fs::read(&dest)?;
            hasher.update(&data);
        } else if ftype == S_IFDIR {
            hasher.update(b"dir");
        }
    }
    if dir.is_dir() {
        hash_extra_cpio_entries(dir, dir, &seen, &mut hasher)?;
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn hash_extra_cpio_entries(
    root: &Path,
    dir: &Path,
    seen: &HashSet<String>,
    hasher: &mut blake3::Hasher,
) -> Result<()> {
    let mut children: Vec<_> = fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
    children.sort_by_key(|e| e.file_name());
    for child in children {
        let path = child.path();
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let meta = fs::symlink_metadata(&path)?;
        if !seen.contains(&rel) {
            hasher.update(b"extra");
            hasher.update(rel.as_bytes());
            if meta.file_type().is_symlink() {
                hasher.update(b"link");
                hasher.update(fs::read_link(&path)?.as_os_str().as_encoded_bytes());
            } else if meta.is_file() {
                hasher.update(b"file");
                hasher.update(&fs::read(&path)?);
            } else if meta.is_dir() {
                hasher.update(b"dir");
            }
        }
        if meta.is_dir() {
            hash_extra_cpio_entries(root, &path, seen, hasher)?;
        }
    }
    Ok(())
}

fn write_hex8(out: &mut Vec<u8>, value: u32) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let buf = [
        HEX[((value >> 28) & 0xF) as usize],
        HEX[((value >> 24) & 0xF) as usize],
        HEX[((value >> 20) & 0xF) as usize],
        HEX[((value >> 16) & 0xF) as usize],
        HEX[((value >> 12) & 0xF) as usize],
        HEX[((value >> 8) & 0xF) as usize],
        HEX[((value >> 4) & 0xF) as usize],
        HEX[(value & 0xF) as usize],
    ];
    out.extend_from_slice(&buf);
}

fn walk_extra_entries(
    root: &Path,
    dir: &Path,
    seen: &HashSet<String>,
    entries: &mut Vec<CpioEntry>,
    next_ino: &mut u32,
) -> Result<()> {
    let mut children: Vec<_> = fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
    children.sort_by_key(|e| e.file_name());
    for child in children {
        let path = child.path();
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let meta = fs::symlink_metadata(&path)?;
        if !seen.contains(&rel) {
            let mode_type = if meta.file_type().is_symlink() {
                S_IFLNK
            } else if meta.is_dir() {
                S_IFDIR
            } else if meta.is_file() {
                S_IFREG
            } else {
                0
            };
            let perms = crate::util::posix::file_mode(&meta)
                .map(|m| m & 0o7777)
                .unwrap_or_else(|| if meta.is_dir() { 0o755 } else { 0o644 });
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as u32)
                .unwrap_or(0);
            entries.push(CpioEntry {
                path: rel.clone(),
                ino: *next_ino,
                mode: mode_type | perms,
                uid: 0,
                gid: 0,
                nlink: 1,
                mtime,
                devmajor: 0,
                devminor: 0,
                rdevmajor: 0,
                rdevminor: 0,
                check: 0,
                data_size: 0,
                sha256: None,
            });
            *next_ino += 1;
        }
        if meta.is_dir() {
            walk_extra_entries(root, &path, seen, entries, next_ino)?;
        }
    }
    Ok(())
}

pub fn build_cpio(dir: &Path, manifest: &CpioManifest) -> Result<Vec<u8>> {
    let crc_format = manifest.format == "newc_crc";
    let mut entries = manifest.entries.clone();
    let seen: HashSet<String> = entries.iter().map(|e| e.path.clone()).collect();
    let mut next_ino = entries
        .iter()
        .map(|e| e.ino)
        .max()
        .unwrap_or(0)
        .saturating_add(1);
    if dir.is_dir() {
        walk_extra_entries(dir, dir, &seen, &mut entries, &mut next_ino)?;
    }

    let mut out = Vec::new();
    let mut ino_by_first: HashMap<u32, u32> = HashMap::new();
    for entry in &entries {
        let dest = dir.join(&entry.path);
        let ftype = entry.mode & S_IFMT;
        let (data, size): (Vec<u8>, u32) = match ftype {
            S_IFLNK => {
                let target = fs::read_link(&dest)
                    .with_context(|| format!("failed to read symlink {}", dest.display()))?;
                let bytes = target.as_os_str().as_encoded_bytes().to_vec();
                let len = bytes.len() as u32;
                (bytes, len)
            }
            S_IFREG => {
                if !dest.exists() {
                    continue;
                }
                if entry.nlink > 1 && entry.data_size == 0 {
                    // Preserve the cpio hardlink convention where only one entry
                    // carries the payload.
                    (Vec::new(), 0)
                } else {
                    let meta = fs::metadata(&dest)?;
                    if !meta.is_file() {
                        continue;
                    }
                    let bytes = fs::read(&dest)?;
                    let len = bytes.len() as u32;
                    (bytes, len)
                }
            }
            S_IFDIR => (Vec::new(), 0),
            _ => continue,
        };
        let check = if crc_format && ftype == S_IFREG {
            data.iter().fold(0u32, |a, &b| a.wrapping_add(b as u32))
        } else {
            entry.check
        };
        let name = format!("{}\0", entry.path);
        let ino = if entry.nlink > 1 {
            *ino_by_first.entry(entry.ino).or_insert(entry.ino)
        } else {
            entry.ino
        };
        out.extend_from_slice(if crc_format {
            CPIO_MAGIC_CRC
        } else {
            CPIO_MAGIC_NEWC
        });
        for value in [
            ino,
            entry.mode,
            entry.uid,
            entry.gid,
            entry.nlink,
            entry.mtime,
            size,
            entry.devmajor,
            entry.devminor,
            entry.rdevmajor,
            entry.rdevminor,
            name.len() as u32,
            check,
        ] {
            write_hex8(&mut out, value);
        }
        out.extend_from_slice(name.as_bytes());
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out.extend_from_slice(&data);
        while out.len() % 4 != 0 {
            out.push(0);
        }
    }

    let trailer_name = b"TRAILER!!!\0";
    out.extend_from_slice(if crc_format {
        CPIO_MAGIC_CRC
    } else {
        CPIO_MAGIC_NEWC
    });
    for value in [
        0u32,
        0,
        301,
        0,
        1,
        45253,
        0,
        0,
        68786,
        0,
        0,
        trailer_name.len() as u32,
        0,
    ] {
        write_hex8(&mut out, value);
    }
    out.extend_from_slice(trailer_name);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    Ok(out)
}

/// Extracts a compressed ramdisk blob into `out_dir` and writes its manifest.
pub fn extract_ramdisk(
    blob: &[u8],
    out_dir: &Path,
    manifest_path: &Path,
    compression_override: Option<Compression>,
) -> Result<(RamdiskMetadata, CpioManifest)> {
    extract_ramdisk_with_hash(blob, out_dir, manifest_path, compression_override, false)
}

pub fn extract_ramdisk_with_hash(
    blob: &[u8],
    out_dir: &Path,
    manifest_path: &Path,
    compression_override: Option<Compression>,
    hash: bool,
) -> Result<(RamdiskMetadata, CpioManifest)> {
    let detected = detect_compression(blob);
    let compression = compression_override.unwrap_or(detected);
    let data = decompress(blob, compression)?;
    let (manifest, mut meta) = extract_cpio_with_hash(&data, out_dir, hash)?;
    meta.compression = compression;
    meta.uncompressed_size = data.len() as u64;
    meta.manifest_relpath = manifest_path.to_string_lossy().to_string();
    meta.dir_relpath = out_dir.to_string_lossy().to_string();
    if let Some(parent) = manifest_path.parent() {
        fs::create_dir_all(parent)?;
    }
    serde_json::to_writer_pretty(File::create(manifest_path)?, &manifest)?;
    Ok((meta, manifest))
}

/// Writes a ramdisk cpio archive from an extracted directory.
pub fn repack_ramdisk_from_dir(
    dir: &Path,
    manifest: &CpioManifest,
    compression: Compression,
) -> Result<Vec<u8>> {
    let cpio = build_cpio(dir, manifest)?;
    compress(&cpio, compression)
}

/// Returns true when `blob` unwraps to a cpio archive.
pub fn is_cpio_blob(blob: &[u8]) -> bool {
    let comp = detect_compression(blob);
    match decompress(blob, comp) {
        Ok(data) => {
            data.len() >= CPIO_HEADER_LEN
                && (&data[..6] == CPIO_MAGIC_NEWC || &data[..6] == CPIO_MAGIC_CRC)
        }
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpio_roundtrip_preserves_entries_and_modes() {
        let work = std::env::temp_dir().join(format!(
            "opreker_ramdisk_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let src = work.join("src");
        let dst = work.join("dst");
        fs::create_dir_all(src.join("etc")).unwrap();
        fs::write(src.join("init"), b"hello").unwrap();
        fs::write(src.join("etc/config"), b"x=1\n").unwrap();
        crate::util::posix::symlink_file_or_dir(Path::new("/init"), &src.join("sbin")).unwrap();

        let manifest = CpioManifest {
            format: "newc".to_string(),
            entries: vec![
                CpioEntry {
                    path: "etc".to_string(),
                    ino: 1,
                    mode: S_IFDIR | 0o755,
                    uid: 0,
                    gid: 0,
                    nlink: 2,
                    mtime: 0,
                    devmajor: 0,
                    devminor: 0,
                    rdevmajor: 0,
                    rdevminor: 0,
                    check: 0,
                    data_size: 0,
                    sha256: None,
                },
                CpioEntry {
                    path: "init".to_string(),
                    ino: 2,
                    mode: S_IFREG | 0o750,
                    uid: 0,
                    gid: 0,
                    nlink: 1,
                    mtime: 1,
                    devmajor: 0,
                    devminor: 0,
                    rdevmajor: 0,
                    rdevminor: 0,
                    check: 0,
                    data_size: 0,
                    sha256: None,
                },
                CpioEntry {
                    path: "sbin".to_string(),
                    ino: 3,
                    mode: S_IFLNK | 0o777,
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
                },
            ],
        };
        let cpio = build_cpio(&src, &manifest).unwrap();
        for comp in [
            Compression::None,
            Compression::Gzip,
            Compression::Lz4Legacy,
            Compression::Lz4,
            Compression::Xz,
            Compression::Zstd,
        ] {
            let blob = compress(&cpio, comp).unwrap();
            assert_eq!(
                detect_compression(&blob),
                comp,
                "compression {}",
                comp.as_str()
            );
            let raw = decompress(&blob, comp).unwrap();
            assert_eq!(raw, cpio);
            let (parsed, payloads) = parse_cpio(&raw).unwrap();
            assert_eq!(parsed.entries.len(), 4);
            assert_eq!(payloads[1].1, b"hello");
            assert_eq!(parsed.entries[1].mode, S_IFREG | 0o750);
        }
        let (extracted_manifest, meta) = extract_cpio_with_hash(&cpio, &dst, true).unwrap();
        assert_eq!(extracted_manifest.entries.len(), 4);
        assert_eq!(fs::read(dst.join("init")).unwrap(), b"hello");
        assert_eq!(fs::read_link(dst.join("sbin")).unwrap(), Path::new("/init"));
        assert!(!meta.dir_fingerprint.is_empty());
        let _ = fs::remove_dir_all(&work);
    }
}

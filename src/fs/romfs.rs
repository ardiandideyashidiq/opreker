use crate::baseline::{copy_file_fast_verified, sha256_file};
use crate::sparse::ImageSource;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::Path;
use tracing::info;

const ROMFS_MAGIC: &[u8; 8] = b"-rom1fs-";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RomfsMetadata {
    pub volume_name: String,
    pub declared_size: u32,
    pub entries: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RomfsBaseline {
    original_sha256: String,
    original_size: u64,
    meta_sha256: String,
    file_hashes: HashMap<String, String>,
}

fn read_u32_be(buf: &[u8], off: usize) -> u32 {
    u32::from_be_bytes(buf[off..off + 4].try_into().unwrap())
}

fn align16(n: usize) -> usize {
    (n + 15) & !15
}

fn name_at(data: &[u8], off: usize) -> Result<(String, usize)> {
    let rest = data
        .get(off..)
        .ok_or_else(|| anyhow::anyhow!("romfs name offset {off} out of bounds"))?;
    let end = rest
        .iter()
        .take(1025)
        .position(|&b| b == 0)
        .ok_or_else(|| anyhow::anyhow!("romfs unterminated name at {off}"))?;
    let name = String::from_utf8_lossy(&rest[..end]).into_owned();
    Ok((name, align16(end + 1)))
}

fn blake3_hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

#[derive(Default)]
struct RomfsWalkState {
    hash: bool,
    visited: BTreeSet<usize>,
    count: usize,
    file_hashes: HashMap<String, String>,
}

fn walk_count_and_extract(
    data: &[u8],
    first: usize,
    parent_rel: &str,
    out_root: Option<&Path>,
    state: &mut RomfsWalkState,
    depth: usize,
) -> Result<()> {
    if depth > 64 {
        bail!("romfs directory nesting limit exceeded");
    }
    let mut off = first;
    while off != 0 {
        if !off.is_multiple_of(16) || off + 16 > data.len() {
            bail!("romfs header offset 0x{off:x} out of bounds or unaligned");
        }
        if !state.visited.insert(off) {
            bail!("romfs header cycle detected at 0x{off:x}");
        }
        let next_raw = read_u32_be(data, off);
        let ftype = next_raw & 0x7;
        let exec = (next_raw & 0x8) != 0;
        let next = (next_raw & 0xFFFF_FFF0) as usize;
        let spec = read_u32_be(data, off + 4) as usize;
        let size = read_u32_be(data, off + 8) as usize;
        let (name, name_len) = name_at(data, off + 16)?;

        if name != "." && name != ".." && !name.is_empty() {
            state.count += 1;
            let rel = if parent_rel.is_empty() {
                name.clone()
            } else {
                format!("{parent_rel}/{name}")
            };

            match ftype {
                1 => {
                    if let Some(root) = out_root {
                        fs::create_dir_all(root.join(&rel))?;
                    }
                    if spec != 0 {
                        walk_count_and_extract(data, spec, &rel, out_root, state, depth + 1)?;
                    }
                }
                2 => {
                    let payload_start = off + 16 + name_len;
                    let payload_end = payload_start + size;
                    if payload_end > data.len() {
                        bail!("romfs file '{rel}' exceeds image bounds");
                    }
                    if let Some(root) = out_root {
                        let dst = root.join(&rel);
                        if let Some(p) = dst.parent() {
                            fs::create_dir_all(p)?;
                        }
                        let payload = &data[payload_start..payload_end];
                        fs::write(&dst, payload)?;
                        if exec {
                            let _ = crate::util::posix::set_mode(&dst, 0o755);
                        }
                        if state.hash {
                            state
                                .file_hashes
                                .insert(format!("romfs/{rel}"), blake3_hex(payload));
                        }
                    }
                }
                3 => {
                    let payload_start = off + 16 + name_len;
                    let payload_end = payload_start + size;
                    if payload_end > data.len() {
                        bail!("romfs symlink '{rel}' exceeds image bounds");
                    }
                    if let Some(root) = out_root {
                        let dst = root.join(&rel);
                        if let Some(p) = dst.parent() {
                            fs::create_dir_all(p)?;
                        }
                        let target = String::from_utf8_lossy(&data[payload_start..payload_end]);
                        let _ = fs::remove_file(&dst);
                        crate::util::posix::symlink_file_or_dir(Path::new(target.as_ref()), &dst)?;
                        if state.hash {
                            state
                                .file_hashes
                                .insert(format!("romfs/{rel}"), blake3_hex(target.as_bytes()));
                        }
                    }
                }
                0 => {
                    // Hard link: resolve target header.
                    let mut target_off = spec;
                    let mut seen = BTreeSet::new();
                    while target_off != 0 {
                        if !target_off.is_multiple_of(16)
                            || target_off + 16 > data.len()
                            || !seen.insert(target_off)
                        {
                            break;
                        }
                        let traw = read_u32_be(data, target_off);
                        let tft = traw & 0x7;
                        if tft != 0 {
                            let tsize = read_u32_be(data, target_off + 8) as usize;
                            let (_, tnamelen) = name_at(data, target_off + 16)?;
                            if tft == 2 {
                                let pstart = target_off + 16 + tnamelen;
                                if pstart + tsize <= data.len()
                                    && let Some(root) = out_root
                                {
                                    let dst = root.join(&rel);
                                    if let Some(p) = dst.parent() {
                                        fs::create_dir_all(p)?;
                                    }
                                    let payload = &data[pstart..pstart + tsize];
                                    fs::write(&dst, payload)?;
                                    if state.hash {
                                        state
                                            .file_hashes
                                            .insert(format!("romfs/{rel}"), blake3_hex(payload));
                                    }
                                }
                            }
                            break;
                        }
                        target_off = read_u32_be(data, target_off + 4) as usize;
                    }
                }
                _ => {}
            }
        }
        off = next;
    }
    Ok(())
}

fn parse_romfs_root(data: &[u8]) -> Result<(String, u32, usize)> {
    if data.len() < 16 || &data[..8] != ROMFS_MAGIC {
        bail!("not a romfs image: missing -rom1fs- magic");
    }
    let declared_size = read_u32_be(data, 8);
    if declared_size < 16 {
        bail!("invalid romfs declared size {declared_size}");
    }
    let (vol_name, vol_len) = name_at(data, 16)?;
    let root = 16 + vol_len;
    let first = if root + 16 <= data.len()
        && (read_u32_be(data, root) & 0x7) == 1
        && name_at(data, root + 16).is_ok_and(|(n, _)| n == "." || n.is_empty())
    {
        read_u32_be(data, root + 4) as usize
    } else {
        root
    };
    Ok((vol_name, declared_size, first))
}

pub fn inspect_romfs(src: &ImageSource) -> Result<serde_json::Value> {
    let mut data = vec![0u8; src.len() as usize];
    src.read_at(0, &mut data)?;
    let (volume_name, declared_size, first) = parse_romfs_root(&data)?;
    let slice = &data[..(declared_size as usize).min(data.len())];
    let mut state = RomfsWalkState::default();
    walk_count_and_extract(slice, first, "", None, &mut state, 0)?;
    serde_json::to_value(RomfsMetadata {
        volume_name,
        declared_size,
        entries: state.count,
    })
    .context("failed to serialize romfs metadata")
}

pub fn unpack_romfs(image_path: &Path, src: &ImageSource, out_dir: &Path) -> Result<()> {
    unpack_romfs_with_hash(image_path, src, out_dir, false)
}

pub fn unpack_romfs_with_hash(
    image_path: &Path,
    src: &ImageSource,
    out_dir: &Path,
    hash: bool,
) -> Result<()> {
    let mut data = vec![0u8; src.len() as usize];
    src.read_at(0, &mut data)?;
    let (volume_name, declared_size, first) = parse_romfs_root(&data)?;
    let slice = &data[..(declared_size as usize).min(data.len())];

    let config_dir = out_dir.join("config");
    let romfs_dir = out_dir.join("romfs");
    fs::create_dir_all(&config_dir)?;
    fs::create_dir_all(&romfs_dir)?;

    let mut state = RomfsWalkState {
        hash,
        ..Default::default()
    };
    walk_count_and_extract(slice, first, "", Some(&romfs_dir), &mut state, 0)?;
    let entries = state.count;
    let file_hashes = state.file_hashes;

    let meta = RomfsMetadata {
        volume_name,
        declared_size,
        entries,
    };
    let meta_bytes = serde_json::to_vec_pretty(&meta)?;
    fs::write(config_dir.join("romfs.json"), &meta_bytes)?;

    if !hash {
        return Ok(());
    }
    let original_sha256 = sha256_file(image_path)?;
    copy_file_fast_verified(
        image_path,
        &config_dir.join(".baseline.img"),
        Some(&original_sha256),
    )?;
    let baseline = RomfsBaseline {
        original_sha256,
        original_size: src.len(),
        meta_sha256: blake3_hex(&meta_bytes),
        file_hashes,
    };
    serde_json::to_writer_pretty(
        File::create(config_dir.join("romfs_baseline.json"))?,
        &baseline,
    )?;
    info!(
        volume = %meta.volume_name,
        entries = meta.entries,
        out = %out_dir.display(),
        "romfs.unpacked"
    );
    Ok(())
}

fn romfs_word_checksum(buf: &[u8]) -> u32 {
    let mut sum = 0u32;
    for &chunk in buf.as_chunks::<4>().0 {
        sum = sum.wrapping_add(u32::from_be_bytes(chunk));
    }
    0u32.wrapping_sub(sum)
}

enum RomfsNode {
    Dir {
        name: String,
        children: Vec<RomfsNode>,
    },
    File {
        name: String,
        exec: bool,
        data: Vec<u8>,
    },
    Symlink {
        name: String,
        target: String,
    },
}

fn scan_dir_nodes(dir: &Path) -> Result<Vec<RomfsNode>> {
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();
        let md = fs::symlink_metadata(&path)?;
        if md.is_dir() {
            out.push(RomfsNode::Dir {
                name,
                children: scan_dir_nodes(&path)?,
            });
        } else if md.is_symlink() {
            let target = fs::read_link(&path)?.to_string_lossy().into_owned();
            out.push(RomfsNode::Symlink { name, target });
        } else if md.is_file() {
            let exec = crate::util::posix::file_mode(&md)
                .map(|m| (m & 0o111) != 0)
                .unwrap_or(false);
            let data = fs::read(&path)?;
            out.push(RomfsNode::File { name, exec, data });
        }
    }
    Ok(out)
}

fn emit_romfs_nodes(out: &mut Vec<u8>, nodes: &[RomfsNode]) -> usize {
    if nodes.is_empty() {
        return 0;
    }
    let first_off = out.len();
    let mut prev_hdr_off: Option<usize> = None;

    for node in nodes {
        let hdr_off = out.len();
        if let Some(prev) = prev_hdr_off {
            let old_next = read_u32_be(out, prev);
            let flags = old_next & 0xF;
            out[prev..prev + 4].copy_from_slice(&((hdr_off as u32) | flags).to_be_bytes());
        }
        prev_hdr_off = Some(hdr_off);

        let (ftype, exec, spec, size, name, payload): (u32, bool, u32, u32, &str, &[u8]) =
            match node {
                RomfsNode::Dir { name, .. } => (1, false, 0, 0, name, &[]),
                RomfsNode::File { name, exec, data } => {
                    (2, *exec, 0, data.len() as u32, name, data.as_slice())
                }
                RomfsNode::Symlink { name, target } => {
                    (3, false, 0, target.len() as u32, name, target.as_bytes())
                }
            };

        let name_padded = align16(name.len() + 1);
        out.resize(hdr_off + 16 + name_padded, 0);
        let flags = ftype | if exec { 8 } else { 0 };
        out[hdr_off..hdr_off + 4].copy_from_slice(&flags.to_be_bytes());
        out[hdr_off + 4..hdr_off + 8].copy_from_slice(&spec.to_be_bytes());
        out[hdr_off + 8..hdr_off + 12].copy_from_slice(&size.to_be_bytes());
        out[hdr_off + 16..hdr_off + 16 + name.len()].copy_from_slice(name.as_bytes());

        if !payload.is_empty() {
            let p_off = out.len();
            let p_padded = align16(payload.len());
            out.resize(p_off + p_padded, 0);
            out[p_off..p_off + payload.len()].copy_from_slice(payload);
        }

        if let RomfsNode::Dir { children, .. } = node
            && !children.is_empty()
        {
            let child_off = emit_romfs_nodes(out, children);
            out[hdr_off + 4..hdr_off + 8].copy_from_slice(&(child_off as u32).to_be_bytes());
        }

        // Compute header checksum (16 + name_padded bytes).
        out[hdr_off + 12..hdr_off + 16].fill(0);
        let csum = romfs_word_checksum(&out[hdr_off..hdr_off + 16 + name_padded]);
        out[hdr_off + 12..hdr_off + 16].copy_from_slice(&csum.to_be_bytes());
    }

    // Re-compute checksums for entries whose `next` pointer was patched above.
    let mut cur = first_off;
    while cur != 0 {
        let next_raw = read_u32_be(out, cur);
        let next = (next_raw & 0xFFFF_FFF0) as usize;
        let (_, name_len) = name_at(out, cur + 16).unwrap_or((String::new(), 16));
        out[cur + 12..cur + 16].fill(0);
        let csum = romfs_word_checksum(&out[cur..cur + 16 + name_len]);
        out[cur + 12..cur + 16].copy_from_slice(&csum.to_be_bytes());
        cur = next;
    }

    first_off
}

pub fn repack_romfs(unpacked_dir: &Path, out_path: &Path) -> Result<()> {
    repack_romfs_with_hash(unpacked_dir, out_path, false)
}

pub fn repack_romfs_with_hash(unpacked_dir: &Path, out_path: &Path, hash: bool) -> Result<()> {
    let config_dir = unpacked_dir.join("config");
    let meta_path = config_dir.join("romfs.json");
    let meta_bytes =
        fs::read(&meta_path).with_context(|| format!("failed to read {}", meta_path.display()))?;
    let meta: RomfsMetadata = serde_json::from_slice(&meta_bytes)?;

    let baseline_path = config_dir.join("romfs_baseline.json");
    if hash && baseline_path.is_file() {
        let baseline: RomfsBaseline = serde_json::from_slice(&fs::read(&baseline_path)?)?;
        let baseline_img = config_dir.join(".baseline.img");
        let mut unchanged = baseline_img.is_file()
            && fs::metadata(&baseline_img)?.len() == baseline.original_size
            && blake3_hex(&meta_bytes) == baseline.meta_sha256;
        if unchanged {
            for (rel, expected) in &baseline.file_hashes {
                let p = unpacked_dir.join(rel);
                if (!p.is_file() && !p.is_symlink())
                    || (p.is_file() && sha256_file(&p)? != *expected)
                {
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

    let nodes = scan_dir_nodes(&unpacked_dir.join("romfs"))?;
    let vol_len = align16(meta.volume_name.len() + 1);
    let mut out = vec![0u8; 16 + vol_len];
    out[0..8].copy_from_slice(ROMFS_MAGIC);
    out[16..16 + meta.volume_name.len()].copy_from_slice(meta.volume_name.as_bytes());
    emit_romfs_nodes(&mut out, &nodes);

    let full_size = out.len() as u32;
    out[8..12].copy_from_slice(&full_size.to_be_bytes());
    let sb_csum = romfs_word_checksum(&out[..out.len().min(512)]);
    out[12..16].copy_from_slice(&sb_csum.to_be_bytes());

    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut w = BufWriter::new(File::create(out_path)?);
    w.write_all(&out)?;
    w.flush()?;
    info!(out = %out_path.display(), size = out.len(), "romfs.repack.complete");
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
    fn romfs_build_unpack_repack_roundtrip() {
        let work = temp_work("opreker_romfs_test");
        let src_tree = work.join("src/romfs/etc");
        fs::create_dir_all(&src_tree).unwrap();
        fs::write(src_tree.join("hello.txt"), b"romfs-hello-1234").unwrap();
        let nodes = scan_dir_nodes(&work.join("src/romfs")).unwrap();
        let vol_len = align16(b"testrom\0".len());
        let mut raw = vec![0u8; 16 + vol_len];
        raw[0..8].copy_from_slice(ROMFS_MAGIC);
        raw[16..23].copy_from_slice(b"testrom");
        emit_romfs_nodes(&mut raw, &nodes);
        let sz = raw.len() as u32;
        raw[8..12].copy_from_slice(&sz.to_be_bytes());
        let csum = romfs_word_checksum(&raw[..raw.len().min(512)]);
        raw[12..16].copy_from_slice(&csum.to_be_bytes());

        let img_path = work.join("test.romfs");
        fs::write(&img_path, &raw).unwrap();
        let file = File::open(&img_path).unwrap();
        let src = ImageSource::open(&file).unwrap();

        let unpacked = work.join("unpacked");
        unpack_romfs(&img_path, &src, &unpacked).unwrap();
        assert_eq!(
            fs::read(unpacked.join("romfs/etc/hello.txt")).unwrap(),
            b"romfs-hello-1234"
        );

        let repacked = work.join("repacked.romfs");
        repack_romfs(&unpacked, &repacked).unwrap();
        assert_eq!(fs::read(&repacked).unwrap(), raw);

        fs::write(unpacked.join("romfs/etc/hello.txt"), b"edited-romfs").unwrap();
        let edited = work.join("edited.romfs");
        repack_romfs(&unpacked, &edited).unwrap();
        let f2 = File::open(&edited).unwrap();
        let s2 = ImageSource::open(&f2).unwrap();
        let unpacked2 = work.join("unpacked2");
        unpack_romfs(&edited, &s2, &unpacked2).unwrap();
        assert_eq!(
            fs::read(unpacked2.join("romfs/etc/hello.txt")).unwrap(),
            b"edited-romfs"
        );
        let _ = fs::remove_dir_all(&work);
    }
}

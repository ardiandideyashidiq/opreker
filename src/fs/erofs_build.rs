use crate::erofs::{ErofsVolume, FileManifestEntry, XattrEntry};
use anyhow::{Context, Result, bail};
use rayon::prelude::*;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const EROFS_SUPER_OFFSET: u64 = 1024;
const EROFS_SUPER_MAGIC: u32 = 0xE0F5_E1E2;
const EROFS_BLKSZBITS: u8 = 12;
const EROFS_BLKSIZE: usize = 1 << EROFS_BLKSZBITS; // 4096
static ZERO_BLK: [u8; EROFS_BLKSIZE] = [0u8; EROFS_BLKSIZE];

const EROFS_FEATURE_INCOMPAT_LZ4_0PADDING: u32 = 0x0001;

const EROFS_INODE_EXTENDED_SIZE: usize = 64;
const EROFS_INODE_LAYOUT_EXTENDED: u16 = 1;

const EROFS_INODE_FLAT_PLAIN: u16 = 0;
const EROFS_INODE_COMPRESSED_FULL: u16 = 1;
const EROFS_INODE_FLAT_INLINE: u16 = 2;

// Legacy full-index header: 8-byte z_erofs_map_header plus 8 reserved bytes.
const Z_EROFS_FULL_HEADER_SIZE: usize = 16;

const Z_EROFS_LCLUSTER_TYPE_PLAIN: u16 = 0;
const Z_EROFS_LCLUSTER_TYPE_HEAD1: u16 = 1;
const Z_EROFS_LCLUSTER_TYPE_NONHEAD: u16 = 2;

const S_IFMT: u16 = 0o170000;
const S_IFSOCK: u16 = 0o140000;
const S_IFLNK: u16 = 0o120000;
const S_IFREG: u16 = 0o100000;
const S_IFBLK: u16 = 0o060000;
const S_IFDIR: u16 = 0o040000;
const S_IFCHR: u16 = 0o020000;
const S_IFIFO: u16 = 0o010000;

const EROFS_FT_REG_FILE: u8 = 1;
const EROFS_FT_DIR: u8 = 2;
const EROFS_FT_CHRDEV: u8 = 3;
const EROFS_FT_BLKDEV: u8 = 4;
const EROFS_FT_FIFO: u8 = 5;
const EROFS_FT_SOCK: u8 = 6;
const EROFS_FT_SYMLINK: u8 = 7;

pub enum ErofsPayload {
    None,
    File(PathBuf),
    #[allow(dead_code)]
    Bytes(Vec<u8>),
    VolumeNid(u64),
    VolumeRawNid(u64),
}

pub struct ErofsBuildEntry {
    pub manifest: FileManifestEntry,
    pub payload: ErofsPayload,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CompressMode {
    None,
    Lz4,
}

impl CompressMode {
    fn parse(s: &str) -> Result<Self> {
        let lower = s.trim().to_ascii_lowercase();
        if lower == "none" || lower.is_empty() {
            Ok(Self::None)
        } else if lower == "lz4" || lower.starts_with("lz4hc") {
            Ok(Self::Lz4)
        } else {
            bail!("unsupported EROFS compression algorithm '{s}' (supported: lz4, none)")
        }
    }
}

struct InodeNode {
    path: String,
    mode: u16,
    uid: u32,
    gid: u32,
    size: u64,
    mtime: u64,
    mtime_nsec: u32,
    nlink: u32,
    rdev: u32,
    xattr_blob: Vec<u8>,
    payload: ErofsPayload,
    symlink_target: Option<String>,
    children: Vec<(String, usize, u8)>, // (name, child_inode_idx, erofs_ft)
    parent_idx: usize,
    // Layout fields populated during build:
    datalayout: u16,
    u_raw: u32,
    inline_tail: Vec<u8>,
    comp_map: Vec<u8>, // 8-byte aligned z_erofs_map_header + lclusters
    nid: u64,
}

fn mode_to_erofs_ft(mode: u16) -> u8 {
    match mode & S_IFMT {
        S_IFREG => EROFS_FT_REG_FILE,
        S_IFDIR => EROFS_FT_DIR,
        S_IFCHR => EROFS_FT_CHRDEV,
        S_IFBLK => EROFS_FT_BLKDEV,
        S_IFIFO => EROFS_FT_FIFO,
        S_IFSOCK => EROFS_FT_SOCK,
        S_IFLNK => EROFS_FT_SYMLINK,
        _ => EROFS_FT_REG_FILE,
    }
}

fn normalize_rel_path(p: &str) -> String {
    let trimmed = p.trim_matches('/');
    if trimmed == "." {
        String::new()
    } else {
        trimmed.to_string()
    }
}

fn decode_hex(hex: &str) -> Result<Vec<u8>> {
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        bail!("odd hex length in xattr value");
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for &[hi_b, lo_b] in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(hi_b)?;
        let lo = hex_nibble(lo_b)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => bail!("invalid hex byte 0x{b:02x}"),
    }
}

fn encode_xattrs(xattrs: &[XattrEntry]) -> Result<Vec<u8>> {
    if xattrs.is_empty() {
        return Ok(Vec::new());
    }
    let mut blob = vec![0u8; 12]; // erofs_xattr_ibody_header (all zeros)
    for x in xattrs {
        let val = if !x.raw_value.is_empty() {
            std::borrow::Cow::Borrowed(x.raw_value.as_slice())
        } else if !x.value_hex.is_empty() {
            std::borrow::Cow::Owned(decode_hex(&x.value_hex)?)
        } else {
            std::borrow::Cow::Borrowed(&[][..])
        };

        let (name_index, suffix) = if x.name == "system.posix_acl_access" {
            (2u8, "")
        } else if x.name == "system.posix_acl_default" {
            (3u8, "")
        } else if let Some(rest) = x.name.strip_prefix("security.") {
            (6u8, rest)
        } else if let Some(rest) = x.name.strip_prefix("trusted.") {
            (4u8, rest)
        } else if let Some(rest) = x.name.strip_prefix("user.") {
            (1u8, rest)
        } else {
            (0u8, x.name.as_str())
        };

        let name_bytes = suffix.as_bytes();
        if name_bytes.len() > u8::MAX as usize || val.len() > u16::MAX as usize {
            bail!("xattr '{}' too large for EROFS inline xattr", x.name);
        }
        blob.push(name_bytes.len() as u8);
        blob.push(name_index);
        blob.extend_from_slice(&(val.len() as u16).to_le_bytes());
        blob.extend_from_slice(name_bytes);
        blob.extend_from_slice(&val);
        while !blob.len().is_multiple_of(4) {
            blob.push(0);
        }
    }
    Ok(blob)
}

fn align_up(v: usize, align: usize) -> usize {
    if align <= 1 {
        return v;
    }
    v.div_ceil(align) * align
}

struct VolScratch {
    out: Vec<u8>,
    scratch: Vec<u8>,
    comp: Vec<u8>,
    decomp: Vec<u8>,
}

impl VolScratch {
    fn new() -> Self {
        Self {
            out: Vec::new(),
            scratch: Vec::new(),
            comp: Vec::new(),
            decomp: vec![0u8; 65536],
        }
    }
}

struct WorkerScratch {
    vol: VolScratch,
    comp_scratch: Vec<u8>,
}

impl WorkerScratch {
    fn new() -> Self {
        Self {
            vol: VolScratch::new(),
            comp_scratch: vec![0u8; lz4_flex::block::get_maximum_output_size(8 * EROFS_BLKSIZE)],
        }
    }
}

fn read_payload_bytes(
    payload: &ErofsPayload,
    vol: Option<&ErofsVolume<'_>>,
    vs: &mut VolScratch,
) -> Result<Vec<u8>> {
    match payload {
        ErofsPayload::None => Ok(Vec::new()),
        ErofsPayload::Bytes(b) => Ok(b.clone()),
        ErofsPayload::File(path) => {
            let mut f = File::open(path)
                .with_context(|| format!("failed to open payload {}", path.display()))?;
            let len = f.metadata()?.len() as usize;
            let mut buf = Vec::with_capacity(len);
            f.read_to_end(&mut buf)?;
            Ok(buf)
        }
        ErofsPayload::VolumeNid(nid) | ErofsPayload::VolumeRawNid(nid) => {
            let v = vol.ok_or_else(|| anyhow::anyhow!("VolumeNid requires ErofsVolume"))?;
            vs.out.clear();
            v.read_file_by_nid_into(
                *nid,
                &mut vs.out,
                &mut vs.scratch,
                &mut vs.comp,
                &mut vs.decomp,
            )?;
            Ok(std::mem::take(&mut vs.out))
        }
    }
}

struct PclusterMeta {
    lcn_start: usize,
    lcn_count: usize,
    plain: bool,
}

fn try_compress_lz4_file(
    data: &[u8],
    comp_scratch: &mut [u8],
) -> Option<(Vec<PclusterMeta>, Vec<u8>, Vec<u8>)> {
    if data.is_empty() {
        return None;
    }
    let totalidx = data.len().div_ceil(EROFS_BLKSIZE);
    let mut pclusters = Vec::with_capacity(totalidx);
    // Reserve worst-case contiguous arena (totalidx - 1 blocks, since we abort if >= totalidx).
    let mut arena = Vec::with_capacity((totalidx - 1) * EROFS_BLKSIZE);
    let mut lcn = 0usize;

    while lcn < totalidx {
        let start = lcn * EROFS_BLKSIZE;
        let rem = data.len() - start;
        let max_blocks = rem.div_ceil(EROFS_BLKSIZE).min(8);

        let mut chosen: Option<(usize, usize)> = None;
        let mut best_buf = [0u8; EROFS_BLKSIZE];
        // Adaptive greedy pcluster sizing: probe 2 blocks first (1->1 saves 0 blocks);
        // only try 4/8 when 2 blocks compresses below 2 KiB. Keep best_buf so failed
        // upgrades never re-compress.
        if max_blocks >= 2 {
            let end2 = (start + 2 * EROFS_BLKSIZE).min(data.len());
            if let Ok(c2) = lz4_flex::block::compress_into(&data[start..end2], comp_scratch)
                && c2 < EROFS_BLKSIZE
                && c2 > 0
            {
                best_buf[..c2].copy_from_slice(&comp_scratch[..c2]);
                chosen = Some((2, c2));
                if c2 < EROFS_BLKSIZE / 2 && max_blocks >= 4 {
                    let end4 = (start + 4 * EROFS_BLKSIZE).min(data.len());
                    if let Ok(c4) = lz4_flex::block::compress_into(&data[start..end4], comp_scratch)
                        && c4 < EROFS_BLKSIZE
                        && c4 > 0
                    {
                        best_buf[..c4].copy_from_slice(&comp_scratch[..c4]);
                        chosen = Some((4, c4));
                        if c4 < EROFS_BLKSIZE / 2 && max_blocks >= 8 {
                            let end8 = (start + 8 * EROFS_BLKSIZE).min(data.len());
                            if let Ok(c8) =
                                lz4_flex::block::compress_into(&data[start..end8], comp_scratch)
                                && c8 < EROFS_BLKSIZE
                                && c8 > 0
                            {
                                best_buf[..c8].copy_from_slice(&comp_scratch[..c8]);
                                chosen = Some((8, c8));
                            }
                        }
                    }
                }
            }
        }

        if pclusters.len() + 1 >= totalidx {
            // Cannot achieve fewer physical blocks than uncompressed.
            return None;
        }

        let blk_off = arena.len();
        arena.resize(blk_off + EROFS_BLKSIZE, 0);
        if let Some((k, comp_len)) = chosen {
            let pad = EROFS_BLKSIZE - comp_len;
            arena[blk_off + pad..blk_off + EROFS_BLKSIZE].copy_from_slice(&best_buf[..comp_len]);
            pclusters.push(PclusterMeta {
                lcn_start: lcn,
                lcn_count: k,
                plain: false,
            });
            lcn += k;
        } else {
            let end = (start + EROFS_BLKSIZE).min(data.len());
            arena[blk_off..blk_off + (end - start)].copy_from_slice(&data[start..end]);
            pclusters.push(PclusterMeta {
                lcn_start: lcn,
                lcn_count: 1,
                plain: true,
            });
            lcn += 1;
        }
    }

    // Build legacy full-index metadata: 16-byte header + totalidx * 8-byte indexes.
    let mut map = vec![0u8; Z_EROFS_FULL_HEADER_SIZE + totalidx * 8];
    for pc in &pclusters {
        let head_off = Z_EROFS_FULL_HEADER_SIZE + pc.lcn_start * 8;
        let ltype = if pc.plain {
            Z_EROFS_LCLUSTER_TYPE_PLAIN
        } else {
            Z_EROFS_LCLUSTER_TYPE_HEAD1
        };
        map[head_off..head_off + 2].copy_from_slice(&ltype.to_le_bytes());
        for d in 1..pc.lcn_count {
            let nh_off = Z_EROFS_FULL_HEADER_SIZE + (pc.lcn_start + d) * 8;
            map[nh_off..nh_off + 2].copy_from_slice(&Z_EROFS_LCLUSTER_TYPE_NONHEAD.to_le_bytes());
            map[nh_off + 4..nh_off + 6].copy_from_slice(&(d as u16).to_le_bytes());
            map[nh_off + 6..nh_off + 8].copy_from_slice(&((pc.lcn_count - d) as u16).to_le_bytes());
        }
    }

    Some((pclusters, arena, map))
}

fn calc_dir_size(sorted_children: &[(String, usize, u8)]) -> u64 {
    // "." (1B) and ".." (2B) are always first after sorting ('.' = 0x2e).
    let mut idx = 0usize;
    let total_entries = sorted_children.len() + 2;
    let mut total_bytes = 0usize;
    let name_len_at = |i: usize| -> usize {
        if i == 0 {
            1
        } else if i == 1 {
            2
        } else {
            sorted_children[i - 2].0.len()
        }
    };
    while idx < total_entries {
        let mut count = 0usize;
        let mut names_len = 0usize;
        while idx + count < total_entries {
            let nl = name_len_at(idx + count);
            if (count + 1) * 12 + names_len + nl > EROFS_BLKSIZE {
                break;
            }
            count += 1;
            names_len += nl;
        }
        if count == 0 {
            break;
        }
        idx += count;
        if idx == total_entries {
            total_bytes += count * 12 + names_len;
        } else {
            total_bytes += EROFS_BLKSIZE;
        }
    }
    total_bytes as u64
}

fn serialize_dir_blocks(own_nid: u64, parent_nid: u64, children: &[(String, u64, u8)]) -> Vec<u8> {
    // Build full list: ".", "..", then sorted children.
    let mut entries: Vec<(&str, u64, u8)> = Vec::with_capacity(children.len() + 2);
    entries.push((".", own_nid, EROFS_FT_DIR));
    entries.push(("..", parent_nid, EROFS_FT_DIR));
    for (name, nid, ft) in children {
        entries.push((name.as_str(), *nid, *ft));
    }
    entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));

    let mut out = Vec::new();
    let mut idx = 0usize;
    while idx < entries.len() {
        let mut count = 0usize;
        let mut names_len = 0usize;
        while idx + count < entries.len() {
            let name_len = entries[idx + count].0.len();
            let next_total = (count + 1) * 12 + names_len + name_len;
            if next_total > EROFS_BLKSIZE {
                break;
            }
            count += 1;
            names_len += name_len;
        }
        if count == 0 {
            // Single entry > 4096 bytes cannot happen with standard 255-byte filenames.
            break;
        }

        let is_last_block = idx + count == entries.len();
        let raw_block_len = count * 12 + names_len;
        let block_len = if is_last_block {
            raw_block_len
        } else {
            EROFS_BLKSIZE
        };
        let mut blk = vec![0u8; block_len];
        let mut name_off = count * 12;
        for i in 0..count {
            let (name, nid, ft) = entries[idx + i];
            let d_off = i * 12;
            blk[d_off..d_off + 8].copy_from_slice(&nid.to_le_bytes());
            blk[d_off + 8..d_off + 10].copy_from_slice(&(name_off as u16).to_le_bytes());
            blk[d_off + 10] = ft;
            let nb = name.as_bytes();
            blk[name_off..name_off + nb.len()].copy_from_slice(nb);
            name_off += nb.len();
        }
        out.extend_from_slice(&blk);
        idx += count;
    }
    out
}

/// Build an EROFS filesystem image directly in pure Rust from manifest/overlay entries.
pub fn build_erofs_image(
    part_name: &str,
    entries: Vec<ErofsBuildEntry>,
    vol: Option<&ErofsVolume<'_>>,
    out_img: &Path,
    compress: &str,
) -> Result<()> {
    let comp_mode = CompressMode::parse(compress)?;

    let mut nodes: Vec<InodeNode> = Vec::with_capacity(entries.len() + 1);
    let mut path_to_idx: HashMap<String, usize> = HashMap::with_capacity(entries.len() + 1);
    let mut hardlinks: Vec<(String, String)> = Vec::new();

    // Ensure root node (index 0) is always first so root_nid == 0.
    nodes.push(InodeNode {
        path: String::new(),
        mode: S_IFDIR | 0o755,
        uid: 0,
        gid: 0,
        size: 0,
        mtime: 0,
        mtime_nsec: 0,
        nlink: 2,
        rdev: 0,
        xattr_blob: Vec::new(),
        payload: ErofsPayload::None,
        symlink_target: None,
        children: Vec::new(),
        parent_idx: 0,
        datalayout: EROFS_INODE_FLAT_PLAIN,
        u_raw: 0,
        inline_tail: Vec::new(),
        comp_map: Vec::new(),
        nid: 0,
    });
    path_to_idx.insert(String::new(), 0);

    for e in entries {
        let norm = normalize_rel_path(&e.manifest.path);
        if let Some(hl_target) = &e.manifest.hardlink_target {
            let norm_target = normalize_rel_path(hl_target);
            hardlinks.push((norm, norm_target));
            continue;
        }

        let xattr_blob = encode_xattrs(&e.manifest.xattrs)?;
        if norm.is_empty() {
            let root = &mut nodes[0];
            root.mode = S_IFDIR | (e.manifest.mode & 0o7777);
            root.uid = e.manifest.uid;
            root.gid = e.manifest.gid;
            root.mtime = e.manifest.mtime;
            root.mtime_nsec = e.manifest.mtime_nsec;
            root.xattr_blob = xattr_blob;
            continue;
        }

        if path_to_idx.contains_key(&norm) {
            continue;
        }
        let idx = nodes.len();
        let ftype = e.manifest.mode & S_IFMT;
        nodes.push(InodeNode {
            path: norm.clone(),
            mode: e.manifest.mode,
            uid: e.manifest.uid,
            gid: e.manifest.gid,
            size: e.manifest.size,
            mtime: e.manifest.mtime,
            mtime_nsec: e.manifest.mtime_nsec,
            nlink: if ftype == S_IFDIR { 2 } else { 1 },
            rdev: e.manifest.rdev.unwrap_or(0),
            xattr_blob,
            payload: e.payload,
            symlink_target: e.manifest.symlink_target,
            children: Vec::new(),
            parent_idx: 0,
            datalayout: EROFS_INODE_FLAT_PLAIN,
            u_raw: 0,
            inline_tail: Vec::new(),
            comp_map: Vec::new(),
            nid: 0,
        });
        path_to_idx.insert(norm, idx);
    }

    // Synthesize any missing intermediate parent directories.
    let existing_paths: Vec<String> = nodes.iter().map(|n| n.path.clone()).collect();
    for p in existing_paths {
        let mut cur = p.as_str();
        while let Some((parent, _)) = cur.rsplit_once('/') {
            if !path_to_idx.contains_key(parent) {
                let idx = nodes.len();
                nodes.push(InodeNode {
                    path: parent.to_string(),
                    mode: S_IFDIR | 0o755,
                    uid: 0,
                    gid: 0,
                    size: 0,
                    mtime: 0,
                    mtime_nsec: 0,
                    nlink: 2,
                    rdev: 0,
                    xattr_blob: Vec::new(),
                    payload: ErofsPayload::None,
                    symlink_target: None,
                    children: Vec::new(),
                    parent_idx: 0,
                    datalayout: EROFS_INODE_FLAT_PLAIN,
                    u_raw: 0,
                    inline_tail: Vec::new(),
                    comp_map: Vec::new(),
                    nid: 0,
                });
                path_to_idx.insert(parent.to_string(), idx);
            }
            cur = parent;
        }
    }

    // Wire parent -> child directory links.
    let num_nodes = nodes.len();
    for idx in 1..num_nodes {
        let path = nodes[idx].path.clone();
        let (parent_path, name) = match path.rsplit_once('/') {
            Some((p, n)) => (p, n.to_string()),
            None => ("", path.clone()),
        };
        let parent_idx = *path_to_idx.get(parent_path).unwrap_or(&0);
        let ft = mode_to_erofs_ft(nodes[idx].mode);
        nodes[idx].parent_idx = parent_idx;
        if (nodes[idx].mode & S_IFMT) == S_IFDIR {
            nodes[parent_idx].nlink += 1;
        }
        nodes[parent_idx].children.push((name, idx, ft));
    }

    // Wire hardlinks to their target inodes.
    for (hl_path, target_path) in hardlinks {
        if let Some(&target_idx) = path_to_idx.get(&target_path) {
            let (parent_path, name) = match hl_path.rsplit_once('/') {
                Some((p, n)) => (p, n.to_string()),
                None => ("", hl_path.clone()),
            };
            let parent_idx = *path_to_idx.get(parent_path).unwrap_or(&0);
            let ft = mode_to_erofs_ft(nodes[target_idx].mode);
            nodes[target_idx].nlink += 1;
            nodes[parent_idx].children.push((name, target_idx, ft));
        }
    }

    // Compute directory sizes from sorted children without allocating buffers.
    for node in &mut nodes {
        if (node.mode & S_IFMT) == S_IFDIR {
            node.children
                .sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
            node.size = calc_dir_size(&node.children);
        }
    }

    if let Some(parent) = out_img.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let file = File::create(out_img)?;
    let mut writer = BufWriter::with_capacity(4 * 1024 * 1024, file);
    // Reserve block 0 for superblock.
    writer.write_all(&ZERO_BLK)?;
    let mut next_data_blk: u32 = 1;
    let mut used_lz4 = false;

    // Step A1: Stream symlink payloads into data blocks.
    let mut reg_indices = Vec::new();
    let mut raw_reg_indices = Vec::new();
    for (idx, node) in nodes.iter_mut().enumerate() {
        let ftype = node.mode & S_IFMT;
        if ftype == S_IFLNK {
            let target = node.symlink_target.as_deref().unwrap_or("");
            let bytes = target.as_bytes();
            node.size = bytes.len() as u64;
            if bytes.is_empty() {
                node.datalayout = EROFS_INODE_FLAT_PLAIN;
                node.u_raw = 0;
            } else {
                let nblocks = bytes.len() / EROFS_BLKSIZE;
                let tail = bytes.len() % EROFS_BLKSIZE;
                let can_inline = tail > 0
                    && EROFS_INODE_EXTENDED_SIZE + node.xattr_blob.len() + tail <= EROFS_BLKSIZE;
                if nblocks > 0 || !can_inline {
                    let write_blks = if can_inline {
                        nblocks
                    } else {
                        bytes.len().div_ceil(EROFS_BLKSIZE)
                    };
                    node.u_raw = next_data_blk;
                    for b in 0..write_blks {
                        let s = b * EROFS_BLKSIZE;
                        let e = (s + EROFS_BLKSIZE).min(bytes.len());
                        writer.write_all(&bytes[s..e])?;
                        if e - s < EROFS_BLKSIZE {
                            let pad = EROFS_BLKSIZE - (e - s);
                            writer.write_all(&ZERO_BLK[..pad])?;
                        }
                        next_data_blk += 1;
                    }
                }
                if can_inline {
                    node.datalayout = EROFS_INODE_FLAT_INLINE;
                    node.inline_tail = bytes[nblocks * EROFS_BLKSIZE..].to_vec();
                } else {
                    node.datalayout = EROFS_INODE_FLAT_PLAIN;
                }
            }
        } else if ftype == S_IFREG {
            if matches!(node.payload, ErofsPayload::VolumeRawNid(_)) {
                raw_reg_indices.push(idx);
            } else {
                reg_indices.push(idx);
            }
        }
    }

    // Step A1b: Copy raw compressed/flat payloads directly from the source
    // volume without decompression or recompression.
    for idx in raw_reg_indices {
        let nid = match nodes[idx].payload {
            ErofsPayload::VolumeRawNid(nid) => nid,
            _ => unreachable!(),
        };
        let vol = vol.ok_or_else(|| anyhow::anyhow!("VolumeRawNid requires ErofsVolume"))?;
        let inline_overhead = EROFS_INODE_EXTENDED_SIZE + nodes[idx].xattr_blob.len();
        let copied =
            vol.copy_raw_regular_file(nid, &mut writer, &mut next_data_blk, inline_overhead)?;
        let node = &mut nodes[idx];
        node.size = copied.size;
        node.datalayout = copied.datalayout;
        node.u_raw = copied.u_raw;
        node.inline_tail = copied.inline_tail;
        node.comp_map = copied.comp_map;
        if copied.used_lz4 {
            used_lz4 = true;
        }
    }

    // Step A2: Read & compress regular files in parallel batches, streaming blocks sequentially.
    enum PreparedFile {
        Empty,
        Compressed {
            size: u64,
            pclusters: Vec<PclusterMeta>,
            arena: Vec<u8>,
            map: Vec<u8>,
        },
        Uncompressed {
            data: Vec<u8>,
        },
    }

    const BATCH_SIZE: usize = 64;
    for batch in reg_indices.chunks(BATCH_SIZE) {
        let prepared: Vec<(usize, Result<PreparedFile>)> = batch
            .par_iter()
            .map_init(WorkerScratch::new, |ws, &idx| {
                let node = &nodes[idx];
                let res = (|| -> Result<PreparedFile> {
                    let data = read_payload_bytes(&node.payload, vol, &mut ws.vol)?;
                    if data.is_empty() {
                        return Ok(PreparedFile::Empty);
                    }
                    if comp_mode == CompressMode::Lz4
                        && data.len() > EROFS_BLKSIZE
                        && let Some((pclusters, arena, map)) =
                            try_compress_lz4_file(&data, &mut ws.comp_scratch)
                    {
                        return Ok(PreparedFile::Compressed {
                            size: data.len() as u64,
                            pclusters,
                            arena,
                            map,
                        });
                    }
                    Ok(PreparedFile::Uncompressed { data })
                })();
                (idx, res)
            })
            .collect();

        for (idx, res) in prepared {
            let item = res?;
            let node = &mut nodes[idx];
            match item {
                PreparedFile::Empty => {
                    node.size = 0;
                    node.datalayout = EROFS_INODE_FLAT_PLAIN;
                    node.u_raw = 0;
                }
                PreparedFile::Compressed {
                    size,
                    pclusters,
                    arena,
                    mut map,
                } => {
                    used_lz4 = true;
                    node.size = size;
                    node.datalayout = EROFS_INODE_COMPRESSED_FULL;
                    node.u_raw = pclusters.len() as u32;
                    for pc in &pclusters {
                        let head_off = Z_EROFS_FULL_HEADER_SIZE + pc.lcn_start * 8;
                        map[head_off + 4..head_off + 8]
                            .copy_from_slice(&next_data_blk.to_le_bytes());
                        next_data_blk += 1;
                    }
                    writer.write_all(&arena)?;
                    node.comp_map = map;
                }
                PreparedFile::Uncompressed { data } => {
                    node.size = data.len() as u64;
                    let nblocks = data.len() / EROFS_BLKSIZE;
                    let tail = data.len() % EROFS_BLKSIZE;
                    let can_inline = tail > 0
                        && EROFS_INODE_EXTENDED_SIZE + node.xattr_blob.len() + tail
                            <= EROFS_BLKSIZE;
                    if nblocks > 0 || !can_inline {
                        let write_len = if can_inline {
                            nblocks * EROFS_BLKSIZE
                        } else {
                            data.len()
                        };
                        if write_len > 0 {
                            node.u_raw = next_data_blk;
                            writer.write_all(&data[..write_len])?;
                            let rem = write_len % EROFS_BLKSIZE;
                            if rem != 0 {
                                writer.write_all(&ZERO_BLK[..EROFS_BLKSIZE - rem])?;
                            }
                            next_data_blk += write_len.div_ceil(EROFS_BLKSIZE) as u32;
                        }
                    }
                    if can_inline {
                        node.datalayout = EROFS_INODE_FLAT_INLINE;
                        node.inline_tail = data[nblocks * EROFS_BLKSIZE..].to_vec();
                    } else {
                        node.datalayout = EROFS_INODE_FLAT_PLAIN;
                    }
                }
            }
        }
    }

    // Step B: Assign exact metadata offsets / NIDs for all inodes (root = nid 0).
    let mut meta_cursor = 0usize;
    for node in &mut nodes {
        let ftype = node.mode & S_IFMT;
        let xattr_len = node.xattr_blob.len();
        let tail_len = if ftype == S_IFDIR {
            let tail = (node.size as usize) % EROFS_BLKSIZE;
            if tail > 0 && EROFS_INODE_EXTENDED_SIZE + xattr_len + tail <= EROFS_BLKSIZE {
                node.datalayout = EROFS_INODE_FLAT_INLINE;
                tail
            } else {
                node.datalayout = EROFS_INODE_FLAT_PLAIN;
                0
            }
        } else if node.datalayout == EROFS_INODE_FLAT_INLINE {
            node.inline_tail.len()
        } else {
            0
        };

        // FLAT_INLINE tail must not cross a 4096-byte metadata block boundary.
        if tail_len > 0 {
            let in_blk = meta_cursor % EROFS_BLKSIZE;
            if in_blk + EROFS_INODE_EXTENDED_SIZE + xattr_len + tail_len > EROFS_BLKSIZE {
                meta_cursor = align_up(meta_cursor, EROFS_BLKSIZE);
            }
        }

        node.nid = (meta_cursor / 32) as u64;
        meta_cursor += EROFS_INODE_EXTENDED_SIZE + xattr_len;
        if node.datalayout == EROFS_INODE_COMPRESSED_FULL {
            meta_cursor = align_up(meta_cursor, 8);
            meta_cursor += node.comp_map.len();
        } else {
            meta_cursor += tail_len;
        }
        meta_cursor = align_up(meta_cursor, 32);
    }

    // Step C: Serialize directory blocks using final NIDs, writing full blocks to data area
    // and storing inline tails on each directory node.
    for idx in 0..nodes.len() {
        if (nodes[idx].mode & S_IFMT) != S_IFDIR {
            continue;
        }
        let own_nid = nodes[idx].nid;
        let parent_nid = nodes[nodes[idx].parent_idx].nid;
        let child_nids: Vec<(String, u64, u8)> = nodes[idx]
            .children
            .iter()
            .map(|(n, cidx, ft)| (n.clone(), nodes[*cidx].nid, *ft))
            .collect();
        let dir_bytes = serialize_dir_blocks(own_nid, parent_nid, &child_nids);
        let nblocks = dir_bytes.len() / EROFS_BLKSIZE;
        let is_inline = nodes[idx].datalayout == EROFS_INODE_FLAT_INLINE;
        let write_blks = if is_inline {
            nblocks
        } else {
            dir_bytes.len().div_ceil(EROFS_BLKSIZE)
        };
        if write_blks > 0 {
            nodes[idx].u_raw = next_data_blk;
            for b in 0..write_blks {
                let s = b * EROFS_BLKSIZE;
                let e = (s + EROFS_BLKSIZE).min(dir_bytes.len());
                writer.write_all(&dir_bytes[s..e])?;
                if e - s < EROFS_BLKSIZE {
                    let pad = EROFS_BLKSIZE - (e - s);
                    writer.write_all(&ZERO_BLK[..pad])?;
                }
                next_data_blk += 1;
            }
        }
        if is_inline {
            nodes[idx].inline_tail = dir_bytes[nblocks * EROFS_BLKSIZE..].to_vec();
        }
    }

    // Step D: Build metadata buffer at meta_blkaddr = next_data_blk and write it.
    let meta_blkaddr = next_data_blk;
    let total_meta_bytes = align_up(meta_cursor, EROFS_BLKSIZE);
    let mut meta_buf = vec![0u8; total_meta_bytes];

    for (idx, node) in nodes.iter().enumerate() {
        let off = (node.nid as usize) * 32;
        let i_format = EROFS_INODE_LAYOUT_EXTENDED | (node.datalayout << 1);
        let xattr_icount: u16 = if node.xattr_blob.is_empty() {
            0
        } else {
            1 + ((node.xattr_blob.len() - 12) / 4) as u16
        };
        let i_u = match node.mode & S_IFMT {
            S_IFCHR | S_IFBLK => node.rdev,
            _ => node.u_raw,
        };

        meta_buf[off..off + 2].copy_from_slice(&i_format.to_le_bytes());
        meta_buf[off + 2..off + 4].copy_from_slice(&xattr_icount.to_le_bytes());
        meta_buf[off + 4..off + 6].copy_from_slice(&node.mode.to_le_bytes());
        meta_buf[off + 8..off + 16].copy_from_slice(&node.size.to_le_bytes());
        meta_buf[off + 16..off + 20].copy_from_slice(&i_u.to_le_bytes());
        meta_buf[off + 20..off + 24].copy_from_slice(&((idx as u32) + 1).to_le_bytes());
        meta_buf[off + 24..off + 28].copy_from_slice(&node.uid.to_le_bytes());
        meta_buf[off + 28..off + 32].copy_from_slice(&node.gid.to_le_bytes());
        meta_buf[off + 32..off + 40].copy_from_slice(&node.mtime.to_le_bytes());
        meta_buf[off + 40..off + 44].copy_from_slice(&node.mtime_nsec.to_le_bytes());
        meta_buf[off + 44..off + 48].copy_from_slice(&node.nlink.to_le_bytes());

        let mut cur = off + EROFS_INODE_EXTENDED_SIZE;
        if !node.xattr_blob.is_empty() {
            meta_buf[cur..cur + node.xattr_blob.len()].copy_from_slice(&node.xattr_blob);
            cur += node.xattr_blob.len();
        }
        if node.datalayout == EROFS_INODE_COMPRESSED_FULL {
            cur = align_up(cur, 8);
            meta_buf[cur..cur + node.comp_map.len()].copy_from_slice(&node.comp_map);
        } else if node.datalayout == EROFS_INODE_FLAT_INLINE && !node.inline_tail.is_empty() {
            meta_buf[cur..cur + node.inline_tail.len()].copy_from_slice(&node.inline_tail);
        }
    }

    writer.write_all(&meta_buf)?;
    let total_blocks = meta_blkaddr + (total_meta_bytes / EROFS_BLKSIZE) as u32;
    writer.flush()?;

    // Write superblock at offset 1024 in block 0.
    let mut sb = [0u8; 128];
    sb[0..4].copy_from_slice(&EROFS_SUPER_MAGIC.to_le_bytes());
    sb[12] = EROFS_BLKSZBITS;
    sb[14..16].copy_from_slice(&0u16.to_le_bytes()); // root_nid = 0
    sb[16..24].copy_from_slice(&(nodes.len() as u64).to_le_bytes());
    sb[36..40].copy_from_slice(&total_blocks.to_le_bytes());
    sb[40..44].copy_from_slice(&meta_blkaddr.to_le_bytes());
    let vol_bytes = part_name.as_bytes();
    let copy_len = vol_bytes.len().min(16);
    sb[64..64 + copy_len].copy_from_slice(&vol_bytes[..copy_len]);
    let feature_incompat = if used_lz4 {
        EROFS_FEATURE_INCOMPAT_LZ4_0PADDING
    } else {
        0
    };
    sb[80..84].copy_from_slice(&feature_incompat.to_le_bytes());

    let mut inner = writer.into_inner()?;
    inner.seek(SeekFrom::Start(EROFS_SUPER_OFFSET))?;
    inner.write_all(&sb)?;
    inner.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lp::PartitionReader;
    use crate::sparse::ImageSource;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn test_temp_dir(prefix: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("{prefix}_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn compressed_full_index_uses_legacy_header_and_nonhead_deltas() {
        let data = vec![b'A'; 8 * EROFS_BLKSIZE];
        let mut comp_scratch =
            vec![0u8; lz4_flex::block::get_maximum_output_size(8 * EROFS_BLKSIZE)];
        let (pclusters, arena, map) = try_compress_lz4_file(&data, &mut comp_scratch).unwrap();
        assert_eq!(pclusters.len(), 1);
        assert_eq!(pclusters[0].lcn_start, 0);
        assert_eq!(pclusters[0].lcn_count, 8);
        assert_eq!(arena.len(), EROFS_BLKSIZE);
        assert_eq!(map.len(), Z_EROFS_FULL_HEADER_SIZE + 8 * 8);
        assert!(map[..Z_EROFS_FULL_HEADER_SIZE].iter().all(|&b| b == 0));
        let head = &map[Z_EROFS_FULL_HEADER_SIZE..Z_EROFS_FULL_HEADER_SIZE + 8];
        assert_eq!(
            u16::from_le_bytes([head[0], head[1]]),
            Z_EROFS_LCLUSTER_TYPE_HEAD1
        );
        for d in 1..8usize {
            let off = Z_EROFS_FULL_HEADER_SIZE + d * 8;
            let entry = &map[off..off + 8];
            assert_eq!(
                u16::from_le_bytes([entry[0], entry[1]]),
                Z_EROFS_LCLUSTER_TYPE_NONHEAD
            );
            assert_eq!(u16::from_le_bytes([entry[4], entry[5]]), d as u16);
            assert_eq!(u16::from_le_bytes([entry[6], entry[7]]), (8 - d) as u16);
        }
    }

    #[test]
    fn erofs_build_roundtrip_lz4_xattrs_symlink_hardlink() {
        let dir = test_temp_dir("opreker_erofs_build");
        let out_img = dir.join("test.img");

        let big_compressible = vec![b'A'; 32768];
        let entries = vec![
            ErofsBuildEntry {
                manifest: FileManifestEntry {
                    path: String::new(),
                    nid: 0,
                    mode: S_IFDIR | 0o755,
                    uid: 0,
                    gid: 0,
                    size: 0,
                    mtime: 1_700_000_000,
                    mtime_nsec: 0,
                    rdev: None,
                    symlink_target: None,
                    hardlink_target: None,
                    selinux_context: None,
                    capabilities_hex: None,
                    xattrs: vec![XattrEntry {
                        name: "security.selinux".into(),
                        value_hex: String::new(),
                        raw_value: b"u:object_r:system_file:s0\0".to_vec(),
                    }],
                },
                payload: ErofsPayload::None,
            },
            ErofsBuildEntry {
                manifest: FileManifestEntry {
                    path: "etc/hello.txt".into(),
                    nid: 0,
                    mode: S_IFREG | 0o644,
                    uid: 0,
                    gid: 0,
                    size: 5,
                    mtime: 1_700_000_001,
                    mtime_nsec: 123,
                    rdev: None,
                    symlink_target: None,
                    hardlink_target: None,
                    selinux_context: None,
                    capabilities_hex: None,
                    xattrs: vec![],
                },
                payload: ErofsPayload::Bytes(b"hello".to_vec()),
            },
            ErofsBuildEntry {
                manifest: FileManifestEntry {
                    path: "etc/big.bin".into(),
                    nid: 0,
                    mode: S_IFREG | 0o644,
                    uid: 0,
                    gid: 0,
                    size: big_compressible.len() as u64,
                    mtime: 1_700_000_002,
                    mtime_nsec: 0,
                    rdev: None,
                    symlink_target: None,
                    hardlink_target: None,
                    selinux_context: None,
                    capabilities_hex: None,
                    xattrs: vec![],
                },
                payload: ErofsPayload::Bytes(big_compressible.clone()),
            },
            ErofsBuildEntry {
                manifest: FileManifestEntry {
                    path: "etc/link.txt".into(),
                    nid: 0,
                    mode: S_IFLNK | 0o777,
                    uid: 0,
                    gid: 0,
                    size: 9,
                    mtime: 1_700_000_003,
                    mtime_nsec: 0,
                    rdev: None,
                    symlink_target: Some("hello.txt".into()),
                    hardlink_target: None,
                    selinux_context: None,
                    capabilities_hex: None,
                    xattrs: vec![],
                },
                payload: ErofsPayload::None,
            },
            ErofsBuildEntry {
                manifest: FileManifestEntry {
                    path: "etc/hello_hl.txt".into(),
                    nid: 0,
                    mode: S_IFREG | 0o644,
                    uid: 0,
                    gid: 0,
                    size: 0,
                    mtime: 0,
                    mtime_nsec: 0,
                    rdev: None,
                    symlink_target: None,
                    hardlink_target: Some("etc/hello.txt".into()),
                    selinux_context: None,
                    capabilities_hex: None,
                    xattrs: vec![],
                },
                payload: ErofsPayload::None,
            },
        ];

        build_erofs_image("system", entries, None, &out_img, "lz4").unwrap();

        let f = File::open(&out_img).unwrap();
        let src = ImageSource::open(&f).unwrap();
        let reader = PartitionReader::from_whole_image(&src);
        let vol = ErofsVolume::open(&reader).unwrap();

        let ext_dir = dir.join("extracted");
        let manifest = vol.extract_all("system", &ext_dir, false).unwrap();
        assert_eq!(fs::read(ext_dir.join("etc/hello.txt")).unwrap(), b"hello");
        assert_eq!(
            fs::read(ext_dir.join("etc/big.bin")).unwrap(),
            big_compressible
        );
        assert_eq!(
            fs::read(ext_dir.join("etc/hello_hl.txt")).unwrap(),
            b"hello"
        );
        assert_eq!(
            fs::read_link(ext_dir.join("etc/link.txt"))
                .unwrap()
                .to_string_lossy(),
            "hello.txt"
        );
        let root_m = manifest.iter().find(|m| m.path.is_empty()).unwrap();
        assert_eq!(
            root_m.selinux_context.as_deref(),
            Some("u:object_r:system_file:s0")
        );

        let _ = fs::remove_dir_all(&dir);
    }
}

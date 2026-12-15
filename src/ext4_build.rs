use crate::erofs::FileManifestEntry;
use crate::erofs_build::{ErofsBuildEntry, ErofsPayload};
use anyhow::{Context, Result, bail};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::Path;
use tracing::info;

const S_IFMT: u16 = 0o170000;
const S_IFDIR: u16 = 0o040000;
const S_IFREG: u16 = 0o100000;
const S_IFLNK: u16 = 0o120000;

const BLOCK_SIZE: usize = 4096;
const INODE_SIZE: usize = 256;
const BLOCKS_PER_GROUP: usize = 32768;
const EXT4_MAGIC: u16 = 0xEF53;
const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
const EXT4_EXTENT_MAGIC: u16 = 0xF30A;
const EXT4_XATTR_MAGIC: u32 = 0xEA02_0000;

fn dir_file_type(mode: u16) -> u8 {
    match mode & S_IFMT {
        S_IFREG => 1,
        S_IFDIR => 2,
        S_IFLNK => 7,
        _ => 1,
    }
}

fn write_ext4_xattr_block(xattrs: &[(u8, &str, &[u8])]) -> Vec<u8> {
    let mut blk = vec![0u8; BLOCK_SIZE];
    blk[0..4].copy_from_slice(&EXT4_XATTR_MAGIC.to_le_bytes());
    blk[4..8].copy_from_slice(&1u32.to_le_bytes()); // h_refcount
    blk[8..12].copy_from_slice(&1u32.to_le_bytes()); // h_blocks

    let mut hdr_off = 32usize;
    let mut val_end = BLOCK_SIZE;

    for &(name_index, name_suffix, value) in xattrs {
        let name_bytes = name_suffix.as_bytes();
        let entry_len = (16 + name_bytes.len() + 3) & !3;
        let val_aligned = (value.len() + 3) & !3;
        if hdr_off + entry_len + 4 > val_end.saturating_sub(val_aligned) {
            break;
        }
        val_end -= val_aligned;
        blk[val_end..val_end + value.len()].copy_from_slice(value);

        blk[hdr_off] = name_bytes.len() as u8;
        blk[hdr_off + 1] = name_index;
        blk[hdr_off + 2..hdr_off + 4].copy_from_slice(&(val_end as u16).to_le_bytes());
        blk[hdr_off + 4..hdr_off + 8].copy_from_slice(&0u32.to_le_bytes()); // e_value_inum
        blk[hdr_off + 8..hdr_off + 12].copy_from_slice(&(value.len() as u32).to_le_bytes());
        blk[hdr_off + 16..hdr_off + 16 + name_bytes.len()].copy_from_slice(name_bytes);
        hdr_off += entry_len;
    }
    blk
}

fn parse_xattr_name(name: &str) -> Option<(u8, &str)> {
    if let Some(rest) = name.strip_prefix("security.") {
        Some((6, rest))
    } else if let Some(rest) = name.strip_prefix("user.") {
        Some((1, rest))
    } else if let Some(rest) = name.strip_prefix("system.") {
        Some((7, rest))
    } else if let Some(rest) = name.strip_prefix("trusted.") {
        Some((4, rest))
    } else {
        None
    }
}

fn build_dir_blocks(entries: &[(u32, u8, String)]) -> Vec<Vec<u8>> {
    let mut blocks = Vec::new();
    let mut cur = vec![0u8; BLOCK_SIZE];
    let mut pos = 0usize;
    let mut last_entry_off: Option<usize> = None;

    for (ino, ftype, name) in entries {
        let nb = name.as_bytes();
        let needed = (8 + nb.len() + 3) & !3;
        if pos + needed > BLOCK_SIZE {
            if let Some(last_off) = last_entry_off {
                let rem = (BLOCK_SIZE - last_off) as u16;
                cur[last_off + 4..last_off + 6].copy_from_slice(&rem.to_le_bytes());
            }
            blocks.push(cur);
            cur = vec![0u8; BLOCK_SIZE];
            pos = 0;
        }
        cur[pos..pos + 4].copy_from_slice(&ino.to_le_bytes());
        cur[pos + 4..pos + 6].copy_from_slice(&(needed as u16).to_le_bytes());
        cur[pos + 6] = nb.len() as u8;
        cur[pos + 7] = *ftype;
        cur[pos + 8..pos + 8 + nb.len()].copy_from_slice(nb);
        last_entry_off = Some(pos);
        pos += needed;
    }

    if let Some(last_off) = last_entry_off {
        let rem = (BLOCK_SIZE - last_off) as u16;
        cur[last_off + 4..last_off + 6].copy_from_slice(&rem.to_le_bytes());
    } else {
        // Empty block placeholder
        cur[4..6].copy_from_slice(&(BLOCK_SIZE as u16).to_le_bytes());
    }
    blocks.push(cur);
    blocks
}

fn write_inline_extents(inode: &mut [u8], extents: &[(u32, u64, u16)]) {
    let hdr_off = 0x28usize;
    inode[hdr_off..hdr_off + 2].copy_from_slice(&EXT4_EXTENT_MAGIC.to_le_bytes());
    inode[hdr_off + 2..hdr_off + 4].copy_from_slice(&(extents.len() as u16).to_le_bytes());
    inode[hdr_off + 4..hdr_off + 6].copy_from_slice(&4u16.to_le_bytes()); // max 4 inline extents
    inode[hdr_off + 6..hdr_off + 8].copy_from_slice(&0u16.to_le_bytes()); // depth = 0
    for (i, &(ee_block, ee_start, ee_len)) in extents.iter().take(4).enumerate() {
        let off = hdr_off + 12 + i * 12;
        inode[off..off + 4].copy_from_slice(&ee_block.to_le_bytes());
        inode[off + 4..off + 6].copy_from_slice(&ee_len.to_le_bytes());
        inode[off + 6..off + 8].copy_from_slice(&((ee_start >> 32) as u16).to_le_bytes());
        inode[off + 8..off + 12].copy_from_slice(&(ee_start as u32).to_le_bytes());
    }
}

/// Builds a pure Rust Android-compatible ext4 image from `ErofsBuildEntry` entries.
pub fn build_ext4_image(
    entries: &[ErofsBuildEntry],
    volume_name: &str,
    out_img: &Path,
    min_size_bytes: Option<u64>,
) -> Result<u64> {
    if let Some(parent) = out_img.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    // Assign inode numbers: root (path "") is inode 2; others start at 11.
    let mut path_to_ino: HashMap<String, u32> = HashMap::new();
    let mut children_by_dir: BTreeMap<String, Vec<(u32, u8, String)>> = BTreeMap::new();
    let mut entry_by_ino: BTreeMap<u32, &ErofsBuildEntry> = BTreeMap::new();

    path_to_ino.insert(String::new(), 2);
    children_by_dir.insert(String::new(), Vec::new());

    let mut next_ino = 11u32;
    for e in entries {
        let p = e.manifest.path.trim_matches('/').to_string();
        if p.is_empty() {
            entry_by_ino.insert(2, e);
            continue;
        }
        let ino = next_ino;
        next_ino += 1;
        path_to_ino.insert(p.clone(), ino);
        entry_by_ino.insert(ino, e);
        if (e.manifest.mode & S_IFMT) == S_IFDIR {
            children_by_dir.entry(p).or_default();
        }
    }

    for e in entries {
        let p = e.manifest.path.trim_matches('/');
        if p.is_empty() {
            continue;
        }
        let ino = path_to_ino[p];
        let parent = Path::new(p)
            .parent()
            .map(|pp| pp.to_string_lossy().into_owned())
            .unwrap_or_default();
        let name = Path::new(p)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        children_by_dir.entry(parent).or_default().push((
            ino,
            dir_file_type(e.manifest.mode),
            name,
        ));
    }

    // Estimate total data blocks needed.
    let mut data_blocks_needed = 0u64;
    let mut dir_blocks_map: HashMap<u32, Vec<Vec<u8>>> = HashMap::new();
    let mut used_dirs_count = 0u32;

    for (dir_path, kids) in &children_by_dir {
        let Some(&dir_ino) = path_to_ino.get(dir_path) else {
            continue;
        };
        used_dirs_count += 1;
        let parent_path = Path::new(dir_path)
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let parent_ino = path_to_ino.get(&parent_path).copied().unwrap_or(2);
        let mut full_kids = Vec::with_capacity(kids.len() + 2);
        full_kids.push((dir_ino, 2, ".".to_string()));
        full_kids.push((parent_ino, 2, "..".to_string()));
        full_kids.extend(kids.iter().cloned());
        let blks = build_dir_blocks(&full_kids);
        data_blocks_needed += blks.len() as u64;
        dir_blocks_map.insert(dir_ino, blks);
    }

    for (&ino, e) in &entry_by_ino {
        let ftype = e.manifest.mode & S_IFMT;
        if ftype == S_IFREG {
            let sz = match &e.payload {
                ErofsPayload::File(p) => fs::metadata(p)?.len(),
                ErofsPayload::Bytes(b) => b.len() as u64,
                ErofsPayload::None | ErofsPayload::VolumeNid(_) => 0,
            };
            data_blocks_needed += sz.div_ceil(BLOCK_SIZE as u64);
        } else if ftype == S_IFLNK {
            let target_len = e.manifest.symlink_target.as_deref().unwrap_or("").len();
            if target_len > 59 {
                data_blocks_needed += 1;
            }
        }
        if !e.manifest.xattrs.is_empty() || e.manifest.selinux_context.is_some() {
            data_blocks_needed += 1;
        }
        let _ = ino;
    }

    let total_inodes = (next_ino - 1).max(128) as usize;
    let inodes_per_group = 8192usize.min(((total_inodes + 15) & !15).max(128));
    let inode_table_blocks_per_group = (inodes_per_group * INODE_SIZE).div_ceil(BLOCK_SIZE);

    // Compute group count that fits both inodes and data blocks.
    let mut num_groups = total_inodes.div_ceil(inodes_per_group).max(1);
    loop {
        let gdt_blocks = (num_groups * 64).div_ceil(BLOCK_SIZE);
        let per_group_meta = 2 + inode_table_blocks_per_group;
        let overhead = 1 + gdt_blocks + num_groups * per_group_meta;
        let min_blocks_by_user = min_size_bytes.unwrap_or(0).div_ceil(BLOCK_SIZE as u64) as usize;
        let capacity = num_groups * BLOCKS_PER_GROUP;
        if capacity >= overhead + data_blocks_needed as usize + 64 && capacity >= min_blocks_by_user
        {
            break;
        }
        num_groups += 1;
    }

    let gdt_blocks = (num_groups * 64).div_ceil(BLOCK_SIZE);
    let per_group_meta = 2 + inode_table_blocks_per_group;
    let total_meta_blocks = 1 + gdt_blocks + num_groups * per_group_meta;
    let min_blocks = (total_meta_blocks + data_blocks_needed as usize + 16)
        .max(min_size_bytes.unwrap_or(0).div_ceil(BLOCK_SIZE as u64) as usize);
    let total_blocks = min_blocks.min(num_groups * BLOCKS_PER_GROUP);

    let mut image = vec![0u8; total_blocks * BLOCK_SIZE];

    // Layout metadata blocks per group.
    let mut group_meta_offsets = Vec::with_capacity(num_groups);
    let mut cur_meta_blk = 1 + gdt_blocks;
    for _ in 0..num_groups {
        let blk_bmp = cur_meta_blk;
        let ino_bmp = cur_meta_blk + 1;
        let ino_tbl = cur_meta_blk + 2;
        group_meta_offsets.push((blk_bmp, ino_bmp, ino_tbl));
        cur_meta_blk += per_group_meta;
    }

    let mut next_data_blk = cur_meta_blk;
    let mut alloc_blocks = |count: usize| -> Result<u64> {
        if next_data_blk + count > total_blocks {
            bail!("ext4 allocator out of blocks");
        }
        let start = next_data_blk as u64;
        next_data_blk += count;
        Ok(start)
    };

    // Populate inodes and write data/xattr blocks.
    // Ensure root inode 2 exists even if entries had no root entry.
    let mut all_inos: Vec<u32> = entry_by_ino.keys().copied().collect();
    if !entry_by_ino.contains_key(&2) {
        all_inos.insert(0, 2);
    }

    for ino in all_inos {
        let mut raw_ino = [0u8; INODE_SIZE];
        let manifest: FileManifestEntry = if let Some(e) = entry_by_ino.get(&ino) {
            e.manifest.clone()
        } else {
            FileManifestEntry {
                path: String::new(),
                nid: 0,
                mode: S_IFDIR | 0o755,
                uid: 0,
                gid: 0,
                size: 0,
                mtime: 0,
                mtime_nsec: 0,
                rdev: None,
                symlink_target: None,
                hardlink_target: None,
                selinux_context: None,
                capabilities_hex: None,
                xattrs: Vec::new(),
            }
        };

        let ftype = manifest.mode & S_IFMT;
        raw_ino[0..2].copy_from_slice(&manifest.mode.to_le_bytes());
        raw_ino[2..4].copy_from_slice(&(manifest.uid as u16).to_le_bytes());
        raw_ino[120..122].copy_from_slice(&((manifest.uid >> 16) as u16).to_le_bytes());
        raw_ino[24..26].copy_from_slice(&(manifest.gid as u16).to_le_bytes());
        raw_ino[122..124].copy_from_slice(&((manifest.gid >> 16) as u16).to_le_bytes());
        let links: u16 = if ftype == S_IFDIR { 2 } else { 1 };
        raw_ino[26..28].copy_from_slice(&links.to_le_bytes());
        let mtime32 = manifest.mtime as u32;
        raw_ino[12..16].copy_from_slice(&mtime32.to_le_bytes());
        raw_ino[16..20].copy_from_slice(&mtime32.to_le_bytes());
        raw_ino[128..130].copy_from_slice(&32u16.to_le_bytes()); // i_extra_isize

        // External xattr block if needed.
        let mut xattr_items: Vec<(u8, &str, Vec<u8>)> = Vec::new();
        for x in &manifest.xattrs {
            if let Some((idx, suffix)) = parse_xattr_name(&x.name) {
                xattr_items.push((idx, suffix, x.raw_value.clone()));
            }
        }
        if xattr_items.is_empty()
            && let Some(ref ctx) = manifest.selinux_context
        {
            let mut val = ctx.as_bytes().to_vec();
            val.push(0);
            xattr_items.push((6, "selinux", val));
        }
        let mut blocks_512 = 0u64;
        if !xattr_items.is_empty() {
            let refs: Vec<(u8, &str, &[u8])> = xattr_items
                .iter()
                .map(|(i, s, v)| (*i, *s, v.as_slice()))
                .collect();
            let xblk = write_ext4_xattr_block(&refs);
            let xblk_num = alloc_blocks(1)?;
            let byte_off = xblk_num as usize * BLOCK_SIZE;
            image[byte_off..byte_off + BLOCK_SIZE].copy_from_slice(&xblk);
            raw_ino[104..108].copy_from_slice(&(xblk_num as u32).to_le_bytes()); // i_file_acl_lo
            blocks_512 += (BLOCK_SIZE / 512) as u64;
        }

        if ftype == S_IFDIR {
            let blks = dir_blocks_map.remove(&ino).unwrap_or_else(|| {
                build_dir_blocks(&[(ino, 2, ".".to_string()), (2, 2, "..".to_string())])
            });
            let start = alloc_blocks(blks.len())?;
            for (i, b) in blks.iter().enumerate() {
                let off = (start as usize + i) * BLOCK_SIZE;
                image[off..off + BLOCK_SIZE].copy_from_slice(b);
            }
            let dir_size = (blks.len() * BLOCK_SIZE) as u64;
            raw_ino[4..8].copy_from_slice(&(dir_size as u32).to_le_bytes());
            raw_ino[32..36].copy_from_slice(&EXT4_EXTENTS_FL.to_le_bytes());
            write_inline_extents(&mut raw_ino, &[(0, start, blks.len() as u16)]);
            blocks_512 += (blks.len() * BLOCK_SIZE / 512) as u64;
        } else if ftype == S_IFLNK {
            let target = manifest.symlink_target.as_deref().unwrap_or("").as_bytes();
            raw_ino[4..8].copy_from_slice(&(target.len() as u32).to_le_bytes());
            if target.len() <= 59 {
                raw_ino[0x28..0x28 + target.len()].copy_from_slice(target);
            } else {
                let start = alloc_blocks(1)?;
                let off = start as usize * BLOCK_SIZE;
                image[off..off + target.len()].copy_from_slice(target);
                raw_ino[32..36].copy_from_slice(&EXT4_EXTENTS_FL.to_le_bytes());
                write_inline_extents(&mut raw_ino, &[(0, start, 1)]);
                blocks_512 += (BLOCK_SIZE / 512) as u64;
            }
        } else if ftype == S_IFREG {
            let data = match &entry_by_ino[&ino].payload {
                ErofsPayload::File(p) => fs::read(p)?,
                ErofsPayload::Bytes(b) => b.clone(),
                ErofsPayload::None | ErofsPayload::VolumeNid(_) => Vec::new(),
            };
            let sz = data.len() as u64;
            raw_ino[4..8].copy_from_slice(&(sz as u32).to_le_bytes());
            raw_ino[108..112].copy_from_slice(&((sz >> 32) as u32).to_le_bytes());
            raw_ino[32..36].copy_from_slice(&EXT4_EXTENTS_FL.to_le_bytes());
            if !data.is_empty() {
                let nblks = data.len().div_ceil(BLOCK_SIZE);
                let start = alloc_blocks(nblks)?;
                let off = start as usize * BLOCK_SIZE;
                image[off..off + data.len()].copy_from_slice(&data);
                let mut extents = Vec::new();
                let mut rem = nblks;
                let mut lblk = 0u32;
                let mut pblk = start;
                while rem > 0 {
                    let take = rem.min(32768) as u16;
                    extents.push((lblk, pblk, take));
                    lblk += take as u32;
                    pblk += take as u64;
                    rem -= take as usize;
                }
                write_inline_extents(&mut raw_ino, &extents);
                blocks_512 += (nblks * BLOCK_SIZE / 512) as u64;
            } else {
                write_inline_extents(&mut raw_ino, &[]);
            }
        }

        raw_ino[28..32].copy_from_slice(&(blocks_512 as u32).to_le_bytes());
        let idx = (ino - 1) as usize;
        let grp = idx / inodes_per_group;
        let local = idx % inodes_per_group;
        let (_, _, ino_tbl) = group_meta_offsets[grp];
        let byte_off = ino_tbl * BLOCK_SIZE + local * INODE_SIZE;
        image[byte_off..byte_off + INODE_SIZE].copy_from_slice(&raw_ino);
    }

    // Mark used blocks in block bitmaps and used inodes in inode bitmaps.
    let used_blocks_total = next_data_blk;
    let total_free_blocks = total_blocks - used_blocks_total;
    let used_inodes_total = (next_ino - 1) as usize;
    let total_inodes_cap = num_groups * inodes_per_group;
    let total_free_inodes = total_inodes_cap.saturating_sub(used_inodes_total);

    for (g, &(blk_bmp, ino_bmp, ino_tbl)) in group_meta_offsets.iter().enumerate() {
        let g_blk_start = g * BLOCKS_PER_GROUP;
        let g_blk_end = ((g + 1) * BLOCKS_PER_GROUP).min(total_blocks);
        let g_blks = g_blk_end - g_blk_start;
        let mut free_blks_in_grp = 0u16;
        for local_b in 0..BLOCKS_PER_GROUP {
            let abs_b = g_blk_start + local_b;
            let used = abs_b < used_blocks_total || local_b >= g_blks;
            if used {
                image[blk_bmp * BLOCK_SIZE + (local_b / 8)] |= 1 << (local_b % 8);
            } else {
                free_blks_in_grp += 1;
            }
        }

        let mut free_inos_in_grp = 0u16;
        for local_i in 0..inodes_per_group {
            let ino_num = g * inodes_per_group + local_i + 1;
            let used = ino_num <= 10 || ino_num < next_ino as usize;
            if used {
                image[ino_bmp * BLOCK_SIZE + (local_i / 8)] |= 1 << (local_i % 8);
            } else {
                free_inos_in_grp += 1;
            }
        }

        let gdt_off = BLOCK_SIZE + g * 64;
        image[gdt_off..gdt_off + 4].copy_from_slice(&(blk_bmp as u32).to_le_bytes());
        image[gdt_off + 4..gdt_off + 8].copy_from_slice(&(ino_bmp as u32).to_le_bytes());
        image[gdt_off + 8..gdt_off + 12].copy_from_slice(&(ino_tbl as u32).to_le_bytes());
        image[gdt_off + 12..gdt_off + 14].copy_from_slice(&free_blks_in_grp.to_le_bytes());
        image[gdt_off + 14..gdt_off + 16].copy_from_slice(&free_inos_in_grp.to_le_bytes());
        if g == 0 {
            image[gdt_off + 16..gdt_off + 18]
                .copy_from_slice(&(used_dirs_count as u16).to_le_bytes());
        }
    }

    // Write Superblock at offset 1024.
    let sb = &mut image[1024..2048];
    sb[0..4].copy_from_slice(&(total_inodes_cap as u32).to_le_bytes());
    sb[4..8].copy_from_slice(&(total_blocks as u32).to_le_bytes());
    sb[12..16].copy_from_slice(&(total_free_blocks as u32).to_le_bytes());
    sb[16..20].copy_from_slice(&(total_free_inodes as u32).to_le_bytes());
    sb[20..24].copy_from_slice(&0u32.to_le_bytes()); // s_first_data_block
    sb[24..28].copy_from_slice(&2u32.to_le_bytes()); // s_log_block_size = 2 (4096)
    sb[28..32].copy_from_slice(&2u32.to_le_bytes());
    sb[32..36].copy_from_slice(&(BLOCKS_PER_GROUP as u32).to_le_bytes());
    sb[36..40].copy_from_slice(&(BLOCKS_PER_GROUP as u32).to_le_bytes());
    sb[40..44].copy_from_slice(&(inodes_per_group as u32).to_le_bytes());
    sb[56..58].copy_from_slice(&EXT4_MAGIC.to_le_bytes());
    sb[58..60].copy_from_slice(&1u16.to_le_bytes()); // s_state = valid
    sb[60..62].copy_from_slice(&1u16.to_le_bytes()); // s_errors = continue
    sb[76..80].copy_from_slice(&1u32.to_le_bytes()); // s_rev_level = 1
    sb[84..88].copy_from_slice(&11u32.to_le_bytes()); // s_first_ino
    sb[88..90].copy_from_slice(&(INODE_SIZE as u16).to_le_bytes());
    sb[92..96].copy_from_slice(&0x0008u32.to_le_bytes()); // EXT_ATTR
    sb[96..100].copy_from_slice(&(0x0002u32 | 0x0040 | 0x0080).to_le_bytes()); // FILETYPE|EXTENTS|64BIT
    sb[100..104].copy_from_slice(&(0x0001u32 | 0x0002 | 0x0040).to_le_bytes()); // SPARSE_SUPER|LARGE_FILE|EXTRA_ISIZE
    let vol_b = volume_name.as_bytes();
    let vlen = vol_b.len().min(16);
    sb[120..120 + vlen].copy_from_slice(&vol_b[..vlen]);
    sb[254..256].copy_from_slice(&64u16.to_le_bytes()); // s_desc_size
    sb[348..350].copy_from_slice(&32u16.to_le_bytes()); // s_min_extra_isize
    sb[350..352].copy_from_slice(&32u16.to_le_bytes()); // s_want_extra_isize

    let mut w = BufWriter::new(
        File::create(out_img).with_context(|| format!("failed to create {}", out_img.display()))?,
    );
    w.write_all(&image)?;
    w.flush()?;
    let final_size = image.len() as u64;
    info!(
        out = %out_img.display(),
        blocks = total_blocks,
        size = final_size,
        "ext4.build.complete"
    );
    Ok(final_size)
}

/// Rebuilds/resizes an ext4 image to `target_mb` (or minimal size when `None`).
pub fn run_resize_ext4(
    image: &Path,
    out_opt: Option<&Path>,
    target_mb: Option<u64>,
) -> Result<u64> {
    let work = std::env::temp_dir().join(format!("opreker_resize_ext4_{}", std::process::id()));
    let _ = fs::remove_dir_all(&work);
    let extract_dir = work.join("root");
    fs::create_dir_all(&extract_dir)?;

    let res = (|| -> Result<u64> {
        let f = File::open(image).with_context(|| format!("failed to open {}", image.display()))?;
        let src = crate::sparse::ImageSource::open(&f)?;
        let reader = crate::lp::PartitionReader::from_whole_image(&src);
        let vol = crate::ext4::Ext4Volume::open(&reader)?;
        let part_name = image
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("system");
        vol.extract_all(part_name, &extract_dir, false)?;

        let entries = crate::repack::collect_entries_from_dir(
            &extract_dir,
            Some(&extract_dir.join("config")),
            part_name,
        )?;
        let out_path = out_opt.unwrap_or(image);
        let min_bytes = target_mb.map(|mb| mb * 1024 * 1024);
        build_ext4_image(&entries, part_name, out_path, min_bytes)
    })();

    let _ = fs::remove_dir_all(&work);
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::erofs::XattrEntry;
    use crate::sparse::ImageSource;

    #[test]
    fn build_ext4_roundtrips_with_ext4_reader() {
        let work = std::env::temp_dir().join(format!("opreker_ext4_build_{}", std::process::id()));
        let _ = fs::remove_dir_all(&work);
        fs::create_dir_all(&work).unwrap();

        let ctx = b"u:object_r:vendor_file:s0\0".to_vec();
        let entries = vec![
            ErofsBuildEntry {
                manifest: FileManifestEntry {
                    path: "etc".to_string(),
                    nid: 0,
                    mode: S_IFDIR | 0o755,
                    uid: 0,
                    gid: 0,
                    size: 0,
                    mtime: 10,
                    mtime_nsec: 0,
                    rdev: None,
                    symlink_target: None,
                    hardlink_target: None,
                    selinux_context: None,
                    capabilities_hex: None,
                    xattrs: vec![],
                },
                payload: ErofsPayload::None,
            },
            ErofsBuildEntry {
                manifest: FileManifestEntry {
                    path: "etc/hello.txt".to_string(),
                    nid: 0,
                    mode: S_IFREG | 0o644,
                    uid: 0,
                    gid: 0,
                    size: 11,
                    mtime: 10,
                    mtime_nsec: 0,
                    rdev: None,
                    symlink_target: None,
                    hardlink_target: None,
                    selinux_context: None,
                    capabilities_hex: None,
                    xattrs: vec![XattrEntry {
                        name: "security.selinux".to_string(),
                        value_hex: String::new(),
                        raw_value: ctx,
                    }],
                },
                payload: ErofsPayload::Bytes(b"hello ext4!".to_vec()),
            },
            ErofsBuildEntry {
                manifest: FileManifestEntry {
                    path: "bin_link".to_string(),
                    nid: 0,
                    mode: S_IFLNK | 0o777,
                    uid: 0,
                    gid: 0,
                    size: 0,
                    mtime: 10,
                    mtime_nsec: 0,
                    rdev: None,
                    symlink_target: Some("/system/bin/sh".to_string()),
                    hardlink_target: None,
                    selinux_context: None,
                    capabilities_hex: None,
                    xattrs: vec![],
                },
                payload: ErofsPayload::None,
            },
        ];

        let img = work.join("out.ext4.img");
        build_ext4_image(&entries, "vendor", &img, None).unwrap();

        let f = File::open(&img).unwrap();
        let src = ImageSource::open(&f).unwrap();
        let reader = crate::lp::PartitionReader::from_whole_image(&src);
        let vol = crate::ext4::Ext4Volume::open(&reader).unwrap();
        let unpacked = work.join("unpacked");
        vol.extract_all("vendor", &unpacked, false).unwrap();
        assert_eq!(
            fs::read(unpacked.join("etc/hello.txt")).unwrap(),
            b"hello ext4!"
        );
        #[cfg(unix)]
        assert_eq!(
            fs::read_link(unpacked.join("bin_link"))
                .unwrap()
                .to_string_lossy(),
            "/system/bin/sh"
        );

        let _ = fs::remove_dir_all(&work);
    }
}

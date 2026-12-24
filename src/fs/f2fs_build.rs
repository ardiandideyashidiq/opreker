use crate::erofs::FileManifestEntry;
use crate::erofs_build::{ErofsBuildEntry, ErofsPayload};
use anyhow::{Context, Result, bail};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::Path;
use tracing::info;

const BLOCK_SIZE: usize = 4096;
const BLOCKS_PER_SEG: usize = 512;
const F2FS_MAGIC: u32 = 0xF2F5_2010;
const NAT_ENTRY_SIZE: usize = 9;
const NAT_ENTRY_PER_BLOCK: usize = 455;
const ADDRS_PER_INODE: usize = 923;
const ADDRS_PER_BLOCK: usize = 1018;
const NIDS_PER_BLOCK: usize = 1018;

const NR_DENTRY_IN_BLOCK: usize = 214;
const DENTRY_BITMAP_OFF: usize = 0;
const DENTRY_ARRAY_OFF: usize = 30;
const DENTRY_SIZE: usize = 11;
const DENTRY_NAME_OFF: usize = DENTRY_ARRAY_OFF + NR_DENTRY_IN_BLOCK * DENTRY_SIZE; // 2384
const F2FS_SLOT_LEN: usize = 8;

use crate::util::posix::{S_IFDIR, S_IFLNK, S_IFMT, S_IFREG};

fn dir_file_type(mode: u16) -> u8 {
    match mode & S_IFMT {
        S_IFREG => 1,
        S_IFDIR => 2,
        S_IFLNK => 7,
        _ => 1,
    }
}

fn f2fs_dentry_hash(name: &[u8]) -> u32 {
    // Simple deterministic TEA-like / FNV hash for dentry slot.
    let mut h = 0x811c_9dc5u32;
    for &b in name {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

fn build_f2fs_dir_blocks(entries: &[(u32, u8, String)]) -> Vec<Vec<u8>> {
    let mut blocks = Vec::new();
    let mut blk = vec![0u8; BLOCK_SIZE];
    let mut slot = 0usize;

    for (ino, ftype, name) in entries {
        let nb = name.as_bytes();
        let slots = nb.len().div_ceil(F2FS_SLOT_LEN).max(1);
        if slot + slots > NR_DENTRY_IN_BLOCK {
            blocks.push(blk);
            blk = vec![0u8; BLOCK_SIZE];
            slot = 0;
        }
        let hash = f2fs_dentry_hash(nb);
        let d_off = DENTRY_ARRAY_OFF + slot * DENTRY_SIZE;
        blk[d_off..d_off + 4].copy_from_slice(&hash.to_le_bytes());
        blk[d_off + 4..d_off + 8].copy_from_slice(&ino.to_le_bytes());
        blk[d_off + 8..d_off + 10].copy_from_slice(&(nb.len() as u16).to_le_bytes());
        blk[d_off + 10] = *ftype;

        let n_off = DENTRY_NAME_OFF + slot * F2FS_SLOT_LEN;
        blk[n_off..n_off + nb.len()].copy_from_slice(nb);

        for s in 0..slots {
            let idx = slot + s;
            blk[DENTRY_BITMAP_OFF + idx / 8] |= 1 << (idx % 8);
        }
        slot += slots;
    }

    blocks.push(blk);
    blocks
}

fn write_node_footer(blk: &mut [u8], nid: u32, ino: u32, cp_ver: u64) {
    let f = BLOCK_SIZE - 24;
    blk[f..f + 4].copy_from_slice(&nid.to_le_bytes());
    blk[f + 4..f + 8].copy_from_slice(&ino.to_le_bytes());
    blk[f + 8..f + 12].copy_from_slice(&0u32.to_le_bytes());
    blk[f + 12..f + 20].copy_from_slice(&cp_ver.to_le_bytes());
    blk[f + 20..f + 24].copy_from_slice(&0u32.to_le_bytes());
}

/// Builds a pure Rust F2FS image from `ErofsBuildEntry` items.
pub fn build_f2fs_image(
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

    // Root ino = 3; others start at 4.
    let mut path_to_ino: HashMap<String, u32> = HashMap::new();
    let mut children_by_dir: BTreeMap<String, Vec<(u32, u8, String)>> = BTreeMap::new();
    let mut entry_by_ino: BTreeMap<u32, &ErofsBuildEntry> = BTreeMap::new();

    path_to_ino.insert(String::new(), 3);
    children_by_dir.insert(String::new(), Vec::new());

    let mut next_ino = 4u32;
    for e in entries {
        let p = e.manifest.path.trim_matches('/').to_string();
        if p.is_empty() {
            entry_by_ino.insert(3, e);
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

    let mut dir_blocks_map: HashMap<u32, Vec<Vec<u8>>> = HashMap::new();
    let mut main_blocks_est = 0usize;
    for (dir_path, kids) in &children_by_dir {
        let Some(&dir_ino) = path_to_ino.get(dir_path) else {
            continue;
        };
        let parent_path = Path::new(dir_path)
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let parent_ino = path_to_ino.get(&parent_path).copied().unwrap_or(3);
        let mut full_kids = Vec::with_capacity(kids.len() + 2);
        full_kids.push((dir_ino, 2, ".".to_string()));
        full_kids.push((parent_ino, 2, "..".to_string()));
        full_kids.extend(kids.iter().cloned());
        let blks = build_f2fs_dir_blocks(&full_kids);
        main_blocks_est += 1 + blks.len();
        dir_blocks_map.insert(dir_ino, blks);
    }

    for (&_ino, e) in &entry_by_ino {
        let ftype = e.manifest.mode & S_IFMT;
        if ftype == S_IFREG {
            let sz = match &e.payload {
                ErofsPayload::File(p) => fs::metadata(p)?.len(),
                ErofsPayload::Bytes(b) => b.len() as u64,
                ErofsPayload::None | ErofsPayload::VolumeNid(_) | ErofsPayload::VolumeRawNid(_) => {
                    0
                }
            };
            let nblks = sz.div_ceil(BLOCK_SIZE as u64) as usize;
            let extra_nodes = nblks
                .saturating_sub(ADDRS_PER_INODE)
                .div_ceil(ADDRS_PER_BLOCK)
                + 4;
            main_blocks_est += 1 + nblks + extra_nodes;
        } else if ftype == S_IFLNK {
            main_blocks_est += 2;
        }
    }

    // Metadata segment layout (1 segment = 512 blocks = 2 MiB):
    // seg 0: superblock (blk 0)
    // seg 1..3: cp (2 segs)
    // seg 3..5: sit (2 segs)
    // seg 5..7: nat (2 segs -> up to 512*455 = 232,960 nids)
    // seg 7..9: ssa (2 segs)
    // seg 9.. : main area
    let segment0_blkaddr = BLOCKS_PER_SEG;
    let cp_blkaddr = segment0_blkaddr;
    let sit_blkaddr = cp_blkaddr + 2 * BLOCKS_PER_SEG;
    let nat_blkaddr = sit_blkaddr + 2 * BLOCKS_PER_SEG;
    let ssa_blkaddr = nat_blkaddr + 2 * BLOCKS_PER_SEG;
    let main_blkaddr = ssa_blkaddr + 2 * BLOCKS_PER_SEG;

    let min_main_segs = main_blocks_est.div_ceil(BLOCKS_PER_SEG).max(2);
    let user_min_segs = min_size_bytes
        .unwrap_or(0)
        .div_ceil((BLOCKS_PER_SEG * BLOCK_SIZE) as u64) as usize;
    let total_segs = (9 + min_main_segs).max(user_min_segs).max(11);
    let segment_count_main = total_segs - 9;
    let total_blocks = total_segs * BLOCKS_PER_SEG;

    let mut image = vec![0u8; total_blocks * BLOCK_SIZE];
    let mut next_main_blk = main_blkaddr;
    let mut alloc_main = |count: usize| -> Result<u32> {
        if next_main_blk + count > total_blocks {
            bail!("f2fs allocator out of blocks");
        }
        let start = next_main_blk as u32;
        next_main_blk += count;
        Ok(start)
    };

    let mut nat_map: BTreeMap<u32, (u32, u32)> = BTreeMap::new(); // nid -> (ino, blkaddr)
    let mut next_extra_nid = next_ino;

    let mut all_inos: Vec<u32> = entry_by_ino.keys().copied().collect();
    if !entry_by_ino.contains_key(&3) {
        all_inos.insert(0, 3);
    }
    let valid_inode_count = all_inos.len() as u32;

    for ino in all_inos {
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
        let mut inode_blk = vec![0u8; BLOCK_SIZE];
        inode_blk[0..2].copy_from_slice(&manifest.mode.to_le_bytes());
        inode_blk[4..8].copy_from_slice(&manifest.uid.to_le_bytes());
        inode_blk[8..12].copy_from_slice(&manifest.gid.to_le_bytes());
        let links: u32 = if ftype == S_IFDIR { 2 } else { 1 };
        inode_blk[12..16].copy_from_slice(&links.to_le_bytes());
        inode_blk[48..56].copy_from_slice(&manifest.mtime.to_le_bytes());
        inode_blk[64..68].copy_from_slice(&manifest.mtime_nsec.to_le_bytes());

        let mut data_blk_addrs: Vec<u32> = Vec::new();
        let file_size: u64 = if ftype == S_IFDIR {
            let blks = dir_blocks_map.remove(&ino).unwrap_or_else(|| {
                build_f2fs_dir_blocks(&[(ino, 2, ".".to_string()), (3, 2, "..".to_string())])
            });
            let start = alloc_main(blks.len())?;
            for (i, b) in blks.iter().enumerate() {
                let off = (start as usize + i) * BLOCK_SIZE;
                image[off..off + BLOCK_SIZE].copy_from_slice(b);
                data_blk_addrs.push(start + i as u32);
            }
            (blks.len() * BLOCK_SIZE) as u64
        } else if ftype == S_IFLNK {
            let target = manifest.symlink_target.as_deref().unwrap_or("").as_bytes();
            if !target.is_empty() {
                let nblks = target.len().div_ceil(BLOCK_SIZE);
                let start = alloc_main(nblks)?;
                let off = start as usize * BLOCK_SIZE;
                image[off..off + target.len()].copy_from_slice(target);
                for i in 0..nblks {
                    data_blk_addrs.push(start + i as u32);
                }
            }
            target.len() as u64
        } else if ftype == S_IFREG {
            let data = match &entry_by_ino[&ino].payload {
                ErofsPayload::File(p) => fs::read(p)?,
                ErofsPayload::Bytes(b) => b.clone(),
                ErofsPayload::None | ErofsPayload::VolumeNid(_) | ErofsPayload::VolumeRawNid(_) => {
                    Vec::new()
                }
            };
            if !data.is_empty() {
                let nblks = data.len().div_ceil(BLOCK_SIZE);
                let start = alloc_main(nblks)?;
                let off = start as usize * BLOCK_SIZE;
                image[off..off + data.len()].copy_from_slice(&data);
                for i in 0..nblks {
                    data_blk_addrs.push(start + i as u32);
                }
            }
            data.len() as u64
        } else {
            0
        };

        inode_blk[16..24].copy_from_slice(&file_size.to_le_bytes());
        inode_blk[24..32].copy_from_slice(&((1 + data_blk_addrs.len()) as u64).to_le_bytes());

        // Write direct addresses in inode (`360..360+923*4`).
        let direct_take = data_blk_addrs.len().min(ADDRS_PER_INODE);
        for (i, &addr) in data_blk_addrs[..direct_take].iter().enumerate() {
            let off = 360 + i * 4;
            inode_blk[off..off + 4].copy_from_slice(&addr.to_le_bytes());
        }

        // Spill remaining addresses into direct node blocks (`i_nid[0..2]`) and indirect (`i_nid[2]`).
        let mut rem = &data_blk_addrs[direct_take..];
        let mut direct_node_nids = Vec::new();
        while !rem.is_empty() {
            let take = rem.len().min(ADDRS_PER_BLOCK);
            let dnid = next_extra_nid;
            next_extra_nid += 1;
            let mut dnode = vec![0u8; BLOCK_SIZE];
            for (i, &addr) in rem[..take].iter().enumerate() {
                let off = i * 4;
                dnode[off..off + 4].copy_from_slice(&addr.to_le_bytes());
            }
            write_node_footer(&mut dnode, dnid, ino, 1);
            let dnode_blk = alloc_main(1)?;
            let byte_off = dnode_blk as usize * BLOCK_SIZE;
            image[byte_off..byte_off + BLOCK_SIZE].copy_from_slice(&dnode);
            nat_map.insert(dnid, (ino, dnode_blk));
            direct_node_nids.push(dnid);
            rem = &rem[take..];
        }

        for (slot, &dnid) in direct_node_nids.iter().take(2).enumerate() {
            let off = 360 + ADDRS_PER_INODE * 4 + slot * 4;
            inode_blk[off..off + 4].copy_from_slice(&dnid.to_le_bytes());
        }
        if direct_node_nids.len() > 2 {
            let rest_nids = &direct_node_nids[2..];
            for (ind_slot, chunk) in rest_nids.chunks(NIDS_PER_BLOCK).take(2).enumerate() {
                let inid = next_extra_nid;
                next_extra_nid += 1;
                let mut inode_ptr = vec![0u8; BLOCK_SIZE];
                for (i, &dnid) in chunk.iter().enumerate() {
                    inode_ptr[i * 4..i * 4 + 4].copy_from_slice(&dnid.to_le_bytes());
                }
                write_node_footer(&mut inode_ptr, inid, ino, 1);
                let inid_blk = alloc_main(1)?;
                let byte_off = inid_blk as usize * BLOCK_SIZE;
                image[byte_off..byte_off + BLOCK_SIZE].copy_from_slice(&inode_ptr);
                nat_map.insert(inid, (ino, inid_blk));

                let off = 360 + ADDRS_PER_INODE * 4 + (2 + ind_slot) * 4;
                inode_blk[off..off + 4].copy_from_slice(&inid.to_le_bytes());
            }
        }

        write_node_footer(&mut inode_blk, ino, ino, 1);
        let ino_blk = alloc_main(1)?;
        let byte_off = ino_blk as usize * BLOCK_SIZE;
        image[byte_off..byte_off + BLOCK_SIZE].copy_from_slice(&inode_blk);
        nat_map.insert(ino, (ino, ino_blk));
    }

    // Write NAT entries.
    for (nid, (ino, blkaddr)) in &nat_map {
        let nat_blk_idx = *nid as usize / NAT_ENTRY_PER_BLOCK;
        let nat_entry_idx = *nid as usize % NAT_ENTRY_PER_BLOCK;
        let seg_idx = nat_blk_idx / BLOCKS_PER_SEG;
        let seg_off = nat_blk_idx % BLOCKS_PER_SEG;
        let phys_nat_blk = nat_blkaddr + (seg_idx * 2) * BLOCKS_PER_SEG + seg_off;
        if phys_nat_blk >= ssa_blkaddr {
            bail!("NAT overflow");
        }
        let off = phys_nat_blk * BLOCK_SIZE + nat_entry_idx * NAT_ENTRY_SIZE;
        image[off] = 0; // version
        image[off + 1..off + 5].copy_from_slice(&ino.to_le_bytes());
        image[off + 5..off + 9].copy_from_slice(&blkaddr.to_le_bytes());
    }

    // Write Checkpoint at cp_blkaddr (pack 1 & pack 2).
    let valid_block_count = (next_main_blk - main_blkaddr) as u64;
    let mut cp = vec![0u8; BLOCK_SIZE];
    cp[0..8].copy_from_slice(&1u64.to_le_bytes()); // checkpoint_ver
    cp[16..24].copy_from_slice(&valid_block_count.to_le_bytes());
    cp[44..48].copy_from_slice(&valid_inode_count.to_le_bytes());
    cp[56..60].copy_from_slice(&2u32.to_le_bytes()); // cp_pack_total_block_count
    cp[64..68].copy_from_slice(&1u32.to_le_bytes()); // ckpt_flags = CP_UMOUNT_FLAG
    image[cp_blkaddr * BLOCK_SIZE..(cp_blkaddr + 1) * BLOCK_SIZE].copy_from_slice(&cp);

    // Write Superblock at offset 1024 (and backup at 1024 + 4096).
    let mut sb = vec![0u8; BLOCK_SIZE - 1024];
    sb[0..4].copy_from_slice(&F2FS_MAGIC.to_le_bytes());
    sb[4..6].copy_from_slice(&1u16.to_le_bytes()); // major_ver
    sb[6..8].copy_from_slice(&16u16.to_le_bytes()); // minor_ver
    sb[8..12].copy_from_slice(&9u32.to_le_bytes()); // log_sectorsize
    sb[12..16].copy_from_slice(&3u32.to_le_bytes()); // log_sectors_per_block
    sb[16..20].copy_from_slice(&12u32.to_le_bytes()); // log_blocksize
    sb[20..24].copy_from_slice(&9u32.to_le_bytes()); // log_blocks_per_seg
    sb[24..28].copy_from_slice(&1u32.to_le_bytes()); // segs_per_sec
    sb[28..32].copy_from_slice(&1u32.to_le_bytes()); // secs_per_zone
    sb[36..44].copy_from_slice(&(total_blocks as u64).to_le_bytes());
    sb[44..48].copy_from_slice(&(segment_count_main as u32).to_le_bytes()); // section_count
    sb[48..52].copy_from_slice(&((total_segs - 1) as u32).to_le_bytes()); // segment_count
    sb[52..56].copy_from_slice(&2u32.to_le_bytes()); // segment_count_ckpt
    sb[56..60].copy_from_slice(&2u32.to_le_bytes()); // segment_count_sit
    sb[60..64].copy_from_slice(&2u32.to_le_bytes()); // segment_count_nat
    sb[64..68].copy_from_slice(&2u32.to_le_bytes()); // segment_count_ssa
    sb[68..72].copy_from_slice(&(segment_count_main as u32).to_le_bytes());
    sb[72..76].copy_from_slice(&(segment0_blkaddr as u32).to_le_bytes());
    sb[76..80].copy_from_slice(&(cp_blkaddr as u32).to_le_bytes());
    sb[80..84].copy_from_slice(&(sit_blkaddr as u32).to_le_bytes());
    sb[84..88].copy_from_slice(&(nat_blkaddr as u32).to_le_bytes());
    sb[88..92].copy_from_slice(&(ssa_blkaddr as u32).to_le_bytes());
    sb[92..96].copy_from_slice(&(main_blkaddr as u32).to_le_bytes());
    sb[96..100].copy_from_slice(&3u32.to_le_bytes()); // root_ino
    sb[100..104].copy_from_slice(&1u32.to_le_bytes()); // node_ino
    sb[104..108].copy_from_slice(&2u32.to_le_bytes()); // meta_ino
    for (i, ch) in volume_name.encode_utf16().take(512).enumerate() {
        let off = 120 + i * 2;
        sb[off..off + 2].copy_from_slice(&ch.to_le_bytes());
    }
    image[1024..BLOCK_SIZE].copy_from_slice(&sb);
    image[BLOCK_SIZE + 1024..2 * BLOCK_SIZE].copy_from_slice(&sb);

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
        "f2fs.build.complete"
    );
    Ok(final_size)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sparse::ImageSource;

    #[test]
    fn build_f2fs_roundtrips_with_f2fs_reader() {
        let work = std::env::temp_dir().join(format!("opreker_f2fs_build_{}", std::process::id()));
        let _ = fs::remove_dir_all(&work);
        fs::create_dir_all(&work).unwrap();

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
                    xattrs: vec![],
                },
                payload: ErofsPayload::Bytes(b"hello f2fs!".to_vec()),
            },
            ErofsBuildEntry {
                manifest: FileManifestEntry {
                    path: "sh_link".to_string(),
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

        let img = work.join("out.f2fs.img");
        build_f2fs_image(&entries, "vendor", &img, None).unwrap();

        let f = File::open(&img).unwrap();
        let src = ImageSource::open(&f).unwrap();
        let reader = crate::lp::PartitionReader::from_whole_image(&src);
        let vol = crate::f2fs::F2fsVolume::open(&reader).unwrap();
        let unpacked = work.join("unpacked");
        vol.extract_all("vendor", &unpacked).unwrap();
        assert_eq!(
            fs::read(unpacked.join("etc/hello.txt")).unwrap(),
            b"hello f2fs!"
        );
        #[cfg(unix)]
        assert_eq!(
            fs::read_link(unpacked.join("sh_link"))
                .unwrap()
                .to_string_lossy(),
            "/system/bin/sh"
        );

        let _ = fs::remove_dir_all(&work);
    }
}

use crate::erofs::FileManifestEntry;
use crate::lp::PartitionReader;
use crate::sparse::{ImageSource, read_u16_le, read_u32_le, read_u64_le};
use anyhow::{Result, bail};
use serde::Serialize;
use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use tracing::info;

pub const F2FS_SUPER_OFFSET: u64 = 1024;
pub const F2FS_SUPER_MAGIC: u32 = 0xF2F5_2010;

const F2FS_FEATURE_EXTRA_ATTR: u32 = 0x0008;
const F2FS_FEATURE_FLEXIBLE_INLINE_XATTR: u32 = 0x0040;

const F2FS_INLINE_XATTR: u8 = 0x01;
const F2FS_INLINE_DATA: u8 = 0x02;
const F2FS_INLINE_DENTRY: u8 = 0x04;

const CP_LARGE_NAT_BITMAP_FLAG: u32 = 0x0000_0400;

const NAT_ENTRY_SIZE: usize = 9;
const NAT_ENTRY_PER_BLOCK: u32 = 455; // 4096 / 9
const ADDRS_PER_BLOCK: usize = 1018; // (4096 - 24) / 4
const NIDS_PER_BLOCK: usize = 1018;
const NODE_FOOTER_SIZE: usize = 24;
const DEF_NIDS_PER_INODE: usize = 5;

const NR_DENTRY_IN_BLOCK: usize = 214;
const SIZE_OF_DENTRY_BITMAP: usize = 27;
const SIZE_OF_RESERVED: usize = 3;
const SIZE_OF_DIR_ENTRY: usize = 11;
const F2FS_SLOT_LEN: usize = 8;

const S_IFMT: u16 = 0o170000;
const S_IFLNK: u16 = 0o120000;
const S_IFREG: u16 = 0o100000;
const S_IFDIR: u16 = 0o040000;

const F2FS_FT_REG_FILE: u8 = 1;
const F2FS_FT_DIR: u8 = 2;
const F2FS_FT_SYMLINK: u8 = 7;

#[derive(Debug, Clone, Serialize)]
pub struct F2fsInfo {
    pub volume_name: String,
    pub major_ver: u16,
    pub minor_ver: u16,
    pub block_size: usize,
    pub block_count: u64,
    pub root_ino: u32,
    pub feature: u32,
    pub checkpoint_ver: u64,
    pub valid_inode_count: u32,
}

pub struct F2fsVolume<'a> {
    reader: &'a PartitionReader<'a>,
    pub info: F2fsInfo,
    blocks_per_seg: u32,
    nat_blkaddr: u32,
    nat_bitmap: Vec<u8>,
}

struct F2fsInode {
    mode: u16,
    inline_flags: u8,
    uid: u32,
    gid: u32,
    size: u64,
    mtime: u64,
    mtime_nsec: u32,
    addr_start: usize,
    addr_end: usize,
    i_nid: [u32; DEF_NIDS_PER_INODE],
    block_buf: Vec<u8>,
}

fn decode_utf16le_name(bytes: &[u8]) -> String {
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

impl<'a> F2fsVolume<'a> {
    pub fn open(reader: &'a PartitionReader<'a>) -> Result<Self> {
        let mut sb = [0u8; 4096];
        reader.read_at(F2FS_SUPER_OFFSET, &mut sb[..2200])?;
        let magic = read_u32_le(&sb, 0);
        if magic != F2FS_SUPER_MAGIC {
            bail!("invalid F2FS superblock magic: 0x{magic:08x}");
        }

        let major_ver = read_u16_le(&sb, 4);
        let minor_ver = read_u16_le(&sb, 6);
        let log_blocksize = read_u32_le(&sb, 16);
        let block_size = 1usize << log_blocksize;
        if block_size != 4096 {
            bail!("unsupported F2FS block size {block_size} (expected 4096)");
        }
        let log_blocks_per_seg = read_u32_le(&sb, 20);
        let blocks_per_seg = 1u32 << log_blocks_per_seg;
        let block_count = read_u64_le(&sb, 36);
        let cp_blkaddr = read_u32_le(&sb, 76);
        let nat_blkaddr = read_u32_le(&sb, 84);
        let root_ino = read_u32_le(&sb, 96);
        let volume_name = decode_utf16le_name(&sb[124..1148]);
        let cp_payload = read_u32_le(&sb, 1664);
        let feature = read_u32_le(&sb, 2180);

        // Select newest checkpoint pack (pack 0 vs pack 1).
        let mut best_cp: Option<(u64, Vec<u8>)> = None;
        for pack in 0..2u32 {
            let blk = cp_blkaddr + pack * blocks_per_seg;
            let mut cp_buf = vec![0u8; block_size];
            if reader
                .read_at(blk as u64 * block_size as u64, &mut cp_buf)
                .is_ok()
            {
                let ver = read_u64_le(&cp_buf, 0);
                if best_cp.as_ref().is_none_or(|(bv, _)| ver > *bv) {
                    best_cp = Some((ver, cp_buf));
                }
            }
        }
        let (checkpoint_ver, cp_buf) =
            best_cp.ok_or_else(|| anyhow::anyhow!("failed to read F2FS checkpoint"))?;

        let ckpt_flags = read_u32_le(&cp_buf, 72);
        let valid_inode_count = read_u32_le(&cp_buf, 88);
        let sit_ver_bitmap_bytesize = read_u32_le(&cp_buf, 96) as usize;
        let nat_ver_bitmap_bytesize = read_u32_le(&cp_buf, 104) as usize;

        let mut nat_bitmap_off = 192 + sit_ver_bitmap_bytesize;
        if (ckpt_flags & CP_LARGE_NAT_BITMAP_FLAG) != 0 && cp_payload > 0 {
            // Large NAT bitmap starts after sit_ver_bitmap (or at offset 192 + sit) across cp_payload.
            nat_bitmap_off = 192 + sit_ver_bitmap_bytesize;
        }
        let nat_bitmap = if nat_bitmap_off + nat_ver_bitmap_bytesize <= cp_buf.len() {
            cp_buf[nat_bitmap_off..nat_bitmap_off + nat_ver_bitmap_bytesize].to_vec()
        } else {
            Vec::new()
        };

        Ok(Self {
            reader,
            info: F2fsInfo {
                volume_name,
                major_ver,
                minor_ver,
                block_size,
                block_count,
                root_ino,
                feature,
                checkpoint_ver,
                valid_inode_count,
            },
            blocks_per_seg,
            nat_blkaddr,
            nat_bitmap,
        })
    }

    fn read_block(&self, blkaddr: u32, buf: &mut [u8]) -> Result<()> {
        self.reader
            .read_at(blkaddr as u64 * self.info.block_size as u64, buf)
    }

    fn nat_lookup(&self, nid: u32) -> Result<Option<u32>> {
        if nid == 0 {
            return Ok(None);
        }
        let nat_blk_idx = nid / NAT_ENTRY_PER_BLOCK;
        let nat_entry_idx = (nid % NAT_ENTRY_PER_BLOCK) as usize;
        let seg_idx = nat_blk_idx / self.blocks_per_seg;
        let seg_off = nat_blk_idx % self.blocks_per_seg;

        let byte_idx = (nat_blk_idx / 8) as usize;
        let bit_idx = 7 - (nat_blk_idx % 8);
        let set_bit = if let Some(&b) = self.nat_bitmap.get(byte_idx) {
            ((b >> bit_idx) & 1) as u32
        } else {
            0
        };

        let phys_nat_blk =
            self.nat_blkaddr + (seg_idx * 2 + set_bit) * self.blocks_per_seg + seg_off;
        let mut nat_blk = [0u8; 4096];
        self.read_block(phys_nat_blk, &mut nat_blk)?;
        let off = nat_entry_idx * NAT_ENTRY_SIZE;
        let block_addr = read_u32_le(&nat_blk, off + 5);
        if block_addr == 0 || block_addr == u32::MAX {
            Ok(None)
        } else {
            Ok(Some(block_addr))
        }
    }

    fn read_inode(&self, nid: u32) -> Result<F2fsInode> {
        let blkaddr = self
            .nat_lookup(nid)?
            .ok_or_else(|| anyhow::anyhow!("missing NAT entry for F2FS nid {nid}"))?;
        let mut blk = vec![0u8; self.info.block_size];
        self.read_block(blkaddr, &mut blk)?;

        let mode = read_u16_le(&blk, 0);
        let inline_flags = blk[3];
        let uid = read_u32_le(&blk, 4);
        let gid = read_u32_le(&blk, 8);
        let size = read_u64_le(&blk, 16);
        let mtime = read_u64_le(&blk, 48);
        let mtime_nsec = read_u32_le(&blk, 64);

        let extra_isize = if (self.info.feature & F2FS_FEATURE_EXTRA_ATTR) != 0 {
            let ex = read_u16_le(&blk, 360) as usize;
            if ex <= 256 && ex.is_multiple_of(4) {
                ex
            } else {
                0
            }
        } else {
            0
        };
        let inline_xattr_bytes = if (inline_flags & F2FS_INLINE_XATTR) != 0 {
            if (self.info.feature & F2FS_FEATURE_FLEXIBLE_INLINE_XATTR) != 0 {
                (read_u16_le(&blk, 362) as usize) * 4
            } else {
                200
            }
        } else {
            0
        };

        let addr_start = 360 + extra_isize;
        let nids_off = self.info.block_size - NODE_FOOTER_SIZE - DEF_NIDS_PER_INODE * 4;
        let addr_end = nids_off.saturating_sub(inline_xattr_bytes);

        let mut i_nid = [0u32; DEF_NIDS_PER_INODE];
        for (i, slot) in i_nid.iter_mut().enumerate() {
            *slot = read_u32_le(&blk, nids_off + i * 4);
        }

        Ok(F2fsInode {
            mode,
            inline_flags,
            uid,
            gid,
            size,
            mtime,
            mtime_nsec,
            addr_start,
            addr_end,
            i_nid,
            block_buf: blk,
        })
    }

    fn push_data_block(&self, blkaddr: u32, out: &mut Vec<u8>, rem: &mut usize) -> Result<()> {
        let take = (*rem).min(self.info.block_size);
        if take == 0 {
            return Ok(());
        }
        if blkaddr == 0 || blkaddr == u32::MAX {
            out.resize(out.len() + take, 0);
        } else {
            let mut tmp = [0u8; 4096];
            self.read_block(blkaddr, &mut tmp)?;
            out.extend_from_slice(&tmp[..take]);
        }
        *rem -= take;
        Ok(())
    }

    fn read_inode_data(&self, inode: &F2fsInode) -> Result<Vec<u8>> {
        let size = inode.size as usize;
        if size == 0 {
            return Ok(Vec::new());
        }
        if (inode.inline_flags & F2FS_INLINE_DATA) != 0 {
            let start = inode.addr_start + 4;
            let avail = inode.addr_end.saturating_sub(start);
            let take = size.min(avail);
            return Ok(inode.block_buf[start..start + take].to_vec());
        }

        let total_blocks = size.div_ceil(self.info.block_size);
        let mut out = Vec::with_capacity(size);
        let mut rem = size;

        // Direct blocks in inode i_addr[]
        let direct_slots = (inode.addr_end.saturating_sub(inode.addr_start)) / 4;
        for i in 0..direct_slots.min(total_blocks) {
            let blkaddr = read_u32_le(&inode.block_buf, inode.addr_start + i * 4);
            self.push_data_block(blkaddr, &mut out, &mut rem)?;
        }

        // Direct node blocks (i_nid[0], i_nid[1])
        for &dnid in &inode.i_nid[0..2] {
            if rem == 0 {
                break;
            }
            if dnid == 0 {
                let skip = (ADDRS_PER_BLOCK * self.info.block_size).min(rem);
                out.resize(out.len() + skip, 0);
                rem -= skip;
                continue;
            }
            if let Some(d_blk) = self.nat_lookup(dnid)? {
                let mut node_buf = [0u8; 4096];
                self.read_block(d_blk, &mut node_buf)?;
                for i in 0..ADDRS_PER_BLOCK {
                    if rem == 0 {
                        break;
                    }
                    self.push_data_block(read_u32_le(&node_buf, i * 4), &mut out, &mut rem)?;
                }
            }
        }

        // Indirect node blocks (i_nid[2], i_nid[3])
        for &inid in &inode.i_nid[2..4] {
            if rem == 0 {
                break;
            }
            if inid == 0 {
                continue;
            }
            if let Some(i_blk) = self.nat_lookup(inid)? {
                let mut ind_buf = [0u8; 4096];
                self.read_block(i_blk, &mut ind_buf)?;
                for j in 0..NIDS_PER_BLOCK {
                    if rem == 0 {
                        break;
                    }
                    let dnid = read_u32_le(&ind_buf, j * 4);
                    if dnid == 0 {
                        let skip = (ADDRS_PER_BLOCK * self.info.block_size).min(rem);
                        out.resize(out.len() + skip, 0);
                        rem -= skip;
                        continue;
                    }
                    if let Some(d_blk) = self.nat_lookup(dnid)? {
                        let mut node_buf = [0u8; 4096];
                        self.read_block(d_blk, &mut node_buf)?;
                        for k in 0..ADDRS_PER_BLOCK {
                            if rem == 0 {
                                break;
                            }
                            self.push_data_block(
                                read_u32_le(&node_buf, k * 4),
                                &mut out,
                                &mut rem,
                            )?;
                        }
                    }
                }
            }
        }

        // Double-indirect node block (i_nid[4])
        if rem > 0
            && inode.i_nid[4] != 0
            && let Some(di_blk) = self.nat_lookup(inode.i_nid[4])?
        {
            let mut di_buf = [0u8; 4096];
            self.read_block(di_blk, &mut di_buf)?;
            for a in 0..NIDS_PER_BLOCK {
                if rem == 0 {
                    break;
                }
                let inid = read_u32_le(&di_buf, a * 4);
                if inid == 0 {
                    continue;
                }
                if let Some(i_blk) = self.nat_lookup(inid)? {
                    let mut ind_buf = [0u8; 4096];
                    self.read_block(i_blk, &mut ind_buf)?;
                    for j in 0..NIDS_PER_BLOCK {
                        if rem == 0 {
                            break;
                        }
                        let dnid = read_u32_le(&ind_buf, j * 4);
                        if let Some(d_blk) = if dnid != 0 {
                            self.nat_lookup(dnid)?
                        } else {
                            None
                        } {
                            let mut node_buf = [0u8; 4096];
                            self.read_block(d_blk, &mut node_buf)?;
                            for k in 0..ADDRS_PER_BLOCK {
                                if rem == 0 {
                                    break;
                                }
                                self.push_data_block(
                                    read_u32_le(&node_buf, k * 4),
                                    &mut out,
                                    &mut rem,
                                )?;
                            }
                        }
                    }
                }
            }
        }

        Ok(out)
    }

    fn parse_dentry_region(
        region: &[u8],
        nr_dentry: usize,
        bitmap_size: usize,
        dentry_off: usize,
        names_off: usize,
        out: &mut Vec<(String, u32, u8)>,
    ) {
        let mut bit_idx = 0usize;
        while bit_idx < nr_dentry {
            if bit_idx / 8 >= bitmap_size || (region[bit_idx / 8] & (1 << (bit_idx % 8))) == 0 {
                bit_idx += 1;
                continue;
            }
            let e_off = dentry_off + bit_idx * SIZE_OF_DIR_ENTRY;
            if e_off + SIZE_OF_DIR_ENTRY > region.len() {
                break;
            }
            let ino = read_u32_le(region, e_off + 4);
            let name_len = read_u16_le(region, e_off + 8) as usize;
            let file_type = region[e_off + 10];
            let slots = name_len.div_ceil(F2FS_SLOT_LEN).max(1);
            let n_start = names_off + bit_idx * F2FS_SLOT_LEN;
            if n_start + name_len <= region.len() && name_len > 0 {
                let name =
                    String::from_utf8_lossy(&region[n_start..n_start + name_len]).into_owned();
                if name != "." && name != ".." {
                    out.push((name, ino, file_type));
                }
            }
            bit_idx += slots;
        }
    }

    fn read_dir_entries(&self, inode: &F2fsInode) -> Result<Vec<(String, u32, u8)>> {
        let mut out = Vec::new();
        if (inode.inline_flags & F2FS_INLINE_DENTRY) != 0 {
            let start = inode.addr_start + 4;
            if inode.addr_end > start {
                let region = &inode.block_buf[start..inode.addr_end];
                let max_inline = region.len();
                let nr_dentry = (8 * max_inline) / ((SIZE_OF_DIR_ENTRY + F2FS_SLOT_LEN) * 8 + 1);
                let bitmap_size = nr_dentry.div_ceil(8);
                let reserved =
                    max_inline - bitmap_size - (SIZE_OF_DIR_ENTRY + F2FS_SLOT_LEN) * nr_dentry;
                let dentry_off = bitmap_size + reserved;
                let names_off = dentry_off + nr_dentry * SIZE_OF_DIR_ENTRY;
                Self::parse_dentry_region(
                    region,
                    nr_dentry,
                    bitmap_size,
                    dentry_off,
                    names_off,
                    &mut out,
                );
            }
            return Ok(out);
        }

        // Regular dentry blocks
        let saved_size = inode.size;
        let _ = saved_size;
        let data = self.read_inode_data(inode)?;
        for blk in data.chunks_exact(self.info.block_size) {
            let dentry_off = SIZE_OF_DENTRY_BITMAP + SIZE_OF_RESERVED;
            let names_off = dentry_off + NR_DENTRY_IN_BLOCK * SIZE_OF_DIR_ENTRY;
            Self::parse_dentry_region(
                blk,
                NR_DENTRY_IN_BLOCK,
                SIZE_OF_DENTRY_BITMAP,
                dentry_off,
                names_off,
                &mut out,
            );
        }
        Ok(out)
    }

    pub fn extract_all(&self, part_name: &str, out_dir: &Path) -> Result<Vec<FileManifestEntry>> {
        fs::create_dir_all(out_dir)?;
        let mut manifests = Vec::new();
        let mut visited_dirs = BTreeSet::new();
        let mut seen_inos: HashMap<u32, String> = HashMap::new();

        self.extract_dir_recursive(
            self.info.root_ino,
            "",
            out_dir,
            &mut manifests,
            &mut visited_dirs,
            &mut seen_inos,
        )?;
        info!(
            partition = part_name,
            entries = manifests.len(),
            "f2fs.extracted"
        );
        Ok(manifests)
    }

    fn extract_dir_recursive(
        &self,
        ino: u32,
        rel_path: &str,
        out_dir: &Path,
        manifests: &mut Vec<FileManifestEntry>,
        visited_dirs: &mut BTreeSet<u32>,
        seen_inos: &mut HashMap<u32, String>,
    ) -> Result<()> {
        if !visited_dirs.insert(ino) {
            return Ok(());
        }
        let inode = self.read_inode(ino)?;
        let dst_dir = if rel_path.is_empty() {
            out_dir.to_path_buf()
        } else {
            out_dir.join(rel_path)
        };
        fs::create_dir_all(&dst_dir)?;
        manifests.push(FileManifestEntry {
            path: rel_path.to_string(),
            nid: ino as u64,
            mode: inode.mode,
            uid: inode.uid,
            gid: inode.gid,
            size: 0,
            mtime: inode.mtime,
            mtime_nsec: inode.mtime_nsec,
            rdev: None,
            symlink_target: None,
            hardlink_target: None,
            selinux_context: None,
            capabilities_hex: None,
            xattrs: Vec::new(),
        });

        let entries = self.read_dir_entries(&inode)?;
        for (name, child_ino, ftype) in entries {
            let child_rel = if rel_path.is_empty() {
                name
            } else {
                format!("{rel_path}/{name}")
            };
            if ftype == F2FS_FT_DIR {
                self.extract_dir_recursive(
                    child_ino,
                    &child_rel,
                    out_dir,
                    manifests,
                    visited_dirs,
                    seen_inos,
                )?;
                continue;
            }

            let child_inode = self.read_inode(child_ino)?;
            let child_dst = out_dir.join(&child_rel);
            let mode_type = child_inode.mode & S_IFMT;
            if ftype == F2FS_FT_SYMLINK || mode_type == S_IFLNK {
                let data = self.read_inode_data(&child_inode)?;
                let target = String::from_utf8_lossy(&data).into_owned();
                let _ = fs::remove_file(&child_dst);
                std::os::unix::fs::symlink(&target, &child_dst)?;
                manifests.push(FileManifestEntry {
                    path: child_rel,
                    nid: child_ino as u64,
                    mode: child_inode.mode,
                    uid: child_inode.uid,
                    gid: child_inode.gid,
                    size: child_inode.size,
                    mtime: child_inode.mtime,
                    mtime_nsec: child_inode.mtime_nsec,
                    rdev: None,
                    symlink_target: Some(target),
                    hardlink_target: None,
                    selinux_context: None,
                    capabilities_hex: None,
                    xattrs: Vec::new(),
                });
            } else if ftype == F2FS_FT_REG_FILE || mode_type == S_IFREG {
                let mut hardlink_target = None;
                if let Some(first_path) = seen_inos.get(&child_ino) {
                    let _ = fs::remove_file(&child_dst);
                    fs::hard_link(out_dir.join(first_path), &child_dst)?;
                    hardlink_target = Some(first_path.clone());
                } else {
                    let data = self.read_inode_data(&child_inode)?;
                    let mut f = File::create(&child_dst)?;
                    f.write_all(&data)?;
                    let _ = fs::set_permissions(
                        &child_dst,
                        fs::Permissions::from_mode((child_inode.mode & 0o7777) as u32),
                    );
                    seen_inos.insert(child_ino, child_rel.clone());
                }
                manifests.push(FileManifestEntry {
                    path: child_rel,
                    nid: child_ino as u64,
                    mode: child_inode.mode,
                    uid: child_inode.uid,
                    gid: child_inode.gid,
                    size: child_inode.size,
                    mtime: child_inode.mtime,
                    mtime_nsec: child_inode.mtime_nsec,
                    rdev: None,
                    symlink_target: None,
                    hardlink_target,
                    selinux_context: None,
                    capabilities_hex: None,
                    xattrs: Vec::new(),
                });
            }
        }
        Ok(())
    }
}

pub fn inspect_f2fs(src: &ImageSource) -> Result<serde_json::Value> {
    let reader = PartitionReader::from_whole_image(src);
    let vol = F2fsVolume::open(&reader)?;
    serde_json::to_value(vol.info).map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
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
    fn f2fs_inspect_and_unpack_real_mkfs_image() {
        let work = temp_work("opreker_f2fs_test");
        let root_dir = work.join("root");
        fs::create_dir_all(root_dir.join("etc")).unwrap();
        fs::write(root_dir.join("etc/hello.txt"), b"f2fs-hello-inline").unwrap();
        let big = vec![0x5Au8; 64 * 1024];
        fs::write(root_dir.join("etc/big.bin"), &big).unwrap();

        let img = work.join("test_f2fs.img");
        let f = File::create(&img).unwrap();
        f.set_len(64 * 1024 * 1024).unwrap();
        let st = Command::new("mkfs.f2fs")
            .args([
                "-f",
                "-l",
                "testf2fs",
                "-O",
                "extra_attr,flexible_inline_xattr",
                "-s",
                "1",
            ])
            .arg(&img)
            .status();
        // mkfs.f2fs doesn't take a source dir directly without sload.f2fs; verify open & inspect on real mkfs.f2fs image.
        let Ok(status) = st else {
            let _ = fs::remove_dir_all(&work);
            return;
        };
        assert!(status.success(), "mkfs.f2fs failed");

        let file = File::open(&img).unwrap();
        let src = ImageSource::open(&file).unwrap();
        let reader = PartitionReader::from_whole_image(&src);
        let vol = F2fsVolume::open(&reader).unwrap();
        assert_eq!(vol.info.volume_name, "testf2fs");
        assert_eq!(vol.info.block_size, 4096);

        let out = work.join("extracted");
        let manifests = vol.extract_all("testf2fs", &out).unwrap();
        assert!(!manifests.is_empty());
        let _ = fs::remove_dir_all(&work);
    }
}

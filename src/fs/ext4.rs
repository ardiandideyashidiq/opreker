use crate::erofs::{FileManifestEntry, XattrEntry};
use crate::format::EXT4_SUPER_MAGIC;
use crate::lp::PartitionReader;
use crate::sparse::{ImageSource, read_u16_le, read_u32_le};
use anyhow::{Context, Result, anyhow, bail};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tracing::info;

const EXT4_SUPER_OFFSET: u64 = 1024;
const EXT4_FEATURE_INCOMPAT_64BIT: u32 = 0x80;
const EXT4_INODE_FLAG_EXTENTS: u32 = 0x0008_0000;
const EXT4_INODE_FLAG_INLINE_DATA: u32 = 0x1000_0000;
const EXT4_EXTENT_MAGIC: u16 = 0xF30A;
const EXT4_XATTR_MAGIC: u32 = 0xEA02_0000;

const S_IFMT: u16 = 0o170000;
const S_IFSOCK: u16 = 0o140000;
const S_IFLNK: u16 = 0o120000;
const S_IFREG: u16 = 0o100000;
const S_IFBLK: u16 = 0o060000;
const S_IFDIR: u16 = 0o040000;
const S_IFCHR: u16 = 0o020000;
const S_IFIFO: u16 = 0o010000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ext4SuperblockInfo {
    pub format: String,
    pub block_size: u32,
    pub blocks_count: u64,
    pub inodes_count: u32,
    pub free_blocks_count: u64,
    pub free_inodes_count: u32,
    pub first_data_block: u32,
    pub blocks_per_group: u32,
    pub inodes_per_group: u32,
    pub inode_size: u16,
    pub desc_size: u16,
    pub group_count: u64,
    pub feature_compat: u32,
    pub feature_incompat: u32,
    pub feature_ro_compat: u32,
    pub uuid: String,
    pub volume_name: String,
    pub journal_inode: u32,
    pub state: u16,
    pub rev_level: u32,
    pub creator_os: u32,
    pub last_mount_time: u32,
    pub write_time: u32,
}

#[derive(Debug, Clone, Copy)]
struct Ext4GroupDesc {
    inode_table: u64,
}

#[derive(Debug, Clone)]
struct Ext4Inode {
    ino: u32,
    mode: u16,
    uid: u32,
    gid: u32,
    size: u64,
    mtime: u64,
    mtime_nsec: u32,
    nlink: u16,
    blocks_512: u64,
    flags: u32,
    file_acl: u64,
    block: [u8; 60],
    raw: Vec<u8>,
    extra_isize: u16,
}

#[derive(Debug, Clone)]
struct DiscoveredExt4Entry {
    rel_path: String,
    inode: Ext4Inode,
    xattrs: Vec<XattrEntry>,
    hardlink_target: Option<String>,
}

pub struct Ext4Volume<'a> {
    reader: &'a PartitionReader<'a>,
    pub sb: Ext4SuperblockInfo,
    groups: Vec<Ext4GroupDesc>,
}

fn hex_string(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    hex_string(bytes)
}

fn uuid_string(b: &[u8]) -> String {
    if b.len() < 16 {
        return String::new();
    }
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

fn cstr_bytes(buf: &[u8]) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

fn ext4_prefix(index: u8) -> Option<&'static str> {
    match index {
        0 => Some(""),
        1 => Some("user."),
        2 => Some("system.posix_acl_access"),
        3 => Some("system.posix_acl_default"),
        4 => Some("trusted."),
        5 => Some("lustre."),
        6 => Some("security."),
        7 => Some("system."),
        _ => None,
    }
}

impl<'a> Ext4Volume<'a> {
    pub fn open(reader: &'a PartitionReader<'a>) -> Result<Self> {
        let mut sb_buf = [0u8; 1024];
        reader.read_at(EXT4_SUPER_OFFSET, &mut sb_buf)?;
        let magic = read_u16_le(&sb_buf, 0x38);
        if magic != EXT4_SUPER_MAGIC {
            bail!("invalid ext4 superblock magic: 0x{magic:04x}");
        }
        let inodes_count = read_u32_le(&sb_buf, 0);
        let blocks_lo = read_u32_le(&sb_buf, 4) as u64;
        let first_data_block = read_u32_le(&sb_buf, 0x14);
        let log_block_size = read_u32_le(&sb_buf, 0x18);
        if log_block_size > 6 {
            bail!("unsupported ext4 log_block_size {log_block_size}");
        }
        let block_size = 1024u32 << log_block_size;
        let blocks_per_group = read_u32_le(&sb_buf, 0x20);
        let inodes_per_group = read_u32_le(&sb_buf, 0x28);
        let rev_level = read_u32_le(&sb_buf, 0x4c);
        let inode_size = if rev_level == 0 {
            128
        } else {
            read_u16_le(&sb_buf, 0x58)
        };
        if inode_size < 128 || (inode_size as u32) > block_size {
            bail!("invalid ext4 inode size {inode_size}");
        }
        let feature_compat = read_u32_le(&sb_buf, 0x5c);
        let feature_incompat = read_u32_le(&sb_buf, 0x60);
        let feature_ro_compat = read_u32_le(&sb_buf, 0x64);
        let blocks_hi = if (feature_incompat & EXT4_FEATURE_INCOMPAT_64BIT) != 0 {
            read_u32_le(&sb_buf, 0x150) as u64
        } else {
            0
        };
        let blocks_count = blocks_lo | (blocks_hi << 32);
        let free_blocks_lo = read_u32_le(&sb_buf, 0x0c) as u64;
        let free_blocks_hi = if (feature_incompat & EXT4_FEATURE_INCOMPAT_64BIT) != 0 {
            read_u32_le(&sb_buf, 0x158) as u64
        } else {
            0
        };
        let desc_size = if (feature_incompat & EXT4_FEATURE_INCOMPAT_64BIT) != 0 {
            let ds = read_u16_le(&sb_buf, 0xfe);
            if ds >= 64 { ds } else { 64 }
        } else {
            32
        };
        if desc_size as u32 > block_size {
            bail!("invalid ext4 descriptor size {desc_size}");
        }
        let group_count = if blocks_per_group > 0 {
            let data_blocks = blocks_count.saturating_sub(first_data_block as u64);
            data_blocks.div_ceil(blocks_per_group as u64)
        } else {
            0
        };

        let mut groups = Vec::with_capacity(group_count as usize);
        let gdt_block = first_data_block as u64 + 1;
        let gdt_offset = gdt_block * block_size as u64;
        let mut desc_buf = vec![0u8; desc_size as usize];
        for g in 0..group_count {
            reader.read_at(gdt_offset + g * desc_size as u64, &mut desc_buf)?;
            let lo = read_u32_le(&desc_buf, 8) as u64;
            let hi = if desc_size >= 64 {
                read_u32_le(&desc_buf, 40) as u64
            } else {
                0
            };
            groups.push(Ext4GroupDesc {
                inode_table: lo | (hi << 32),
            });
        }

        let uuid = uuid_string(&sb_buf[0x68..0x78]);
        let volume_name = cstr_bytes(&sb_buf[0x78..0x88]);
        let sb = Ext4SuperblockInfo {
            format: "ext4".to_string(),
            block_size,
            blocks_count,
            inodes_count,
            free_blocks_count: free_blocks_lo | (free_blocks_hi << 32),
            free_inodes_count: read_u32_le(&sb_buf, 0x10),
            first_data_block,
            blocks_per_group,
            inodes_per_group,
            inode_size,
            desc_size,
            group_count,
            feature_compat,
            feature_incompat,
            feature_ro_compat,
            uuid,
            volume_name,
            journal_inode: read_u32_le(&sb_buf, 0xe0),
            state: read_u16_le(&sb_buf, 0x3a),
            rev_level,
            creator_os: read_u32_le(&sb_buf, 0x48),
            last_mount_time: read_u32_le(&sb_buf, 0x2c),
            write_time: read_u32_le(&sb_buf, 0x30),
        };
        Ok(Self { reader, sb, groups })
    }

    fn read_inode(&self, ino: u32) -> Result<Ext4Inode> {
        if ino == 0 || ino > self.sb.inodes_count {
            bail!("invalid ext4 inode number {ino}");
        }
        let group = ((ino - 1) / self.sb.inodes_per_group) as usize;
        let index = ((ino - 1) % self.sb.inodes_per_group) as u64;
        let gd = self
            .groups
            .get(group)
            .ok_or_else(|| anyhow!("ext4 inode {ino} group {group} out of range"))?;
        let ino_off =
            gd.inode_table * self.sb.block_size as u64 + index * self.sb.inode_size as u64;
        let mut raw = vec![0u8; self.sb.inode_size as usize];
        self.reader.read_at(ino_off, &mut raw)?;
        let mode = read_u16_le(&raw, 0);
        let uid_low = read_u16_le(&raw, 2) as u32;
        let size_lo = read_u32_le(&raw, 4) as u64;
        let mtime_base = read_u32_le(&raw, 0x10);
        let gid_low = read_u16_le(&raw, 0x18) as u32;
        let nlink = read_u16_le(&raw, 0x1a);
        let blocks_lo = read_u32_le(&raw, 0x1c);
        let flags = read_u32_le(&raw, 0x20);
        let mut block = [0u8; 60];
        block.copy_from_slice(&raw[0x28..0x28 + 60]);
        let file_acl_lo = read_u32_le(&raw, 0x68) as u64;
        let size_high = read_u32_le(&raw, 0x6c) as u64;
        let blocks_high = read_u16_le(&raw, 0x74) as u64;
        let file_acl_high = read_u16_le(&raw, 0x76) as u64;
        let uid_high = read_u16_le(&raw, 0x78) as u32;
        let gid_high = read_u16_le(&raw, 0x7a) as u32;
        let (extra_isize, mtime_extra) = if self.sb.inode_size > 128 {
            let extra = read_u16_le(&raw, 0x80);
            let mextra = if (extra as usize) + 128 >= 0x8c {
                read_u32_le(&raw, 0x88)
            } else {
                0
            };
            (extra, mextra)
        } else {
            (0, 0)
        };
        let mtime = decode_ext4_time(mtime_base, mtime_extra);
        let mtime_nsec = mtime_extra >> 2;
        Ok(Ext4Inode {
            ino,
            mode,
            uid: uid_low | (uid_high << 16),
            gid: gid_low | (gid_high << 16),
            size: size_lo | (size_high << 32),
            mtime,
            mtime_nsec,
            nlink,
            blocks_512: blocks_lo as u64 | (blocks_high << 32),
            flags,
            file_acl: file_acl_lo | (file_acl_high << 32),
            block,
            raw,
            extra_isize,
        })
    }

    fn parse_extent_node(
        &self,
        node: &[u8],
        expected_depth: Option<u16>,
        out: &mut Vec<(u32, u32, u64, bool)>,
    ) -> Result<()> {
        if node.len() < 12 {
            bail!("ext4 extent node too small");
        }
        let magic = read_u16_le(node, 0);
        if magic != EXT4_EXTENT_MAGIC {
            bail!("invalid ext4 extent magic 0x{magic:04x}");
        }
        let entries = read_u16_le(node, 2) as usize;
        let max = read_u16_le(node, 4) as usize;
        let depth = read_u16_le(node, 6);
        if entries > max || 12 + entries * 12 > node.len() {
            bail!("invalid ext4 extent node entries={entries} max={max}");
        }
        if let Some(exp) = expected_depth
            && exp != depth
        {
            bail!("ext4 extent depth mismatch: expected {exp}, got {depth}");
        }
        if depth == 0 {
            for i in 0..entries {
                let off = 12 + i * 12;
                let ee_block = read_u32_le(node, off);
                let ee_len_raw = read_u16_le(node, off + 4);
                let ee_start_hi = read_u16_le(node, off + 6) as u64;
                let ee_start_lo = read_u32_le(node, off + 8) as u64;
                if ee_len_raw == 0 {
                    continue;
                }
                let (ee_len, unwritten) = if ee_len_raw > 32768 {
                    ((ee_len_raw - 32768) as u32, true)
                } else {
                    (ee_len_raw as u32, false)
                };
                out.push((
                    ee_block,
                    ee_len,
                    ee_start_lo | (ee_start_hi << 32),
                    unwritten,
                ));
            }
        } else {
            for i in 0..entries {
                let off = 12 + i * 12;
                let _ei_block = read_u32_le(node, off);
                let leaf_lo = read_u32_le(node, off + 4) as u64;
                let leaf_hi = read_u16_le(node, off + 8) as u64;
                let child = leaf_lo | (leaf_hi << 32);
                let mut child_buf = vec![0u8; self.sb.block_size as usize];
                self.reader
                    .read_at(child * self.sb.block_size as u64, &mut child_buf)?;
                self.parse_extent_node(&child_buf, Some(depth - 1), out)?;
            }
        }
        Ok(())
    }

    fn collect_extents(&self, inode: &Ext4Inode) -> Result<Vec<(u32, u32, u64, bool)>> {
        let mut out = Vec::new();
        if (inode.flags & EXT4_INODE_FLAG_EXTENTS) != 0 {
            self.parse_extent_node(&inode.block, None, &mut out)?;
            out.sort_unstable_by_key(|e| e.0);
            Ok(out)
        } else {
            Ok(Vec::new())
        }
    }

    fn collect_indirect(
        &self,
        block_no: u64,
        level: u8,
        max_lblk: u32,
        next_lblk: &mut u32,
        out: &mut Vec<(u32, u32, u64, bool)>,
    ) -> Result<()> {
        if *next_lblk >= max_lblk || block_no == 0 {
            // Still advance logical block span for holes.
            let span = 1u32 << (10 * (level as u32 + 1));
            if block_no == 0 {
                *next_lblk = next_lblk.saturating_add(span);
            }
            return Ok(());
        }
        let mut buf = vec![0u8; self.sb.block_size as usize];
        let bs = self.sb.block_size as u64;
        // Guard against corrupt huge block numbers.
        self.reader
            .read_at(block_no * bs, &mut buf)
            .with_context(|| format!("ext4 indirect block {block_no} out of range"))?;
        let n = buf.len() / 4;
        if level == 0 {
            let mut run_start: Option<(u32, u64)> = None;
            let mut run_len = 0u32;
            for i in 0..n {
                if *next_lblk >= max_lblk {
                    break;
                }
                let ptr = read_u32_le(&buf, i * 4) as u64;
                if ptr != 0 {
                    if let Some((start_lblk, start_phys)) = run_start
                        && start_phys + run_len as u64 == ptr
                        && start_lblk + run_len == *next_lblk
                    {
                        run_len += 1;
                    } else {
                        if let Some((s, p)) = run_start {
                            out.push((s, run_len, p, false));
                        }
                        run_start = Some((*next_lblk, ptr));
                        run_len = 1;
                    }
                } else if let Some((s, p)) = run_start.take() {
                    out.push((s, run_len, p, false));
                    run_len = 0;
                }
                *next_lblk += 1;
            }
            if let Some((s, p)) = run_start.take() {
                out.push((s, run_len, p, false));
            }
        } else {
            for i in 0..n {
                if *next_lblk >= max_lblk {
                    break;
                }
                let ptr = read_u32_le(&buf, i * 4) as u64;
                self.collect_indirect(ptr, level - 1, max_lblk, next_lblk, out)?;
            }
        }
        Ok(())
    }

    fn read_inode_data_into(&self, inode: &Ext4Inode, out: &mut Vec<u8>) -> Result<()> {
        let size = inode.size as usize;
        out.resize(size, 0);
        if size == 0 {
            return Ok(());
        }
        if (inode.flags & EXT4_INODE_FLAG_INLINE_DATA) != 0 && (inode.mode & S_IFMT) != S_IFDIR {
            return self.read_inline_data(inode, out);
        }
        let bs = self.sb.block_size as usize;
        if (inode.flags & EXT4_INODE_FLAG_EXTENTS) != 0 {
            let extents = self.collect_extents(inode)?;
            for (lblk, len, pblk, unwritten) in extents {
                if unwritten || pblk == 0 {
                    continue;
                }
                let byte_start = lblk as usize * bs;
                if byte_start >= size {
                    break;
                }
                let total = len as usize * bs;
                let copy_len = total.min(size - byte_start);
                let mut remaining = copy_len;
                let mut off = byte_start;
                let mut phys = pblk;
                while remaining > 0 {
                    let chunk = remaining.min(bs);
                    self.reader
                        .read_at(phys * self.sb.block_size as u64, &mut out[off..off + chunk])?;
                    off += chunk;
                    remaining -= chunk;
                    phys += 1;
                }
            }
        } else {
            let max_lblk = size.div_ceil(bs) as u32;
            let mut extents = Vec::new();
            // direct 12
            for i in 0..12usize {
                let lblk = i as u32;
                if lblk >= max_lblk {
                    break;
                }
                let ptr = read_u32_le(&inode.block, i * 4) as u64;
                if ptr != 0 {
                    extents.push((lblk, 1u32, ptr, false));
                }
            }
            let mut next_lblk = 12u32;
            if next_lblk < max_lblk {
                let ptr = read_u32_le(&inode.block, 12 * 4) as u64;
                self.collect_indirect(ptr, 0, max_lblk, &mut next_lblk, &mut extents)?;
            }
            if next_lblk < max_lblk {
                let ptr = read_u32_le(&inode.block, 13 * 4) as u64;
                self.collect_indirect(ptr, 1, max_lblk, &mut next_lblk, &mut extents)?;
            }
            if next_lblk < max_lblk {
                let ptr = read_u32_le(&inode.block, 14 * 4) as u64;
                self.collect_indirect(ptr, 2, max_lblk, &mut next_lblk, &mut extents)?;
            }
            for (lblk, _len, pblk, _) in extents {
                let off = lblk as usize * bs;
                if off >= size {
                    break;
                }
                let chunk = bs.min(size - off);
                self.reader
                    .read_at(pblk * self.sb.block_size as u64, &mut out[off..off + chunk])?;
            }
        }
        Ok(())
    }

    fn find_xattr_region(data: &[u8]) -> Option<usize> {
        let magic = read_u32_le(data, 0);
        (magic == EXT4_XATTR_MAGIC).then_some(0)
    }

    fn parse_xattr_region(&self, region: &[u8], out: &mut Vec<XattrEntry>) -> Result<()> {
        if region.len() < 4 || read_u32_le(region, 0) != EXT4_XATTR_MAGIC {
            return Ok(());
        }
        let mut pos = 4usize;
        let mut guard = 0usize;
        while pos + 16 <= region.len() {
            guard += 1;
            if guard > 4096 {
                break;
            }
            let name_len = region[pos] as usize;
            let name_index = region[pos + 1];
            let value_off = read_u16_le(region, pos + 2) as usize;
            let value_inum = read_u32_le(region, pos + 4);
            let value_size = read_u32_le(region, pos + 8) as usize;
            if name_len == 0 && value_off == 0 && value_inum == 0 && value_size == 0 {
                break;
            }
            let name_end = pos + 16 + name_len;
            if name_end > region.len() {
                break;
            }
            let name_bytes = &region[pos + 16..name_end];
            let mut raw_value = Vec::new();
            if value_inum != 0 {
                if let Ok(ea_inode) = self.read_inode(value_inum) {
                    let mut data = Vec::new();
                    if self.read_inode_data_into(&ea_inode, &mut data).is_ok()
                        && value_size <= data.len()
                    {
                        raw_value.extend_from_slice(&data[..value_size]);
                    }
                }
            } else if value_off + value_size <= region.len() {
                raw_value.extend_from_slice(&region[value_off..value_off + value_size]);
            }
            if let Some(prefix) = ext4_prefix(name_index) {
                let full_name = if matches!(name_index, 2 | 3) {
                    if name_len == 0 {
                        prefix.to_string()
                    } else {
                        format!("{prefix}.{}", String::from_utf8_lossy(name_bytes))
                    }
                } else {
                    let mut n = String::with_capacity(prefix.len() + name_len);
                    n.push_str(prefix);
                    n.push_str(&String::from_utf8_lossy(name_bytes));
                    n
                };
                out.push(XattrEntry {
                    name: full_name,
                    value_hex: bytes_to_hex(&raw_value),
                    raw_value,
                });
            }
            let step = (16 + name_len + 3) & !3;
            if step == 0 || pos + step <= pos {
                break;
            }
            pos += step;
        }
        Ok(())
    }

    fn read_xattrs(&self, inode: &Ext4Inode) -> Result<Vec<XattrEntry>> {
        let mut out = Vec::new();
        let inode_size = self.sb.inode_size as usize;
        let extra = if inode_size > 128 {
            inode.extra_isize as usize
        } else {
            0
        };
        let xoff = 128usize.saturating_add(extra);
        if xoff + 4 <= inode_size && xoff + 4 <= inode.raw.len() {
            let region = &inode.raw[xoff..inode_size.min(inode.raw.len())];
            if Self::find_xattr_region(region).is_some() {
                self.parse_xattr_region(region, &mut out)?;
            }
        }
        if inode.file_acl != 0 {
            let bs = self.sb.block_size as u64;
            let mut buf = vec![0u8; bs as usize];
            if self.reader.read_at(inode.file_acl * bs, &mut buf).is_ok() {
                self.parse_xattr_region(&buf, &mut out)?;
            }
        }
        Ok(out)
    }

    fn read_inline_data(&self, inode: &Ext4Inode, out: &mut [u8]) -> Result<()> {
        // Inline data either lives in a "system.data" xattr value or directly in i_block.
        let inode_size = self.sb.inode_size as usize;
        let extra = if inode_size > 128 {
            inode.extra_isize as usize
        } else {
            0
        };
        let xoff = 128usize.saturating_add(extra);
        let mut inline_bytes: Option<Vec<u8>> = None;
        if xoff + 4 <= inode_size && xoff + 4 <= inode.raw.len() {
            let region = &inode.raw[xoff..inode_size.min(inode.raw.len())];
            if region.len() >= 4 && read_u32_le(region, 0) == EXT4_XATTR_MAGIC {
                let mut pos = 4usize;
                while pos + 16 <= region.len() {
                    let name_len = region[pos] as usize;
                    let name_index = region[pos + 1];
                    let value_off = read_u16_le(region, pos + 2) as usize;
                    let value_inum = read_u32_le(region, pos + 4);
                    let value_size = read_u32_le(region, pos + 8) as usize;
                    let name_end = pos + 16 + name_len;
                    if name_end > region.len() {
                        break;
                    }
                    let name = &region[pos + 16..name_end];
                    if name_index == 7
                        && name == b"data"
                        && value_inum == 0
                        && value_off + value_size <= region.len()
                    {
                        inline_bytes = Some(region[value_off..value_off + value_size].to_vec());
                        break;
                    }
                    let step = (16 + name_len + 3) & !3;
                    if step == 0 {
                        break;
                    }
                    pos += step;
                }
            }
        }
        let src = inline_bytes.as_deref().unwrap_or(&inode.block);
        let n = out.len().min(src.len());
        out[..n].copy_from_slice(&src[..n]);
        Ok(())
    }

    fn read_dir_entries(&self, inode: &Ext4Inode) -> Result<Vec<(Vec<u8>, u32)>> {
        let mut data = Vec::new();
        self.read_inode_data_into(inode, &mut data)?;
        let bs = self.sb.block_size as usize;
        let mut entries = Vec::new();
        let mut blk_off = 0usize;
        while blk_off < data.len() {
            let blk_end = (blk_off + bs).min(data.len());
            let blk = &data[blk_off..blk_end];
            let mut pos = 0usize;
            while pos + 8 <= blk.len() {
                let child = read_u32_le(blk, pos);
                let rec_len = read_u16_le(blk, pos + 4) as usize;
                let name_len = blk[pos + 6] as usize;
                if rec_len < 8 || pos + rec_len > blk.len() {
                    break;
                }
                if child != 0 && name_len <= rec_len.saturating_sub(8) && name_len > 0 {
                    let name = &blk[pos + 8..pos + 8 + name_len];
                    if name != b"." && name != b".." {
                        entries.push((name.to_vec(), child));
                    }
                }
                pos += rec_len;
            }
            blk_off += bs;
        }
        Ok(entries)
    }

    fn read_all_file_bytes(&self, inode: &Ext4Inode) -> Result<Vec<u8>> {
        let ftype = inode.mode & S_IFMT;
        if ftype == S_IFLNK
            && inode.size <= 60
            && (inode.flags & EXT4_INODE_FLAG_EXTENTS) == 0
            && inode.blocks_512 == 0
        {
            return Ok(inode.block[..inode.size as usize].to_vec());
        }
        let mut data = Vec::new();
        self.read_inode_data_into(inode, &mut data)?;
        Ok(data)
    }

    fn extract_all_inner(
        &self,
        part_name: &str,
        out_dir: &Path,
        apply_xattrs: bool,
        write_payloads: bool,
    ) -> Result<Vec<FileManifestEntry>> {
        let t_scan = Instant::now();
        if write_payloads {
            fs::create_dir_all(out_dir)?;
        }
        let root_inode = self.read_inode(2)?;
        let root_xattrs = self.read_xattrs(&root_inode)?;
        let mut discovered = Vec::with_capacity(4096);
        let mut seen_inodes: HashMap<u32, String> = HashMap::with_capacity(4096);
        let mut dir_queue: Vec<(String, Ext4Inode)> = Vec::with_capacity(512);
        discovered.push(DiscoveredExt4Entry {
            rel_path: String::new(),
            inode: root_inode.clone(),
            xattrs: root_xattrs,
            hardlink_target: None,
        });
        dir_queue.push((String::new(), root_inode));

        while let Some((dir_rel, dir_inode)) = dir_queue.pop() {
            let children = self.read_dir_entries(&dir_inode)?;
            for (name_bytes, child_ino) in children {
                let name = String::from_utf8_lossy(&name_bytes).into_owned();
                let rel_path = if dir_rel.is_empty() {
                    name
                } else {
                    format!("{dir_rel}/{name}")
                };
                let child_inode = self.read_inode(child_ino)?;
                let xattrs = self.read_xattrs(&child_inode)?;
                let is_dir = (child_inode.mode & S_IFMT) == S_IFDIR;
                let hardlink_target = if !is_dir && child_inode.nlink > 1 {
                    if let Some(first) = seen_inodes.get(&child_ino) {
                        Some(first.clone())
                    } else {
                        seen_inodes.insert(child_ino, rel_path.clone());
                        None
                    }
                } else {
                    None
                };
                if is_dir {
                    dir_queue.push((rel_path.clone(), child_inode.clone()));
                }
                discovered.push(DiscoveredExt4Entry {
                    rel_path,
                    inode: child_inode,
                    xattrs,
                    hardlink_target,
                });
            }
        }

        if !write_payloads {
            let mut manifests: Vec<FileManifestEntry> = discovered
                .iter()
                .map(|e| build_ext4_manifest(e, None, None))
                .collect();
            manifests.sort_unstable_by(|a, b| a.path.cmp(&b.path));
            return Ok(manifests);
        }

        let mut dirs: Vec<&DiscoveredExt4Entry> = discovered
            .iter()
            .filter(|e| (e.inode.mode & S_IFMT) == S_IFDIR)
            .collect();
        dirs.sort_unstable_by_key(|a| a.rel_path.len());
        for d in &dirs {
            if !d.rel_path.is_empty() {
                fs::create_dir_all(out_dir.join(&d.rel_path))?;
            }
        }
        let total_files = discovered
            .iter()
            .filter(|e| e.hardlink_target.is_none())
            .count();
        info!(
            partition = part_name,
            entries = discovered.len(),
            dirs = dirs.len(),
            files = total_files,
            elapsed_ms = t_scan.elapsed().as_millis(),
            "ext4.scan.complete"
        );

        #[cfg(unix)]
        let is_root = unsafe { libc::geteuid() == 0 };
        #[cfg(not(unix))]
        let is_root = false;
        let do_chown = is_root;
        let do_xattrs = is_root || apply_xattrs;

        let work: Vec<usize> = discovered
            .iter()
            .enumerate()
            .filter(|(_, e)| e.hardlink_target.is_none())
            .map(|(idx, _)| idx)
            .collect();
        let manifests_res: Vec<Result<FileManifestEntry>> = work
            .par_iter()
            .map(|&idx| {
                let entry = &discovered[idx];
                let full_path = if entry.rel_path.is_empty() {
                    out_dir.to_path_buf()
                } else {
                    out_dir.join(&entry.rel_path)
                };
                let ftype = entry.inode.mode & S_IFMT;
                let mut symlink_target = None;
                let mut rdev = None;
                match ftype {
                    S_IFDIR => {}
                    S_IFREG => {
                        let mode = (entry.inode.mode & 0o7777) as u32;
                        let mut opts = OpenOptions::new();
                        opts.write(true).create(true).truncate(true);
                        #[cfg(unix)]
                        opts.mode(mode);
                        #[cfg(not(unix))]
                        let _ = mode;
                        let mut file = opts.open(&full_path)?;
                        let bytes = self.read_all_file_bytes(&entry.inode)?;
                        file.write_all(&bytes)?;
                        file.flush()?;
                        let _ = file.set_times(fs::FileTimes::new().set_modified(to_system_time(
                            entry.inode.mtime,
                            entry.inode.mtime_nsec,
                        )));
                        apply_fd_metadata(&file, &entry.inode, &entry.xattrs, do_chown, do_xattrs);
                    }
                    S_IFLNK => {
                        let bytes = self.read_all_file_bytes(&entry.inode)?;
                        let target = String::from_utf8_lossy(&bytes).into_owned();
                        let _ = fs::remove_file(&full_path);
                        crate::util::posix::symlink_file_or_dir(Path::new(&target), &full_path)?;
                        symlink_target = Some(target);
                        apply_path_metadata(
                            &full_path,
                            &entry.inode,
                            &entry.xattrs,
                            do_chown,
                            do_xattrs,
                            true,
                        );
                    }
                    S_IFCHR | S_IFBLK | S_IFIFO | S_IFSOCK => {
                        rdev = Some(ext4_rdev(&entry.inode));
                        if is_root {
                            create_special_node(&full_path, entry.inode.mode, rdev.unwrap_or(0));
                            apply_path_metadata(
                                &full_path,
                                &entry.inode,
                                &entry.xattrs,
                                do_chown,
                                do_xattrs,
                                false,
                            );
                        }
                    }
                    _ => {}
                }
                Ok(build_ext4_manifest(entry, symlink_target, rdev))
            })
            .collect();
        let mut manifests = Vec::with_capacity(discovered.len());
        for r in manifests_res {
            manifests.push(r?);
        }
        for entry in discovered.iter().filter(|e| e.hardlink_target.is_some()) {
            let target_rel = entry.hardlink_target.as_ref().unwrap();
            let dst = out_dir.join(&entry.rel_path);
            let src = out_dir.join(target_rel);
            let _ = fs::remove_file(&dst);
            fs::hard_link(&src, &dst)?;
            manifests.push(build_ext4_manifest(entry, None, None));
        }
        dirs.sort_unstable_by_key(|a| std::cmp::Reverse(a.rel_path.len()));
        for d in dirs {
            let full_path = if d.rel_path.is_empty() {
                out_dir.to_path_buf()
            } else {
                out_dir.join(&d.rel_path)
            };
            apply_path_metadata(&full_path, &d.inode, &d.xattrs, do_chown, do_xattrs, false);
            let _ = set_path_mtime(&full_path, d.inode.mtime, d.inode.mtime_nsec);
        }
        manifests.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        Ok(manifests)
    }

    pub fn extract_all(
        &self,
        part_name: &str,
        out_dir: &Path,
        apply_xattrs: bool,
    ) -> Result<Vec<FileManifestEntry>> {
        self.extract_all_inner(part_name, out_dir, apply_xattrs, true)
    }
}

fn decode_ext4_time(base: u32, extra: u32) -> u64 {
    let signed = (base as i32) as i64;
    let epoch = (extra & 3) as i64;
    let secs = if epoch != 0 && signed >= 0 {
        signed + (epoch << 32)
    } else {
        signed
    };
    if secs < 0 { 0 } else { secs as u64 }
}

fn ext4_rdev(inode: &Ext4Inode) -> u32 {
    read_u32_le(&inode.block, 0)
}

fn build_ext4_manifest(
    entry: &DiscoveredExt4Entry,
    symlink_target: Option<String>,
    rdev: Option<u32>,
) -> FileManifestEntry {
    let mut selinux_context = None;
    let mut capabilities_hex = None;
    for x in &entry.xattrs {
        if x.name == "security.selinux" {
            let trimmed = x.raw_value.strip_suffix(&[0]).unwrap_or(&x.raw_value);
            selinux_context = Some(String::from_utf8_lossy(trimmed).into_owned());
        } else if x.name == "security.capability" {
            capabilities_hex = Some(x.value_hex.clone());
        }
    }
    FileManifestEntry {
        path: entry.rel_path.clone(),
        nid: entry.inode.ino as u64,
        mode: entry.inode.mode,
        uid: entry.inode.uid,
        gid: entry.inode.gid,
        size: entry.inode.size,
        mtime: entry.inode.mtime,
        mtime_nsec: entry.inode.mtime_nsec,
        rdev,
        symlink_target,
        hardlink_target: entry.hardlink_target.clone(),
        selinux_context,
        capabilities_hex,
        xattrs: entry.xattrs.clone(),
    }
}

fn to_system_time(secs: u64, nsec: u32) -> SystemTime {
    UNIX_EPOCH + Duration::new(secs, nsec)
}

fn apply_fd_metadata(
    file: &File,
    inode: &Ext4Inode,
    xattrs: &[XattrEntry],
    do_chown: bool,
    do_xattrs: bool,
) {
    #[cfg(unix)]
    {
        let fd = file.as_raw_fd();
        unsafe {
            libc::fchmod(fd, (inode.mode & 0o7777) as libc::mode_t);
            if do_chown {
                libc::fchown(fd, inode.uid, inode.gid);
            }
            #[cfg(target_os = "linux")]
            if do_xattrs {
                for x in xattrs {
                    if let Ok(cname) = std::ffi::CString::new(x.name.as_str()) {
                        libc::fsetxattr(
                            fd,
                            cname.as_ptr(),
                            x.raw_value.as_ptr().cast(),
                            x.raw_value.len(),
                            0,
                        );
                    }
                }
            }
            #[cfg(not(target_os = "linux"))]
            let _ = (xattrs, do_xattrs);
        }
    }
    #[cfg(not(unix))]
    let _ = (file, inode, xattrs, do_chown, do_xattrs);
}

fn apply_path_metadata(
    path: &Path,
    inode: &Ext4Inode,
    xattrs: &[XattrEntry],
    do_chown: bool,
    do_xattrs: bool,
    is_symlink: bool,
) {
    #[cfg(unix)]
    {
        if !is_symlink {
            let _ = fs::set_permissions(
                path,
                fs::Permissions::from_mode((inode.mode & 0o7777) as u32),
            );
        }
        if do_chown || do_xattrs {
            let Ok(cpath) = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()) else {
                return;
            };
            if do_chown {
                unsafe {
                    libc::lchown(cpath.as_ptr(), inode.uid, inode.gid);
                }
            }
            #[cfg(target_os = "linux")]
            if do_xattrs {
                for x in xattrs {
                    if let Ok(cname) = std::ffi::CString::new(x.name.as_str()) {
                        unsafe {
                            libc::lsetxattr(
                                cpath.as_ptr(),
                                cname.as_ptr(),
                                x.raw_value.as_ptr().cast(),
                                x.raw_value.len(),
                                0,
                            );
                        }
                    }
                }
            }
            #[cfg(not(target_os = "linux"))]
            let _ = xattrs;
        }
        if is_symlink {
            let _ = set_path_mtime(path, inode.mtime, inode.mtime_nsec);
        }
    }
    #[cfg(not(unix))]
    let _ = (path, inode, xattrs, do_chown, do_xattrs, is_symlink);
}

#[cfg(unix)]
fn set_path_mtime(path: &Path, secs: u64, nsec: u32) -> Result<()> {
    let Ok(cpath) = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()) else {
        return Ok(());
    };
    let times = [
        libc::timespec {
            tv_sec: secs as libc::time_t,
            tv_nsec: nsec as libc::c_long,
        },
        libc::timespec {
            tv_sec: secs as libc::time_t,
            tv_nsec: nsec as libc::c_long,
        },
    ];
    unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            cpath.as_ptr(),
            times.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn set_path_mtime(_path: &Path, _secs: u64, _nsec: u32) -> Result<()> {
    Ok(())
}

fn create_special_node(path: &Path, mode: u16, rdev: u32) {
    #[cfg(unix)]
    {
        let Ok(cpath) = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()) else {
            return;
        };
        let _ = fs::remove_file(path);
        unsafe {
            libc::mknod(cpath.as_ptr(), mode as libc::mode_t, rdev as libc::dev_t);
        }
    }
    #[cfg(not(unix))]
    let _ = (path, mode, rdev);
}

pub fn inspect_ext4(src: &ImageSource) -> Result<serde_json::Value> {
    let reader = PartitionReader::from_whole_image(src);
    let vol = Ext4Volume::open(&reader)?;
    serde_json::to_value(&vol.sb).context("failed to serialize ext4 metadata")
}

pub fn unpack_metadata(vol: &Ext4Volume) -> Result<Vec<u8>> {
    serde_json::to_vec_pretty(&vol.sb).context("failed to serialize ext4 metadata")
}

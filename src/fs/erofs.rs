use crate::lp::PartitionReader;
use crate::sparse::{read_u16_le, read_u32_le, read_u64_le};
use anyhow::{Context, Result, bail};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tracing::info;

const EROFS_SUPER_OFFSET: u64 = 1024;
const EROFS_SUPER_MAGIC: u32 = 0xE0F5_E1E2;

const EROFS_FEATURE_INCOMPAT_LZ4_0PADDING: u32 = 0x0001;
const EROFS_FEATURE_INCOMPAT_BIG_PCLUSTER: u32 = 0x0004;
const EROFS_FEATURE_INCOMPAT_XATTR_PREFIXES: u32 = 0x0200;

const EROFS_INODE_FLAT_PLAIN: u16 = 0;
const EROFS_INODE_COMPRESSED_FULL: u16 = 1;
const EROFS_INODE_FLAT_INLINE: u16 = 2;
const EROFS_INODE_COMPRESSED_COMPACT: u16 = 3;
const EROFS_INODE_CHUNK_BASED: u16 = 4;

const EROFS_FT_DIR: u8 = 2;

const Z_EROFS_ADVISE_COMPACTED_2B: u16 = 0x0001;
const Z_EROFS_ADVISE_BIG_PCLUSTER_1: u16 = 0x0002;
const Z_EROFS_ADVISE_BIG_PCLUSTER_2: u16 = 0x0004;

const Z_EROFS_LCLUSTER_TYPE_PLAIN: u8 = 0;
const Z_EROFS_LCLUSTER_TYPE_NONHEAD: u8 = 2;
const Z_EROFS_LCLUSTER_TYPE_HEAD2: u8 = 3;

const Z_EROFS_LI_D0_CBLKCNT: u16 = 1 << 11;

const S_IFMT: u16 = 0o170000;
const S_IFSOCK: u16 = 0o140000;
const S_IFLNK: u16 = 0o120000;
const S_IFREG: u16 = 0o100000;
const S_IFBLK: u16 = 0o060000;
const S_IFDIR: u16 = 0o040000;
const S_IFCHR: u16 = 0o020000;
const S_IFIFO: u16 = 0o010000;

#[derive(Debug, Clone)]
pub struct ErofsSuperblock {
    pub block_size: usize,
    pub blkszbits: u8,
    pub feature_incompat: u32,
    pub root_nid: u64,
    pub build_time: u64,
    pub build_time_nsec: u32,
    pub meta_blkaddr: u32,
    pub xattr_blkaddr: u32,
    pub xattr_prefix_count: u8,
    pub xattr_prefix_start: u32,
}

#[derive(Debug, Clone)]
struct XattrPrefix {
    prefix: String,
}

#[derive(Debug, Clone)]
pub struct ErofsInode {
    pub nid: u64,
    pub iloc: u64,
    pub inode_isize: usize,
    pub xattr_isize: usize,
    pub datalayout: u16,
    pub mode: u16,
    pub nlink: u32,
    pub size: u64,
    pub u_raw: u32,
    pub uid: u32,
    pub gid: u32,
    pub mtime: u64,
    pub mtime_nsec: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XattrEntry {
    pub name: String,
    pub value_hex: String,
    #[serde(skip_serializing, default)]
    pub raw_value: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileManifestEntry {
    pub path: String,
    pub nid: u64,
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub mtime: u64,
    pub mtime_nsec: u32,
    pub rdev: Option<u32>,
    pub symlink_target: Option<String>,
    pub hardlink_target: Option<String>,
    pub selinux_context: Option<String>,
    pub capabilities_hex: Option<String>,
    pub xattrs: Vec<XattrEntry>,
}

struct DiscoveredEntry {
    rel_path: String,
    inode: ErofsInode,
    xattrs: Vec<XattrEntry>,
    hardlink_target: Option<String>,
}

pub struct ErofsVolume<'a> {
    reader: &'a PartitionReader<'a>,
    pub sb: ErofsSuperblock,
    xattr_prefixes: Vec<XattrPrefix>,
}

pub(crate) struct RawCopiedFile {
    pub size: u64,
    pub datalayout: u16,
    pub u_raw: u32,
    pub inline_tail: Vec<u8>,
    pub comp_map: Vec<u8>,
    pub used_lz4: bool,
}

#[derive(Default)]
struct ExtractScratch {
    data: Vec<u8>,
    scratch: Vec<u8>,
    comp: Vec<u8>,
    decomp: Vec<u8>,
}

impl ExtractScratch {
    fn new() -> Self {
        Self {
            data: Vec::with_capacity(64 * 1024),
            scratch: Vec::with_capacity(4096),
            comp: Vec::with_capacity(64 * 1024),
            decomp: vec![0u8; 65536],
        }
    }
}

impl<'a> ErofsVolume<'a> {
    pub fn open(reader: &'a PartitionReader<'a>) -> Result<Self> {
        let mut buf = [0u8; 128];
        reader.read_at(EROFS_SUPER_OFFSET, &mut buf)?;
        let magic = read_u32_le(&buf, 0);
        if magic != EROFS_SUPER_MAGIC {
            bail!("invalid EROFS superblock magic: 0x{magic:08x}");
        }

        let blkszbits = buf[12];
        if !(9..=16).contains(&blkszbits) {
            bail!("unsupported EROFS blkszbits: {blkszbits}");
        }

        let sb = ErofsSuperblock {
            block_size: 1usize << blkszbits,
            blkszbits,
            feature_incompat: read_u32_le(&buf, 80),
            root_nid: read_u16_le(&buf, 14) as u64,
            build_time: read_u64_le(&buf, 24),
            build_time_nsec: read_u32_le(&buf, 32),
            meta_blkaddr: read_u32_le(&buf, 40),
            xattr_blkaddr: read_u32_le(&buf, 44),
            xattr_prefix_count: buf[92],
            xattr_prefix_start: read_u32_le(&buf, 93),
        };

        let mut xattr_prefixes = Vec::new();
        if (sb.feature_incompat & EROFS_FEATURE_INCOMPAT_XATTR_PREFIXES) != 0
            && sb.xattr_prefix_count > 0
        {
            let mut off =
                sb.meta_blkaddr as u64 * sb.block_size as u64 + sb.xattr_prefix_start as u64 * 4;
            let mut hdr = [0u8; 4];
            let mut scratch = Vec::new();
            for _ in 0..sb.xattr_prefix_count {
                reader.read_at(off, &mut hdr)?;
                let len = read_u16_le(&hdr, 0) as usize;
                let base_index = hdr[2];
                let infix_len = hdr[3] as usize;
                let data = reader.read_slice(off + 4, infix_len, &mut scratch)?;
                let base = std_xattr_prefix(base_index).unwrap_or("");
                let mut full = String::with_capacity(base.len() + infix_len);
                full.push_str(base);
                full.push_str(&String::from_utf8_lossy(&data));
                xattr_prefixes.push(XattrPrefix { prefix: full });
                let rec_len = (4 + len + 3) & !3;
                off += rec_len as u64;
            }
        }

        Ok(Self {
            reader,
            sb,
            xattr_prefixes,
        })
    }

    #[inline]
    fn nid_to_iloc(&self, nid: u64) -> u64 {
        self.sb.meta_blkaddr as u64 * self.sb.block_size as u64 + nid * 32
    }

    fn read_inode(&self, nid: u64, scratch: &mut Vec<u8>) -> Result<ErofsInode> {
        let iloc = self.nid_to_iloc(nid);
        let hdr = self.reader.read_slice(iloc, 64, scratch)?;
        let format = read_u16_le(&hdr, 0);
        let version = format & 1;
        let datalayout = (format >> 1) & 0x7;
        let xattr_icount = read_u16_le(&hdr, 2);
        let xattr_isize = if xattr_icount == 0 {
            0
        } else {
            12 + (xattr_icount as usize - 1) * 4
        };

        if version == 0 {
            Ok(ErofsInode {
                nid,
                iloc,
                inode_isize: 32,
                xattr_isize,
                datalayout,
                mode: read_u16_le(&hdr, 4),
                nlink: read_u16_le(&hdr, 6) as u32,
                size: read_u32_le(&hdr, 8) as u64,
                u_raw: read_u32_le(&hdr, 16),
                uid: read_u16_le(&hdr, 24) as u32,
                gid: read_u16_le(&hdr, 26) as u32,
                mtime: self.sb.build_time,
                mtime_nsec: self.sb.build_time_nsec,
            })
        } else {
            Ok(ErofsInode {
                nid,
                iloc,
                inode_isize: 64,
                xattr_isize,
                datalayout,
                mode: read_u16_le(&hdr, 4),
                nlink: read_u32_le(&hdr, 44),
                size: read_u64_le(&hdr, 8),
                u_raw: read_u32_le(&hdr, 16),
                uid: read_u32_le(&hdr, 24),
                gid: read_u32_le(&hdr, 28),
                mtime: read_u64_le(&hdr, 32),
                mtime_nsec: read_u32_le(&hdr, 40),
            })
        }
    }

    fn read_xattrs(
        &self,
        inode: &ErofsInode,
        scratch: &mut Vec<u8>,
        shared_scratch: &mut Vec<u8>,
    ) -> Result<Vec<XattrEntry>> {
        if inode.xattr_isize < 12 {
            return Ok(Vec::new());
        }
        let off = inode.iloc + inode.inode_isize as u64;
        scratch.resize(inode.xattr_isize, 0);
        self.reader.read_at(off, scratch)?;

        let shared_count = scratch[4] as usize;
        let mut out = Vec::with_capacity(shared_count + 2);

        let mut pos = 12;
        for _ in 0..shared_count {
            if pos + 4 > scratch.len() {
                break;
            }
            let shared_idx = read_u32_le(scratch, pos);
            pos += 4;
            let shared_off =
                self.sb.xattr_blkaddr as u64 * self.sb.block_size as u64 + shared_idx as u64 * 4;
            let mut hdr = [0u8; 4];
            self.reader.read_at(shared_off, &mut hdr)?;
            let name_len = hdr[0] as usize;
            let name_index = hdr[1];
            let val_size = read_u16_le(&hdr, 2) as usize;
            let payload =
                self.reader
                    .read_slice(shared_off + 4, name_len + val_size, shared_scratch)?;
            if let Some(entry) = self.build_xattr_entry(
                name_index,
                &payload[..name_len],
                &payload[name_len..name_len + val_size],
            ) {
                out.push(entry);
            }
        }

        while pos + 4 <= scratch.len() {
            let name_len = scratch[pos] as usize;
            let name_index = scratch[pos + 1];
            let val_size = read_u16_le(scratch, pos + 2) as usize;
            let entry_end = pos + 4 + name_len + val_size;
            if entry_end > scratch.len() {
                break;
            }
            if let Some(entry) = self.build_xattr_entry(
                name_index,
                &scratch[pos + 4..pos + 4 + name_len],
                &scratch[pos + 4 + name_len..entry_end],
            ) {
                out.push(entry);
            }
            pos = (entry_end + 3) & !3;
        }

        Ok(out)
    }

    fn build_xattr_entry(
        &self,
        name_index: u8,
        name_bytes: &[u8],
        val_bytes: &[u8],
    ) -> Option<XattrEntry> {
        let prefix = if name_index >= 128 {
            let idx = (name_index - 128) as usize;
            self.xattr_prefixes
                .get(idx)
                .map(|p| p.prefix.as_str())
                .unwrap_or("")
        } else {
            std_xattr_prefix(name_index)?
        };

        let mut name = String::with_capacity(prefix.len() + name_bytes.len());
        name.push_str(prefix);
        name.push_str(&String::from_utf8_lossy(name_bytes));

        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut value_hex = String::with_capacity(val_bytes.len() * 2);
        for &b in val_bytes {
            value_hex.push(HEX[(b >> 4) as usize] as char);
            value_hex.push(HEX[(b & 0x0F) as usize] as char);
        }

        Some(XattrEntry {
            name,
            value_hex,
            raw_value: val_bytes.to_vec(),
        })
    }

    /// Reads the full uncompressed contents of a regular file or symlink into `out`.
    fn read_inode_data(
        &self,
        inode: &ErofsInode,
        out: &mut Vec<u8>,
        scratch: &mut Vec<u8>,
        comp_scratch: &mut Vec<u8>,
        decomp_scratch: &mut [u8],
    ) -> Result<()> {
        out.clear();
        let size = inode.size as usize;
        if size == 0 {
            return Ok(());
        }
        out.resize(size, 0);

        match inode.datalayout {
            EROFS_INODE_FLAT_PLAIN => {
                let off = inode.u_raw as u64 * self.sb.block_size as u64;
                self.reader.read_at(off, out)?;
            }
            EROFS_INODE_FLAT_INLINE => {
                let blk_sz = self.sb.block_size;
                let nblocks = size / blk_sz;
                let tail = size % blk_sz;
                if nblocks > 0 {
                    let off = inode.u_raw as u64 * blk_sz as u64;
                    self.reader.read_at(off, &mut out[..nblocks * blk_sz])?;
                }
                if tail > 0 {
                    let inline_off =
                        inode.iloc + inode.inode_isize as u64 + inode.xattr_isize as u64;
                    self.reader
                        .read_at(inline_off, &mut out[nblocks * blk_sz..])?;
                }
            }
            EROFS_INODE_CHUNK_BASED => {
                self.read_chunk_based(inode, out, scratch)?;
            }
            EROFS_INODE_COMPRESSED_FULL | EROFS_INODE_COMPRESSED_COMPACT => {
                self.read_compressed(inode, out, scratch, comp_scratch, decomp_scratch)?;
            }
            other => {
                bail!("unsupported EROFS datalayout {other} for nid {}", inode.nid);
            }
        }
        Ok(())
    }

    /// Streams a regular file's contents directly into `file` without allocating a full-file buffer.
    fn extract_regular_file(
        &self,
        inode: &ErofsInode,
        file: &mut File,
        bufs: &mut ExtractScratch,
    ) -> Result<()> {
        let size = inode.size as usize;
        if size == 0 {
            return Ok(());
        }

        const CHUNK_IO: usize = 1024 * 1024;

        match inode.datalayout {
            EROFS_INODE_FLAT_PLAIN => {
                let mut off = inode.u_raw as u64 * self.sb.block_size as u64;
                let mut rem = size;
                while rem > 0 {
                    let take = rem.min(CHUNK_IO);
                    let slice = self.reader.read_slice(off, take, &mut bufs.data)?;
                    file.write_all(&slice)?;
                    off += take as u64;
                    rem -= take;
                }
            }
            EROFS_INODE_FLAT_INLINE => {
                let blk_sz = self.sb.block_size;
                let nblocks = size / blk_sz;
                let tail = size % blk_sz;
                let mut rem = nblocks * blk_sz;
                let mut off = inode.u_raw as u64 * blk_sz as u64;
                while rem > 0 {
                    let take = rem.min(CHUNK_IO);
                    let slice = self.reader.read_slice(off, take, &mut bufs.data)?;
                    file.write_all(&slice)?;
                    off += take as u64;
                    rem -= take;
                }
                if tail > 0 {
                    let inline_off =
                        inode.iloc + inode.inode_isize as u64 + inode.xattr_isize as u64;
                    let slice = self.reader.read_slice(inline_off, tail, &mut bufs.data)?;
                    file.write_all(&slice)?;
                }
            }
            EROFS_INODE_CHUNK_BASED => {
                let blk_sz = self.sb.block_size;
                let chunk_format = inode.u_raw;
                let chunkbits = self.sb.blkszbits + (chunk_format & 0x1F) as u8;
                let chunk_size = 1usize << chunkbits;
                let is_indexes = (chunk_format & 0x20) != 0;
                let entry_size = if is_indexes { 8 } else { 4 };
                let num_chunks = size.div_ceil(chunk_size);
                let table_off = inode.iloc + inode.inode_isize as u64 + inode.xattr_isize as u64;
                let table = self.reader.read_slice(
                    table_off,
                    num_chunks * entry_size,
                    &mut bufs.scratch,
                )?;

                let mut bw = BufWriter::with_capacity(256 * 1024, file);
                for i in 0..num_chunks {
                    let start = i * chunk_size;
                    let len = (size - start).min(chunk_size);
                    let blkaddr = if is_indexes {
                        read_u32_le(&table, i * 8 + 4)
                    } else {
                        read_u32_le(&table, i * 4)
                    };
                    if blkaddr == u32::MAX {
                        let mut rem = len;
                        while rem > 0 {
                            let take = rem.min(CHUNK_IO);
                            bufs.data.resize(take, 0);
                            bufs.data[..take].fill(0);
                            bw.write_all(&bufs.data[..take])?;
                            rem -= take;
                        }
                    } else {
                        let mut off = blkaddr as u64 * blk_sz as u64;
                        let mut rem = len;
                        while rem > 0 {
                            let take = rem.min(CHUNK_IO);
                            bufs.data.resize(take, 0);
                            self.reader.read_at(off, &mut bufs.data[..take])?;
                            bw.write_all(&bufs.data[..take])?;
                            off += take as u64;
                            rem -= take;
                        }
                    }
                }
                bw.flush()?;
            }
            EROFS_INODE_COMPRESSED_FULL | EROFS_INODE_COMPRESSED_COMPACT => {
                self.stream_compressed(inode, size, file, bufs)?;
            }
            other => {
                bail!("unsupported EROFS datalayout {other} for nid {}", inode.nid);
            }
        }
        Ok(())
    }

    fn stream_compressed(
        &self,
        inode: &ErofsInode,
        out_len: usize,
        file: &mut File,
        bufs: &mut ExtractScratch,
    ) -> Result<()> {
        let write_buf = &mut bufs.data;
        let scratch = &mut bufs.scratch;
        let comp_scratch = &mut bufs.comp;
        let decomp_scratch = &mut bufs.decomp;
        let blk_sz = self.sb.block_size;
        let hdr_off = (inode.iloc + inode.inode_isize as u64 + inode.xattr_isize as u64 + 7) & !7;
        let mut hdr = [0u8; 8];
        self.reader.read_at(hdr_off, &mut hdr)?;

        let advise = read_u16_le(&hdr, 4);
        let algo_byte = hdr[6];
        let h_clusterbits = hdr[7] & 0x07;
        let lclusterbits = self.sb.blkszbits + h_clusterbits;
        let lclustersize = 1usize << lclusterbits;

        let totalidx = out_len.div_ceil(lclustersize);
        let lclusters = if inode.datalayout == EROFS_INODE_COMPRESSED_FULL {
            // Legacy full-index layout reserves 8 bytes after the map header.
            self.decode_full_lclusters(hdr_off + 16, totalidx, scratch)?
        } else {
            self.decode_compact_lclusters(hdr_off + 8, totalidx, advise, scratch)?
        };

        write_buf.clear();
        const WRITE_FLUSH_THRESH: usize = 256 * 1024;
        const READ_BATCH_MAX: usize = 512 * 1024;

        let mut buf_phys_start = 0u64;
        let mut buf_phys_end = 0u64;
        let mut written = 0usize;
        let mut lcn = 0usize;

        while lcn < totalidx {
            let lc = &lclusters[lcn];
            if lc.ltype == Z_EROFS_LCLUSTER_TYPE_NONHEAD {
                lcn += 1;
                continue;
            }

            let logical_start = lcn * lclustersize + lc.clusterofs as usize;
            if logical_start >= out_len {
                break;
            }
            if logical_start > written {
                let gap = logical_start - written;
                let old_len = write_buf.len();
                write_buf.resize(old_len + gap, 0);
                written = logical_start;
                if write_buf.len() >= WRITE_FLUSH_THRESH {
                    file.write_all(write_buf)?;
                    write_buf.clear();
                }
            }

            let mut next_lcn = lcn + 1;
            let mut compressed_blks = 1usize;
            if lc.cblkcnt > 0 {
                compressed_blks = lc.cblkcnt as usize;
            }
            while next_lcn < totalidx && lclusters[next_lcn].ltype == Z_EROFS_LCLUSTER_TYPE_NONHEAD
            {
                if lc.cblkcnt == 0 && lclusters[next_lcn].cblkcnt > 0 {
                    compressed_blks = lclusters[next_lcn].cblkcnt as usize;
                }
                next_lcn += 1;
            }

            let logical_end = if next_lcn < totalidx {
                next_lcn * lclustersize + lclusters[next_lcn].clusterofs as usize
            } else {
                out_len
            };
            let decomp_len = logical_end
                .saturating_sub(logical_start)
                .min(out_len - logical_start);

            if decomp_len > 0 {
                let phys_off = lc.blkaddr as u64 * blk_sz as u64;
                let phys_len = compressed_blks * blk_sz;
                let phys_end = phys_off + phys_len as u64;

                if phys_off < buf_phys_start || phys_end > buf_phys_end {
                    // Look ahead to batch contiguous pclusters up to READ_BATCH_MAX.
                    let mut batch_end = phys_end;
                    let mut scan = next_lcn;
                    while scan < totalidx && (batch_end - phys_off) < READ_BATCH_MAX as u64 {
                        let slc = &lclusters[scan];
                        if slc.ltype == Z_EROFS_LCLUSTER_TYPE_NONHEAD {
                            scan += 1;
                            continue;
                        }
                        let s_logical_start = scan * lclustersize + slc.clusterofs as usize;
                        if s_logical_start >= out_len {
                            break;
                        }
                        let mut s_next = scan + 1;
                        let mut s_blks = if slc.cblkcnt > 0 {
                            slc.cblkcnt as usize
                        } else {
                            1usize
                        };
                        while s_next < totalidx
                            && lclusters[s_next].ltype == Z_EROFS_LCLUSTER_TYPE_NONHEAD
                        {
                            if slc.cblkcnt == 0 && lclusters[s_next].cblkcnt > 0 {
                                s_blks = lclusters[s_next].cblkcnt as usize;
                            }
                            s_next += 1;
                        }
                        let s_phys_off = slc.blkaddr as u64 * blk_sz as u64;
                        let s_phys_len = (s_blks * blk_sz) as u64;
                        if s_phys_off == batch_end
                            && (batch_end + s_phys_len - phys_off) <= READ_BATCH_MAX as u64
                        {
                            batch_end += s_phys_len;
                            scan = s_next;
                        } else {
                            break;
                        }
                    }

                    let batch_len = (batch_end - phys_off) as usize;
                    if comp_scratch.capacity() < batch_len {
                        comp_scratch.reserve(batch_len - comp_scratch.len());
                    }
                    // SAFETY: `read_at` initializes all `batch_len` bytes before any read.
                    unsafe { comp_scratch.set_len(batch_len) };
                    self.reader
                        .read_at(phys_off, &mut comp_scratch[..batch_len])?;
                    buf_phys_start = phys_off;
                    buf_phys_end = batch_end;
                }

                let raw_slice = &comp_scratch
                    [(phys_off - buf_phys_start) as usize..(phys_end - buf_phys_start) as usize];

                if lc.ltype == Z_EROFS_LCLUSTER_TYPE_PLAIN {
                    write_buf.extend_from_slice(&raw_slice[..decomp_len]);
                } else {
                    let algo = if lc.ltype == Z_EROFS_LCLUSTER_TYPE_HEAD2 {
                        (algo_byte >> 4) & 0x0F
                    } else {
                        algo_byte & 0x0F
                    };
                    if algo != 0 {
                        bail!(
                            "unsupported EROFS compression algorithm {algo} in nid {}",
                            inode.nid
                        );
                    }
                    let src =
                        if (self.sb.feature_incompat & EROFS_FEATURE_INCOMPAT_LZ4_0PADDING) != 0 {
                            let first_nz = raw_slice
                                .iter()
                                .position(|&b| b != 0)
                                .unwrap_or(raw_slice.len());
                            &raw_slice[first_nz..]
                        } else {
                            raw_slice
                        };
                    let min_slack = decomp_len.max(65536);
                    let old_len = write_buf.len();
                    write_buf.reserve(min_slack);
                    // SAFETY: `MaybeUninit<u8>` has the same layout as `u8`; `decompress_into` only
                    // writes to the slice and returns `n` initialized bytes, after which we set_len(old_len + decomp_len).
                    let dst_slice = unsafe {
                        std::slice::from_raw_parts_mut(
                            write_buf.as_mut_ptr().add(old_len),
                            write_buf.capacity() - old_len,
                        )
                    };
                    let n = lz4_flex::block::decompress_into(src, dst_slice).with_context(|| {
                        format!(
                            "LZ4 decompress failed for nid {} at lcn {lcn} (phys_len={phys_len}, decomp_len={decomp_len})",
                            inode.nid
                        )
                    })?;
                    if n < decomp_len {
                        bail!(
                            "LZ4 decompressed {n} bytes, expected at least {decomp_len} for nid {}",
                            inode.nid
                        );
                    }
                    // SAFETY: `decompress_into` initialized `n >= decomp_len` bytes at `old_len..old_len + decomp_len`.
                    unsafe { write_buf.set_len(old_len + decomp_len) };
                    let _ = decomp_scratch;
                }
                written += decomp_len;
                if write_buf.len() >= WRITE_FLUSH_THRESH {
                    file.write_all(write_buf)?;
                    write_buf.clear();
                }
            }

            lcn = next_lcn;
        }

        if written < out_len {
            let rem = out_len - written;
            let old_len = write_buf.len();
            write_buf.resize(old_len + rem, 0);
        }
        if !write_buf.is_empty() {
            file.write_all(write_buf)?;
            write_buf.clear();
        }
        Ok(())
    }

    fn read_chunk_based(
        &self,
        inode: &ErofsInode,
        out: &mut [u8],
        scratch: &mut Vec<u8>,
    ) -> Result<()> {
        let blk_sz = self.sb.block_size;
        let chunk_format = inode.u_raw;
        let chunkbits = self.sb.blkszbits + (chunk_format & 0x1F) as u8;
        let chunk_size = 1usize << chunkbits;
        let is_indexes = (chunk_format & 0x20) != 0;
        let entry_size = if is_indexes { 8 } else { 4 };
        let num_chunks = out.len().div_ceil(chunk_size);
        let table_off = inode.iloc + inode.inode_isize as u64 + inode.xattr_isize as u64;
        let table = self
            .reader
            .read_slice(table_off, num_chunks * entry_size, scratch)?;

        for i in 0..num_chunks {
            let start = i * chunk_size;
            let len = (out.len() - start).min(chunk_size);
            let blkaddr = if is_indexes {
                read_u32_le(&table, i * 8 + 4)
            } else {
                read_u32_le(&table, i * 4)
            };
            if blkaddr == u32::MAX {
                out[start..start + len].fill(0);
            } else {
                self.reader
                    .read_at(blkaddr as u64 * blk_sz as u64, &mut out[start..start + len])?;
            }
        }
        Ok(())
    }

    fn read_compressed(
        &self,
        inode: &ErofsInode,
        out: &mut [u8],
        scratch: &mut Vec<u8>,
        comp_scratch: &mut Vec<u8>,
        decomp_scratch: &mut [u8],
    ) -> Result<()> {
        let blk_sz = self.sb.block_size;
        let hdr_off = (inode.iloc + inode.inode_isize as u64 + inode.xattr_isize as u64 + 7) & !7;
        let mut hdr = [0u8; 8];
        self.reader.read_at(hdr_off, &mut hdr)?;

        let advise = read_u16_le(&hdr, 4);
        let algo_byte = hdr[6];
        let h_clusterbits = hdr[7] & 0x07;
        let lclusterbits = self.sb.blkszbits + h_clusterbits;
        let lclustersize = 1usize << lclusterbits;

        let totalidx = out.len().div_ceil(lclustersize);
        let lclusters = if inode.datalayout == EROFS_INODE_COMPRESSED_FULL {
            // Legacy full-index layout reserves 8 bytes after the map header.
            self.decode_full_lclusters(hdr_off + 16, totalidx, scratch)?
        } else {
            self.decode_compact_lclusters(hdr_off + 8, totalidx, advise, scratch)?
        };

        // Reconstruct physical clusters (pclusters) from lclusters and decompress each.
        let mut lcn = 0usize;
        while lcn < totalidx {
            let lc = &lclusters[lcn];
            if lc.ltype == Z_EROFS_LCLUSTER_TYPE_NONHEAD {
                lcn += 1;
                continue;
            }

            let logical_start = lcn * lclustersize + lc.clusterofs as usize;
            if logical_start >= out.len() {
                break;
            }

            // Find the next HEAD lcluster to determine uncompressed output length of this pcluster.
            let mut next_lcn = lcn + 1;
            let mut compressed_blks = 1usize;
            if lc.cblkcnt > 0 {
                compressed_blks = lc.cblkcnt as usize;
            }
            while next_lcn < totalidx && lclusters[next_lcn].ltype == Z_EROFS_LCLUSTER_TYPE_NONHEAD
            {
                if lc.cblkcnt == 0 && lclusters[next_lcn].cblkcnt > 0 {
                    compressed_blks = lclusters[next_lcn].cblkcnt as usize;
                }
                next_lcn += 1;
            }

            let logical_end = if next_lcn < totalidx {
                next_lcn * lclustersize + lclusters[next_lcn].clusterofs as usize
            } else {
                out.len()
            };
            let decomp_len = logical_end
                .saturating_sub(logical_start)
                .min(out.len() - logical_start);

            if decomp_len > 0 {
                let phys_off = lc.blkaddr as u64 * blk_sz as u64;
                let phys_len = compressed_blks * blk_sz;

                if lc.ltype == Z_EROFS_LCLUSTER_TYPE_PLAIN {
                    self.reader.read_at(
                        phys_off,
                        &mut out[logical_start..logical_start + decomp_len],
                    )?;
                } else {
                    let algo = if lc.ltype == Z_EROFS_LCLUSTER_TYPE_HEAD2 {
                        (algo_byte >> 4) & 0x0F
                    } else {
                        algo_byte & 0x0F
                    };
                    if algo != 0 {
                        bail!(
                            "unsupported EROFS compression algorithm {algo} in nid {}",
                            inode.nid
                        );
                    }
                    comp_scratch.resize(phys_len, 0);
                    self.reader.read_at(phys_off, comp_scratch)?;
                    let src =
                        if (self.sb.feature_incompat & EROFS_FEATURE_INCOMPAT_LZ4_0PADDING) != 0 {
                            let first_nz = comp_scratch
                                .iter()
                                .position(|&b| b != 0)
                                .unwrap_or(comp_scratch.len());
                            &comp_scratch[first_nz..]
                        } else {
                            comp_scratch.as_slice()
                        };
                    let dst_buf = if decomp_len <= decomp_scratch.len() {
                        &mut *decomp_scratch
                    } else {
                        &mut out[logical_start..logical_start + decomp_len]
                    };
                    let n = lz4_flex::block::decompress_into(src, dst_buf).with_context(|| {
                        format!(
                            "LZ4 decompress failed for nid {} at lcn {lcn} (phys_len={phys_len}, decomp_len={decomp_len})",
                            inode.nid
                        )
                    })?;
                    if n < decomp_len {
                        bail!(
                            "LZ4 decompressed {n} bytes, expected at least {decomp_len} for nid {}",
                            inode.nid
                        );
                    }
                    if decomp_len <= decomp_scratch.len() {
                        out[logical_start..logical_start + decomp_len]
                            .copy_from_slice(&decomp_scratch[..decomp_len]);
                    }
                }
            }

            lcn = next_lcn;
        }

        Ok(())
    }

    fn decode_full_lclusters(
        &self,
        ebase: u64,
        totalidx: usize,
        scratch: &mut Vec<u8>,
    ) -> Result<Vec<DecodedLcluster>> {
        let aligned_base = (ebase + 7) & !7;
        let data = self
            .reader
            .read_slice(aligned_base, totalidx * 8, scratch)?;
        let mut out = Vec::with_capacity(totalidx);
        for i in 0..totalidx {
            let off = i * 8;
            let advise = read_u16_le(&data, off);
            let clusterofs = read_u16_le(&data, off + 2);
            let u = read_u32_le(&data, off + 4);
            let ltype = (advise & 0x03) as u8;
            out.push(DecodedLcluster {
                ltype,
                clusterofs,
                blkaddr: u,
                cblkcnt: 0,
            });
        }
        Ok(out)
    }

    fn decode_compact_lclusters(
        &self,
        ebase: u64,
        totalidx: usize,
        advise: u16,
        scratch: &mut Vec<u8>,
    ) -> Result<Vec<DecodedLcluster>> {
        let is_2b = (advise & Z_EROFS_ADVISE_COMPACTED_2B) != 0
            && (self.sb.feature_incompat & EROFS_FEATURE_INCOMPAT_BIG_PCLUSTER) == 0
            || (advise & Z_EROFS_ADVISE_COMPACTED_2B) != 0;

        let big_pcluster =
            (advise & (Z_EROFS_ADVISE_BIG_PCLUSTER_1 | Z_EROFS_ADVISE_BIG_PCLUSTER_2)) != 0;

        let compacted_4b_initial = (((32 - (ebase % 32)) / 4) & 7) as usize;
        let compacted_4b_initial = compacted_4b_initial.min(totalidx);
        let compacted_2b_total = if is_2b && totalidx > compacted_4b_initial {
            ((totalidx - compacted_4b_initial) / 16) * 16
        } else {
            0
        };
        let compacted_4b_end = totalidx - compacted_4b_initial - compacted_2b_total;

        let total_bytes = compacted_4b_initial.div_ceil(2) * 8
            + compacted_2b_total * 2
            + compacted_4b_end.div_ceil(2) * 8;
        let raw = self.reader.read_slice(ebase, total_bytes, scratch)?;

        let mut out = Vec::with_capacity(totalidx);
        let mut pos = 0usize;

        // 1. Initial 4B section (2 lclusters per 8 bytes).
        pos = decode_4b_section(&raw, pos, compacted_4b_initial, big_pcluster, &mut out);

        // 2. Main 2B section (16 lclusters per 32-byte pack).
        let packs_2b = compacted_2b_total / 16;
        for _ in 0..packs_2b {
            let pack = &raw[pos..pos + 32];
            pos += 32;
            let mut blkaddr = read_u32_le(pack, 28);
            let mut prev_cblkcnt = 0u32;
            let mut seen_head = false;

            for i in 0..16 {
                let lo = read_14bits(pack, i * 14);
                let ltype = ((lo >> 12) & 0x03) as u8;
                match ltype {
                    Z_EROFS_LCLUSTER_TYPE_NONHEAD => {
                        let cblkcnt = if big_pcluster && (lo & Z_EROFS_LI_D0_CBLKCNT) != 0 {
                            let c = lo & 0x3FF;
                            prev_cblkcnt = c as u32;
                            c
                        } else {
                            let d0 = lo & 0x3FF;
                            if d0 == 1 {
                                prev_cblkcnt = 1;
                            }
                            0
                        };
                        out.push(DecodedLcluster {
                            ltype,
                            clusterofs: 0,
                            blkaddr: 0,
                            cblkcnt,
                        });
                    }
                    _ => {
                        let clusterofs = lo & 0xFFF;
                        if prev_cblkcnt > 0 {
                            blkaddr = blkaddr.wrapping_add(prev_cblkcnt);
                        } else if !big_pcluster || seen_head {
                            blkaddr = blkaddr.wrapping_add(1);
                        }
                        seen_head = true;
                        prev_cblkcnt = 0;
                        out.push(DecodedLcluster {
                            ltype,
                            clusterofs,
                            blkaddr,
                            cblkcnt: 0,
                        });
                    }
                }
            }
        }

        // 3. Trailing 4B section.
        decode_4b_section(&raw, pos, compacted_4b_end, big_pcluster, &mut out);

        Ok(out)
    }

    fn read_dir_entries(
        &self,
        inode: &ErofsInode,
        data_buf: &mut Vec<u8>,
        scratch: &mut Vec<u8>,
        comp_scratch: &mut Vec<u8>,
    ) -> Result<Vec<(String, u64, u8)>> {
        let mut decomp_scratch = vec![0u8; 65536];
        self.read_inode_data(inode, data_buf, scratch, comp_scratch, &mut decomp_scratch)?;
        let blk_sz = self.sb.block_size;
        let mut entries = Vec::new();
        let mut blk_off = 0usize;

        while blk_off < data_buf.len() {
            let blk_end = (blk_off + blk_sz).min(data_buf.len());
            let blk = &data_buf[blk_off..blk_end];
            if blk.len() < 12 {
                break;
            }
            let first_nameoff = read_u16_le(blk, 8) as usize;
            if first_nameoff < 12 || first_nameoff > blk.len() {
                break;
            }
            let nb = first_nameoff / 12;
            for i in 0..nb {
                let d_off = i * 12;
                let nid = read_u64_le(blk, d_off);
                let nameoff = read_u16_le(blk, d_off + 8) as usize;
                let file_type = blk[d_off + 10];
                let next_off = if i + 1 < nb {
                    read_u16_le(blk, (i + 1) * 12 + 8) as usize
                } else {
                    blk.len()
                };
                if nameoff > blk.len() || next_off > blk.len() || next_off < nameoff {
                    continue;
                }
                let raw_name = &blk[nameoff..next_off];
                let nul = raw_name
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(raw_name.len());
                let name = std::str::from_utf8(&raw_name[..nul])
                    .unwrap_or_default()
                    .to_string();
                if name != "." && name != ".." && !name.is_empty() {
                    entries.push((name, nid, file_type));
                }
            }
            blk_off += blk_sz;
        }
        Ok(entries)
    }

    /// Extracts the entire EROFS volume to `out_dir` in parallel using `rayon`,
    /// returning lossless `FileManifestEntry` metadata for every entry.
    pub fn extract_all(
        &self,
        part_name: &str,
        out_dir: &Path,
        apply_xattrs: bool,
    ) -> Result<Vec<FileManifestEntry>> {
        let t_scan = Instant::now();
        fs::create_dir_all(out_dir)?;

        let mut scratch = Vec::with_capacity(4096);
        let mut shared_scratch = Vec::with_capacity(4096);
        let mut data_buf = Vec::with_capacity(8192);
        let mut comp_scratch = Vec::with_capacity(8192);

        let root_inode = self.read_inode(self.sb.root_nid, &mut scratch)?;
        let root_xattrs = self.read_xattrs(&root_inode, &mut scratch, &mut shared_scratch)?;

        let mut discovered = Vec::with_capacity(4096);
        let mut seen_nids: HashMap<u64, String> = HashMap::with_capacity(4096);
        let mut dir_queue: Vec<(String, ErofsInode)> = Vec::with_capacity(512);

        discovered.push(DiscoveredEntry {
            rel_path: String::new(),
            inode: root_inode.clone(),
            xattrs: root_xattrs,
            hardlink_target: None,
        });
        dir_queue.push((String::new(), root_inode));

        while let Some((dir_rel, dir_inode)) = dir_queue.pop() {
            let children =
                self.read_dir_entries(&dir_inode, &mut data_buf, &mut scratch, &mut comp_scratch)?;
            for (name, child_nid, file_type) in children {
                let rel_path = if dir_rel.is_empty() {
                    name
                } else {
                    let mut s = String::with_capacity(dir_rel.len() + 1 + name.len());
                    s.push_str(&dir_rel);
                    s.push('/');
                    s.push_str(&name);
                    s
                };

                let child_inode = self.read_inode(child_nid, &mut scratch)?;
                let xattrs = self.read_xattrs(&child_inode, &mut scratch, &mut shared_scratch)?;

                let is_dir = (child_inode.mode & S_IFMT) == S_IFDIR || file_type == EROFS_FT_DIR;
                let hardlink_target = if !is_dir && child_inode.nlink > 1 {
                    if let Some(first_path) = seen_nids.get(&child_nid) {
                        Some(first_path.clone())
                    } else {
                        seen_nids.insert(child_nid, rel_path.clone());
                        None
                    }
                } else {
                    None
                };

                if is_dir {
                    dir_queue.push((rel_path.clone(), child_inode.clone()));
                }
                discovered.push(DiscoveredEntry {
                    rel_path,
                    inode: child_inode,
                    xattrs,
                    hardlink_target,
                });
            }
        }

        // Create all directories first (sequentially in path order so parents exist).
        let mut dirs: Vec<&DiscoveredEntry> = discovered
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
            "partition.scan.complete"
        );

        // Extract all non-hardlink regular files, symlinks, and special files in parallel.
        #[cfg(unix)]
        let is_root = unsafe { libc::geteuid() == 0 };
        #[cfg(not(unix))]
        let is_root = false;
        let do_chown = is_root;
        let do_xattrs = is_root || apply_xattrs;
        let progress = AtomicUsize::new(0);
        let progress_step = (total_files / 5).clamp(250, 1000);

        // Sort non-hardlink indices by physical offset so concurrent reads are mostly sequential.
        let mut work_order: Vec<(u64, usize)> = discovered
            .iter()
            .enumerate()
            .filter(|(_, e)| e.hardlink_target.is_none())
            .map(|(idx, e)| {
                let virt = match e.inode.datalayout {
                    EROFS_INODE_FLAT_PLAIN | EROFS_INODE_FLAT_INLINE => {
                        e.inode.u_raw as u64 * self.sb.block_size as u64
                    }
                    _ => e.inode.iloc,
                };
                let phys = self.reader.physical_file_offset(virt).unwrap_or(u64::MAX);
                (phys, idx)
            })
            .collect();
        work_order.sort_unstable_by_key(|&(phys, _)| phys);

        let non_hardlink_manifests: Vec<Result<FileManifestEntry>> = work_order
            .par_iter()
            .with_max_len(1)
            .map_init(ExtractScratch::new, |bufs, &(_, idx)| {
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
                    S_IFDIR => {
                        // Already created; permissions/mtime applied after files.
                    }
                    S_IFREG => {
                        let mode = (entry.inode.mode & 0o7777) as u32;
                        let mut opts = OpenOptions::new();
                        opts.write(true).create(true).truncate(true);
                        #[cfg(unix)]
                        opts.mode(mode);
                        #[cfg(not(unix))]
                        let _ = mode;
                        let mut file = match opts.open(&full_path) {
                            Ok(f) => f,
                            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                                let _ = fs::remove_file(&full_path);
                                opts.open(&full_path)?
                            }
                            Err(e) => return Err(e.into()),
                        };
                        self.extract_regular_file(&entry.inode, &mut file, bufs)?;
                        let _ = file.set_times(fs::FileTimes::new().set_modified(to_system_time(
                            entry.inode.mtime,
                            entry.inode.mtime_nsec,
                        )));
                        apply_fd_metadata(&file, &entry.inode, &entry.xattrs, do_chown, do_xattrs);
                    }
                    S_IFLNK => {
                        self.read_inode_data(
                            &entry.inode,
                            &mut bufs.data,
                            &mut bufs.scratch,
                            &mut bufs.comp,
                            &mut bufs.decomp,
                        )?;
                        let target = String::from_utf8_lossy(&bufs.data).into_owned();
                        let _ = fs::remove_file(&full_path);
                        crate::util::posix::symlink_file_or_dir(Path::new(&target), &full_path)?;
                        symlink_target = Some(target);
                        apply_symlink_metadata(
                            &full_path,
                            &entry.inode,
                            &entry.xattrs,
                            do_chown,
                            do_xattrs,
                        );
                    }
                    S_IFCHR | S_IFBLK | S_IFIFO | S_IFSOCK => {
                        rdev = Some(entry.inode.u_raw);
                        // FIFOs and sockets can be materialized unprivileged; device nodes
                        // require root, in which case mknod fails harmlessly and the
                        // manifest still records the node for later rebuilds.
                        create_special_node(&full_path, entry.inode.mode, entry.inode.u_raw);
                        if full_path.symlink_metadata().is_ok() {
                            apply_unix_metadata(
                                &full_path,
                                &entry.inode,
                                &entry.xattrs,
                                do_chown,
                                do_xattrs,
                            );
                        }
                    }
                    _ => {}
                }

                let done = progress.fetch_add(1, Ordering::Relaxed) + 1;
                if done.is_multiple_of(progress_step) && done < total_files {
                    info!(
                        partition = part_name,
                        done,
                        total = total_files,
                        "partition.extract.progress"
                    );
                }

                Ok(build_manifest_entry(entry, symlink_target, rdev))
            })
            .collect();

        let mut manifests = Vec::with_capacity(discovered.len());
        for res in non_hardlink_manifests {
            manifests.push(res?);
        }

        // Link hardlinks after targets exist.
        for entry in discovered.iter().filter(|e| e.hardlink_target.is_some()) {
            let target_rel = entry.hardlink_target.as_ref().unwrap();
            let dst = out_dir.join(&entry.rel_path);
            let src = out_dir.join(target_rel);
            let _ = fs::remove_file(&dst);
            fs::hard_link(&src, &dst)?;
            manifests.push(build_manifest_entry(entry, None, None));
        }

        // Apply directory permissions, mtimes, and xattrs bottom-up so read-only dirs don't block child writes.
        dirs.sort_unstable_by_key(|a| std::cmp::Reverse(a.rel_path.len()));
        for d in dirs {
            let full_path: PathBuf = if d.rel_path.is_empty() {
                out_dir.to_path_buf()
            } else {
                out_dir.join(&d.rel_path)
            };
            apply_unix_metadata(&full_path, &d.inode, &d.xattrs, do_chown, do_xattrs);
            let _ = set_path_mtime(&full_path, d.inode.mtime, d.inode.mtime_nsec);
        }

        manifests.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        Ok(manifests)
    }

    /// Reads an inode by NID.
    pub fn read_inode_by_nid(&self, nid: u64) -> Result<ErofsInode> {
        let mut scratch = Vec::with_capacity(256);
        self.read_inode(nid, &mut scratch)
    }

    /// Reads directory entries `(name, child_nid, file_type)` for a directory NID.
    pub fn read_dir_by_nid(&self, nid: u64) -> Result<Vec<(String, u64, u8)>> {
        let mut scratch = Vec::with_capacity(256);
        let inode = self.read_inode(nid, &mut scratch)?;
        let mut data_buf = Vec::with_capacity(8192);
        let mut comp_scratch = Vec::with_capacity(8192);
        self.read_dir_entries(&inode, &mut data_buf, &mut scratch, &mut comp_scratch)
    }

    /// Extracts one file directly from the volume to `out_path` without
    /// materializing the rest of the filesystem.
    pub fn extract_file_by_nid(&self, nid: u64, out_path: &Path) -> Result<u64> {
        let mut scratch = Vec::with_capacity(4096);
        let inode = self.read_inode(nid, &mut scratch)?;
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let mut file = File::create(out_path)?;
        let mut bufs = ExtractScratch::new();
        self.extract_regular_file(&inode, &mut file, &mut bufs)?;
        file.flush()?;
        Ok(inode.size)
    }

    /// Reads the full uncompressed contents of a regular file or symlink by NID.
    pub fn read_file_by_nid(&self, nid: u64) -> Result<Vec<u8>> {
        let mut scratch = Vec::with_capacity(256);
        let inode = self.read_inode(nid, &mut scratch)?;
        let mut out = Vec::new();
        let mut comp_scratch = Vec::with_capacity(8192);
        let mut decomp_scratch = vec![0u8; 65536];
        self.read_inode_data(
            &inode,
            &mut out,
            &mut scratch,
            &mut comp_scratch,
            &mut decomp_scratch,
        )?;
        Ok(out)
    }

    /// Reads the full uncompressed contents of a regular file or symlink by NID into reusable buffers.
    pub fn read_file_by_nid_into(
        &self,
        nid: u64,
        out: &mut Vec<u8>,
        scratch: &mut Vec<u8>,
        comp_scratch: &mut Vec<u8>,
        decomp_scratch: &mut Vec<u8>,
    ) -> Result<()> {
        if decomp_scratch.len() < 65536 {
            decomp_scratch.resize(65536, 0);
        }
        let inode = self.read_inode(nid, scratch)?;
        self.read_inode_data(&inode, out, scratch, comp_scratch, decomp_scratch)
    }

    /// Reads xattrs for an inode by NID.
    pub fn read_xattrs_by_nid(&self, nid: u64) -> Result<Vec<XattrEntry>> {
        let mut scratch = Vec::with_capacity(256);
        let mut shared_scratch = Vec::with_capacity(256);
        let inode = self.read_inode(nid, &mut scratch)?;
        self.read_xattrs(&inode, &mut scratch, &mut shared_scratch)
    }

    fn copy_physical_range<W: Write + ?Sized>(
        &self,
        offset: u64,
        mut len: u64,
        writer: &mut W,
    ) -> Result<()> {
        const CHUNK: usize = 1024 * 1024;
        let mut scratch = Vec::with_capacity(CHUNK);
        let mut off = offset;
        while len > 0 {
            let take = (len as usize).min(CHUNK);
            let slice = self.reader.read_slice(off, take, &mut scratch)?;
            writer.write_all(&slice)?;
            off += take as u64;
            len -= take as u64;
        }
        Ok(())
    }

    /// Copies a regular file's raw on-disk representation (compressed pclusters
    /// or flat blocks) into `writer`, without decompressing or recompressing it.
    /// Returns metadata for the new inode, with data block addresses assigned
    /// from `next_data_blk`.
    pub(crate) fn copy_raw_regular_file<W: Write + ?Sized>(
        &self,
        nid: u64,
        writer: &mut W,
        next_data_blk: &mut u32,
        inline_overhead: usize,
    ) -> Result<RawCopiedFile> {
        let mut scratch = Vec::with_capacity(4096);
        let inode = self.read_inode(nid, &mut scratch)?;
        let blk_sz = self.sb.block_size;
        let write_uncompressed =
            |data: &[u8], writer: &mut W, next_data_blk: &mut u32| -> Result<RawCopiedFile> {
                let blocks = data.len().div_ceil(blk_sz);
                let u_raw = if blocks > 0 {
                    let base = *next_data_blk;
                    writer.write_all(data)?;
                    let rem = data.len() % blk_sz;
                    if rem != 0 {
                        let pad = blk_sz - rem;
                        writer.write_all(&vec![0u8; pad])?;
                    }
                    *next_data_blk += blocks as u32;
                    base
                } else {
                    0
                };
                Ok(RawCopiedFile {
                    size: data.len() as u64,
                    datalayout: EROFS_INODE_FLAT_PLAIN,
                    u_raw,
                    inline_tail: Vec::new(),
                    comp_map: Vec::new(),
                    used_lz4: false,
                })
            };

        match inode.datalayout {
            EROFS_INODE_FLAT_PLAIN => {
                let size = inode.size as usize;
                if size == 0 {
                    return write_uncompressed(&[], writer, next_data_blk);
                }
                let blocks = size.div_ceil(blk_sz);
                let u_raw = *next_data_blk;
                self.copy_physical_range(
                    inode.u_raw as u64 * blk_sz as u64,
                    (blocks * blk_sz) as u64,
                    writer,
                )?;
                *next_data_blk += blocks as u32;
                Ok(RawCopiedFile {
                    size: inode.size,
                    datalayout: EROFS_INODE_FLAT_PLAIN,
                    u_raw,
                    inline_tail: Vec::new(),
                    comp_map: Vec::new(),
                    used_lz4: false,
                })
            }
            EROFS_INODE_FLAT_INLINE => {
                let size = inode.size as usize;
                let nblocks = size / blk_sz;
                let tail = size % blk_sz;
                let u_raw = if nblocks > 0 {
                    let base = *next_data_blk;
                    self.copy_physical_range(
                        inode.u_raw as u64 * blk_sz as u64,
                        (nblocks * blk_sz) as u64,
                        writer,
                    )?;
                    *next_data_blk += nblocks as u32;
                    base
                } else {
                    0
                };
                let mut inline_tail = vec![0u8; tail];
                if tail > 0 {
                    let inline_off =
                        inode.iloc + inode.inode_isize as u64 + inode.xattr_isize as u64;
                    self.reader.read_at(inline_off, &mut inline_tail)?;
                }
                if tail > 0 && inline_overhead + tail <= blk_sz {
                    Ok(RawCopiedFile {
                        size: inode.size,
                        datalayout: EROFS_INODE_FLAT_INLINE,
                        u_raw,
                        inline_tail,
                        comp_map: Vec::new(),
                        used_lz4: false,
                    })
                } else if tail > 0 {
                    // Extended inode + xattrs no longer leave room for the inline
                    // tail; promote it to one plain block instead.
                    let base = if nblocks > 0 { u_raw } else { *next_data_blk };
                    if nblocks == 0 {
                        // No blocks were written yet.
                        *next_data_blk = base;
                    }
                    writer.write_all(&inline_tail)?;
                    let pad = blk_sz - tail;
                    writer.write_all(&vec![0u8; pad])?;
                    *next_data_blk += 1;
                    Ok(RawCopiedFile {
                        size: inode.size,
                        datalayout: EROFS_INODE_FLAT_PLAIN,
                        u_raw: base,
                        inline_tail: Vec::new(),
                        comp_map: Vec::new(),
                        used_lz4: false,
                    })
                } else {
                    Ok(RawCopiedFile {
                        size: inode.size,
                        datalayout: EROFS_INODE_FLAT_PLAIN,
                        u_raw,
                        inline_tail: Vec::new(),
                        comp_map: Vec::new(),
                        used_lz4: false,
                    })
                }
            }
            EROFS_INODE_CHUNK_BASED => {
                let mut data = vec![0u8; inode.size as usize];
                self.read_chunk_based(&inode, &mut data, &mut scratch)?;
                write_uncompressed(&data, writer, next_data_blk)
            }
            EROFS_INODE_COMPRESSED_FULL | EROFS_INODE_COMPRESSED_COMPACT => {
                let hdr_off =
                    (inode.iloc + inode.inode_isize as u64 + inode.xattr_isize as u64 + 7) & !7;
                let mut hdr8 = [0u8; 8];
                self.reader.read_at(hdr_off, &mut hdr8)?;
                let h_clusterbits = hdr8[7] & 0x07;
                let lclustersize = blk_sz << h_clusterbits;
                let totalidx = (inode.size as usize).div_ceil(lclustersize);
                if totalidx == 0 {
                    return write_uncompressed(&[], writer, next_data_blk);
                }
                let lclusters = if inode.datalayout == EROFS_INODE_COMPRESSED_FULL {
                    let raw = self
                        .reader
                        .read_slice(hdr_off + 16, totalidx * 8, &mut scratch)?;
                    let mut out = Vec::with_capacity(totalidx);
                    for i in 0..totalidx {
                        let off = i * 8;
                        let advise = read_u16_le(&raw, off);
                        out.push(DecodedLcluster {
                            ltype: (advise & 0x03) as u8,
                            clusterofs: read_u16_le(&raw, off + 2),
                            blkaddr: read_u32_le(&raw, off + 4),
                            cblkcnt: 0,
                        });
                    }
                    out
                } else {
                    self.decode_compact_lclusters(
                        hdr_off + 8,
                        totalidx,
                        read_u16_le(&hdr8, 4),
                        &mut scratch,
                    )?
                };

                // First validate pcluster sizes so we can fail before writing.
                let mut heads = Vec::new();
                let mut lcn = 0usize;
                while lcn < totalidx {
                    let lc = &lclusters[lcn];
                    if lc.ltype == Z_EROFS_LCLUSTER_TYPE_NONHEAD {
                        lcn += 1;
                        continue;
                    }
                    let logical_start = lcn * lclustersize + lc.clusterofs as usize;
                    if logical_start >= inode.size as usize {
                        break;
                    }
                    let mut next_lcn = lcn + 1;
                    let mut compressed_blocks = if lc.cblkcnt > 0 {
                        lc.cblkcnt as usize
                    } else {
                        1usize
                    };
                    while next_lcn < totalidx
                        && lclusters[next_lcn].ltype == Z_EROFS_LCLUSTER_TYPE_NONHEAD
                    {
                        if lc.cblkcnt == 0 && lclusters[next_lcn].cblkcnt > 0 {
                            compressed_blocks = lclusters[next_lcn].cblkcnt as usize;
                        }
                        next_lcn += 1;
                    }
                    if compressed_blocks != 1 {
                        bail!(
                            "nid {nid}: multi-block compressed pcluster ({compressed_blocks} blocks) is not supported by raw debloat"
                        );
                    }
                    heads.push((lcn, lc.blkaddr, next_lcn));
                    lcn = next_lcn;
                }

                // Build a legacy full-index map in the new inode metadata.
                let mut comp_map = vec![0u8; 16 + totalidx * 8];
                comp_map[..8].copy_from_slice(&hdr8);
                // We always emit the legacy full-index layout, so clear
                // compact-index advice flags while keeping algorithm and
                // lclusterbits from the original map header.
                comp_map[4..6].fill(0);
                if inode.datalayout == EROFS_INODE_COMPRESSED_FULL {
                    let raw = self
                        .reader
                        .read_slice(hdr_off + 16, totalidx * 8, &mut scratch)?;
                    comp_map[16..].copy_from_slice(&raw);
                } else {
                    let mut idx = 0usize;
                    let mut lcn = 0usize;
                    while lcn < totalidx {
                        let lc = &lclusters[lcn];
                        if lc.ltype == Z_EROFS_LCLUSTER_TYPE_NONHEAD {
                            lcn += 1;
                            continue;
                        }
                        let next_lcn = heads.get(idx).map_or(totalidx, |h| h.2);
                        let off = 16 + lcn * 8;
                        comp_map[off..off + 2].copy_from_slice(&(lc.ltype as u16).to_le_bytes());
                        comp_map[off + 2..off + 4].copy_from_slice(&lc.clusterofs.to_le_bytes());
                        let count = next_lcn - lcn;
                        for d in 1..count {
                            let nh = 16 + (lcn + d) * 8;
                            comp_map[nh..nh + 2].copy_from_slice(
                                &(Z_EROFS_LCLUSTER_TYPE_NONHEAD as u16).to_le_bytes(),
                            );
                            comp_map[nh + 4..nh + 6].copy_from_slice(&(d as u16).to_le_bytes());
                            comp_map[nh + 6..nh + 8]
                                .copy_from_slice(&((count - d) as u16).to_le_bytes());
                        }
                        idx += 1;
                        lcn = next_lcn;
                    }
                }

                for &(head_lcn, src_blk, _) in &heads {
                    self.copy_physical_range(
                        src_blk as u64 * blk_sz as u64,
                        blk_sz as u64,
                        writer,
                    )?;
                    let off = 16 + head_lcn * 8 + 4;
                    comp_map[off..off + 4].copy_from_slice(&next_data_blk.to_le_bytes());
                    *next_data_blk += 1;
                }

                Ok(RawCopiedFile {
                    size: inode.size,
                    datalayout: EROFS_INODE_COMPRESSED_FULL,
                    u_raw: heads.len() as u32,
                    inline_tail: Vec::new(),
                    comp_map,
                    used_lz4: true,
                })
            }
            other => bail!("unsupported EROFS datalayout {other} for nid {nid}"),
        }
    }

    /// Walks the EROFS tree in memory without extracting file payloads to disk,
    /// returning sorted `FileManifestEntry` metadata for every entry.
    pub fn scan_manifests(&self) -> Result<Vec<FileManifestEntry>> {
        let mut scratch = Vec::with_capacity(4096);
        let mut shared_scratch = Vec::with_capacity(4096);
        let mut data_buf = Vec::with_capacity(8192);
        let mut comp_scratch = Vec::with_capacity(8192);
        let mut decomp_scratch = vec![0u8; 65536];

        let root_inode = self.read_inode(self.sb.root_nid, &mut scratch)?;
        let root_xattrs = self.read_xattrs(&root_inode, &mut scratch, &mut shared_scratch)?;

        let mut manifests = Vec::with_capacity(4096);
        let mut seen_nids: HashMap<u64, String> = HashMap::with_capacity(4096);
        let mut dir_queue: Vec<(String, ErofsInode)> = Vec::with_capacity(512);

        manifests.push(build_manifest_entry(
            &DiscoveredEntry {
                rel_path: String::new(),
                inode: root_inode.clone(),
                xattrs: root_xattrs,
                hardlink_target: None,
            },
            None,
            None,
        ));
        dir_queue.push((String::new(), root_inode));

        while let Some((dir_rel, dir_inode)) = dir_queue.pop() {
            let children =
                self.read_dir_entries(&dir_inode, &mut data_buf, &mut scratch, &mut comp_scratch)?;
            for (name, child_nid, file_type) in children {
                let rel_path = if dir_rel.is_empty() {
                    name
                } else {
                    format!("{dir_rel}/{name}")
                };

                let child_inode = self.read_inode(child_nid, &mut scratch)?;
                let xattrs = self.read_xattrs(&child_inode, &mut scratch, &mut shared_scratch)?;
                let ftype = child_inode.mode & S_IFMT;
                let is_dir = ftype == S_IFDIR || file_type == EROFS_FT_DIR;

                let hardlink_target = if !is_dir && child_inode.nlink > 1 {
                    if let Some(first_path) = seen_nids.get(&child_nid) {
                        Some(first_path.clone())
                    } else {
                        seen_nids.insert(child_nid, rel_path.clone());
                        None
                    }
                } else {
                    None
                };

                let mut symlink_target = None;
                let mut rdev = None;
                if hardlink_target.is_none() {
                    match ftype {
                        S_IFLNK => {
                            let mut target_bytes = Vec::new();
                            self.read_inode_data(
                                &child_inode,
                                &mut target_bytes,
                                &mut scratch,
                                &mut comp_scratch,
                                &mut decomp_scratch,
                            )?;
                            symlink_target =
                                Some(String::from_utf8_lossy(&target_bytes).into_owned());
                        }
                        S_IFCHR | S_IFBLK => {
                            rdev = Some(child_inode.u_raw);
                        }
                        _ => {}
                    }
                }

                if is_dir {
                    dir_queue.push((rel_path.clone(), child_inode.clone()));
                }
                manifests.push(build_manifest_entry(
                    &DiscoveredEntry {
                        rel_path,
                        inode: child_inode,
                        xattrs,
                        hardlink_target,
                    },
                    symlink_target,
                    rdev,
                ));
            }
        }

        manifests.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        Ok(manifests)
    }
}

#[derive(Debug, Clone, Copy)]
struct DecodedLcluster {
    ltype: u8,
    clusterofs: u16,
    blkaddr: u32,
    cblkcnt: u16,
}

fn decode_4b_section(
    raw: &[u8],
    mut pos: usize,
    count: usize,
    big_pcluster: bool,
    out: &mut Vec<DecodedLcluster>,
) -> usize {
    let mut i = 0usize;
    while i < count {
        let rem = (count - i).min(2);
        let lo0 = read_u16_le(raw, pos);
        let lo1 = if rem == 2 {
            read_u16_le(raw, pos + 2)
        } else {
            0
        };
        let mut blkaddr = read_u32_le(raw, pos + 4);
        pos += 8;

        let mut prev_cblkcnt = 0u32;
        let mut seen_head = false;
        for j in 0..rem {
            let lo = if j == 0 { lo0 } else { lo1 };
            let ltype = ((lo >> 12) & 0x03) as u8;
            match ltype {
                Z_EROFS_LCLUSTER_TYPE_NONHEAD => {
                    let cblkcnt = if big_pcluster && (lo & Z_EROFS_LI_D0_CBLKCNT) != 0 {
                        let c = lo & 0x3FF;
                        prev_cblkcnt = c as u32;
                        c
                    } else {
                        let d0 = lo & 0x3FF;
                        if d0 == 1 {
                            prev_cblkcnt = 1;
                        }
                        0
                    };
                    out.push(DecodedLcluster {
                        ltype,
                        clusterofs: 0,
                        blkaddr: 0,
                        cblkcnt,
                    });
                }
                _ => {
                    let clusterofs = lo & 0xFFF;
                    if prev_cblkcnt > 0 {
                        blkaddr = blkaddr.wrapping_add(prev_cblkcnt);
                    } else if !big_pcluster || seen_head {
                        blkaddr = blkaddr.wrapping_add(1);
                    }
                    seen_head = true;
                    prev_cblkcnt = 0;
                    out.push(DecodedLcluster {
                        ltype,
                        clusterofs,
                        blkaddr,
                        cblkcnt: 0,
                    });
                }
            }
        }
        i += rem;
    }
    pos
}

#[inline]
fn read_14bits(pack: &[u8], bit_off: usize) -> u16 {
    let byte_off = bit_off / 8;
    let bit_shift = bit_off % 8;
    let b0 = pack[byte_off] as u32;
    let b1 = pack[byte_off + 1] as u32;
    let b2 = if byte_off + 2 < 28 {
        pack[byte_off + 2] as u32
    } else {
        0
    };
    let word = b0 | (b1 << 8) | (b2 << 16);
    ((word >> bit_shift) & 0x3FFF) as u16
}

fn std_xattr_prefix(idx: u8) -> Option<&'static str> {
    match idx {
        0 => Some(""),
        1 => Some("user."),
        2 => Some("system.posix_acl_access"),
        3 => Some("system.posix_acl_default"),
        4 => Some("trusted."),
        6 => Some("security."),
        _ => None,
    }
}

fn to_system_time(secs: u64, nsec: u32) -> SystemTime {
    UNIX_EPOCH + Duration::new(secs, nsec)
}

fn build_manifest_entry(
    entry: &DiscoveredEntry,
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
        nid: entry.inode.nid,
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

fn apply_fd_metadata(
    file: &File,
    inode: &ErofsInode,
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

fn apply_unix_metadata(
    path: &Path,
    inode: &ErofsInode,
    xattrs: &[XattrEntry],
    do_chown: bool,
    do_xattrs: bool,
) {
    #[cfg(unix)]
    {
        let _ = fs::set_permissions(
            path,
            fs::Permissions::from_mode((inode.mode & 0o7777) as u32),
        );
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
    }
    #[cfg(not(unix))]
    let _ = (path, inode, xattrs, do_chown, do_xattrs);
}

fn apply_symlink_metadata(
    path: &Path,
    inode: &ErofsInode,
    xattrs: &[XattrEntry],
    do_chown: bool,
    do_xattrs: bool,
) {
    #[cfg(unix)]
    {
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
        let _ = (xattrs, do_xattrs);
        let _ = set_path_mtime(path, inode.mtime, inode.mtime_nsec);
    }
    #[cfg(not(unix))]
    let _ = (path, inode, xattrs, do_chown, do_xattrs);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lp::PartitionReader;
    use crate::sparse::ImageSource;
    use std::io::Write;

    #[test]
    fn test_std_xattr_prefix() {
        assert_eq!(std_xattr_prefix(0), Some(""));
        assert_eq!(std_xattr_prefix(1), Some("user."));
        assert_eq!(std_xattr_prefix(6), Some("security."));
        assert_eq!(std_xattr_prefix(99), None);
    }

    #[test]
    fn test_read_14bits_and_decode_4b() {
        let mut pack = [0u8; 32];
        // Put 0x1234 at bit 0, 0x2ABC at bit 14
        let v0: u32 = 0x1234;
        let v1: u32 = 0x2ABC;
        let combined = v0 | (v1 << 14);
        pack[0..4].copy_from_slice(&combined.to_le_bytes());
        assert_eq!(read_14bits(&pack, 0), 0x1234);
        assert_eq!(read_14bits(&pack, 14), 0x2ABC);
    }

    #[test]
    fn synthetic_erofs_extract_plain_inline_and_symlink() {
        // Build a minimal 4096-byte-block EROFS image (4 blocks = 16384 bytes):
        // Block 0: superblock at offset 1024, meta_blkaddr = 1 (offset 4096)
        // Block 1 (offset 4096):
        //   nid 0 (offset 4096, 32B): root dir (FLAT_PLAIN at blk 2, size 64)
        //   nid 1 (offset 4128, 32B): hello.txt (FLAT_INLINE at blk 3, size 5, inline tail "hello")
        //   nid 2 (offset 4160, 32B): link.txt (FLAT_INLINE, size 9, inline tail "hello.txt")
        // Block 2 (offset 8192): root dir entries for "hello.txt" (nid 1) and "link.txt" (nid 2)
        let mut img = vec![0u8; 4096 * 4];

        // Superblock at 1024
        img[1024..1028].copy_from_slice(&EROFS_SUPER_MAGIC.to_le_bytes());
        img[1024 + 12] = 12; // blkszbits = 12 (4096)
        img[1024 + 14..1024 + 16].copy_from_slice(&0u16.to_le_bytes()); // root_nid = 0
        img[1024 + 40..1024 + 44].copy_from_slice(&1u32.to_le_bytes());
        img[1024 + 80..1024 + 84]
            .copy_from_slice(&EROFS_FEATURE_INCOMPAT_LZ4_0PADDING.to_le_bytes()); // meta_blkaddr = 1

        // Helper to write v0 32-byte inode
        let write_inode_v0 =
            |buf: &mut [u8], nid: usize, datalayout: u16, mode: u16, size: u32, u_raw: u32| {
                let off = 4096 + nid * 32;
                let format = datalayout << 1; // version = 0
                buf[off..off + 2].copy_from_slice(&format.to_le_bytes());
                buf[off + 4..off + 6].copy_from_slice(&mode.to_le_bytes());
                buf[off + 6..off + 8].copy_from_slice(&1u16.to_le_bytes()); // nlink
                buf[off + 8..off + 12].copy_from_slice(&size.to_le_bytes());
                buf[off + 16..off + 20].copy_from_slice(&u_raw.to_le_bytes());
            };

        // nid 0: root dir, 2 dirents * 12 = 24 + names ("hello.txt" 9 + "link.txt" 8) = 41 bytes
        write_inode_v0(&mut img, 0, EROFS_INODE_FLAT_PLAIN, S_IFDIR | 0o755, 41, 2);

        // nid 1: hello.txt at nid=2 (4160), inline at 4192; link.txt at nid=4 (4224), inline at 4256
        write_inode_v0(&mut img, 2, EROFS_INODE_FLAT_INLINE, S_IFREG | 0o644, 5, 0);
        img[4096 + 2 * 32 + 32..4096 + 2 * 32 + 37].copy_from_slice(b"hello");

        write_inode_v0(&mut img, 4, EROFS_INODE_FLAT_INLINE, S_IFLNK | 0o777, 9, 0);
        img[4096 + 4 * 32 + 32..4096 + 4 * 32 + 41].copy_from_slice(b"hello.txt");

        // Block 2 (8192): 2 dirents (24 bytes header) + names
        let d0 = 8192;
        img[d0..d0 + 8].copy_from_slice(&2u64.to_le_bytes()); // nid 2
        img[d0 + 8..d0 + 10].copy_from_slice(&24u16.to_le_bytes()); // nameoff = 24
        img[d0 + 10] = 1; // EROFS_FT_REG_FILE
        img[d0 + 12..d0 + 20].copy_from_slice(&4u64.to_le_bytes()); // nid 4
        img[d0 + 20..d0 + 22].copy_from_slice(&33u16.to_le_bytes()); // nameoff = 33
        img[d0 + 22] = 7; // EROFS_FT_SYMLINK
        img[d0 + 24..d0 + 33].copy_from_slice(b"hello.txt");
        img[d0 + 33..d0 + 41].copy_from_slice(b"link.txt");

        let tmp_dir =
            std::env::temp_dir().join(format!("opreker_erofs_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let img_path = tmp_dir.join("test.img");
        let out_dir = tmp_dir.join("out");
        {
            let mut f = File::create(&img_path).unwrap();
            f.write_all(&img).unwrap();
        }

        let f = File::open(&img_path).unwrap();
        let src = ImageSource::open(&f).unwrap();
        let reader = PartitionReader::from_whole_image(&src);
        let vol = ErofsVolume::open(&reader).unwrap();
        let manifests = vol.extract_all("test", &out_dir, false).unwrap();

        assert_eq!(manifests.len(), 3);
        assert_eq!(
            std::fs::read_to_string(out_dir.join("hello.txt")).unwrap(),
            "hello"
        );
        assert_eq!(
            std::fs::read_link(out_dir.join("link.txt"))
                .unwrap()
                .to_str()
                .unwrap(),
            "hello.txt"
        );
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn synthetic_erofs_chunk_based_compressed_full_hardlink_and_xattr() {
        use std::os::unix::fs::MetadataExt;
        // 4096-byte blocks:
        // Block 0: superblock at 1024, meta_blkaddr = 1 (offset 4096)
        // Block 1 (4096):
        //   nid 0 (off 4096, 32B): root dir (FLAT_PLAIN at blk 2, size 96)
        //   nid 1 (off 4128, 32B): chunk.bin (CHUNK_BASED, 4B blkaddrs: [blk 3, u32::MAX], size 5000)
        //   nid 2 (off 4160, 32B): comp.bin (COMPRESSED_FULL, size 8200: 4096 zero gap + 4096 plain + 8 LZ4)
        //     Wait: let's put 16-byte inline xattr on nid 2 (user.test = b"\x0f\xa0")
        //   nid 4 (off 4224, 32B): hardlink source/target (FLAT_INLINE, nlink=2, size 4 "ABCD")
        // Block 2 (8192): root dir entries for "chunk.bin" (nid 1), "comp.bin" (nid 2), "hl_a" (nid 4), "hl_b" (nid 4)
        // Block 3 (12288): chunk 0 data (4096 bytes of b'X')
        // Block 4 (16384): comp.bin plain lcluster 1 (4096 bytes of b'P')
        // Block 5 (20480): comp.bin LZ4 compressed lcluster 2 (8 bytes of b'Z')
        let mut img = vec![0u8; 4096 * 6];

        img[1024..1028].copy_from_slice(&EROFS_SUPER_MAGIC.to_le_bytes());
        img[1024 + 12] = 12; // 4096
        img[1024 + 14..1024 + 16].copy_from_slice(&0u16.to_le_bytes());
        img[1024 + 40..1024 + 44].copy_from_slice(&1u32.to_le_bytes());
        img[1024 + 80..1024 + 84]
            .copy_from_slice(&EROFS_FEATURE_INCOMPAT_LZ4_0PADDING.to_le_bytes());

        let write_inode_v0 = |buf: &mut [u8],
                              nid: usize,
                              datalayout: u16,
                              xattr_icount: u16,
                              mode: u16,
                              nlink: u16,
                              size: u32,
                              u_raw: u32| {
            let off = 4096 + nid * 32;
            let format = datalayout << 1;
            buf[off..off + 2].copy_from_slice(&format.to_le_bytes());
            buf[off + 2..off + 4].copy_from_slice(&xattr_icount.to_le_bytes());
            buf[off + 4..off + 6].copy_from_slice(&mode.to_le_bytes());
            buf[off + 6..off + 8].copy_from_slice(&nlink.to_le_bytes());
            buf[off + 8..off + 12].copy_from_slice(&size.to_le_bytes());
            buf[off + 16..off + 20].copy_from_slice(&u_raw.to_le_bytes());
        };

        // nid 0: root dir (4 dirents * 12 = 48 + names 9+8+4+4 = 25 -> 73 bytes)
        write_inode_v0(
            &mut img,
            0,
            EROFS_INODE_FLAT_PLAIN,
            0,
            S_IFDIR | 0o755,
            2,
            73,
            2,
        );

        // nid 1: chunk.bin (5000 bytes, chunk_format=0 => 4096B chunks, 4B blkaddrs [3, u32::MAX])
        write_inode_v0(
            &mut img,
            1,
            EROFS_INODE_CHUNK_BASED,
            0,
            S_IFREG | 0o644,
            1,
            5000,
            0,
        );
        let chunk_tbl = 4096 + 32 + 32;
        img[chunk_tbl..chunk_tbl + 4].copy_from_slice(&3u32.to_le_bytes());
        img[chunk_tbl + 4..chunk_tbl + 8].copy_from_slice(&u32::MAX.to_le_bytes());

        // nid 3: comp.bin at nid 3 (off 4192, 32B) + xattr_icount=4 (xattr_isize = 12 + 3*4 = 24B -> 4224..4248)
        // hdr_off = (4248+7)&!7 = 4248, map_header 8B (4248..4256), 3 full lclusters * 8B = 24B (4256..4280) -> ends at 4280 (nid 6 is 4288, safe!)
        write_inode_v0(
            &mut img,
            3,
            EROFS_INODE_COMPRESSED_FULL,
            4,
            S_IFREG | 0o644,
            1,
            8200,
            0,
        );
        let xoff = 4224;
        // xattr entry at xoff+12 = 4236: name_len=4, name_index=1 (user.), val_size=2
        img[xoff + 12] = 4;
        img[xoff + 13] = 1;
        img[xoff + 14..xoff + 16].copy_from_slice(&2u16.to_le_bytes());
        img[xoff + 16..xoff + 20].copy_from_slice(b"test");
        img[xoff + 20..xoff + 22].copy_from_slice(&[0x0f, 0xa0]);

        // Legacy full-index header at 4248 (16 bytes): all 0 => algo=0 (LZ4), lclusterbits=12
        // 3 full lclusters at 4264:
        // lcn 0: NONHEAD (ltype=2) -> creates zero gap 0..4096 when lcn 1 starts at 4096!
        let lc0 = 4264;
        img[lc0..lc0 + 2].copy_from_slice(&(Z_EROFS_LCLUSTER_TYPE_NONHEAD as u16).to_le_bytes());
        // lcn 1: PLAIN (ltype=0), clusterofs=0, blkaddr=4
        let lc1 = 4272;
        img[lc1..lc1 + 2].copy_from_slice(&(Z_EROFS_LCLUSTER_TYPE_PLAIN as u16).to_le_bytes());
        img[lc1 + 4..lc1 + 8].copy_from_slice(&4u32.to_le_bytes());
        // lcn 2: HEAD1 (ltype=1), clusterofs=0, blkaddr=5
        let lc2 = 4280;
        img[lc2..lc2 + 2].copy_from_slice(&1u16.to_le_bytes());
        img[lc2 + 4..lc2 + 8].copy_from_slice(&5u32.to_le_bytes());

        // nid 6 (off 4288): hardlink target (FLAT_INLINE, nlink=2, size=4 "ABCD")
        write_inode_v0(
            &mut img,
            6,
            EROFS_INODE_FLAT_INLINE,
            0,
            S_IFREG | 0o644,
            2,
            4,
            0,
        );
        img[4096 + 6 * 32 + 32..4096 + 6 * 32 + 36].copy_from_slice(b"ABCD");

        // Block 2 (8192): 4 dirents (48 bytes) + names
        let d0 = 8192;
        img[d0..d0 + 8].copy_from_slice(&1u64.to_le_bytes());
        img[d0 + 8..d0 + 10].copy_from_slice(&48u16.to_le_bytes());
        img[d0 + 10] = 1;
        img[d0 + 12..d0 + 20].copy_from_slice(&3u64.to_le_bytes());
        img[d0 + 20..d0 + 22].copy_from_slice(&57u16.to_le_bytes());
        img[d0 + 22] = 1;
        img[d0 + 24..d0 + 32].copy_from_slice(&6u64.to_le_bytes());
        img[d0 + 32..d0 + 34].copy_from_slice(&65u16.to_le_bytes());
        img[d0 + 34] = 1;
        img[d0 + 36..d0 + 44].copy_from_slice(&6u64.to_le_bytes());
        img[d0 + 44..d0 + 46].copy_from_slice(&69u16.to_le_bytes());
        img[d0 + 46] = 1;
        img[d0 + 48..d0 + 57].copy_from_slice(b"chunk.bin");
        img[d0 + 57..d0 + 65].copy_from_slice(b"comp.bin");
        img[d0 + 65..d0 + 69].copy_from_slice(b"hl_a");
        img[d0 + 69..d0 + 73].copy_from_slice(b"hl_b");

        // Block 3 (12288): chunk 0 = 4096 * b'X'
        img[12288..16384].fill(b'X');
        // Block 4 (16384): comp.bin plain = 4096 * b'P'
        img[16384..20480].fill(b'P');
        // Block 5 (20480): comp.bin LZ4 compressed 8 * b'Z' (0-padded at front for LZ4_0PADDING)
        let comp_z = lz4_flex::block::compress(b"ZZZZZZZZ");
        img[24576 - comp_z.len()..24576].copy_from_slice(&comp_z);

        let tmp_dir =
            std::env::temp_dir().join(format!("opreker_erofs_adv_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let img_path = tmp_dir.join("adv.img");
        let out_dir = tmp_dir.join("out");
        {
            let mut f = File::create(&img_path).unwrap();
            f.write_all(&img).unwrap();
        }

        let f = File::open(&img_path).unwrap();
        let src = ImageSource::open(&f).unwrap();
        let reader = PartitionReader::from_whole_image(&src);
        let vol = ErofsVolume::open(&reader).unwrap();
        let manifests = vol.extract_all("adv", &out_dir, true).unwrap();

        assert_eq!(manifests.len(), 5);

        // Verify chunk.bin: 4096 'X' + 904 '\0'
        let chunk_bytes = std::fs::read(out_dir.join("chunk.bin")).unwrap();
        assert_eq!(chunk_bytes.len(), 5000);
        assert!(chunk_bytes[..4096].iter().all(|&b| b == b'X'));
        assert!(chunk_bytes[4096..].iter().all(|&b| b == 0));

        // Verify comp.bin: 4096 '\0' + 4096 'P' + 8 'Z'
        let comp_bytes = std::fs::read(out_dir.join("comp.bin")).unwrap();
        assert_eq!(comp_bytes.len(), 8200);
        assert!(comp_bytes[..4096].iter().all(|&b| b == 0));
        assert!(comp_bytes[4096..8192].iter().all(|&b| b == b'P'));
        assert_eq!(&comp_bytes[8192..], b"ZZZZZZZZ");

        // Verify xattr hex formatting & manifest entry
        let comp_m = manifests.iter().find(|m| m.path == "comp.bin").unwrap();
        assert_eq!(comp_m.xattrs.len(), 1);
        assert_eq!(comp_m.xattrs[0].name, "user.test");
        assert_eq!(comp_m.xattrs[0].value_hex, "0fa0");

        // Verify hardlinks share the same inode and nlink == 2
        let m_a = std::fs::metadata(out_dir.join("hl_a")).unwrap();
        let m_b = std::fs::metadata(out_dir.join("hl_b")).unwrap();
        assert_eq!(m_a.ino(), m_b.ino());
        assert_eq!(m_a.nlink(), 2);
        assert_eq!(std::fs::read(out_dir.join("hl_b")).unwrap(), b"ABCD");
        let hl_b_m = manifests.iter().find(|m| m.path == "hl_b").unwrap();
        assert_eq!(hl_b_m.hardlink_target.as_deref(), Some("hl_a"));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}

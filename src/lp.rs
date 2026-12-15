use crate::sparse::{ImageChunk, ImageSource, read_u16_le, read_u32_le, read_u64_le};
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::fs::File;
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;

const LP_PARTITION_RESERVED_BYTES: u64 = 4096;
const LP_METADATA_GEOMETRY_MAGIC: u32 = 0x616C_4467;
const LP_METADATA_GEOMETRY_SIZE: u64 = 4096;
const LP_METADATA_HEADER_MAGIC: u32 = 0x414C_5030;
const LP_SECTOR_SIZE: u64 = 512;

pub const LP_TARGET_TYPE_LINEAR: u32 = 0;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LpGeometry {
    pub metadata_max_size: u32,
    pub metadata_slot_count: u32,
    pub logical_block_size: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LpExtent {
    pub num_sectors: u64,
    pub target_type: u32,
    pub target_data: u64,
    pub target_source: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LpPartition {
    pub name: String,
    pub attributes: u32,
    pub group_name: String,
    pub size_bytes: u64,
    pub extents: Vec<LpExtent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LpGroup {
    pub name: String,
    pub flags: u32,
    pub maximum_size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LpBlockDevice {
    pub partition_name: String,
    pub first_logical_sector: u64,
    pub alignment: u32,
    pub alignment_offset: u32,
    pub size: u64,
    pub flags: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LpMetadata {
    pub major_version: u16,
    pub minor_version: u16,
    pub flags: u32,
    pub geometry: LpGeometry,
    pub groups: Vec<LpGroup>,
    pub block_devices: Vec<LpBlockDevice>,
    pub partitions: Vec<LpPartition>,
}

#[derive(Debug, Clone, Copy)]
struct TableDesc {
    offset: usize,
    num_entries: usize,
    entry_size: usize,
}

fn read_table_desc(buf: &[u8], off: usize) -> TableDesc {
    TableDesc {
        offset: read_u32_le(buf, off) as usize,
        num_entries: read_u32_le(buf, off + 4) as usize,
        entry_size: read_u32_le(buf, off + 8) as usize,
    }
}

fn cstr_name(slice: &[u8]) -> String {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).into_owned()
}

pub fn parse_lp_metadata(src: &ImageSource) -> Result<LpMetadata> {
    let mut geom_buf = [0u8; 64];
    let mut geom_off = LP_PARTITION_RESERVED_BYTES;
    src.read_at(geom_off, &mut geom_buf)?;
    if read_u32_le(&geom_buf, 0) != LP_METADATA_GEOMETRY_MAGIC {
        geom_off = LP_PARTITION_RESERVED_BYTES + LP_METADATA_GEOMETRY_SIZE;
        src.read_at(geom_off, &mut geom_buf)?;
        if read_u32_le(&geom_buf, 0) != LP_METADATA_GEOMETRY_MAGIC {
            bail!("not an Android super image: missing LP geometry magic");
        }
    }

    let geometry = LpGeometry {
        metadata_max_size: read_u32_le(&geom_buf, 40),
        metadata_slot_count: read_u32_le(&geom_buf, 44),
        logical_block_size: read_u32_le(&geom_buf, 48),
    };

    let primary_header_off = LP_PARTITION_RESERVED_BYTES + LP_METADATA_GEOMETRY_SIZE * 2;
    let mut hdr = [0u8; 256];
    src.read_at(primary_header_off, &mut hdr)?;
    if read_u32_le(&hdr, 0) != LP_METADATA_HEADER_MAGIC {
        bail!("missing LP metadata header magic at {primary_header_off}");
    }

    let major_version = read_u16_le(&hdr, 4);
    let minor_version = read_u16_le(&hdr, 6);
    let header_size = read_u32_le(&hdr, 8) as u64;
    let tables_size = read_u32_le(&hdr, 44) as usize;
    let flags = if minor_version >= 2 && header_size >= 132 {
        read_u32_le(&hdr, 128)
    } else {
        0
    };

    let part_desc = read_table_desc(&hdr, 80);
    let ext_desc = read_table_desc(&hdr, 92);
    let grp_desc = read_table_desc(&hdr, 104);
    let bdev_desc = read_table_desc(&hdr, 116);

    let mut tables = vec![0u8; tables_size];
    src.read_at(primary_header_off + header_size, &mut tables)?;

    let mut groups = Vec::with_capacity(grp_desc.num_entries);
    for i in 0..grp_desc.num_entries {
        let base = grp_desc.offset + i * grp_desc.entry_size;
        groups.push(LpGroup {
            name: cstr_name(&tables[base..base + 36]),
            flags: read_u32_le(&tables, base + 36),
            maximum_size: read_u64_le(&tables, base + 40),
        });
    }

    let mut block_devices = Vec::with_capacity(bdev_desc.num_entries);
    for i in 0..bdev_desc.num_entries {
        let base = bdev_desc.offset + i * bdev_desc.entry_size;
        block_devices.push(LpBlockDevice {
            first_logical_sector: read_u64_le(&tables, base),
            alignment: read_u32_le(&tables, base + 8),
            alignment_offset: read_u32_le(&tables, base + 12),
            size: read_u64_le(&tables, base + 16),
            partition_name: cstr_name(&tables[base + 24..base + 60]),
            flags: read_u32_le(&tables, base + 60),
        });
    }

    let mut all_extents = Vec::with_capacity(ext_desc.num_entries);
    for i in 0..ext_desc.num_entries {
        let base = ext_desc.offset + i * ext_desc.entry_size;
        all_extents.push(LpExtent {
            num_sectors: read_u64_le(&tables, base),
            target_type: read_u32_le(&tables, base + 8),
            target_data: read_u64_le(&tables, base + 12),
            target_source: read_u32_le(&tables, base + 20),
        });
    }

    let mut partitions = Vec::with_capacity(part_desc.num_entries);
    for i in 0..part_desc.num_entries {
        let base = part_desc.offset + i * part_desc.entry_size;
        let name = cstr_name(&tables[base..base + 36]);
        let attributes = read_u32_le(&tables, base + 36);
        let first_ext = read_u32_le(&tables, base + 40) as usize;
        let num_ext = read_u32_le(&tables, base + 44) as usize;
        let group_index = read_u32_le(&tables, base + 48) as usize;
        let group_name = groups
            .get(group_index)
            .map(|g| g.name.clone())
            .unwrap_or_default();

        let extents = all_extents[first_ext..first_ext + num_ext].to_vec();
        let size_bytes = extents.iter().map(|e| e.num_sectors * LP_SECTOR_SIZE).sum();

        partitions.push(LpPartition {
            name,
            attributes,
            group_name,
            size_bytes,
            extents,
        });
    }

    Ok(LpMetadata {
        major_version,
        minor_version,
        flags,
        geometry,
        groups,
        block_devices,
        partitions,
    })
}

/// Maps logical offsets within a dynamic partition directly to `ImageSource` physical offsets.
pub struct PartitionReader<'a> {
    src: &'a ImageSource,
    extents: Vec<MappedExtent>,
    total_size: u64,
}

struct MappedExtent {
    logical_start: u64,
    logical_end: u64,
    physical_start: Option<u64>,
}

impl<'a> PartitionReader<'a> {
    pub fn from_partition(src: &'a ImageSource, part: &LpPartition) -> Self {
        let mut extents = Vec::with_capacity(part.extents.len());
        let mut pos = 0u64;
        for ext in &part.extents {
            let len = ext.num_sectors * LP_SECTOR_SIZE;
            let physical_start = match ext.target_type {
                LP_TARGET_TYPE_LINEAR => Some(ext.target_data * LP_SECTOR_SIZE),
                _ => None,
            };
            extents.push(MappedExtent {
                logical_start: pos,
                logical_end: pos + len,
                physical_start,
            });
            pos += len;
        }
        Self {
            src,
            extents,
            total_size: pos,
        }
    }

    pub fn from_whole_image(src: &'a ImageSource) -> Self {
        let len = src.len();
        Self {
            src,
            extents: vec![MappedExtent {
                logical_start: 0,
                logical_end: len,
                physical_start: Some(0),
            }],
            total_size: len,
        }
    }

    #[inline]
    pub fn physical_file_offset(&self, offset: u64) -> Option<u64> {
        let idx = self.extents.partition_point(|e| e.logical_end <= offset);
        let ext = self.extents.get(idx)?;
        if offset >= ext.logical_start && offset < ext.logical_end {
            let phys = ext.physical_start?;
            self.src.physical_file_offset(phys + (offset - ext.logical_start))
        } else {
            None
        }
    }

    pub fn read_slice<'b>(
        &'a self,
        offset: u64,
        len: usize,
        scratch: &'b mut Vec<u8>,
    ) -> Result<Cow<'b, [u8]>>
    where
        'a: 'b,
    {
        if len == 0 {
            return Ok(Cow::Borrowed(&[]));
        }
        let end = offset + len as u64;
        if end > self.total_size {
            bail!(
                "partition read out of bounds: {offset}..{end} > {}",
                self.total_size
            );
        }
        let idx = self.extents.partition_point(|e| e.logical_end <= offset);
        if let Some(ext) = self.extents.get(idx)
            && offset >= ext.logical_start
            && end <= ext.logical_end
            && let Some(phys) = ext.physical_start
        {
            let phys_off = phys + (offset - ext.logical_start);
            return self.src.read_slice(phys_off, len, scratch);
        }
        scratch.resize(len, 0);
        self.read_at(offset, scratch)?;
        Ok(Cow::Borrowed(scratch.as_slice()))
    }

    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let end = offset + buf.len() as u64;
        if end > self.total_size {
            bail!(
                "partition read_at out of bounds: {offset}..{end} > {}",
                self.total_size
            );
        }
        let mut idx = self.extents.partition_point(|e| e.logical_end <= offset);
        let mut cur = offset;
        let mut dst_pos = 0usize;

        while dst_pos < buf.len() {
            let ext = &self.extents[idx];
            let avail = (ext.logical_end - cur) as usize;
            let take = avail.min(buf.len() - dst_pos);
            let dst = &mut buf[dst_pos..dst_pos + take];

            match ext.physical_start {
                Some(phys) => {
                    let phys_off = phys + (cur - ext.logical_start);
                    self.src.read_at(phys_off, dst)?;
                }
                None => dst.fill(0),
            }

            cur += take as u64;
            dst_pos += take;
            idx += 1;
        }
        Ok(())
    }
}

/// Extract a dynamic partition's raw image bytes from `src` to `out_path`.
pub fn extract_partition_raw(src: &ImageSource, part: &LpPartition, out_path: &Path) -> Result<()> {
    extract_partition_raw_inner(src, part, out_path, false)?;
    Ok(())
}

/// Extract a dynamic partition's raw image bytes from `src` to `out_path`, returning its BLAKE3 hex hash.
pub fn extract_partition_raw_with_hash(
    src: &ImageSource,
    part: &LpPartition,
    out_path: &Path,
) -> Result<String> {
    let hash = extract_partition_raw_inner(src, part, out_path, true)?;
    Ok(hash.unwrap_or_default())
}

fn update_hasher_zeros(hasher: &mut blake3::Hasher, mut len: u64) {
    static ZERO_BUF: [u8; 256 * 1024] = [0u8; 256 * 1024];
    while len > 0 {
        let n = len.min(ZERO_BUF.len() as u64) as usize;
        hasher.update(&ZERO_BUF[..n]);
        len -= n as u64;
    }
}

fn write_at_logical_pos(
    file: &mut File,
    file_pos: &mut u64,
    logical_pos: &mut u64,
    bytes: &[u8],
) -> Result<()> {
    if *file_pos != *logical_pos {
        file.seek(SeekFrom::Start(*logical_pos))?;
        *file_pos = *logical_pos;
    }
    file.write_all(bytes)?;
    let written = bytes.len() as u64;
    *file_pos += written;
    *logical_pos += written;
    Ok(())
}

fn extract_partition_raw_inner(
    src: &ImageSource,
    part: &LpPartition,
    out_path: &Path,
    compute_hash: bool,
) -> Result<Option<String>> {
    const FILL_BUF_CAP: usize = 256 * 1024;
    let mut file = File::create(out_path)?;
    let mut hasher = compute_hash.then(blake3::Hasher::new);
    let mut fill_buf = Vec::new();
    let mut logical_pos = 0u64;
    let mut file_pos = 0u64;

    for ext in &part.extents {
        let ext_len = ext.num_sectors * LP_SECTOR_SIZE;
        if ext.target_type != LP_TARGET_TYPE_LINEAR {
            if let Some(ref mut h) = hasher {
                update_hasher_zeros(h, ext_len);
            }
            logical_pos += ext_len;
            continue;
        }

        let phys_start = ext.target_data * LP_SECTOR_SIZE;
        src.visit_range(phys_start, ext_len, |chunk| match chunk {
            ImageChunk::Raw(slice) => {
                if let Some(ref mut h) = hasher {
                    h.update(slice);
                }
                write_at_logical_pos(&mut file, &mut file_pos, &mut logical_pos, slice)
            }
            ImageChunk::Zero(len) => {
                if let Some(ref mut h) = hasher {
                    update_hasher_zeros(h, len);
                }
                logical_pos += len;
                Ok(())
            }
            ImageChunk::Fill {
                val,
                phase,
                mut len,
            } => {
                let buf_len = (len as usize).min(FILL_BUF_CAP);
                fill_buf.resize(buf_len, 0);
                let pattern = val.to_le_bytes();
                for (i, b) in fill_buf.iter_mut().enumerate() {
                    *b = pattern[(phase + i) & 3];
                }
                while len > 0 {
                    let take = len.min(buf_len as u64) as usize;
                    let slice = &fill_buf[..take];
                    if let Some(ref mut h) = hasher {
                        h.update(slice);
                    }
                    write_at_logical_pos(&mut file, &mut file_pos, &mut logical_pos, slice)?;
                    len -= take as u64;
                }
                Ok(())
            }
        })?;
    }

    file.set_len(part.size_bytes)?;
    file.flush()?;
    Ok(hasher.map(|h| h.finalize().to_hex().to_string()))
}

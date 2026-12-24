use crate::sparse::{ImageChunk, ImageSource, read_u16_le, read_u32_le, read_u64_le};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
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
            self.src
                .physical_file_offset(phys + (offset - ext.logical_start))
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
    let previous_window = *file_pos / (64 * 1024 * 1024);
    *file_pos += written;
    *logical_pos += written;
    // Periodic synchronous writeback keeps dirty pages bounded and performs
    // better than relying on background writeback throttling on NVMe.
    if *file_pos / (64 * 1024 * 1024) != previous_window {
        file.sync_data()?;
    }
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
                // Hash and write the same bounded window before advancing. Hashing an
                // entire multi-GB extent first faults it all in, then the write pass
                // can fault it in again under page-cache pressure.
                for bytes in slice.chunks(1024 * 1024) {
                    if let Some(ref mut h) = hasher {
                        h.update(bytes);
                    }
                    write_at_logical_pos(&mut file, &mut file_pos, &mut logical_pos, bytes)?;
                }
                Ok(())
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
    file.sync_data()?;
    Ok(hasher.map(|h| h.finalize().to_hex().to_string()))
}

const LP_METADATA_MAJOR_VERSION: u16 = 10;
const LP_METADATA_HEADER_V1_0_SIZE: usize = 128;
const LP_METADATA_HEADER_V1_2_SIZE: usize = 256;
const LP_GEOMETRY_STRUCT_SIZE: u32 = 52;
const LP_PARTITION_ENTRY_SIZE: usize = 52;
const LP_EXTENT_ENTRY_SIZE: usize = 24;
const LP_GROUP_ENTRY_SIZE: usize = 48;
const LP_BLOCK_DEVICE_ENTRY_SIZE: usize = 64;
const LP_DEFAULT_ALIGNMENT: u64 = 1024 * 1024;

const SPARSE_MAGIC: u32 = 0xED26_FF3A;
const SPARSE_FILE_HDR_SZ: u16 = 28;
const SPARSE_CHUNK_HDR_SZ: u16 = 12;
const SPARSE_CHUNK_RAW: u16 = 0xCAC1;
const SPARSE_CHUNK_DONT_CARE: u16 = 0xCAC3;

fn align_up(val: u64, align: u64) -> u64 {
    if align <= 1 {
        return val;
    }
    val.div_ceil(align) * align
}

fn align_up_with_offset(val: u64, alignment: u64, alignment_offset: u64) -> u64 {
    if alignment <= 1 {
        return val;
    }
    let rem_off = alignment_offset % alignment;
    if val <= rem_off {
        return rem_off;
    }
    (val - rem_off).div_ceil(alignment) * alignment + rem_off
}

fn write_cstr_padded(dst: &mut [u8], s: &str) -> Result<()> {
    dst.fill(0);
    let bytes = s.as_bytes();
    if bytes.len() > dst.len() {
        bail!("LP name '{}' exceeds {} bytes", s, dst.len());
    }
    dst[..bytes.len()].copy_from_slice(bytes);
    Ok(())
}

fn build_geometry_block(geom: &LpGeometry) -> Vec<u8> {
    let mut block = vec![0u8; LP_METADATA_GEOMETRY_SIZE as usize];
    block[0..4].copy_from_slice(&LP_METADATA_GEOMETRY_MAGIC.to_le_bytes());
    block[4..8].copy_from_slice(&LP_GEOMETRY_STRUCT_SIZE.to_le_bytes());
    block[40..44].copy_from_slice(&geom.metadata_max_size.to_le_bytes());
    block[44..48].copy_from_slice(&geom.metadata_slot_count.to_le_bytes());
    block[48..52].copy_from_slice(&geom.logical_block_size.to_le_bytes());
    let checksum = Sha256::digest(&block[..LP_GEOMETRY_STRUCT_SIZE as usize]);
    block[8..40].copy_from_slice(&checksum);
    block
}

struct PartitionPlacement<'a> {
    offset: u64,
    img_path: &'a Path,
    img_size: u64,
    padded_size: u64,
}

/// Build an Android `super` image (raw or sparse) directly in pure Rust from `LpMetadata` and
/// built partition image paths.
pub fn build_super_image(
    lp_meta: &LpMetadata,
    built_parts: &HashMap<&str, (&Path, u64)>,
    out_path: &Path,
    sparse: bool,
) -> Result<()> {
    let orig_bdev = lp_meta
        .block_devices
        .first()
        .ok_or_else(|| anyhow::anyhow!("super_layout.json has no block_devices"))?;

    let metadata_max_size = lp_meta.geometry.metadata_max_size as u64;
    let metadata_slot_count = lp_meta.geometry.metadata_slot_count as u64;
    let logical_block_size = lp_meta.geometry.logical_block_size.max(4096) as u64;
    if metadata_max_size == 0 || !metadata_max_size.is_multiple_of(LP_SECTOR_SIZE) {
        bail!("invalid LP metadata_max_size: {metadata_max_size}");
    }
    if metadata_slot_count == 0 {
        bail!("invalid LP metadata_slot_count: 0");
    }
    if !orig_bdev.size.is_multiple_of(logical_block_size) {
        bail!(
            "super device size {} is not a multiple of block size {}",
            orig_bdev.size,
            logical_block_size
        );
    }

    let alignment = if orig_bdev.alignment == 0 {
        LP_DEFAULT_ALIGNMENT
    } else {
        orig_bdev.alignment as u64
    };
    let alignment_offset = orig_bdev.alignment_offset as u64;

    // Primary + backup metadata slots sit immediately after the two 4 KiB geometry blocks.
    let total_meta_end = LP_PARTITION_RESERVED_BYTES
        + LP_METADATA_GEOMETRY_SIZE * 2
        + metadata_max_size * metadata_slot_count * 2;
    let mut first_data_offset = align_up_with_offset(total_meta_end, alignment, alignment_offset);
    first_data_offset = align_up(first_data_offset, logical_block_size);
    if first_data_offset >= orig_bdev.size {
        bail!(
            "LP metadata ({first_data_offset} bytes) exceeds device size ({})",
            orig_bdev.size
        );
    }

    // Prepare groups, ensuring "default" is present if any partition references it.
    let mut groups = lp_meta.groups.clone();
    if groups.is_empty() {
        groups.push(LpGroup {
            name: "default".to_string(),
            flags: 0,
            maximum_size: 0,
        });
    }
    let mut group_idx_map: HashMap<String, usize> = HashMap::with_capacity(groups.len());
    for (idx, grp) in groups.iter().enumerate() {
        group_idx_map.insert(grp.name.clone(), idx);
    }
    let mut group_used = vec![0u64; groups.len()];

    // Lay out partitions sequentially after `first_data_offset`.
    let mut cur_offset = first_data_offset;
    let mut all_extents: Vec<LpExtent> = Vec::new();
    let mut part_records: Vec<(&LpPartition, usize, usize, usize)> =
        Vec::with_capacity(lp_meta.partitions.len());
    let mut placements: Vec<PartitionPlacement<'_>> = Vec::new();

    for part in &lp_meta.partitions {
        let gname = if part.group_name.is_empty() {
            "default"
        } else {
            part.group_name.as_str()
        };
        let group_idx = match group_idx_map.get(gname) {
            Some(&idx) => idx,
            None => {
                let idx = groups.len();
                groups.push(LpGroup {
                    name: gname.to_string(),
                    flags: 0,
                    maximum_size: 0,
                });
                group_idx_map.insert(gname.to_string(), idx);
                group_used.push(0);
                idx
            }
        };

        let first_ext = all_extents.len();
        let mut num_ext = 0usize;

        if let Some(&(img_path, img_size)) = built_parts.get(part.name.as_str())
            && img_size > 0
        {
            cur_offset = align_up_with_offset(cur_offset, alignment, alignment_offset);
            cur_offset = align_up(cur_offset, logical_block_size);
            let padded_size = align_up(img_size, logical_block_size);

            if cur_offset + padded_size > orig_bdev.size {
                bail!(
                    "partition '{}' ({} bytes at offset {}) exceeds super device size ({})",
                    part.name,
                    padded_size,
                    cur_offset,
                    orig_bdev.size
                );
            }

            group_used[group_idx] += padded_size;
            let max_grp = groups[group_idx].maximum_size;
            if max_grp > 0 && group_used[group_idx] > max_grp {
                bail!(
                    "group '{}' size {} exceeds maximum_size {}",
                    groups[group_idx].name,
                    group_used[group_idx],
                    max_grp
                );
            }

            all_extents.push(LpExtent {
                num_sectors: padded_size / LP_SECTOR_SIZE,
                target_type: LP_TARGET_TYPE_LINEAR,
                target_data: cur_offset / LP_SECTOR_SIZE,
                target_source: 0,
            });
            num_ext = 1;
            placements.push(PartitionPlacement {
                offset: cur_offset,
                img_path,
                img_size,
                padded_size,
            });
            cur_offset += padded_size;
        }

        part_records.push((part, first_ext, num_ext, group_idx));
    }

    let mut block_devices = lp_meta.block_devices.clone();
    block_devices[0].first_logical_sector = first_data_offset / LP_SECTOR_SIZE;

    // Serialize LP metadata tables: partitions, extents, groups, block_devices.
    let part_off = 0usize;
    let ext_off = part_off + part_records.len() * LP_PARTITION_ENTRY_SIZE;
    let grp_off = ext_off + all_extents.len() * LP_EXTENT_ENTRY_SIZE;
    let bdev_off = grp_off + groups.len() * LP_GROUP_ENTRY_SIZE;
    let tables_size = bdev_off + block_devices.len() * LP_BLOCK_DEVICE_ENTRY_SIZE;
    let mut tables = vec![0u8; tables_size];

    for (i, &(part, first_ext, num_ext, group_idx)) in part_records.iter().enumerate() {
        let base = part_off + i * LP_PARTITION_ENTRY_SIZE;
        write_cstr_padded(&mut tables[base..base + 36], &part.name)?;
        tables[base + 36..base + 40].copy_from_slice(&part.attributes.to_le_bytes());
        tables[base + 40..base + 44].copy_from_slice(&(first_ext as u32).to_le_bytes());
        tables[base + 44..base + 48].copy_from_slice(&(num_ext as u32).to_le_bytes());
        tables[base + 48..base + 52].copy_from_slice(&(group_idx as u32).to_le_bytes());
    }

    for (i, ext) in all_extents.iter().enumerate() {
        let base = ext_off + i * LP_EXTENT_ENTRY_SIZE;
        tables[base..base + 8].copy_from_slice(&ext.num_sectors.to_le_bytes());
        tables[base + 8..base + 12].copy_from_slice(&ext.target_type.to_le_bytes());
        tables[base + 12..base + 20].copy_from_slice(&ext.target_data.to_le_bytes());
        tables[base + 20..base + 24].copy_from_slice(&ext.target_source.to_le_bytes());
    }

    for (i, grp) in groups.iter().enumerate() {
        let base = grp_off + i * LP_GROUP_ENTRY_SIZE;
        write_cstr_padded(&mut tables[base..base + 36], &grp.name)?;
        tables[base + 36..base + 40].copy_from_slice(&grp.flags.to_le_bytes());
        tables[base + 40..base + 48].copy_from_slice(&grp.maximum_size.to_le_bytes());
    }

    for (i, bdev) in block_devices.iter().enumerate() {
        let base = bdev_off + i * LP_BLOCK_DEVICE_ENTRY_SIZE;
        tables[base..base + 8].copy_from_slice(&bdev.first_logical_sector.to_le_bytes());
        tables[base + 8..base + 12].copy_from_slice(&bdev.alignment.to_le_bytes());
        tables[base + 12..base + 16].copy_from_slice(&bdev.alignment_offset.to_le_bytes());
        tables[base + 16..base + 24].copy_from_slice(&bdev.size.to_le_bytes());
        write_cstr_padded(&mut tables[base + 24..base + 60], &bdev.partition_name)?;
        tables[base + 60..base + 64].copy_from_slice(&bdev.flags.to_le_bytes());
    }

    let tables_checksum = Sha256::digest(&tables);
    let minor_version = if (lp_meta.flags & 1) != 0 || lp_meta.minor_version >= 2 {
        2u16
    } else {
        0u16
    };
    let header_size = if minor_version >= 2 {
        LP_METADATA_HEADER_V1_2_SIZE
    } else {
        LP_METADATA_HEADER_V1_0_SIZE
    };
    if header_size + tables_size > metadata_max_size as usize {
        bail!(
            "LP metadata ({} bytes) exceeds metadata_max_size ({metadata_max_size})",
            header_size + tables_size
        );
    }

    let mut header = vec![0u8; header_size];
    header[0..4].copy_from_slice(&LP_METADATA_HEADER_MAGIC.to_le_bytes());
    header[4..6].copy_from_slice(&LP_METADATA_MAJOR_VERSION.to_le_bytes());
    header[6..8].copy_from_slice(&minor_version.to_le_bytes());
    header[8..12].copy_from_slice(&(header_size as u32).to_le_bytes());
    header[44..48].copy_from_slice(&(tables_size as u32).to_le_bytes());
    header[48..80].copy_from_slice(&tables_checksum);

    let write_desc = |buf: &mut [u8], off: usize, tbl_off: usize, count: usize, esz: usize| {
        buf[off..off + 4].copy_from_slice(&(tbl_off as u32).to_le_bytes());
        buf[off + 4..off + 8].copy_from_slice(&(count as u32).to_le_bytes());
        buf[off + 8..off + 12].copy_from_slice(&(esz as u32).to_le_bytes());
    };
    write_desc(
        &mut header,
        80,
        part_off,
        part_records.len(),
        LP_PARTITION_ENTRY_SIZE,
    );
    write_desc(
        &mut header,
        92,
        ext_off,
        all_extents.len(),
        LP_EXTENT_ENTRY_SIZE,
    );
    write_desc(&mut header, 104, grp_off, groups.len(), LP_GROUP_ENTRY_SIZE);
    write_desc(
        &mut header,
        116,
        bdev_off,
        block_devices.len(),
        LP_BLOCK_DEVICE_ENTRY_SIZE,
    );
    if minor_version >= 2 {
        header[128..132].copy_from_slice(&lp_meta.flags.to_le_bytes());
    }
    let header_checksum = Sha256::digest(&header);
    header[12..44].copy_from_slice(&header_checksum);

    // Assemble the metadata prefix [0 .. total_meta_end] once in memory.
    let geom_block = build_geometry_block(&lp_meta.geometry);
    let mut prefix = vec![0u8; total_meta_end as usize];
    prefix[LP_PARTITION_RESERVED_BYTES as usize
        ..(LP_PARTITION_RESERVED_BYTES + LP_METADATA_GEOMETRY_SIZE) as usize]
        .copy_from_slice(&geom_block);
    prefix[(LP_PARTITION_RESERVED_BYTES + LP_METADATA_GEOMETRY_SIZE) as usize
        ..(LP_PARTITION_RESERVED_BYTES + LP_METADATA_GEOMETRY_SIZE * 2) as usize]
        .copy_from_slice(&geom_block);

    let slots_base = (LP_PARTITION_RESERVED_BYTES + LP_METADATA_GEOMETRY_SIZE * 2) as usize;
    for slot in 0..(metadata_slot_count as usize * 2) {
        let slot_off = slots_base + slot * metadata_max_size as usize;
        prefix[slot_off..slot_off + header_size].copy_from_slice(&header);
        prefix[slot_off + header_size..slot_off + header_size + tables_size]
            .copy_from_slice(&tables);
    }

    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    if sparse {
        write_super_sparse(
            out_path,
            orig_bdev.size,
            logical_block_size,
            &prefix,
            &placements,
        )
    } else {
        write_super_raw(out_path, orig_bdev.size, &prefix, &placements)
    }
}

fn write_super_raw(
    out_path: &Path,
    device_size: u64,
    prefix: &[u8],
    placements: &[PartitionPlacement<'_>],
) -> Result<()> {
    let mut file = File::create(out_path)?;
    file.set_len(device_size)?;
    file.seek(SeekFrom::Start(0))?;
    file.write_all(prefix)?;

    let mut buf = vec![0u8; 4 * 1024 * 1024];
    for p in placements {
        file.seek(SeekFrom::Start(p.offset))?;
        let mut src = File::open(p.img_path)
            .with_context(|| format!("failed to open partition image {}", p.img_path.display()))?;
        let mut remaining = p.img_size;
        while remaining > 0 {
            let take = remaining.min(buf.len() as u64) as usize;
            src.read_exact(&mut buf[..take])?;
            file.write_all(&buf[..take])?;
            remaining -= take as u64;
        }
    }
    file.flush()?;
    Ok(())
}

fn emit_sparse_chunk_hdr(
    w: &mut BufWriter<File>,
    chunk_type: u16,
    chunk_sz_blks: u32,
    total_sz: u32,
    total_chunks: &mut u32,
) -> Result<()> {
    let mut hdr = [0u8; SPARSE_CHUNK_HDR_SZ as usize];
    hdr[0..2].copy_from_slice(&chunk_type.to_le_bytes());
    hdr[4..8].copy_from_slice(&chunk_sz_blks.to_le_bytes());
    hdr[8..12].copy_from_slice(&total_sz.to_le_bytes());
    w.write_all(&hdr)?;
    *total_chunks += 1;
    Ok(())
}

fn emit_dont_care_bytes(
    w: &mut BufWriter<File>,
    bytes: u64,
    blk_sz: u64,
    total_chunks: &mut u32,
) -> Result<()> {
    if bytes == 0 {
        return Ok(());
    }
    let blks = bytes / blk_sz;
    let mut rem = blks;
    while rem > 0 {
        let take = rem.min(u32::MAX as u64) as u32;
        emit_sparse_chunk_hdr(
            w,
            SPARSE_CHUNK_DONT_CARE,
            take,
            SPARSE_CHUNK_HDR_SZ as u32,
            total_chunks,
        )?;
        rem -= take as u64;
    }
    Ok(())
}

fn emit_raw_blocks(
    w: &mut BufWriter<File>,
    data: &[u8],
    blk_sz: u64,
    total_chunks: &mut u32,
) -> Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    // Split into blocks and collapse all-zero blocks into DONT_CARE for compact sparse output.
    let blk = blk_sz as usize;
    let n_blks = data.len() / blk;
    let mut i = 0usize;
    while i < n_blks {
        let is_zero = data[i * blk..(i + 1) * blk].iter().all(|&b| b == 0);
        let mut j = i + 1;
        while j < n_blks {
            let next_zero = data[j * blk..(j + 1) * blk].iter().all(|&b| b == 0);
            if next_zero != is_zero {
                break;
            }
            j += 1;
        }
        let run_blks = (j - i) as u32;
        if is_zero {
            emit_sparse_chunk_hdr(
                w,
                SPARSE_CHUNK_DONT_CARE,
                run_blks,
                SPARSE_CHUNK_HDR_SZ as u32,
                total_chunks,
            )?;
        } else {
            let byte_len = (j - i) * blk;
            let total_sz = SPARSE_CHUNK_HDR_SZ as u32 + byte_len as u32;
            emit_sparse_chunk_hdr(w, SPARSE_CHUNK_RAW, run_blks, total_sz, total_chunks)?;
            w.write_all(&data[i * blk..j * blk])?;
        }
        i = j;
    }
    Ok(())
}

fn write_super_sparse(
    out_path: &Path,
    device_size: u64,
    blk_sz: u64,
    prefix: &[u8],
    placements: &[PartitionPlacement<'_>],
) -> Result<()> {
    let file = File::create(out_path)?;
    let mut w = BufWriter::with_capacity(4 * 1024 * 1024, file);
    let total_blks = (device_size / blk_sz) as u32;

    let mut fh = [0u8; SPARSE_FILE_HDR_SZ as usize];
    fh[0..4].copy_from_slice(&SPARSE_MAGIC.to_le_bytes());
    fh[4..6].copy_from_slice(&1u16.to_le_bytes()); // major
    fh[6..8].copy_from_slice(&0u16.to_le_bytes()); // minor
    fh[8..10].copy_from_slice(&SPARSE_FILE_HDR_SZ.to_le_bytes());
    fh[10..12].copy_from_slice(&SPARSE_CHUNK_HDR_SZ.to_le_bytes());
    fh[12..16].copy_from_slice(&(blk_sz as u32).to_le_bytes());
    fh[16..20].copy_from_slice(&total_blks.to_le_bytes());
    w.write_all(&fh)?;

    let mut total_chunks = 0u32;
    let prefix_aligned = align_up(prefix.len() as u64, blk_sz);
    let mut cur_pos = 0u64;

    if prefix_aligned == prefix.len() as u64 {
        emit_raw_blocks(&mut w, prefix, blk_sz, &mut total_chunks)?;
    } else {
        let mut padded_prefix = vec![0u8; prefix_aligned as usize];
        padded_prefix[..prefix.len()].copy_from_slice(prefix);
        emit_raw_blocks(&mut w, &padded_prefix, blk_sz, &mut total_chunks)?;
    }
    cur_pos += prefix_aligned;

    let chunk_cap = align_up(4 * 1024 * 1024, blk_sz) as usize;
    let mut buf = vec![0u8; chunk_cap];

    for p in placements {
        if p.offset > cur_pos {
            emit_dont_care_bytes(&mut w, p.offset - cur_pos, blk_sz, &mut total_chunks)?;
            cur_pos = p.offset;
        }
        let mut src = File::open(p.img_path)
            .with_context(|| format!("failed to open partition image {}", p.img_path.display()))?;
        let mut remaining = p.img_size;
        let mut padded_rem = p.padded_size;
        while padded_rem > 0 {
            let take_pad = padded_rem.min(buf.len() as u64) as usize;
            let take_read = remaining.min(take_pad as u64) as usize;
            if take_read > 0 {
                src.read_exact(&mut buf[..take_read])?;
            }
            if take_read < take_pad {
                buf[take_read..take_pad].fill(0);
            }
            emit_raw_blocks(&mut w, &buf[..take_pad], blk_sz, &mut total_chunks)?;
            remaining -= take_read as u64;
            padded_rem -= take_pad as u64;
        }
        cur_pos += p.padded_size;
    }

    if device_size > cur_pos {
        emit_dont_care_bytes(&mut w, device_size - cur_pos, blk_sz, &mut total_chunks)?;
    }

    w.flush()?;
    let mut inner = w.into_inner()?;
    inner.seek(SeekFrom::Start(20))?;
    inner.write_all(&total_chunks.to_le_bytes())?;
    inner.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn extract_hashes_chunk_boundaries_and_holes() {
        let dir = crate::util::temp::TempDir::new("opreker_lp_chunks").unwrap();
        // An unaligned physical start and a short final chunk catch offsets
        // accidentally reset when advancing the bounded hash/write window.
        let data: Vec<u8> = (0..(2 * 1024 * 1024 + 1536))
            .map(|i| (i % 251) as u8)
            .collect();
        let input = dir.path().join("input.img");
        fs::write(&input, &data).unwrap();
        let file = File::open(&input).unwrap();
        let src = ImageSource::open(&file).unwrap();
        let raw_len = data.len() as u64 - 512;
        let part = LpPartition {
            name: "test".into(),
            attributes: 0,
            group_name: "default".into(),
            size_bytes: raw_len + 1024,
            extents: vec![
                LpExtent {
                    num_sectors: 1,
                    target_type: 1,
                    target_data: 0,
                    target_source: 0,
                },
                LpExtent {
                    num_sectors: raw_len / 512,
                    target_type: LP_TARGET_TYPE_LINEAR,
                    target_data: 1,
                    target_source: 0,
                },
                LpExtent {
                    num_sectors: 1,
                    target_type: 1,
                    target_data: 0,
                    target_source: 0,
                },
            ],
        };
        let mut expected = vec![0; 512];
        expected.extend_from_slice(&data[512..]);
        expected.resize(expected.len() + 512, 0);
        let output = dir.path().join("partition.img");
        let hash = extract_partition_raw_with_hash(&src, &part, &output).unwrap();
        assert_eq!(fs::read(&output).unwrap(), expected);
        assert_eq!(hash, blake3::hash(&expected).to_hex().to_string());
        extract_partition_raw(&src, &part, &output).unwrap();
        assert_eq!(fs::read(&output).unwrap(), expected);
    }

    fn test_temp_dir(prefix: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("{prefix}_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn build_super_roundtrip_raw_and_sparse() {
        let dir = test_temp_dir("opreker_lp_build");
        let sys_img = dir.join("system_a.img");
        let ven_img = dir.join("vendor_a.img");
        let sys_data = vec![0x41u8; 8192];
        let ven_data = vec![0x5Au8; 4096];
        fs::write(&sys_img, &sys_data).unwrap();
        fs::write(&ven_img, &ven_data).unwrap();

        let meta = LpMetadata {
            major_version: 10,
            minor_version: 2,
            flags: 1,
            geometry: LpGeometry {
                metadata_max_size: 65536,
                metadata_slot_count: 2,
                logical_block_size: 4096,
            },
            groups: vec![
                LpGroup {
                    name: "default".into(),
                    flags: 0,
                    maximum_size: 0,
                },
                LpGroup {
                    name: "main_a".into(),
                    flags: 0,
                    maximum_size: 16 * 1024 * 1024,
                },
            ],
            block_devices: vec![LpBlockDevice {
                partition_name: "super".into(),
                first_logical_sector: 0,
                alignment: 1048576,
                alignment_offset: 0,
                size: 16 * 1024 * 1024,
                flags: 0,
            }],
            partitions: vec![
                LpPartition {
                    name: "system_a".into(),
                    attributes: 1,
                    group_name: "main_a".into(),
                    size_bytes: 8192,
                    extents: vec![],
                },
                LpPartition {
                    name: "vendor_a".into(),
                    attributes: 1,
                    group_name: "main_a".into(),
                    size_bytes: 4096,
                    extents: vec![],
                },
                LpPartition {
                    name: "system_b".into(),
                    attributes: 1,
                    group_name: "default".into(),
                    size_bytes: 0,
                    extents: vec![],
                },
            ],
        };

        let mut built = HashMap::new();
        built.insert("system_a", (sys_img.as_path(), 8192u64));
        built.insert("vendor_a", (ven_img.as_path(), 4096u64));

        for (sparse, fname) in [(false, "super_raw.img"), (true, "super_sparse.img")] {
            let out = dir.join(fname);
            build_super_image(&meta, &built, &out, sparse).unwrap();
            let f = File::open(&out).unwrap();
            let src = ImageSource::open(&f).unwrap();
            assert_eq!(src.is_sparse(), sparse);
            assert_eq!(src.len(), 16 * 1024 * 1024);

            let parsed = parse_lp_metadata(&src).unwrap();
            assert_eq!(parsed.flags, 1);
            assert_eq!(parsed.partitions.len(), 3);
            assert_eq!(parsed.partitions[0].size_bytes, 8192);
            assert_eq!(parsed.partitions[1].size_bytes, 4096);
            assert_eq!(parsed.partitions[2].size_bytes, 0);

            let out_sys = dir.join(format!("ext_sys_{sparse}.img"));
            extract_partition_raw(&src, &parsed.partitions[0], &out_sys).unwrap();
            assert_eq!(fs::read(&out_sys).unwrap(), sys_data);
        }

        let _ = fs::remove_dir_all(&dir);
    }
}

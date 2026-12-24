use anyhow::{Context, Result, bail};
#[cfg(unix)]
use memmap2::Advice;
use memmap2::{Mmap, MmapOptions};
use std::borrow::Cow;
use std::fs::File;
use std::path::Path;

const SPARSE_HEADER_MAGIC: u32 = 0xED26_FF3A;
const SPARSE_HEADER_SIZE: usize = 28;
const CHUNK_HEADER_SIZE: usize = 12;

const CHUNK_TYPE_RAW: u16 = 0xCAC1;
const CHUNK_TYPE_FILL: u16 = 0xCAC2;
const CHUNK_TYPE_DONT_CARE: u16 = 0xCAC3;
const CHUNK_TYPE_CRC32: u16 = 0xCAC4;

#[derive(Debug, Clone)]
pub enum SegmentKind {
    Raw { file_offset: u64 },
    Fill(u32),
    Zero,
}

#[derive(Debug, Clone, Copy)]
pub enum ImageChunk<'a> {
    Raw(&'a [u8]),
    Fill { val: u32, phase: usize, len: u64 },
    Zero(u64),
}

#[derive(Debug, Clone)]
pub struct SparseSegment {
    pub out_start: u64,
    pub out_end: u64,
    pub kind: SegmentKind,
}

/// Zero-copy virtual reader over either a raw image or an Android sparse image backed by `mmap`.
pub enum ImageSource {
    Raw {
        mmap: Mmap,
    },
    Sparse {
        mmap: Mmap,
        total_size: u64,
        segments: Vec<SparseSegment>,
    },
}

impl ImageSource {
    /// Hint that extraction will consume the image in order rather than retain
    /// its entire mapping as a random-access working set.
    pub(crate) fn advise_sequential(&self) {
        #[cfg(unix)]
        {
            let mmap = match self {
                Self::Raw { mmap } | Self::Sparse { mmap, .. } => mmap,
            };
            let _ = mmap.advise(Advice::Sequential);
        }
    }

    /// Memory-maps the image file and, if Android sparse magic is present, indexes all chunks
    /// in memory without writing an intermediate raw file.
    pub fn open(file: &File) -> Result<Self> {
        // SAFETY: The input image is opened read-only and not mutated during unpack.
        let mmap = unsafe { MmapOptions::new().map(file) }.context("failed to mmap input image")?;
        #[cfg(unix)]
        let _ = mmap.advise(Advice::WillNeed);

        if mmap.len() >= SPARSE_HEADER_SIZE && read_u32_le(&mmap, 0) == SPARSE_HEADER_MAGIC {
            return Self::parse_sparse(mmap);
        }
        Ok(Self::Raw { mmap })
    }

    fn parse_sparse(mmap: Mmap) -> Result<Self> {
        let data = &mmap[..];
        let major = read_u16_le(data, 4);
        let minor = read_u16_le(data, 6);
        if major != 1 || minor != 0 {
            bail!("unsupported sparse image version {major}.{minor}");
        }
        let file_hdr_sz = read_u16_le(data, 8) as usize;
        let chunk_hdr_sz = read_u16_le(data, 10) as usize;
        let blk_sz = read_u32_le(data, 12) as u64;
        let total_blks = read_u32_le(data, 16) as u64;
        let total_chunks = read_u32_le(data, 20) as usize;

        if file_hdr_sz < SPARSE_HEADER_SIZE || chunk_hdr_sz < CHUNK_HEADER_SIZE {
            bail!("invalid sparse header sizes: file={file_hdr_sz}, chunk={chunk_hdr_sz}");
        }

        let mut segments = Vec::with_capacity(total_chunks);
        let mut file_pos = file_hdr_sz;
        let mut out_pos = 0u64;

        for idx in 0..total_chunks {
            if file_pos + chunk_hdr_sz > data.len() {
                bail!("truncated sparse chunk header at chunk {idx}");
            }
            let chunk_type = read_u16_le(data, file_pos);
            let chunk_sz = read_u32_le(data, file_pos + 4) as u64;
            let total_sz = read_u32_le(data, file_pos + 8) as usize;
            file_pos += chunk_hdr_sz;

            let payload_sz = total_sz
                .checked_sub(chunk_hdr_sz)
                .ok_or_else(|| anyhow::anyhow!("invalid chunk total_sz {total_sz} at {idx}"))?;

            if file_pos + payload_sz > data.len() {
                bail!("truncated sparse chunk payload at chunk {idx}");
            }

            let out_bytes = chunk_sz * blk_sz;
            match chunk_type {
                CHUNK_TYPE_RAW => {
                    if payload_sz as u64 != out_bytes {
                        bail!(
                            "raw chunk {idx} size mismatch: payload={payload_sz}, expected={out_bytes}"
                        );
                    }
                    segments.push(SparseSegment {
                        out_start: out_pos,
                        out_end: out_pos + out_bytes,
                        kind: SegmentKind::Raw {
                            file_offset: file_pos as u64,
                        },
                    });
                }
                CHUNK_TYPE_FILL => {
                    if payload_sz != 4 {
                        bail!("fill chunk {idx} expected 4-byte payload, got {payload_sz}");
                    }
                    let val = read_u32_le(data, file_pos);
                    segments.push(SparseSegment {
                        out_start: out_pos,
                        out_end: out_pos + out_bytes,
                        kind: SegmentKind::Fill(val),
                    });
                }
                CHUNK_TYPE_DONT_CARE => {
                    if out_bytes > 0 {
                        segments.push(SparseSegment {
                            out_start: out_pos,
                            out_end: out_pos + out_bytes,
                            kind: SegmentKind::Zero,
                        });
                    }
                }
                CHUNK_TYPE_CRC32 => {}
                other => {
                    bail!("unknown sparse chunk type 0x{other:04x} at chunk {idx}");
                }
            }

            file_pos += payload_sz;
            out_pos += out_bytes;
        }

        let total_size = total_blks * blk_sz;
        Ok(Self::Sparse {
            mmap,
            total_size,
            segments,
        })
    }

    #[inline]
    pub fn len(&self) -> u64 {
        match self {
            Self::Raw { mmap } => mmap.len() as u64,
            Self::Sparse { total_size, .. } => *total_size,
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn is_sparse(&self) -> bool {
        matches!(self, Self::Sparse { .. })
    }

    pub fn chunk_count(&self) -> usize {
        match self {
            Self::Raw { .. } => 0,
            Self::Sparse { segments, .. } => segments.len(),
        }
    }

    /// Returns the underlying physical file offset if `[offset..offset+len]` is backed by a
    /// contiguous raw segment in the file (used for zero-copy `copy_file_range` / `mmap`).
    #[inline]
    pub fn physical_file_offset(&self, offset: u64) -> Option<u64> {
        match self {
            Self::Raw { mmap } => (offset < mmap.len() as u64).then_some(offset),
            Self::Sparse {
                total_size,
                segments,
                ..
            } => {
                if offset >= *total_size {
                    return None;
                }
                let idx = segments.partition_point(|s| s.out_end <= offset);
                let seg = segments.get(idx)?;
                if offset >= seg.out_start && offset < seg.out_end {
                    match seg.kind {
                        SegmentKind::Raw { file_offset } => {
                            Some(file_offset + (offset - seg.out_start))
                        }
                        _ => None,
                    }
                } else {
                    None
                }
            }
        }
    }

    /// Returns a zero-copy slice directly from `mmap` when `[offset..offset+len]` falls inside
    /// a single contiguous raw segment; otherwise copies/fills into `scratch`.
    pub fn read_slice<'a>(
        &'a self,
        offset: u64,
        len: usize,
        scratch: &'a mut Vec<u8>,
    ) -> Result<Cow<'a, [u8]>> {
        if len == 0 {
            return Ok(Cow::Borrowed(&[]));
        }
        match self {
            Self::Raw { mmap } => {
                let start = offset as usize;
                let end = start
                    .checked_add(len)
                    .ok_or_else(|| anyhow::anyhow!("read_slice offset overflow"))?;
                if end > mmap.len() {
                    bail!("read out of bounds: {offset}..{end} > {}", mmap.len());
                }
                Ok(Cow::Borrowed(&mmap[start..end]))
            }
            Self::Sparse {
                mmap,
                total_size,
                segments,
            } => {
                let end = offset + len as u64;
                if end > *total_size {
                    bail!("sparse read out of bounds: {offset}..{end} > {total_size}");
                }
                let idx = segments.partition_point(|s| s.out_end <= offset);
                if let Some(seg) = segments.get(idx)
                    && offset >= seg.out_start
                    && end <= seg.out_end
                    && let SegmentKind::Raw { file_offset } = seg.kind
                {
                    let rel = (offset - seg.out_start) as usize;
                    let start = file_offset as usize + rel;
                    return Ok(Cow::Borrowed(&mmap[start..start + len]));
                }
                scratch.resize(len, 0);
                self.read_at(offset, scratch)?;
                Ok(Cow::Borrowed(scratch.as_slice()))
            }
        }
    }

    /// Reads exact `buf.len()` bytes starting at virtual `offset`.
    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        match self {
            Self::Raw { mmap } => {
                let start = offset as usize;
                let end = start
                    .checked_add(buf.len())
                    .ok_or_else(|| anyhow::anyhow!("read_at offset overflow"))?;
                if end > mmap.len() {
                    bail!("read_at out of bounds: {offset}..{end} > {}", mmap.len());
                }
                buf.copy_from_slice(&mmap[start..end]);
                Ok(())
            }
            Self::Sparse {
                mmap,
                total_size,
                segments,
            } => {
                let end = offset + buf.len() as u64;
                if end > *total_size {
                    bail!("sparse read_at out of bounds: {offset}..{end} > {total_size}");
                }
                let mut idx = segments.partition_point(|s| s.out_end <= offset);
                let mut cur_out = offset;
                let mut dst_pos = 0usize;

                while dst_pos < buf.len() {
                    let seg = segments
                        .get(idx)
                        .ok_or_else(|| anyhow::anyhow!("missing sparse segment at {cur_out}"))?;
                    let avail = (seg.out_end - cur_out) as usize;
                    let take = avail.min(buf.len() - dst_pos);
                    let dst = &mut buf[dst_pos..dst_pos + take];

                    match seg.kind {
                        SegmentKind::Raw { file_offset } => {
                            let rel = (cur_out - seg.out_start) as usize;
                            let src_start = file_offset as usize + rel;
                            dst.copy_from_slice(&mmap[src_start..src_start + take]);
                        }
                        SegmentKind::Fill(val) => {
                            let pattern = val.to_le_bytes();
                            let phase = ((cur_out - seg.out_start) & 3) as usize;
                            if phase == 0 && val == 0 {
                                dst.fill(0);
                            } else {
                                for (i, b) in dst.iter_mut().enumerate() {
                                    *b = pattern[(phase + i) & 3];
                                }
                            }
                        }
                        SegmentKind::Zero => {
                            dst.fill(0);
                        }
                    }

                    cur_out += take as u64;
                    dst_pos += take;
                    idx += 1;
                }
                Ok(())
            }
        }
    }

    /// Visits `[offset..offset+len]` in order, yielding zero-copy `Raw` slices, `Fill` runs, or
    /// `Zero` holes without allocating or copying into a scratch buffer.
    pub fn visit_range<F>(&self, offset: u64, len: u64, mut f: F) -> Result<()>
    where
        F: FnMut(ImageChunk<'_>) -> Result<()>,
    {
        if len == 0 {
            return Ok(());
        }
        match self {
            Self::Raw { mmap } => {
                let start = usize::try_from(offset)
                    .map_err(|_| anyhow::anyhow!("visit_range offset overflow"))?;
                let len_usize = usize::try_from(len)
                    .map_err(|_| anyhow::anyhow!("visit_range length overflow"))?;
                let end = start
                    .checked_add(len_usize)
                    .ok_or_else(|| anyhow::anyhow!("visit_range end overflow"))?;
                if end > mmap.len() {
                    bail!("read out of bounds: {offset}..{end} > {}", mmap.len());
                }
                f(ImageChunk::Raw(&mmap[start..end]))
            }
            Self::Sparse {
                mmap,
                total_size,
                segments,
            } => {
                let end = offset
                    .checked_add(len)
                    .ok_or_else(|| anyhow::anyhow!("sparse visit_range overflow"))?;
                if end > *total_size {
                    bail!("sparse read out of bounds: {offset}..{end} > {total_size}");
                }
                let mut idx = segments.partition_point(|s| s.out_end <= offset);
                let mut cur_out = offset;
                let mut rem = len;

                while rem > 0 {
                    let seg = segments
                        .get(idx)
                        .ok_or_else(|| anyhow::anyhow!("missing sparse segment at {cur_out}"))?;
                    let avail = seg.out_end - cur_out;
                    let take = avail.min(rem);

                    match seg.kind {
                        SegmentKind::Raw { file_offset } => {
                            let rel = (cur_out - seg.out_start) as usize;
                            let src_start = file_offset as usize + rel;
                            let take_usize = usize::try_from(take)
                                .map_err(|_| anyhow::anyhow!("raw segment length overflow"))?;
                            f(ImageChunk::Raw(&mmap[src_start..src_start + take_usize]))?;
                        }
                        SegmentKind::Fill(0) | SegmentKind::Zero => {
                            f(ImageChunk::Zero(take))?;
                        }
                        SegmentKind::Fill(val) => {
                            let phase = ((cur_out - seg.out_start) & 3) as usize;
                            f(ImageChunk::Fill {
                                val,
                                phase,
                                len: take,
                            })?;
                        }
                    }

                    cur_out += take;
                    rem -= take;
                    idx += 1;
                }
                Ok(())
            }
        }
    }
}

#[inline]
pub(crate) fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

#[inline]
pub(crate) fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
pub(crate) fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

/// Writes a single `ImageChunk` (`Raw`, `Fill`, or `Zero`) to `writer`.
pub fn write_chunk<W: std::io::Write>(writer: &mut W, chunk: ImageChunk<'_>) -> Result<()> {
    static ZEROS: [u8; 65536] = [0u8; 65536];
    match chunk {
        ImageChunk::Raw(bytes) => Ok(writer.write_all(bytes)?),
        ImageChunk::Fill {
            val,
            phase,
            mut len,
        } => {
            let le = val.to_le_bytes();
            let mut pat = [0u8; 4096];
            for (i, b) in pat.iter_mut().enumerate() {
                *b = le[(phase + i) % 4];
            }
            while len > 0 {
                let n = (len as usize).min(pat.len());
                writer.write_all(&pat[..n])?;
                len -= n as u64;
            }
            Ok(())
        }
        ImageChunk::Zero(mut len) => {
            while len > 0 {
                let n = (len as usize).min(ZEROS.len());
                writer.write_all(&ZEROS[..n])?;
                len -= n as u64;
            }
            Ok(())
        }
    }
}

impl ImageSource {
    /// Streams `[offset..offset+len]` from this image into `writer`.
    pub fn copy_range_to<W: std::io::Write>(
        &self,
        offset: u64,
        len: u64,
        writer: &mut W,
    ) -> Result<()> {
        self.visit_range(offset, len, |chunk| write_chunk(writer, chunk))
    }
}

/// Converts a sparse (or raw) image into a raw image in pure Rust (`simg2img`).
pub fn run_simg2img(input: &Path, out_path: &Path) -> Result<u64> {
    use std::io::{BufWriter, Write};

    let file = File::open(input).with_context(|| format!("failed to open {}", input.display()))?;
    let src = ImageSource::open(&file)?;
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let mut writer = BufWriter::with_capacity(4 * 1024 * 1024, File::create(out_path)?);
    let total = src.len();
    src.copy_range_to(0, total, &mut writer)?;
    writer.flush()?;
    Ok(total)
}

enum PendingChunk {
    None,
    Raw { hdr_pos: u64, blocks: u32 },
    Fill { val: u32, blocks: u32 },
    DontCare { blocks: u32 },
}

fn write_chunk_hdr<W: std::io::Write>(
    w: &mut W,
    ctype: u16,
    blocks: u32,
    total_sz: u32,
) -> Result<()> {
    let mut h = [0u8; CHUNK_HEADER_SIZE];
    h[0..2].copy_from_slice(&ctype.to_le_bytes());
    h[4..8].copy_from_slice(&blocks.to_le_bytes());
    h[8..12].copy_from_slice(&total_sz.to_le_bytes());
    w.write_all(&h)?;
    Ok(())
}

/// Streams a slice of `src` as a valid Android sparse image directly to `out_path` in O(1) RAM.
fn write_sparse_slice(
    src: &ImageSource,
    start_block: u64,
    num_blocks: u64,
    block_size: u32,
    out_path: &Path,
) -> Result<u64> {
    use std::io::{BufWriter, Seek, SeekFrom, Write};

    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let mut w = BufWriter::with_capacity(4 * 1024 * 1024, File::create(out_path)?);
    // Placeholder 28-byte sparse header
    w.write_all(&[0u8; SPARSE_HEADER_SIZE])?;

    let bsz = block_size as usize;
    let mut blk_buf = vec![0u8; bsz];
    let mut total_chunks = 0u32;
    let mut pending = PendingChunk::None;

    let flush_pending = |w: &mut BufWriter<File>,
                         pending: &mut PendingChunk,
                         total_chunks: &mut u32|
     -> Result<()> {
        match *pending {
            PendingChunk::None => {}
            PendingChunk::Raw { hdr_pos, blocks } => {
                let end_pos = w.stream_position()?;
                w.seek(SeekFrom::Start(hdr_pos))?;
                let total_sz = (CHUNK_HEADER_SIZE as u64 + blocks as u64 * bsz as u64) as u32;
                write_chunk_hdr(w, CHUNK_TYPE_RAW, blocks, total_sz)?;
                w.seek(SeekFrom::Start(end_pos))?;
                *total_chunks += 1;
            }
            PendingChunk::Fill { val, blocks } => {
                write_chunk_hdr(w, CHUNK_TYPE_FILL, blocks, (CHUNK_HEADER_SIZE + 4) as u32)?;
                w.write_all(&val.to_le_bytes())?;
                *total_chunks += 1;
            }
            PendingChunk::DontCare { blocks } => {
                write_chunk_hdr(w, CHUNK_TYPE_DONT_CARE, blocks, CHUNK_HEADER_SIZE as u32)?;
                *total_chunks += 1;
            }
        }
        *pending = PendingChunk::None;
        Ok(())
    };

    for b in 0..num_blocks {
        let off = (start_block + b) * block_size as u64;
        let avail = (src.len().saturating_sub(off) as usize).min(bsz);
        blk_buf.fill(0);
        if avail > 0 {
            src.read_at(off, &mut blk_buf[..avail])?;
        }
        if blk_buf.iter().all(|&x| x == 0) {
            if let PendingChunk::DontCare { blocks } = &mut pending {
                *blocks += 1;
            } else {
                flush_pending(&mut w, &mut pending, &mut total_chunks)?;
                pending = PendingChunk::DontCare { blocks: 1 };
            }
        } else {
            let first4_bytes: [u8; 4] = blk_buf[0..4].try_into().unwrap();
            let first4 = u32::from_le_bytes(first4_bytes);
            let is_fill = blk_buf
                .as_chunks::<4>()
                .0
                .iter()
                .all(|c| *c == first4_bytes);
            if is_fill {
                if let PendingChunk::Fill { val, blocks } = &mut pending
                    && *val == first4
                {
                    *blocks += 1;
                    continue;
                }
                flush_pending(&mut w, &mut pending, &mut total_chunks)?;
                pending = PendingChunk::Fill {
                    val: first4,
                    blocks: 1,
                };
            } else {
                if let PendingChunk::Raw { blocks, .. } = &mut pending {
                    *blocks += 1;
                } else {
                    flush_pending(&mut w, &mut pending, &mut total_chunks)?;
                    let hdr_pos = w.stream_position()?;
                    w.write_all(&[0u8; CHUNK_HEADER_SIZE])?;
                    pending = PendingChunk::Raw { hdr_pos, blocks: 1 };
                }
                w.write_all(&blk_buf)?;
            }
        }
    }
    flush_pending(&mut w, &mut pending, &mut total_chunks)?;
    let final_len = w.stream_position()?;

    // Patch final 28-byte sparse header at offset 0
    w.seek(SeekFrom::Start(0))?;
    let mut hdr = [0u8; SPARSE_HEADER_SIZE];
    hdr[0..4].copy_from_slice(&SPARSE_HEADER_MAGIC.to_le_bytes());
    hdr[4..6].copy_from_slice(&1u16.to_le_bytes());
    hdr[6..8].copy_from_slice(&0u16.to_le_bytes());
    hdr[8..10].copy_from_slice(&(SPARSE_HEADER_SIZE as u16).to_le_bytes());
    hdr[10..12].copy_from_slice(&(CHUNK_HEADER_SIZE as u16).to_le_bytes());
    hdr[12..16].copy_from_slice(&block_size.to_le_bytes());
    hdr[16..20].copy_from_slice(&(num_blocks as u32).to_le_bytes());
    hdr[20..24].copy_from_slice(&total_chunks.to_le_bytes());
    w.write_all(&hdr)?;
    w.flush()?;
    Ok(final_len)
}

/// Converts a raw image into a single Android sparse image in pure Rust (`img2simg`).
pub fn run_img2simg(input: &Path, out_path: &Path, block_size: u32) -> Result<u64> {
    let bsz = block_size.max(4096);
    let file = File::open(input).with_context(|| format!("failed to open {}", input.display()))?;
    let src = ImageSource::open(&file)?;
    let total_blocks = src.len().div_ceil(bsz as u64);
    write_sparse_slice(&src, 0, total_blocks, bsz, out_path)
}

/// Splits a raw/sparse image into `<prefix>_sparsechunk.0`, `<prefix>_sparsechunk.1`, ...
/// each bounded by `max_chunk_bytes` (rounded down to 4096-byte blocks).
pub fn run_split_sparse(
    input: &Path,
    out_dir: &Path,
    max_chunk_bytes: u64,
    prefix_opt: Option<&str>,
) -> Result<Vec<std::path::PathBuf>> {
    let bsz = 4096u32;
    let file = File::open(input).with_context(|| format!("failed to open {}", input.display()))?;
    let src = ImageSource::open(&file)?;
    let total_blocks = src.len().div_ceil(bsz as u64);
    let blocks_per_chunk = (max_chunk_bytes / bsz as u64).max(1);
    let prefix = prefix_opt
        .map(ToString::to_string)
        .or_else(|| {
            input
                .file_stem()
                .and_then(|s| s.to_str())
                .map(ToString::to_string)
        })
        .unwrap_or_else(|| "super".to_string());

    std::fs::create_dir_all(out_dir)?;
    let mut out_files = Vec::new();
    let mut start = 0u64;
    let mut idx = 0usize;
    while start < total_blocks {
        let count = (total_blocks - start).min(blocks_per_chunk);
        let chunk_path = out_dir.join(format!("{prefix}_sparsechunk.{idx}"));
        write_sparse_slice(&src, start, count, bsz, &chunk_path)?;
        out_files.push(chunk_path);
        start += count;
        idx += 1;
    }
    Ok(out_files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_file(bytes: &[u8]) -> (std::path::PathBuf, File) {
        let mut path = std::env::temp_dir();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        path.push(format!(
            "opreker_sparse_test_{nanos}_{}.bin",
            std::process::id()
        ));
        {
            let mut f = File::create(&path).unwrap();
            f.write_all(bytes).unwrap();
        }
        let f = File::open(&path).unwrap();
        (path, f)
    }

    #[test]
    fn sparse_raw_fill_dont_care_and_bounds() {
        let mut img = Vec::new();
        img.extend_from_slice(&SPARSE_HEADER_MAGIC.to_le_bytes());
        img.extend_from_slice(&1u16.to_le_bytes());
        img.extend_from_slice(&0u16.to_le_bytes());
        img.extend_from_slice(&28u16.to_le_bytes());
        img.extend_from_slice(&12u16.to_le_bytes());
        img.extend_from_slice(&4096u32.to_le_bytes());
        img.extend_from_slice(&3u32.to_le_bytes());
        img.extend_from_slice(&3u32.to_le_bytes());
        img.extend_from_slice(&0u32.to_le_bytes());

        // Chunk 0: RAW, 1 block
        img.extend_from_slice(&CHUNK_TYPE_RAW.to_le_bytes());
        img.extend_from_slice(&0u16.to_le_bytes());
        img.extend_from_slice(&1u32.to_le_bytes());
        img.extend_from_slice(&(12 + 4096u32).to_le_bytes());
        img.extend(std::iter::repeat_n(0xAAu8, 4096));

        // Chunk 1: FILL, 1 block
        img.extend_from_slice(&CHUNK_TYPE_FILL.to_le_bytes());
        img.extend_from_slice(&0u16.to_le_bytes());
        img.extend_from_slice(&1u32.to_le_bytes());
        img.extend_from_slice(&(12 + 4u32).to_le_bytes());
        img.extend_from_slice(&0x1122_3344u32.to_le_bytes());

        // Chunk 2: DONT_CARE, 1 block
        img.extend_from_slice(&CHUNK_TYPE_DONT_CARE.to_le_bytes());
        img.extend_from_slice(&0u16.to_le_bytes());
        img.extend_from_slice(&1u32.to_le_bytes());
        img.extend_from_slice(&12u32.to_le_bytes());

        let (path, file) = make_temp_file(&img);
        let src = ImageSource::open(&file).unwrap();
        assert!(src.is_sparse());
        assert_eq!(src.len(), 3 * 4096);
        assert_eq!(src.chunk_count(), 3);

        let mut buf = vec![0u8; 4100];
        src.read_at(4092, &mut buf).unwrap();
        assert_eq!(&buf[..4], &[0xAA; 4]);
        assert_eq!(&buf[4..8], &0x1122_3344u32.to_le_bytes());

        let mut zero_buf = vec![0xFFu8; 4096];
        src.read_at(8192, &mut zero_buf).unwrap();
        assert!(zero_buf.iter().all(|&b| b == 0));

        assert!(src.read_at(3 * 4096, &mut [0u8; 1]).is_err());
        drop(src);
        drop(file);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn img2simg_simg2img_and_split_sparse_roundtrip() {
        let work = std::env::temp_dir().join(format!("opreker_sparse_rt_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&work);
        std::fs::create_dir_all(&work).unwrap();

        let mut raw = vec![0u8; 4096 * 6];
        raw[0..4096].fill(0x11);
        raw[4096..8192].fill(0x22);
        // 8192..16384 zeros (DONT_CARE)
        for (i, b) in raw[16384..24576].iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        let raw_path = work.join("raw.img");
        std::fs::write(&raw_path, &raw).unwrap();

        let sparse_path = work.join("out.simg");
        run_img2simg(&raw_path, &sparse_path, 4096).unwrap();

        let restored_path = work.join("restored.img");
        run_simg2img(&sparse_path, &restored_path).unwrap();
        assert_eq!(std::fs::read(&restored_path).unwrap(), raw);

        let chunks_dir = work.join("chunks");
        let chunks = run_split_sparse(&raw_path, &chunks_dir, 10000, Some("super")).unwrap();
        assert!(chunks.len() >= 2);
        let mut combined = Vec::new();
        for c in &chunks {
            let cf = File::open(c).unwrap();
            let cs = ImageSource::open(&cf).unwrap();
            assert!(cs.is_sparse());
            let mut part = vec![0u8; cs.len() as usize];
            cs.read_at(0, &mut part).unwrap();
            combined.extend_from_slice(&part);
        }
        assert_eq!(combined, raw);

        let _ = std::fs::remove_dir_all(&work);
    }
}

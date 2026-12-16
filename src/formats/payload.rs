use crate::sparse::ImageSource;
use anyhow::{Context, Result, anyhow, bail};
use prost::Message;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
use tracing::info;

#[allow(dead_code, clippy::all)]
mod proto {
    include!(concat!(env!("OUT_DIR"), "/chromeos_update_engine.rs"));
}

use proto::{
    DeltaArchiveManifest, Extent, InstallOperation, PartitionInfo, PartitionUpdate,
    install_operation::Type,
};

const PAYLOAD_MAGIC: &[u8; 4] = b"CrAU";
const HEADER_LEN: u64 = 24;
const BLOCK_SIZE_DEFAULT: u64 = 4096;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PayloadPartitionInfo {
    pub name: String,
    pub new_size: u64,
    pub old_size: Option<u64>,
    pub new_hash: Option<String>,
    pub old_hash: Option<String>,
    pub operations: usize,
    pub full_extract_supported: bool,
    pub unsupported_operations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PayloadInfo {
    pub major_version: u64,
    pub manifest_len: u64,
    pub metadata_signature_len: u32,
    pub block_size: u64,
    pub minor_version: u32,
    pub partial_update: bool,
    pub data_offset: u64,
    pub manifest_sha256: Option<String>,
    pub partitions: Vec<PayloadPartitionInfo>,
}

struct Payload {
    info: PayloadInfo,
    manifest: DeltaArchiveManifest,
}

impl Payload {
    fn open(src: &ImageSource) -> Result<Self> {
        if src.len() < HEADER_LEN {
            bail!("payload image too small for header");
        }
        let mut header = [0u8; HEADER_LEN as usize];
        src.read_at(0, &mut header)?;
        if &header[0..4] != PAYLOAD_MAGIC {
            bail!("not an Android OTA payload: missing CrAU magic");
        }
        let major_version = u64::from_be_bytes(header[4..12].try_into().unwrap());
        if major_version != 2 {
            bail!("unsupported payload major version {major_version} (expected 2)");
        }
        let manifest_len = u64::from_be_bytes(header[12..20].try_into().unwrap());
        let metadata_signature_len = u32::from_be_bytes(header[20..24].try_into().unwrap());
        if manifest_len == 0 {
            bail!("payload manifest length is zero");
        }
        let data_offset = HEADER_LEN
            .checked_add(manifest_len)
            .and_then(|v| v.checked_add(metadata_signature_len as u64))
            .ok_or_else(|| anyhow!("payload metadata size overflow"))?;
        if data_offset > src.len() {
            bail!(
                "payload metadata exceeds file size: metadata_end={data_offset}, file_size={}",
                src.len()
            );
        }
        let manifest_len_usize = usize::try_from(manifest_len)
            .context("payload manifest is too large for this platform")?;
        let mut manifest_bytes = vec![0u8; manifest_len_usize];
        src.read_at(HEADER_LEN, &mut manifest_bytes)?;
        let manifest = DeltaArchiveManifest::decode(manifest_bytes.as_slice())
            .context("failed to decode payload manifest protobuf")?;
        let block_size = manifest.block_size.unwrap_or(BLOCK_SIZE_DEFAULT as u32) as u64;
        if block_size == 0 {
            bail!("payload manifest has block_size=0");
        }
        let minor_version = manifest.minor_version.unwrap_or(0);
        let partial_update = manifest.partial_update.unwrap_or(false);

        let manifest_sha256 = {
            use sha2::Digest as _;
            let mut h = Sha256::new();
            h.update(&manifest_bytes);
            Some(hex_lower(&h.finalize()))
        };

        let mut partitions = Vec::with_capacity(manifest.partitions.len());
        for part in &manifest.partitions {
            let new_info = part.new_partition_info.as_ref();
            let old_info = part.old_partition_info.as_ref();
            let mut unsupported = Vec::new();
            for op in &part.operations {
                if !operation_type_supported(op.r#type) {
                    let name = operation_type_name(op.r#type);
                    if !unsupported.contains(&name) {
                        unsupported.push(name);
                    }
                }
            }
            if !unsupported.is_empty() {
                unsupported.sort();
            }
            partitions.push(PayloadPartitionInfo {
                name: part.partition_name.clone(),
                new_size: new_info.and_then(|i| i.size).unwrap_or(0),
                old_size: old_info.and_then(|i| i.size),
                new_hash: new_info.and_then(|i| i.hash.as_deref()).map(hex_lower),
                old_hash: old_info.and_then(|i| i.hash.as_deref()).map(hex_lower),
                operations: part.operations.len(),
                full_extract_supported: unsupported.is_empty(),
                unsupported_operations: unsupported,
            });
        }

        let info = PayloadInfo {
            major_version,
            manifest_len,
            metadata_signature_len,
            block_size,
            minor_version,
            partial_update,
            data_offset,
            manifest_sha256,
            partitions,
        };
        Ok(Self { info, manifest })
    }

    fn partition(&self, name: &str) -> Option<&PartitionUpdate> {
        self.manifest
            .partitions
            .iter()
            .find(|p| p.partition_name == name)
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn operation_type_name(t: i32) -> String {
    match Type::try_from(t) {
        Ok(ty) => ty.as_str_name().to_string(),
        Err(_) => format!("UNKNOWN({t})"),
    }
}

fn operation_type_supported(t: i32) -> bool {
    matches!(
        Type::try_from(t),
        Ok(Type::Replace
            | Type::ReplaceBz
            | Type::ReplaceXz
            | Type::Zstd
            | Type::Zero
            | Type::Discard)
    )
}

pub fn payload_info(src: &ImageSource) -> Result<PayloadInfo> {
    Ok(Payload::open(src)?.info)
}

pub fn inspect_payload(src: &ImageSource) -> Result<serde_json::Value> {
    serde_json::to_value(payload_info(src)?).context("failed to serialize payload metadata")
}

struct RangeReader<'a> {
    src: &'a ImageSource,
    pos: u64,
    end: u64,
}

impl<'a> RangeReader<'a> {
    fn new(src: &'a ImageSource, offset: u64, len: u64) -> Result<Self> {
        let end = offset
            .checked_add(len)
            .ok_or_else(|| anyhow!("payload data range overflow"))?;
        if end > src.len() {
            bail!(
                "payload data range {offset}..{end} exceeds image size {}",
                src.len()
            );
        }
        Ok(Self {
            src,
            pos: offset,
            end,
        })
    }
}

impl Read for RangeReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let rem = self.end.saturating_sub(self.pos);
        if rem == 0 || buf.is_empty() {
            return Ok(0);
        }
        let n = (rem.min(buf.len() as u64)) as usize;
        self.src
            .read_at(self.pos, &mut buf[..n])
            .map_err(io::Error::other)?;
        self.pos += n as u64;
        Ok(n)
    }
}

struct DstSink<'a> {
    file: &'a File,
    extents: Vec<(u64, u64)>,
    idx: usize,
    offset_in_extent: u64,
    written: u64,
}

impl<'a> DstSink<'a> {
    fn new(file: &'a File, extents: &[Extent], block_size: u64) -> Result<Self> {
        let mut mapped = Vec::with_capacity(extents.len());
        for ext in extents {
            let len = ext
                .num_blocks
                .unwrap_or(0)
                .checked_mul(block_size)
                .ok_or_else(|| anyhow!("destination extent size overflow"))?;
            let file_offset = match ext.start_block.unwrap_or(0) {
                u64::MAX => u64::MAX,
                block => block
                    .checked_mul(block_size)
                    .ok_or_else(|| anyhow!("destination extent offset overflow"))?,
            };
            mapped.push((file_offset, len));
        }
        Ok(Self {
            file,
            extents: mapped,
            idx: 0,
            offset_in_extent: 0,
            written: 0,
        })
    }

    fn new_byte_len(&self) -> u64 {
        self.extents.iter().map(|(_, len)| *len).sum()
    }

    fn write_bytes(&mut self, mut data: &[u8]) -> Result<()> {
        while !data.is_empty() {
            while self.idx < self.extents.len() && self.offset_in_extent >= self.extents[self.idx].1
            {
                self.idx += 1;
                self.offset_in_extent = 0;
            }
            if self.idx >= self.extents.len() {
                bail!("operation payload exceeds destination extents");
            }
            let (start, len) = self.extents[self.idx];
            let avail = (len - self.offset_in_extent) as usize;
            let take = avail.min(data.len());
            if start != u64::MAX {
                write_all_at_offset(self.file, &data[..take], start + self.offset_in_extent)?;
            }
            self.offset_in_extent += take as u64;
            self.written += take as u64;
            data = &data[take..];
        }
        Ok(())
    }

    fn finish(self) -> Result<()> {
        let expected = self.new_byte_len();
        if self.written < expected {
            // Trailing destination extents are zero-filled by the initial
            // truncation. Only an overrun is an error.
            let remaining = expected - self.written;
            if remaining > 0 {
                // Nothing to do: file was pre-sized and holes read as zero.
            }
        } else if self.written > expected {
            bail!("operation wrote more bytes than its destination extents");
        }
        Ok(())
    }
}

fn write_all_at_offset(file: &File, mut buf: &[u8], mut offset: u64) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.write_all_at(buf, offset)?;
        let _ = (&mut buf, &mut offset);
        Ok(())
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        while !buf.is_empty() {
            let n = file.seek_write(buf, offset)?;
            if n == 0 {
                bail!("unexpected zero-byte write");
            }
            buf = &buf[n..];
            offset += n as u64;
        }
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        (&*file).seek(SeekFrom::Start(offset))?;
        (&*file).write_all(buf)?;
        Ok(())
    }
}

fn zero_range(file: &File, offset: u64, len: u64) -> Result<()> {
    if len == 0 {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        let rc = unsafe {
            libc::fallocate(
                file.as_raw_fd(),
                libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                offset as libc::off_t,
                len as libc::off_t,
            )
        };
        if rc == 0 {
            return Ok(());
        }
    }
    static ZERO: [u8; 1024 * 1024] = [0u8; 1024 * 1024];
    let mut off = offset;
    let mut rem = len;
    while rem > 0 {
        let take = rem.min(ZERO.len() as u64) as usize;
        (&*file).seek(SeekFrom::Start(off))?;
        (&*file).write_all(&ZERO[..take])?;
        off += take as u64;
        rem -= take as u64;
    }
    Ok(())
}

fn copy_reader_to_sink<R: Read>(mut reader: R, sink: &mut DstSink<'_>) -> Result<u64> {
    thread_local! {
        static COPY_BUF: std::cell::RefCell<Vec<u8>> =
            std::cell::RefCell::new(vec![0u8; 256 * 1024]);
    }
    COPY_BUF.with(|cell| {
        let mut buf = cell.borrow_mut();
        let mut total = 0u64;
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            sink.write_bytes(&buf[..n])?;
            total += n as u64;
        }
        Ok(total)
    })
}

#[allow(deprecated)]
fn apply_operation(
    src: &ImageSource,
    payload_data_offset: u64,
    block_size: u64,
    op: &InstallOperation,
    out_file: &File,
) -> Result<()> {
    let ty = Type::try_from(op.r#type)
        .map_err(|_| anyhow!("unsupported install operation type {}", op.r#type))?;
    let new_len = op
        .dst_extents
        .iter()
        .map(|e| e.num_blocks.unwrap_or(0))
        .sum::<u64>()
        .checked_mul(block_size)
        .ok_or_else(|| anyhow!("operation destination size overflow"))?;
    let dst_length = op.dst_length.unwrap_or(new_len);

    match ty {
        Type::Zero | Type::Discard => {
            let mut offset = 0u64;
            for ext in &op.dst_extents {
                let len = ext.num_blocks.unwrap_or(0) * block_size;
                if let Some(block) = ext.start_block
                    && block != u64::MAX
                {
                    let start = block
                        .checked_mul(block_size)
                        .ok_or_else(|| anyhow!("zero extent offset overflow"))?;
                    zero_range(out_file, start, len)?;
                }
                offset += len;
            }
            if offset != dst_length {
                bail!("ZERO/DISCARD operation length mismatch");
            }
            Ok(())
        }
        Type::Replace | Type::ReplaceBz | Type::ReplaceXz | Type::Zstd => {
            let data_offset = op.data_offset.unwrap_or(0);
            let data_length = op.data_length.unwrap_or(0);
            let start = payload_data_offset
                .checked_add(data_offset)
                .ok_or_else(|| anyhow!("operation data offset overflow"))?;
            let reader = RangeReader::new(src, start, data_length)?;
            let mut sink = DstSink::new(out_file, &op.dst_extents, block_size)?;
            let written = match ty {
                Type::Replace => copy_reader_to_sink(reader, &mut sink)?,
                Type::ReplaceBz => {
                    let buffered = io::BufReader::with_capacity(64 * 1024, reader);
                    let decoder = bzip2::read::BzDecoder::new(buffered);
                    copy_reader_to_sink(decoder, &mut sink)?
                }
                Type::ReplaceXz => {
                    let buffered = io::BufReader::with_capacity(64 * 1024, reader);
                    let decoder = lzma_rust2::XzReader::new(buffered, false);
                    copy_reader_to_sink(decoder, &mut sink)?
                }
                Type::Zstd => {
                    let buffered = io::BufReader::with_capacity(64 * 1024, reader);
                    let decoder = zstd::stream::read::Decoder::new(buffered)
                        .context("failed to initialize zstd decoder")?;
                    copy_reader_to_sink(decoder, &mut sink)?
                }
                _ => unreachable!(),
            };
            sink.finish()?;
            if written != new_len {
                bail!(
                    "operation decoded {written} bytes, expected {new_len} bytes for destination extents"
                );
            }
            if let Some(op_dst_len) = op.dst_length
                && written != op_dst_len
            {
                bail!("operation decoded {written} bytes, manifest dst_length={op_dst_len}");
            }
            Ok(())
        }
        Type::Move
        | Type::Bsdiff
        | Type::SourceCopy
        | Type::SourceBsdiff
        | Type::BrotliBsdiff
        | Type::Puffdiff
        | Type::Zucchini
        | Type::Lz4diffBsdiff
        | Type::Lz4diffPuffdiff => {
            bail!(
                "delta payload operation {} requires source image data, which is not yet supported",
                ty.as_str_name()
            )
        }
    }
}

fn verify_partition_hash(path: &Path, expected_hex: &str) -> Result<()> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let actual = hex_lower(&hasher.finalize());
    let expected = expected_hex.to_ascii_lowercase();
    if actual != expected {
        bail!(
            "partition {} hash mismatch: expected {expected}, got {actual}",
            path.display()
        );
    }
    Ok(())
}

struct PayloadProgress {
    pb: indicatif::ProgressBar,
    done: AtomicU64,
    last_log_step: AtomicU64,
    total: u64,
}

impl PayloadProgress {
    fn new(total: u64) -> Self {
        Self {
            pb: crate::util::progress::new_bar(total, "payload"),
            done: AtomicU64::new(0),
            last_log_step: AtomicU64::new(0),
            total,
        }
    }

    fn inc(&self, partition: &str) {
        self.pb.inc(1);
        let cur = self.done.fetch_add(1, Ordering::Relaxed) + 1;
        if self.total >= 20 {
            let pct = (cur * 100) / self.total;
            let step = pct / 5;
            if step > 0 {
                let prev = self.last_log_step.fetch_max(step, Ordering::Relaxed);
                if step > prev {
                    info!(
                        done = cur,
                        total = self.total,
                        pct,
                        partition,
                        "payload.progress"
                    );
                }
            }
        }
    }

    fn finish(&self) {
        self.pb.finish_and_clear();
    }
}

fn extract_partition(
    src: &ImageSource,
    payload_data_offset: u64,
    block_size: u64,
    part: &PartitionUpdate,
    out_dir: &Path,
    verify: bool,
    progress: &PayloadProgress,
) -> Result<PathBuf> {
    let name = part.partition_name.as_str();
    let t0 = Instant::now();
    let new_size = part
        .new_partition_info
        .as_ref()
        .and_then(|i| i.size)
        .unwrap_or(0);
    let out_path = out_dir.join(format!("{name}.img"));
    info!(
        partition = name,
        size_mb = new_size / (1024 * 1024),
        operations = part.operations.len(),
        out = %out_path.display(),
        "payload.partition.extract.start"
    );

    let file = File::create(&out_path)
        .with_context(|| format!("failed to create {}", out_path.display()))?;
    if new_size > 0 {
        file.set_len(new_size)?;
    }
    part.operations.par_iter().try_for_each(|op| {
        apply_operation(src, payload_data_offset, block_size, op, &file)?;
        progress.inc(name);
        Ok::<(), anyhow::Error>(())
    })?;
    drop(file);

    if verify
        && let Some(hash) = part
            .new_partition_info
            .as_ref()
            .and_then(|i| i.hash.as_ref())
        && !hash.is_empty()
    {
        if new_size >= 32 * 1024 * 1024 {
            info!(
                partition = name,
                size_mb = new_size / (1024 * 1024),
                "payload.partition.verifying"
            );
        }
        let expected = hex_lower(hash);
        verify_partition_hash(&out_path, &expected)
            .with_context(|| format!("partition {name} verification failed"))?;
    }

    info!(
        partition = name,
        elapsed_ms = t0.elapsed().as_millis(),
        "payload.partition.extracted"
    );
    Ok(out_path)
}

pub fn extract_payload_to_dir(
    image_path: &Path,
    src: &ImageSource,
    out_dir: &Path,
    selected_partitions: Option<&str>,
    verify: bool,
    jobs: Option<usize>,
) -> Result<()> {
    let payload = Payload::open(src)?;
    fs::create_dir_all(out_dir)?;
    let config_dir = out_dir.join("config");
    fs::create_dir_all(&config_dir)?;
    let info_path = config_dir.join("payload.json");
    serde_json::to_writer_pretty(File::create(&info_path)?, &payload.info)?;

    let selected: Vec<&PartitionUpdate> = match selected_partitions {
        Some(raw) => {
            let mut names = Vec::new();
            for name in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                if payload.partition(name).is_none() {
                    let available: Vec<&str> = payload
                        .manifest
                        .partitions
                        .iter()
                        .map(|p| p.partition_name.as_str())
                        .collect();
                    bail!(
                        "unknown payload partition '{name}'; available: {}",
                        available.join(", ")
                    );
                }
                names.push(payload.partition(name).unwrap());
            }
            if names.is_empty() {
                bail!("--partitions did not select any partition");
            }
            names
        }
        None => payload.manifest.partitions.iter().collect(),
    };

    let selected_names: std::collections::HashSet<&str> =
        selected.iter().map(|p| p.partition_name.as_str()).collect();
    for part in &selected {
        let bad: Vec<String> = part
            .operations
            .iter()
            .filter(|op| !operation_type_supported(op.r#type))
            .map(|op| operation_type_name(op.r#type))
            .collect();
        if !bad.is_empty() {
            let mut names = bad;
            names.sort();
            names.dedup();
            bail!(
                "partition '{}' uses unsupported operations: {}; this payload cannot be extracted without delta/source support",
                part.partition_name,
                names.join(", ")
            );
        }
    }
    let _ = selected_names;

    let data_offset = payload.info.data_offset;
    let block_size = payload.info.block_size;
    let total_ops: u64 = selected.iter().map(|p| p.operations.len() as u64).sum();
    let progress = PayloadProgress::new(total_ops);
    let result: Result<()> = if jobs == Some(1) || selected.len() <= 1 {
        selected.iter().try_for_each(|part| {
            extract_partition(
                src,
                data_offset,
                block_size,
                part,
                out_dir,
                verify,
                &progress,
            )
            .map(|_| ())
        })
    } else {
        selected.par_iter().try_for_each(|part| {
            extract_partition(
                src,
                data_offset,
                block_size,
                part,
                out_dir,
                verify,
                &progress,
            )
            .map(|_| ())
        })
    };
    progress.finish();
    if let Err(err) = result {
        // Remove partially written partition files to avoid confusing future runs.
        for part in &selected {
            let p = out_dir.join(format!("{}.img", part.partition_name));
            let _ = fs::remove_file(p);
        }
        return Err(err);
    }
    info!(
        image = %image_path.display(),
        partitions = selected.len(),
        out = %out_dir.display(),
        "payload.complete"
    );
    Ok(())
}

pub fn run_unpack_payload(
    image_path: &Path,
    src: &ImageSource,
    out_dir: &Path,
    selected_partitions: Option<&str>,
    verify: bool,
    jobs: Option<usize>,
) -> Result<()> {
    extract_payload_to_dir(image_path, src, out_dir, selected_partitions, verify, jobs)
}

/// Packs all `*.img` files in `images_dir` into a ChromeOS/Android `CrAU` v2 `payload.bin`
/// using O(chunk_size) streaming memory.
pub fn run_pack_payload(images_dir: &Path, out_path: &Path, use_zstd: bool) -> Result<()> {
    use std::io::{BufReader, BufWriter, Write};

    let mut img_files: Vec<(String, PathBuf)> = Vec::new();
    for entry in fs::read_dir(images_dir)
        .with_context(|| format!("failed to read {}", images_dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) == Some("img")
            && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
        {
            img_files.push((stem.to_string(), path));
        }
    }
    if img_files.is_empty() {
        bail!("no *.img files found in {}", images_dir.display());
    }
    img_files.sort_by(|a, b| a.0.cmp(&b.0));

    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    const CHUNK_BLOCKS: u64 = 512; // 2 MiB per operation
    const CHUNK_BYTES: usize = (CHUNK_BLOCKS * BLOCK_SIZE_DEFAULT) as usize;
    let blob_tmp = crate::util::temp::TempDir::new("opreker_payload_blobs")?;
    let blob_path = blob_tmp.path().join("blobs.bin");
    let mut blob_writer = BufWriter::with_capacity(4 * 1024 * 1024, File::create(&blob_path)?);

    let mut chunk_buf = vec![0u8; CHUNK_BYTES];
    let mut data_offset = 0u64;
    let mut partitions: Vec<PartitionUpdate> = Vec::with_capacity(img_files.len());

    for (name, path) in &img_files {
        let orig_len = fs::metadata(path)
            .with_context(|| format!("failed to stat {}", path.display()))?
            .len();
        let total_blocks = orig_len.div_ceil(BLOCK_SIZE_DEFAULT);
        let mut reader = BufReader::with_capacity(
            CHUNK_BYTES,
            File::open(path).with_context(|| format!("failed to open {}", path.display()))?,
        );
        let mut part_hasher = Sha256::new();
        let mut ops = Vec::with_capacity(total_blocks.div_ceil(CHUNK_BLOCKS) as usize);
        let mut blk = 0u64;

        while blk < total_blocks {
            let num_blocks = (total_blocks - blk).min(CHUNK_BLOCKS);
            let want_bytes = (num_blocks * BLOCK_SIZE_DEFAULT) as usize;
            let slice = &mut chunk_buf[..want_bytes];
            let mut filled = 0usize;
            while filled < want_bytes {
                let n = reader.read(&mut slice[filled..])?;
                if n == 0 {
                    break;
                }
                filled += n;
            }
            if filled < want_bytes {
                slice[filled..].fill(0);
            }
            part_hasher.update(&*slice);

            if slice.iter().all(|&b| b == 0) {
                ops.push(InstallOperation {
                    r#type: Type::Zero as i32,
                    dst_extents: vec![Extent {
                        start_block: Some(blk),
                        num_blocks: Some(num_blocks),
                    }],
                    ..Default::default()
                });
            } else {
                let (op_type, op_hash, op_len) = if use_zstd {
                    let comp = zstd::stream::encode_all(&slice[..], 3)?;
                    let h = Sha256::digest(&comp).to_vec();
                    let l = comp.len() as u64;
                    blob_writer.write_all(&comp)?;
                    (Type::Zstd as i32, h, l)
                } else {
                    let h = Sha256::digest(&*slice).to_vec();
                    let l = slice.len() as u64;
                    blob_writer.write_all(slice)?;
                    (Type::Replace as i32, h, l)
                };
                ops.push(InstallOperation {
                    r#type: op_type,
                    data_offset: Some(data_offset),
                    data_length: Some(op_len),
                    dst_extents: vec![Extent {
                        start_block: Some(blk),
                        num_blocks: Some(num_blocks),
                    }],
                    data_sha256_hash: Some(op_hash),
                    ..Default::default()
                });
                data_offset += op_len;
            }
            blk += num_blocks;
        }

        partitions.push(PartitionUpdate {
            partition_name: name.clone(),
            new_partition_info: Some(PartitionInfo {
                size: Some(total_blocks * BLOCK_SIZE_DEFAULT),
                hash: Some(part_hasher.finalize().to_vec()),
            }),
            operations: ops,
            ..Default::default()
        });
    }
    blob_writer.flush()?;
    drop(blob_writer);

    let manifest = DeltaArchiveManifest {
        block_size: Some(BLOCK_SIZE_DEFAULT as u32),
        minor_version: Some(0),
        partitions,
        ..Default::default()
    };
    let mut manifest_bytes = Vec::new();
    manifest.encode(&mut manifest_bytes)?;

    let mut w = BufWriter::with_capacity(4 * 1024 * 1024, File::create(out_path)?);
    w.write_all(PAYLOAD_MAGIC)?;
    w.write_all(&2u64.to_be_bytes())?;
    w.write_all(&(manifest_bytes.len() as u64).to_be_bytes())?;
    w.write_all(&0u32.to_be_bytes())?;
    w.write_all(&manifest_bytes)?;
    let mut blob_reader = File::open(&blob_path)?;
    io::copy(&mut blob_reader, &mut w)?;
    w.flush()?;
    info!(
        partitions = img_files.len(),
        zstd = use_zstd,
        out = %out_path.display(),
        "payload.pack.complete"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_hash(data: &[u8]) -> Vec<u8> {
        let mut h = Sha256::new();
        h.update(data);
        h.finalize().to_vec()
    }

    #[test]
    fn extracts_full_payload_partition_and_verifies_hash() {
        let work = std::env::temp_dir().join(format!(
            "opreker_payload_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&work).unwrap();

        let mut data = vec![0u8; 4096];
        data[..19].copy_from_slice(b"hello-payload-image");
        let part = PartitionUpdate {
            partition_name: "boot_a".to_string(),
            new_partition_info: Some(proto::PartitionInfo {
                size: Some(4096),
                hash: Some(test_hash(&data)),
            }),
            operations: vec![InstallOperation {
                r#type: Type::Replace as i32,
                data_offset: Some(0),
                data_length: Some(data.len() as u64),
                dst_extents: vec![Extent {
                    start_block: Some(0),
                    num_blocks: Some(1),
                }],
                ..Default::default()
            }],
            ..Default::default()
        };
        let manifest = DeltaArchiveManifest {
            block_size: Some(4096),
            partitions: vec![part],
            ..Default::default()
        };
        let mut manifest_bytes = Vec::new();
        manifest.encode(&mut manifest_bytes).unwrap();
        let mut payload_bytes = Vec::new();
        payload_bytes.extend_from_slice(PAYLOAD_MAGIC);
        payload_bytes.extend_from_slice(&2u64.to_be_bytes());
        payload_bytes.extend_from_slice(&(manifest_bytes.len() as u64).to_be_bytes());
        payload_bytes.extend_from_slice(&0u32.to_be_bytes());
        payload_bytes.extend_from_slice(&manifest_bytes);
        payload_bytes.extend_from_slice(&data);

        let payload_path = work.join("payload.bin");
        fs::write(&payload_path, &payload_bytes).unwrap();
        let file = File::open(&payload_path).unwrap();
        let src = ImageSource::open(&file).unwrap();
        let info = payload_info(&src).unwrap();
        assert_eq!(info.partitions.len(), 1);
        assert_eq!(info.partitions[0].name, "boot_a");
        assert!(info.partitions[0].full_extract_supported);

        let out = work.join("out");
        extract_payload_to_dir(&payload_path, &src, &out, None, true, Some(1)).unwrap();
        let extracted = fs::read(out.join("boot_a.img")).unwrap();
        assert_eq!(&extracted[..data.len()], &data);
        assert_eq!(extracted.len(), 4096);
        assert!(extracted[data.len()..].iter().all(|&b| b == 0));
        assert!(out.join("config/payload.json").is_file());
        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn pack_payload_and_unpack_roundtrip() {
        let work = std::env::temp_dir().join(format!("opreker_ppack_{}", std::process::id()));
        let _ = fs::remove_dir_all(&work);
        let in_dir = work.join("in");
        fs::create_dir_all(&in_dir).unwrap();

        let mut boot = vec![0x5Au8; 8192];
        boot[4096..8192].fill(0);
        fs::write(in_dir.join("boot.img"), &boot).unwrap();

        let payload = work.join("payload.bin");
        run_pack_payload(&in_dir, &payload, true).unwrap();

        let f = File::open(&payload).unwrap();
        let src = ImageSource::open(&f).unwrap();
        let out = work.join("out");
        extract_payload_to_dir(&payload, &src, &out, None, true, Some(1)).unwrap();
        assert_eq!(fs::read(out.join("boot.img")).unwrap(), boot);

        let _ = fs::remove_dir_all(&work);
    }
}

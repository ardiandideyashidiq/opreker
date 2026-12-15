use anyhow::{Context, Result, bail};
use crc32fast::Hasher;
use memmap2::MmapOptions;
use rayon::prelude::*;
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tracing::{info, warn};
use zip::{CompressionMethod, ZipArchive};

const WRITE_CHUNK_BYTES: usize = 4 * 1024 * 1024;
const PARALLEL_CRC_THRESHOLD: usize = 16 * 1024 * 1024;
const DECOMPRESS_BUF_BYTES: usize = 1024 * 1024;
const LARGE_ENTRY_LOG_BYTES: u64 = 32 * 1024 * 1024;
const PROGRESS_INTERVAL: Duration = Duration::from_secs(2);

struct FileEntryPlan {
    index: usize,
    rel_name: String,
    out_path: PathBuf,
    size: u64,
    crc32: u32,
    unix_mode: Option<u32>,
    is_symlink: bool,
    stored_range: Option<(usize, usize)>,
}

/// Extract a `.zip` archive in parallel using pure-Rust decompression and zero-copy `mmap` I/O.
pub fn run_unzip(
    archive_path: &Path,
    out_opt: Option<&Path>,
    jobs: Option<usize>,
    no_verify: bool,
) -> Result<()> {
    let total_t0 = Instant::now();

    if let Some(n) = jobs {
        rayon::ThreadPoolBuilder::new()
            .num_threads(n)
            .build_global()
            .context("failed to configure rayon thread pool")?;
    }

    let out_dir = resolve_out_dir(archive_path, out_opt);
    info!(
        archive = %archive_path.display(),
        out = %out_dir.display(),
        threads = rayon::current_num_threads(),
        verify = !no_verify,
        "unzip.start"
    );

    let file = File::open(archive_path)
        .with_context(|| format!("failed to open {}", archive_path.display()))?;
    // SAFETY: The archive is opened read-only and not mutated during extraction.
    let mmap = unsafe { MmapOptions::new().map(&file) }
        .with_context(|| format!("failed to mmap {}", archive_path.display()))?;

    let data = &mmap[..];
    let mut archive = ZipArchive::new(Cursor::new(data)).with_context(|| {
        format!(
            "failed to parse ZIP central directory: {}",
            archive_path.display()
        )
    })?;

    fs::create_dir_all(&out_dir)
        .with_context(|| format!("failed to create output directory {}", out_dir.display()))?;

    let (dirs_to_create, mut files, total_bytes) =
        plan_entries(&mut archive, &out_dir, data.len())?;
    drop(archive);

    for dir in dirs_to_create {
        fs::create_dir_all(&dir)
            .with_context(|| format!("failed to create directory {}", dir.display()))?;
    }

    // Schedule largest files first so huge entries (e.g. super.img) don't stall the tail.
    files.sort_unstable_by_key(|a| std::cmp::Reverse(a.size));

    let total_files = files.len();
    info!(
        files = total_files,
        total_mb = total_bytes / (1024 * 1024),
        "unzip.indexed"
    );

    let written_bytes = AtomicU64::new(0);
    let files_done = AtomicUsize::new(0);
    let finished = AtomicBool::new(false);
    let verify = !no_verify;

    let extract_res = std::thread::scope(|scope| {
        let progress_handle = scope.spawn(|| {
            report_progress_loop(
                total_t0,
                total_files,
                total_bytes,
                &files_done,
                &written_bytes,
                &finished,
            );
        });

        let res = files
            .par_iter()
            .map_init(
                || {
                    (
                        None::<ZipArchive<Cursor<&[u8]>>>,
                        vec![0u8; DECOMPRESS_BUF_BYTES],
                    )
                },
                |(worker_archive, buf), entry| -> Result<()> {
                    let is_large = entry.size >= LARGE_ENTRY_LOG_BYTES;
                    let entry_t0 = Instant::now();
                    if is_large {
                        info!(
                            entry = %entry.rel_name,
                            size_mb = entry.size / (1024 * 1024),
                            "unzip.entry.start"
                        );
                    }

                    extract_entry(data, entry, verify, &written_bytes, worker_archive, buf)?;
                    files_done.fetch_add(1, Ordering::Relaxed);

                    if is_large {
                        let ms = entry_t0.elapsed().as_millis();
                        let secs = entry_t0.elapsed().as_secs_f64().max(1e-6);
                        let mb_s = (entry.size as f64 / (1024.0 * 1024.0)) / secs;
                        info!(
                            entry = %entry.rel_name,
                            size_mb = entry.size / (1024 * 1024),
                            speed_mb_s = format!("{mb_s:.1}"),
                            elapsed_ms = ms,
                            "unzip.entry.done"
                        );
                    }
                    Ok(())
                },
            )
            .collect::<Result<Vec<()>>>();

        finished.store(true, Ordering::Relaxed);
        let _ = progress_handle.join();
        res
    });
    extract_res?;

    let elapsed = total_t0.elapsed();
    let total_extracted = written_bytes.load(Ordering::Relaxed);
    let secs = elapsed.as_secs_f64().max(1e-6);
    let throughput_mb_s = (total_extracted as f64 / (1024.0 * 1024.0)) / secs;

    info!(
        out = %out_dir.display(),
        files = total_files,
        total_mb = total_extracted / (1024 * 1024),
        throughput_mb_s = format!("{throughput_mb_s:.1}"),
        total_ms = elapsed.as_millis(),
        "unzip.complete"
    );
    Ok(())
}

fn report_progress_loop(
    t0: Instant,
    total_files: usize,
    total_bytes: u64,
    files_done: &AtomicUsize,
    written_bytes: &AtomicU64,
    finished: &AtomicBool,
) {
    let mut last_bytes = 0u64;
    let mut last_tick = Instant::now();

    while !finished.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(250));
        if finished.load(Ordering::Relaxed) {
            break;
        }
        if last_tick.elapsed() < PROGRESS_INTERVAL {
            continue;
        }

        let done_b = written_bytes.load(Ordering::Relaxed);
        let done_f = files_done.load(Ordering::Relaxed);
        let dt = last_tick.elapsed().as_secs_f64().max(1e-6);
        let delta_b = done_b.saturating_sub(last_bytes);
        let inst_mb_s = (delta_b as f64 / (1024.0 * 1024.0)) / dt;
        let pct = if total_bytes > 0 {
            (done_b as f64 / total_bytes as f64) * 100.0
        } else {
            100.0
        };

        info!(
            files = format!("{done_f}/{total_files}"),
            mb = format!("{}/{}", done_b / (1024 * 1024), total_bytes / (1024 * 1024)),
            pct = format!("{pct:.1}%"),
            speed_mb_s = format!("{inst_mb_s:.1}"),
            elapsed_s = t0.elapsed().as_secs(),
            "unzip.progress"
        );

        last_bytes = done_b;
        last_tick = Instant::now();
    }
}

fn resolve_out_dir(archive_path: &Path, out_opt: Option<&Path>) -> PathBuf {
    match out_opt {
        Some(p) => p.to_path_buf(),
        None => {
            let stem = archive_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("extracted");
            archive_path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(stem)
        }
    }
}

fn plan_entries(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    out_dir: &Path,
    archive_len: usize,
) -> Result<(HashSet<PathBuf>, Vec<FileEntryPlan>, u64)> {
    let count = archive.len();
    let mut dirs = HashSet::new();
    let mut files = Vec::with_capacity(count);
    let mut total_bytes = 0u64;

    for i in 0..count {
        let entry = archive
            .by_index_raw(i)
            .with_context(|| format!("failed to read ZIP entry #{i}"))?;
        let Some(rel_path) = entry.enclosed_name() else {
            let raw_name = String::from_utf8_lossy(entry.name_raw());
            warn!(index = i, name = %raw_name, "unzip.skip_unsafe_path");
            continue;
        };
        let rel_name = rel_path.to_string_lossy().into_owned();
        let out_path = out_dir.join(&rel_path);

        if entry.is_dir() {
            dirs.insert(out_path);
            continue;
        }
        if let Some(parent) = out_path.parent() {
            dirs.insert(parent.to_path_buf());
        }

        let size = entry.size();
        total_bytes = total_bytes.saturating_add(size);

        let stored_range = if entry.compression() == CompressionMethod::Stored && !entry.encrypted()
        {
            entry.data_start().and_then(|start| {
                let start = usize::try_from(start).ok()?;
                let len = usize::try_from(size).ok()?;
                let end = start.checked_add(len)?;
                (end <= archive_len).then_some((start, end))
            })
        } else {
            None
        };

        files.push(FileEntryPlan {
            index: i,
            rel_name,
            out_path,
            size,
            crc32: entry.crc32(),
            unix_mode: entry.unix_mode(),
            is_symlink: entry.is_symlink(),
            stored_range,
        });
    }

    Ok((dirs, files, total_bytes))
}

fn extract_entry<'a>(
    archive_data: &'a [u8],
    entry: &FileEntryPlan,
    verify: bool,
    written_bytes: &AtomicU64,
    worker_archive: &mut Option<ZipArchive<Cursor<&'a [u8]>>>,
    buf: &mut [u8],
) -> Result<()> {
    if entry.is_symlink {
        return extract_symlink(archive_data, entry, worker_archive);
    }

    if let Some((start, end)) = entry.stored_range {
        extract_stored(&archive_data[start..end], entry, verify, written_bytes)?;
    } else {
        extract_compressed(archive_data, entry, written_bytes, worker_archive, buf)?;
    }

    apply_unix_mode(&entry.out_path, entry.unix_mode)?;
    Ok(())
}

fn extract_stored(
    slice: &[u8],
    entry: &FileEntryPlan,
    verify: bool,
    written_bytes: &AtomicU64,
) -> Result<()> {
    let mut out = File::create(&entry.out_path)
        .with_context(|| format!("failed to create {}", entry.out_path.display()))?;

    if verify && slice.len() >= PARALLEL_CRC_THRESHOLD {
        let (write_res, actual_crc) = rayon::join(
            || write_chunks(&mut out, slice, written_bytes),
            || parallel_crc32(slice),
        );
        write_res.with_context(|| format!("failed to write {}", entry.out_path.display()))?;
        if actual_crc != entry.crc32 {
            bail!(
                "CRC32 mismatch for {}: expected {:#010x}, got {:#010x}",
                entry.out_path.display(),
                entry.crc32,
                actual_crc
            );
        }
    } else {
        write_chunks(&mut out, slice, written_bytes)
            .with_context(|| format!("failed to write {}", entry.out_path.display()))?;
        if verify {
            let actual_crc = crc32fast::hash(slice);
            if actual_crc != entry.crc32 {
                bail!(
                    "CRC32 mismatch for {}: expected {:#010x}, got {:#010x}",
                    entry.out_path.display(),
                    entry.crc32,
                    actual_crc
                );
            }
        }
    }

    Ok(())
}

fn get_or_init_archive<'a, 'b>(
    archive_data: &'a [u8],
    worker_archive: &'b mut Option<ZipArchive<Cursor<&'a [u8]>>>,
) -> Result<&'b mut ZipArchive<Cursor<&'a [u8]>>> {
    match worker_archive {
        Some(a) => Ok(a),
        None => {
            let a = ZipArchive::new(Cursor::new(archive_data))
                .context("failed to open worker ZIP archive")?;
            Ok(worker_archive.insert(a))
        }
    }
}

fn extract_compressed<'a>(
    archive_data: &'a [u8],
    entry: &FileEntryPlan,
    written_bytes: &AtomicU64,
    worker_archive: &mut Option<ZipArchive<Cursor<&'a [u8]>>>,
    buf: &mut [u8],
) -> Result<()> {
    let archive = get_or_init_archive(archive_data, worker_archive)?;

    let mut zip_file = archive
        .by_index(entry.index)
        .with_context(|| format!("failed to open ZIP entry #{}", entry.index))?;
    let mut out = File::create(&entry.out_path)
        .with_context(|| format!("failed to create {}", entry.out_path.display()))?;

    loop {
        let n = zip_file
            .read(buf)
            .with_context(|| format!("failed to decompress {}", entry.out_path.display()))?;
        if n == 0 {
            break;
        }
        out.write_all(&buf[..n])
            .with_context(|| format!("failed to write {}", entry.out_path.display()))?;
        written_bytes.fetch_add(n as u64, Ordering::Relaxed);
    }
    Ok(())
}

fn extract_symlink<'a>(
    archive_data: &'a [u8],
    entry: &FileEntryPlan,
    worker_archive: &mut Option<ZipArchive<Cursor<&'a [u8]>>>,
) -> Result<()> {
    let target = if let Some((start, end)) = entry.stored_range {
        String::from_utf8(archive_data[start..end].to_vec()).with_context(|| {
            format!(
                "invalid UTF-8 symlink target for {}",
                entry.out_path.display()
            )
        })?
    } else {
        let archive = get_or_init_archive(archive_data, worker_archive)?;
        let mut zip_file = archive.by_index(entry.index)?;
        let mut s = String::new();
        zip_file.read_to_string(&mut s)?;
        s
    };

    #[cfg(unix)]
    {
        if entry.out_path.symlink_metadata().is_ok() {
            let _ = fs::remove_file(&entry.out_path);
        }
        std::os::unix::fs::symlink(&target, &entry.out_path).with_context(|| {
            format!(
                "failed to create symlink {} -> {}",
                entry.out_path.display(),
                target
            )
        })?;
    }
    #[cfg(not(unix))]
    {
        fs::write(&entry.out_path, target.as_bytes())?;
    }
    Ok(())
}

fn write_chunks(out: &mut File, data: &[u8], written_bytes: &AtomicU64) -> std::io::Result<()> {
    for chunk in data.chunks(WRITE_CHUNK_BYTES) {
        out.write_all(chunk)?;
        written_bytes.fetch_add(chunk.len() as u64, Ordering::Relaxed);
    }
    Ok(())
}

fn parallel_crc32(data: &[u8]) -> u32 {
    let chunk_hashes: Vec<(u32, usize)> = data
        .par_chunks(WRITE_CHUNK_BYTES)
        .map(|chunk| (crc32fast::hash(chunk), chunk.len()))
        .collect();

    let mut combined = Hasher::new();
    for (hash, len) in chunk_hashes {
        combined.combine(&Hasher::new_with_initial_len(hash, len as u64));
    }
    combined.finalize()
}

fn apply_unix_mode(path: &Path, unix_mode: Option<u32>) -> Result<()> {
    #[cfg(unix)]
    if let Some(mode) = unix_mode {
        use std::os::unix::fs::PermissionsExt;
        let perm = mode & 0o777;
        if perm != 0 {
            fs::set_permissions(path, fs::Permissions::from_mode(perm))
                .with_context(|| format!("failed to set permissions on {}", path.display()))?;
        }
    }
    #[cfg(not(unix))]
    let _ = (path, unix_mode);
    Ok(())
}

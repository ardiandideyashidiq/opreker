use anyhow::{Context, Result, bail};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{Read, Seek};
use std::path::{Path, PathBuf};

#[cfg(target_os = "linux")]
const FICLONE_IOCTL: u64 = 0x4004_9409;
const MMAP_HASH_THRESHOLD: u64 = 128 * 1024;
#[cfg(target_os = "linux")]
const COPY_RANGE_CHUNK: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineMetadata {
    pub version: u32,
    pub original_sha256: String,
    pub original_size: u64,
    pub original_is_sparse: bool,
    pub is_super: bool,
    pub baseline_image_relpath: String,
    pub super_layout_sha256: Option<String>,
    pub partitions: Vec<PartitionBaseline>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PartitionBaseline {
    pub name: String,
    #[serde(default)]
    pub dir_fingerprint: String,
    #[serde(default)]
    pub manifest_sha256: String,
    #[serde(default)]
    pub fs_config_sha256: String,
    #[serde(default)]
    pub file_contexts_sha256: String,
    #[serde(default)]
    pub image_sha256: Option<String>,
    #[serde(default)]
    pub image_size: Option<u64>,
}

fn is_same_inode(a: &Path, b: &Path) -> Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Ok(mb) = fs::metadata(b) else {
            return Ok(false);
        };
        let ma = fs::metadata(a)?;
        Ok(ma.dev() == mb.dev() && ma.ino() == mb.ino())
    }
    #[cfg(not(unix))]
    {
        let Ok(cb) = fs::canonicalize(b) else {
            return Ok(false);
        };
        let Ok(ca) = fs::canonicalize(a) else {
            return Ok(false);
        };
        Ok(ca == cb)
    }
}

fn try_ficlone(src_file: &File, dst_file: &File) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let rc = unsafe {
            libc::ioctl(
                dst_file.as_raw_fd(),
                FICLONE_IOCTL as libc::Ioctl,
                src_file.as_raw_fd(),
            )
        };
        rc == 0
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (src_file, dst_file);
        false
    }
}

pub fn save_baseline_image_and_hash(src: &Path, dst: &Path) -> Result<(String, u64)> {
    let len = fs::metadata(src)
        .with_context(|| format!("failed to stat {}", src.display()))?
        .len();

    if is_same_inode(src, dst)? {
        let hash = hash_baseline_image(src)?;
        return Ok((hash, len));
    }

    // 1. Try zero-copy CoW reflink (Btrfs/XFS/bcachefs).
    let src_file = File::open(src).with_context(|| format!("failed to open {}", src.display()))?;
    if let Ok(dst_file) = File::create(dst) {
        if try_ficlone(&src_file, &dst_file) {
            let hash = hash_baseline_image(src)?;
            return Ok((hash, len));
        }
        drop(dst_file);
        let _ = fs::remove_file(dst);
    }

    // 2. Try hard link on same filesystem (0 bytes written, instant).
    if fs::hard_link(src, dst).is_ok() {
        let hash = hash_baseline_image(src)?;
        return Ok((hash, len));
    }

    // 3. Fallback: in-kernel copy_file_range + streaming hash.
    let dst_file =
        File::create(dst).with_context(|| format!("failed to create {}", dst.display()))?;
    copy_file_range_all(&src_file, &dst_file, len)?;
    let hash = hash_baseline_image(src)?;
    Ok((hash, len))
}

fn hash_baseline_image(path: &Path) -> Result<String> {
    // Avoid a second full-image mapping while the extraction mapping is alive.
    let mut file = File::open(path)
        .with_context(|| format!("failed to open {} for hashing", path.display()))?;
    let mut buffer = vec![0; 1024 * 1024];
    let mut hasher = blake3::Hasher::new();
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

pub fn copy_file_fast_verified(
    src: &Path,
    dst: &Path,
    expected_sha256: Option<&str>,
) -> Result<()> {
    if let Some(parent) = dst.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    if let Some(expected) = expected_sha256 {
        let actual = sha256_file(src)?;
        if actual != expected {
            bail!(
                "baseline image {} corrupted: expected hash {expected}, got {actual}",
                src.display()
            );
        }
    }

    if is_same_inode(src, dst)? {
        return Ok(());
    }

    let src_file = File::open(src).with_context(|| format!("failed to open {}", src.display()))?;
    let len = src_file.metadata()?.len();
    let dst_file =
        File::create(dst).with_context(|| format!("failed to create {}", dst.display()))?;

    if try_ficlone(&src_file, &dst_file) {
        return Ok(());
    }

    copy_file_range_all(&src_file, &dst_file, len)?;
    Ok(())
}

fn copy_file_range_all(src: &File, dst: &File, total_len: u64) -> Result<()> {
    if total_len == 0 {
        return Ok(());
    }

    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let src_fd = src.as_raw_fd();
        let dst_fd = dst.as_raw_fd();
        let mut off_in = 0i64;
        let mut off_out = 0i64;
        let mut rem = total_len as usize;

        while rem > 0 {
            let chunk = rem.min(COPY_RANGE_CHUNK);
            let n = unsafe {
                libc::copy_file_range(src_fd, &mut off_in, dst_fd, &mut off_out, chunk, 0)
            };
            if n > 0 {
                rem -= n as usize;
            } else if n == 0 {
                break;
            } else {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                if rem >= 16 * 1024 * 1024 && off_in == 0 {
                    // Fallback to parallel mmap + write_all_at if copy_file_range is unsupported.
                    // SAFETY: `src` is opened read-only and not mutated during repack.
                    if let Ok(mmap) = unsafe { memmap2::MmapOptions::new().map(src) } {
                        dst.set_len(total_len)?;
                        let _ = unsafe {
                            libc::posix_fallocate(dst.as_raw_fd(), 0, total_len as libc::off_t)
                        };
                        use std::os::unix::fs::FileExt;
                        const CHUNK: usize = 4 * 1024 * 1024;
                        mmap.par_chunks(CHUNK).enumerate().try_for_each(
                            |(idx, chunk)| -> Result<()> {
                                let off = (idx * CHUNK) as u64;
                                dst.write_all_at(chunk, off)?;
                                Ok(())
                            },
                        )?;
                        return Ok(());
                    }
                }
                let mut s = src.try_clone()?;
                let mut d = dst.try_clone()?;
                s.seek(std::io::SeekFrom::Start(off_in as u64))?;
                d.seek(std::io::SeekFrom::Start(off_out as u64))?;
                std::io::copy(&mut s, &mut d)?;
                return Ok(());
            }
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = total_len;
        let mut s = src.try_clone()?;
        let mut d = dst.try_clone()?;
        s.seek(std::io::SeekFrom::Start(0))?;
        d.seek(std::io::SeekFrom::Start(0))?;
        std::io::copy(&mut s, &mut d)?;
        Ok(())
    }
}

/// Fast cryptographic hash (BLAKE3 with parallel mmap for large files).
pub fn sha256_file(path: &Path) -> Result<String> {
    Ok(hash_file_raw(path)?.to_hex().to_string())
}

fn hash_file_raw(path: &Path) -> Result<blake3::Hash> {
    let meta = fs::metadata(path)
        .with_context(|| format!("failed to stat {} for hashing", path.display()))?;
    let mut hasher = blake3::Hasher::new();
    if meta.len() >= MMAP_HASH_THRESHOLD {
        hasher
            .update_mmap_rayon(path)
            .with_context(|| format!("failed to mmap-hash {}", path.display()))?;
        return Ok(hasher.finalize());
    }
    let mut file = File::open(path)
        .with_context(|| format!("failed to open {} for hashing", path.display()))?;
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize())
}

fn hash_file_raw_seq(path: &Path) -> Result<blake3::Hash> {
    let file = File::open(path)
        .with_context(|| format!("failed to open {} for hashing", path.display()))?;
    let meta = file.metadata()?;
    let mut hasher = blake3::Hasher::new();
    if meta.len() >= MMAP_HASH_THRESHOLD
        && let Ok(mmap) = unsafe { memmap2::MmapOptions::new().map(&file) }
    {
        hasher.update(&mmap);
        return Ok(hasher.finalize());
    }
    let mut reader = file;
    let mut buf = [0u8; 65536];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize())
}

#[derive(Deserialize)]
struct ManifestQuickEntry {
    path: String,
    mode: u16,
    size: u64,
    #[serde(default)]
    hardlink_target: Option<String>,
}

fn count_dir_entries(dir: &Path) -> Result<usize> {
    let mut count = 0usize;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        for entry in fs::read_dir(&cur)? {
            let entry = entry?;
            count += 1;
            if entry.file_type()?.is_dir() {
                stack.push(entry.path());
            }
        }
    }
    Ok(count)
}

fn quick_manifest_matches_dir(manifest_path: &Path, part_dir: &Path) -> Result<bool> {
    let entries: Vec<ManifestQuickEntry> = serde_json::from_slice(&fs::read(manifest_path)?)?;
    let mut expected_present = 0usize;
    for m in &entries {
        if m.path.is_empty() {
            continue;
        }
        let meta = fs::symlink_metadata(part_dir.join(&m.path)).ok();
        let ftype = m.mode & 0o170000;
        match ftype {
            0o100000 => {
                let Some(meta) = meta else {
                    return Ok(false);
                };
                if m.hardlink_target.is_none() && (!meta.is_file() || meta.len() != m.size) {
                    return Ok(false);
                }
                expected_present += 1;
            }
            0o040000 => {
                if !meta.is_some_and(|m| m.is_dir()) {
                    return Ok(false);
                }
                expected_present += 1;
            }
            0o120000 => {
                if !meta.is_some_and(|m| m.is_symlink()) {
                    return Ok(false);
                }
                expected_present += 1;
            }
            _ => {
                // Device/fifo/socket nodes can only be materialized when running as root;
                // their absence on disk is not a modification.
                if meta.is_some() {
                    expected_present += 1;
                }
            }
        }
    }
    Ok(count_dir_entries(part_dir)? == expected_present)
}

pub fn compute_partition_baseline(
    config_dir: &Path,
    part_dir: &Path,
    part_name: &str,
) -> Result<PartitionBaseline> {
    let manifest_path = config_dir.join(format!("{part_name}_manifest.json"));
    let fs_cfg_path = config_dir.join(format!("{part_name}_fs_config"));
    let fc_path = config_dir.join(format!("{part_name}_file_contexts"));

    let (dir_fp, (manifest_sha256, (fs_config_sha256, file_contexts_sha256))) = rayon::join(
        || compute_dir_fingerprint(part_dir),
        || {
            rayon::join(
                || sha256_file(&manifest_path),
                || rayon::join(|| sha256_file(&fs_cfg_path), || sha256_file(&fc_path)),
            )
        },
    );

    Ok(PartitionBaseline {
        name: part_name.to_string(),
        dir_fingerprint: dir_fp?,
        manifest_sha256: manifest_sha256?,
        fs_config_sha256: fs_config_sha256?,
        file_contexts_sha256: file_contexts_sha256?,
        image_sha256: None,
        image_size: None,
    })
}

pub fn is_partition_image_unmodified(
    part_img_path: &Path,
    baseline: &PartitionBaseline,
) -> Result<bool> {
    let Some(ref expected_hash) = baseline.image_sha256 else {
        return Ok(false);
    };
    if !part_img_path.is_file() {
        return Ok(false);
    }
    if let Some(expected_size) = baseline.image_size
        && fs::metadata(part_img_path)?.len() != expected_size
    {
        return Ok(false);
    }
    Ok(sha256_file(part_img_path)? == *expected_hash)
}

pub fn is_partition_unmodified(
    config_dir: &Path,
    part_dir: &Path,
    baseline: &PartitionBaseline,
) -> Result<bool> {
    if baseline.dir_fingerprint.is_empty() || !part_dir.is_dir() {
        return Ok(false);
    }
    let manifest_path = config_dir.join(format!("{}_manifest.json", baseline.name));
    let fs_cfg_path = config_dir.join(format!("{}_fs_config", baseline.name));
    let fc_path = config_dir.join(format!("{}_file_contexts", baseline.name));

    if !manifest_path.exists() || !fs_cfg_path.exists() || !fc_path.exists() {
        return Ok(false);
    }

    if sha256_file(&manifest_path)? != baseline.manifest_sha256 {
        return Ok(false);
    }
    if sha256_file(&fs_cfg_path)? != baseline.fs_config_sha256 {
        return Ok(false);
    }
    if sha256_file(&fc_path)? != baseline.file_contexts_sha256 {
        return Ok(false);
    }
    if !quick_manifest_matches_dir(&manifest_path, part_dir)? {
        return Ok(false);
    }
    Ok(compute_dir_fingerprint(part_dir)? == baseline.dir_fingerprint)
}

pub fn compute_dir_fingerprint(dir: &Path) -> Result<String> {
    if !dir.is_dir() {
        bail!("not a directory: {}", dir.display());
    }

    let mut entries: Vec<(Vec<u8>, PathBuf, fs::Metadata)> = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        for entry in fs::read_dir(&cur)? {
            let entry = entry?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            let rel = path
                .strip_prefix(dir)
                .unwrap_or(&path)
                .as_os_str()
                .as_encoded_bytes()
                .to_vec();
            if meta.is_dir() {
                stack.push(path.clone());
            }
            entries.push((rel, path, meta));
        }
    }

    entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));

    let hashes: Vec<[u8; 32]> = entries
        .par_iter()
        .map(|(rel, path, meta)| -> Result<[u8; 32]> {
            let mut h = blake3::Hasher::new();
            let mode = crate::util::posix::file_mode(meta)
                .map(|m| m & 0o7777)
                .unwrap_or_else(|| if meta.is_dir() { 0o755 } else { 0o644 });
            if meta.is_dir() {
                h.update(b"D");
                h.update(rel);
                h.update(&[0]);
                h.update(&mode.to_le_bytes());
            } else if meta.is_symlink() {
                let target = fs::read_link(path)?;
                h.update(b"L");
                h.update(rel);
                h.update(&[0]);
                h.update(target.as_os_str().as_encoded_bytes());
            } else if meta.is_file() {
                let file_hash = hash_file_raw_seq(path)?;
                h.update(b"F");
                h.update(rel);
                h.update(&[0]);
                h.update(&meta.len().to_le_bytes());
                h.update(&mode.to_le_bytes());
                h.update(file_hash.as_bytes());
            } else {
                h.update(b"O");
                h.update(rel);
                h.update(&[0]);
                h.update(&mode.to_le_bytes());
            }
            Ok(*h.finalize().as_bytes())
        })
        .collect::<Result<Vec<_>>>()?;

    let mut root = blake3::Hasher::new();
    root.update(&(hashes.len() as u64).to_le_bytes());
    for h in &hashes {
        root.update(h);
    }
    Ok(root.finalize().to_hex().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(prefix: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("{prefix}_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn dir_fingerprint_detects_content_add_delete_symlink_chmod() {
        let dir = temp_dir("opreker_fp_test");
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(dir.join("sub/a.txt"), b"hello").unwrap();
        #[cfg(unix)]
        crate::util::posix::symlink_file_or_dir(Path::new("a.txt"), &dir.join("sub/link")).unwrap();

        let fp0 = compute_dir_fingerprint(&dir).unwrap();
        assert_eq!(fp0, compute_dir_fingerprint(&dir).unwrap());

        fs::write(dir.join("sub/a.txt"), b"world").unwrap();
        let fp_mod = compute_dir_fingerprint(&dir).unwrap();
        assert_ne!(fp0, fp_mod);

        fs::write(dir.join("sub/a.txt"), b"hello").unwrap();
        assert_eq!(fp0, compute_dir_fingerprint(&dir).unwrap());

        crate::util::posix::set_mode(&dir.join("sub/a.txt"), 0o755).unwrap();
        #[cfg(unix)]
        assert_ne!(fp0, compute_dir_fingerprint(&dir).unwrap());
        crate::util::posix::set_mode(&dir.join("sub/a.txt"), 0o644).unwrap();

        fs::write(dir.join("sub/b.txt"), b"").unwrap();
        assert_ne!(fp0, compute_dir_fingerprint(&dir).unwrap());
        fs::remove_file(dir.join("sub/b.txt")).unwrap();

        #[cfg(unix)]
        {
            fs::remove_file(dir.join("sub/link")).unwrap();
            crate::util::posix::symlink_file_or_dir(Path::new("other.txt"), &dir.join("sub/link"))
                .unwrap();
            assert_ne!(fp0, compute_dir_fingerprint(&dir).unwrap());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_baseline_image_and_hash_matches_sha256_file() {
        let dir = temp_dir("opreker_clone_test");
        let src = dir.join("src.bin");
        let dst = dir.join("dst.bin");
        let payload = vec![0x5Au8; 128 * 1024 + 17];
        fs::write(&src, &payload).unwrap();

        let (hash, len) = save_baseline_image_and_hash(&src, &dst).unwrap();
        assert_eq!(len, payload.len() as u64);
        assert_eq!(hash, sha256_file(&src).unwrap());
        assert_eq!(hash, sha256_file(&dst).unwrap());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn copy_file_fast_verified_handles_same_inode_and_detects_corruption() {
        let dir = temp_dir("opreker_verify_test");
        let src = dir.join("base.bin");
        fs::write(&src, b"lossless-payload-0123456789").unwrap();
        let expected = sha256_file(&src).unwrap();

        copy_file_fast_verified(&src, &src, Some(&expected)).unwrap();
        assert_eq!(fs::read(&src).unwrap(), b"lossless-payload-0123456789");

        let dst = dir.join("out.bin");
        let err = copy_file_fast_verified(&src, &dst, Some("0000bad")).unwrap_err();
        assert!(err.to_string().contains("corrupted"));
        assert!(!dst.exists());

        let _ = fs::remove_dir_all(&dir);
    }
}

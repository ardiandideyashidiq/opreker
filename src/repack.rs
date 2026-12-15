use crate::baseline::{
    BaselineMetadata, PartitionBaseline, copy_file_fast_verified, is_partition_image_unmodified,
    is_partition_unmodified, sha256_file,
};
use crate::erofs::{ErofsVolume, FileManifestEntry, XattrEntry};
use crate::lp::{LpMetadata, PartitionReader, extract_partition_raw, parse_lp_metadata};
use crate::overlay::{
    AttrOverride, DeltaMetadata, default_android_owner, delta_part_dir, is_hidden_in_backing,
    is_whiteout_name, load_mount_state, modified_partitions, state_dir_for_mount,
};
use crate::sparse::ImageSource;
use anyhow::{Context, Result, bail};
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;
use tracing::{info, warn};

const S_IFMT: u16 = 0o170000;
const S_IFSOCK: u16 = 0o140000;
const S_IFLNK: u16 = 0o120000;
const S_IFREG: u16 = 0o100000;
const S_IFBLK: u16 = 0o060000;
const S_IFDIR: u16 = 0o040000;
const S_IFCHR: u16 = 0o020000;
const S_IFIFO: u16 = 0o010000;

pub fn run_repack(
    unpacked_dir: &Path,
    out_opt: Option<&Path>,
    compress_override: Option<&str>,
    sparse_override: Option<bool>,
    keep_partitions: bool,
    jobs: Option<usize>,
) -> Result<()> {
    let total_t0 = Instant::now();

    if let Some(n) = jobs {
        rayon::ThreadPoolBuilder::new()
            .num_threads(n)
            .build_global()
            .context("failed to configure rayon thread pool")?;
    }

    let default_out_path = || {
        unpacked_dir
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("super-repacked.img")
    };
    let out_path_buf;
    let out_path: &Path = match out_opt {
        Some(p) => p,
        None => {
            out_path_buf = default_out_path();
            &out_path_buf
        }
    };

    let config_dir = unpacked_dir.join("config");
    let layout_path = config_dir.join("super_layout.json");
    let baseline_path = config_dir.join("baseline.json");
    let compress = compress_override.unwrap_or("lz4");

    if config_dir.join("boot.json").is_file() {
        let out_path_buf = match out_opt {
            Some(p) => p.to_path_buf(),
            None => unpacked_dir
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(format!(
                    "{}-repacked.img",
                    unpacked_dir
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("boot")
                )),
        };
        return crate::boot::repack_boot(unpacked_dir, &out_path_buf);
    }
    if config_dir.join("dtbo.json").is_file() {
        let out_path_buf = match out_opt {
            Some(p) => p.to_path_buf(),
            None => unpacked_dir
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(format!(
                    "{}-repacked.img",
                    unpacked_dir
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("dtbo")
                )),
        };
        return crate::dtbo::repack_dtbo(unpacked_dir, &out_path_buf);
    }
    if config_dir.join("logo.json").is_file() {
        let out_path_buf = match out_opt {
            Some(p) => p.to_path_buf(),
            None => unpacked_dir
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(format!(
                    "{}-repacked.img",
                    unpacked_dir
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("logo")
                )),
        };
        return crate::logo::repack_logo(unpacked_dir, &out_path_buf);
    }

    if !layout_path.exists() && !baseline_path.exists() {
        let state_dir = state_dir_for_mount(unpacked_dir);
        if state_dir.join("state.json").exists() {
            return run_repack_overlay(
                &state_dir,
                out_path,
                compress_override,
                sparse_override,
                keep_partitions,
            );
        }
    }

    let baseline_ctx: Option<(BaselineMetadata, PathBuf)> = if baseline_path.exists() {
        let b: BaselineMetadata = serde_json::from_slice(&fs::read(&baseline_path)?)
            .with_context(|| format!("failed to parse {}", baseline_path.display()))?;
        let img_path = unpacked_dir.join(&b.baseline_image_relpath);
        if img_path.exists() && fs::metadata(&img_path)?.len() == b.original_size {
            Some((b, img_path))
        } else {
            warn!(
                path = %img_path.display(),
                "baseline image missing or size mismatch; falling back to full rebuild"
            );
            None
        }
    } else {
        None
    };

    let sparse = sparse_override.unwrap_or_else(|| {
        baseline_ctx
            .as_ref()
            .map(|(b, _)| b.original_is_sparse)
            .unwrap_or(true)
    });

    if !layout_path.exists() {
        if let Some((ref b, ref baseline_img_path)) = baseline_ctx
            && !b.is_super
            && b.partitions.len() == 1
        {
            if sparse_override == Some(true) && !b.original_is_sparse {
                bail!("--sparse is not supported for single-partition raw EROFS images");
            }
            let pb = &b.partitions[0];
            let part_dir = unpacked_dir.join(&pb.name);
            let unmodified =
                compress_override.is_none() && is_partition_unmodified(&config_dir, &part_dir, pb)?;
            if unmodified && sparse == b.original_is_sparse {
                copy_file_fast_verified(baseline_img_path, out_path, Some(&b.original_sha256))?;
                info!(
                    out = %out_path.display(),
                    sha256 = %b.original_sha256,
                    total_ms = total_t0.elapsed().as_millis(),
                    "repack.lossless_passthrough"
                );
                return Ok(());
            }
            if unmodified && !sparse && b.original_is_sparse {
                let f = File::open(baseline_img_path)?;
                let src = ImageSource::open(&f)?;
                write_unsparsed(&src, out_path)?;
                info!(
                    out = %out_path.display(),
                    total_ms = total_t0.elapsed().as_millis(),
                    "repack.lossless_unsparse"
                );
                return Ok(());
            }
            if sparse_override == Some(true) {
                bail!("--sparse is not supported when rebuilding single-partition EROFS images");
            }
            let manifest_path = config_dir.join(format!("{}_manifest.json", pb.name));
            let manifests: Vec<FileManifestEntry> =
                serde_json::from_slice(&fs::read(&manifest_path)?)?;
            build_erofs_from_manifest(
                &pb.name,
                &part_dir,
                &manifests,
                out_path,
                compress,
                rayon::current_num_threads(),
            )?;
            info!(
                out = %out_path.display(),
                total_ms = total_t0.elapsed().as_millis(),
                "repack.complete"
            );
            return Ok(());
        }
        if let Some(parent_dir) = unpacked_dir.parent()
            && let Some(part_name) = unpacked_dir.file_name().and_then(|s| s.to_str())
        {
            let parent_config_dir = parent_dir.join("config");
            let manifest_path = parent_config_dir.join(format!("{part_name}_manifest.json"));
            if unpacked_dir.is_dir() && manifest_path.is_file() {
                let part_out_buf;
                let part_out: &Path = match out_opt {
                    Some(p) => p,
                    None => {
                        part_out_buf = parent_dir.join(format!("{part_name}-repacked.img"));
                        &part_out_buf
                    }
                };
                return run_repack_partition_in_super(
                    unpacked_dir,
                    parent_dir,
                    &parent_config_dir,
                    part_name,
                    &manifest_path,
                    part_out,
                    compress_override,
                    sparse_override,
                    total_t0,
                );
            }
        }
        bail!(
            "missing {}; only super-image unpacked directories are supported for repack",
            layout_path.display()
        );
    }

    let layout_bytes = fs::read(&layout_path)?;
    let lp_meta: LpMetadata = serde_json::from_slice(&layout_bytes)
        .with_context(|| format!("failed to parse {}", layout_path.display()))?;

    let non_empty: Vec<_> = lp_meta
        .partitions
        .iter()
        .filter(|p| p.size_bytes > 0)
        .collect();

    let total_threads = rayon::current_num_threads();
    let workers_per_part = (total_threads / non_empty.len().max(1)).max(1);

    info!(
        src = %unpacked_dir.display(),
        out = %out_path.display(),
        partitions = non_empty.len(),
        compress,
        sparse,
        threads = total_threads,
        workers_per_part,
        "repack.start"
    );

    let mut unmodified_parts: HashSet<String> = HashSet::new();
    let mut super_layout_unchanged = false;

    if let Some((ref b, _)) = baseline_ctx
        && compress_override.is_none()
        && b.is_super
    {
        if let Some(ref expected_layout_hash) = b.super_layout_sha256 {
            super_layout_unchanged = sha256_file(&layout_path)? == *expected_layout_hash;
        }
        let pb_map: HashMap<&str, &PartitionBaseline> = b
            .partitions
            .iter()
            .map(|pb| (pb.name.as_str(), pb))
            .collect();

        let checks: Vec<(String, bool)> = non_empty
            .par_iter()
            .map(|part| -> Result<(String, bool)> {
                let Some(pb) = pb_map.get(part.name.as_str()) else {
                    return Ok((part.name.clone(), false));
                };
                let part_dir = unpacked_dir.join(&part.name);
                let manifest_path = config_dir.join(format!("{}_manifest.json", part.name));
                let ok = if part_dir.is_dir() && manifest_path.exists() {
                    is_partition_unmodified(&config_dir, &part_dir, pb)?
                } else if pb.image_sha256.is_some() {
                    let part_img = unpacked_dir.join(format!("{}.img", part.name));
                    is_partition_image_unmodified(&part_img, pb)?
                } else {
                    false
                };
                Ok((part.name.clone(), ok))
            })
            .collect::<Result<Vec<_>>>()?;

        for (name, ok) in checks {
            if ok {
                unmodified_parts.insert(name);
            }
        }

        let all_unchanged = super_layout_unchanged
            && non_empty.len() == b.partitions.len()
            && non_empty.iter().all(|p| unmodified_parts.contains(&p.name));

        if all_unchanged {
            let (_, baseline_img_path) = baseline_ctx.as_ref().unwrap();
            if sparse == b.original_is_sparse {
                copy_file_fast_verified(baseline_img_path, out_path, Some(&b.original_sha256))?;
                let out_size = fs::metadata(out_path)?.len();
                info!(
                    out = %out_path.display(),
                    size_mb = out_size / (1024 * 1024),
                    sha256 = %b.original_sha256,
                    total_ms = total_t0.elapsed().as_millis(),
                    "repack.lossless_passthrough"
                );
                return Ok(());
            } else if !sparse && b.original_is_sparse {
                let f = File::open(baseline_img_path)?;
                let src = ImageSource::open(&f)?;
                write_unsparsed(&src, out_path)?;
                let out_size = fs::metadata(out_path)?.len();
                info!(
                    out = %out_path.display(),
                    size_mb = out_size / (1024 * 1024),
                    total_ms = total_t0.elapsed().as_millis(),
                    "repack.lossless_unsparse"
                );
                return Ok(());
            }
        }
    }

    let baseline_open: Option<(File, ImageSource, LpMetadata)> =
        if let Some((_, ref path)) = baseline_ctx {
            if !unmodified_parts.is_empty() {
                let f = File::open(path)?;
                let src = ImageSource::open(&f)?;
                let orig_lp = crate::lp::parse_lp_metadata(&src)?;
                Some((f, src, orig_lp))
            } else {
                None
            }
        } else {
            None
        };

    let part_tmp_dir = out_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(".opreker_repack_parts");
    fs::create_dir_all(&part_tmp_dir)?;

    let built_parts: Vec<(String, PathBuf, u64)> = non_empty
        .par_iter()
        .map(|part| -> Result<(String, PathBuf, u64)> {
            let t_part = Instant::now();
            let img_path = part_tmp_dir.join(format!("{}.img", part.name));
            let unpacked_part_img = unpacked_dir.join(format!("{}.img", part.name));
            let part_dir = unpacked_dir.join(&part.name);
            let manifest_path = config_dir.join(format!("{}_manifest.json", part.name));

            if unmodified_parts.contains(&part.name) {
                if !part_dir.is_dir() && unpacked_part_img.is_file() {
                    let img_size = fs::metadata(&unpacked_part_img)?.len();
                    info!(
                        partition = %part.name,
                        size_mb = img_size / (1024 * 1024),
                        elapsed_ms = t_part.elapsed().as_millis(),
                        "partition.repack.lossless_reuse"
                    );
                    return Ok((part.name.clone(), unpacked_part_img, img_size));
                }
                if let Some((_, ref src, ref orig_lp)) = baseline_open
                    && let Some(orig_part) = orig_lp.partitions.iter().find(|p| p.name == part.name)
                {
                    info!(
                        partition = %part.name,
                        "partition.repack.lossless_reuse"
                    );
                    extract_partition_raw(src, orig_part, &img_path)?;
                    let img_size = fs::metadata(&img_path)?.len();
                    info!(
                        partition = %part.name,
                        size_mb = img_size / (1024 * 1024),
                        elapsed_ms = t_part.elapsed().as_millis(),
                        "partition.repack.complete"
                    );
                    return Ok((part.name.clone(), img_path, img_size));
                }
            }

            if part_dir.is_dir() && manifest_path.exists() {
                let manifest_bytes = fs::read(&manifest_path)
                    .with_context(|| format!("failed to read {}", manifest_path.display()))?;
                let manifests: Vec<FileManifestEntry> = serde_json::from_slice(&manifest_bytes)
                    .with_context(|| format!("failed to parse {}", manifest_path.display()))?;

                info!(
                    partition = %part.name,
                    entries = manifests.len(),
                    "partition.repack.start"
                );

                build_erofs_from_manifest(
                    &part.name,
                    &part_dir,
                    &manifests,
                    &img_path,
                    compress,
                    workers_per_part,
                )?;

                let img_size = fs::metadata(&img_path)?.len();
                info!(
                    partition = %part.name,
                    size_mb = img_size / (1024 * 1024),
                    elapsed_ms = t_part.elapsed().as_millis(),
                    "partition.repack.complete"
                );
                return Ok((part.name.clone(), img_path, img_size));
            }

            if unpacked_part_img.is_file() {
                let img_size = fs::metadata(&unpacked_part_img)?.len();
                info!(
                    partition = %part.name,
                    size_mb = img_size / (1024 * 1024),
                    elapsed_ms = t_part.elapsed().as_millis(),
                    "partition.repack.image_passthrough"
                );
                return Ok((part.name.clone(), unpacked_part_img, img_size));
            }

            bail!(
                "missing unpacked partition directory or image for '{}': expected {} or {}",
                part.name,
                part_dir.display(),
                unpacked_part_img.display()
            );
        })
        .collect::<Result<Vec<_>>>()?;

    let built_map: HashMap<&str, (&Path, u64)> = built_parts
        .iter()
        .map(|(name, path, sz)| (name.as_str(), (path.as_path(), *sz)))
        .collect();

    let t_lp = Instant::now();
    info!("super.lpmake.start");
    run_lpmake(&lp_meta, &built_map, out_path, sparse)?;
    info!(
        elapsed_ms = t_lp.elapsed().as_millis(),
        "super.lpmake.complete"
    );

    if !keep_partitions {
        let _ = fs::remove_dir_all(&part_tmp_dir);
    }

    let out_size = fs::metadata(out_path)?.len();
    info!(
        out = %out_path.display(),
        size_mb = out_size / (1024 * 1024),
        total_ms = total_t0.elapsed().as_millis(),
        "repack.complete"
    );
    Ok(())
}

fn build_erofs_from_manifest(
    part_name: &str,
    part_dir: &Path,
    manifests: &[FileManifestEntry],
    out_img: &Path,
    compress: &str,
    workers: usize,
) -> Result<()> {
    let mut cmd = Command::new("mkfs.erofs");
    cmd.arg("--tar=f")
        .arg("--quiet")
        .arg("-z")
        .arg(compress)
        .arg(format!("--workers={workers}"))
        .arg(out_img)
        .stdin(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn mkfs.erofs for {part_name}"))?;

    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| anyhow::anyhow!("failed to open mkfs.erofs stdin"))?;

    let write_res = (|| -> Result<()> {
        let mut writer = BufWriter::with_capacity(4 * 1024 * 1024, stdin);
        let mut tar_scratch = TarScratch::new();
        let mut seen_paths = HashSet::with_capacity(manifests.len());

        // Emit directories before files, sorted by path.
        for m in manifests {
            if m.path.is_empty() {
                // Root directory entry "."
                write_manifest_entry(&mut writer, part_dir, m, ".", &mut tar_scratch)?;
                seen_paths.insert(String::new());
                continue;
            }
            let full_path = part_dir.join(&m.path);
            if full_path.symlink_metadata().is_err() {
                warn!(partition = part_name, path = %m.path, "repack.entry.missing_on_disk");
                continue;
            }
            write_manifest_entry(&mut writer, part_dir, m, &m.path, &mut tar_scratch)?;
            seen_paths.insert(m.path.clone());
        }

        // Also include any user-added files on disk that were not in manifest.json.
        walk_new_entries(
            part_dir,
            part_dir,
            &seen_paths,
            &mut writer,
            &mut tar_scratch,
        )?;

        // Two 512-byte zero blocks terminate a tar stream.
        writer.write_all(&[0u8; 1024])?;
        writer.flush()?;
        Ok(())
    })();

    let output = child.wait_with_output()?;
    write_res?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("mkfs.erofs failed for {part_name}: {stderr}");
    }
    Ok(())
}

fn walk_new_entries<W: Write>(
    root: &Path,
    dir: &Path,
    seen: &HashSet<String>,
    writer: &mut W,
    tar_scratch: &mut TarScratch,
) -> Result<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .into_owned();
        let meta = fs::symlink_metadata(&path)?;
        if !seen.contains(&rel) {
            let mode = if meta.is_dir() {
                S_IFDIR | (meta.permissions().mode() as u16 & 0o7777)
            } else if meta.is_symlink() {
                S_IFLNK | 0o777
            } else {
                S_IFREG | (meta.permissions().mode() as u16 & 0o7777)
            };
            let symlink_target = if meta.is_symlink() {
                Some(fs::read_link(&path)?.to_string_lossy().into_owned())
            } else {
                None
            };
            let synthetic = FileManifestEntry {
                path: rel.clone(),
                nid: 0,
                mode,
                uid: meta.uid(),
                gid: meta.gid(),
                size: meta.len(),
                mtime: meta.mtime().max(0) as u64,
                mtime_nsec: meta.mtime_nsec().max(0) as u32,
                rdev: None,
                symlink_target,
                hardlink_target: None,
                selinux_context: None,
                capabilities_hex: None,
                xattrs: Vec::new(),
            };
            write_manifest_entry(writer, root, &synthetic, &rel, tar_scratch)?;
        }
        if meta.is_dir() {
            walk_new_entries(root, &path, seen, writer, tar_scratch)?;
        }
    }
    Ok(())
}

struct TarScratch {
    copy_buf: Vec<u8>,
    pax_blob: Vec<u8>,
    hex_buf: Vec<u8>,
    pax_name_buf: [u8; 100],
}

impl TarScratch {
    fn new() -> Self {
        Self {
            copy_buf: vec![0u8; 1024 * 1024],
            pax_blob: Vec::with_capacity(1024),
            hex_buf: Vec::with_capacity(256),
            pax_name_buf: [0u8; 100],
        }
    }
}

enum TarPayload<'a> {
    None,
    File(File, u64),
    Bytes(&'a [u8]),
}

fn write_manifest_entry<W: Write>(
    writer: &mut W,
    part_dir: &Path,
    m: &FileManifestEntry,
    tar_path: &str,
    tar_scratch: &mut TarScratch,
) -> Result<()> {
    let ftype = m.mode & S_IFMT;
    let payload = if m.hardlink_target.is_some()
        || matches!(
            ftype,
            S_IFDIR | S_IFLNK | S_IFCHR | S_IFBLK | S_IFIFO | S_IFSOCK
        ) {
        TarPayload::None
    } else {
        let full_path = part_dir.join(&m.path);
        let file = File::open(&full_path)
            .with_context(|| format!("failed to open {}", full_path.display()))?;
        let len = file.metadata()?.len();
        TarPayload::File(file, len)
    };
    write_tar_entry(writer, m, tar_path, payload, tar_scratch)
}

fn write_tar_entry<W: Write>(
    writer: &mut W,
    m: &FileManifestEntry,
    tar_path: &str,
    mut payload: TarPayload<'_>,
    tar_scratch: &mut TarScratch,
) -> Result<()> {
    let ftype = m.mode & S_IFMT;
    let perm = (m.mode & 0o7777) as u32;

    let (typeflag, linkname, actual_size) = if let Some(hl) = &m.hardlink_target {
        (b'1', hl.as_str(), 0u64)
    } else {
        match ftype {
            S_IFDIR => (b'5', "", 0u64),
            S_IFLNK => {
                let target = m.symlink_target.as_deref().unwrap_or("");
                (b'2', target, 0u64)
            }
            S_IFCHR => (b'3', "", 0u64),
            S_IFBLK => (b'4', "", 0u64),
            S_IFIFO => (b'6', "", 0u64),
            S_IFSOCK => return Ok(()), // Sockets are not archived in tar.
            _ => match &payload {
                TarPayload::File(_, len) => (b'0', "", *len),
                TarPayload::Bytes(b) => (b'0', "", b.len() as u64),
                TarPayload::None => (b'0', "", 0u64),
            },
        }
    };

    let pax_blob = &mut tar_scratch.pax_blob;
    pax_blob.clear();

    for x in &m.xattrs {
        if !x.raw_value.is_empty() {
            append_pax_kv(pax_blob, "SCHILY.xattr.", &x.name, &x.raw_value);
        } else {
            decode_hex_into(&x.value_hex, &mut tar_scratch.hex_buf)?;
            append_pax_kv(pax_blob, "SCHILY.xattr.", &x.name, &tar_scratch.hex_buf);
        }
    }

    if tar_path.len() > 100 {
        append_pax_kv(pax_blob, "", "path", tar_path.as_bytes());
    }
    if linkname.len() > 100 {
        append_pax_kv(pax_blob, "", "linkpath", linkname.as_bytes());
    }
    if actual_size > 0o777_7777_7777 {
        let mut num_buf = [0u8; 24];
        let num_bytes = format_u64_decimal(actual_size, &mut num_buf);
        append_pax_kv(pax_blob, "", "size", num_bytes);
    }
    if m.uid > 0o777_7777 {
        let mut num_buf = [0u8; 24];
        let num_bytes = format_u64_decimal(m.uid as u64, &mut num_buf);
        append_pax_kv(pax_blob, "", "uid", num_bytes);
    }
    if m.gid > 0o777_7777 {
        let mut num_buf = [0u8; 24];
        let num_bytes = format_u64_decimal(m.gid as u64, &mut num_buf);
        append_pax_kv(pax_blob, "", "gid", num_bytes);
    }

    if !pax_blob.is_empty() {
        let base = tar_path.rsplit('/').next().unwrap_or("x");
        const PREFIX: &[u8] = b"PaxHeaders/";
        let n_len = (PREFIX.len() + base.len()).min(100);
        tar_scratch.pax_name_buf[..PREFIX.len()].copy_from_slice(PREFIX);
        let base_copy = n_len - PREFIX.len();
        tar_scratch.pax_name_buf[PREFIX.len()..n_len]
            .copy_from_slice(&base.as_bytes()[..base_copy]);
        let pax_name =
            std::str::from_utf8(&tar_scratch.pax_name_buf[..n_len]).unwrap_or("PaxHeaders/x");
        write_ustar_header(
            writer,
            pax_name,
            0o644,
            0,
            0,
            pax_blob.len() as u64,
            m.mtime,
            b'x',
            "",
            0,
            0,
        )?;
        writer.write_all(pax_blob)?;
        let pad = (512 - (pax_blob.len() % 512)) % 512;
        if pad > 0 {
            writer.write_all(&[0u8; 512][..pad])?;
        }
    }

    let (devmajor, devminor) = if let Some(rdev) = m.rdev {
        (
            (rdev >> 8) & 0xfff,
            (rdev & 0xff) | ((rdev >> 12) & 0xfff00),
        )
    } else {
        (0, 0)
    };

    write_ustar_header(
        writer,
        tar_path,
        perm,
        m.uid,
        m.gid,
        actual_size,
        m.mtime,
        typeflag,
        linkname,
        devmajor,
        devminor,
    )?;

    match &mut payload {
        TarPayload::File(reader, _) => {
            if actual_size >= 1024 * 1024
                && let Ok(mmap) = unsafe { memmap2::MmapOptions::new().map(&*reader) }
                && mmap.len() as u64 == actual_size
            {
                let _ = mmap.advise(memmap2::Advice::Sequential);
                writer.write_all(&mmap)?;
            } else {
                let mut rem = actual_size;
                while rem > 0 {
                    let n = reader.read(&mut tar_scratch.copy_buf)?;
                    if n == 0 {
                        break;
                    }
                    writer.write_all(&tar_scratch.copy_buf[..n])?;
                    rem -= n as u64;
                }
            }
            let pad = ((512 - (actual_size % 512)) % 512) as usize;
            if pad > 0 {
                writer.write_all(&[0u8; 512][..pad])?;
            }
        }
        TarPayload::Bytes(bytes) => {
            writer.write_all(bytes)?;
            let pad = (512 - (bytes.len() % 512)) % 512;
            if pad > 0 {
                writer.write_all(&[0u8; 512][..pad])?;
            }
        }
        TarPayload::None => {}
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn write_ustar_header<W: Write>(
    writer: &mut W,
    name: &str,
    mode: u32,
    uid: u32,
    gid: u32,
    size: u64,
    mtime: u64,
    typeflag: u8,
    linkname: &str,
    devmajor: u32,
    devminor: u32,
) -> Result<()> {
    let mut hdr = [0u8; 512];

    let name_bytes = name.as_bytes();
    let copy_name = name_bytes.len().min(100);
    hdr[..copy_name].copy_from_slice(&name_bytes[..copy_name]);

    write_octal_slice(&mut hdr[100..108], mode as u64);
    write_octal_slice(&mut hdr[108..116], uid.min(0o777_7777) as u64);
    write_octal_slice(&mut hdr[116..124], gid.min(0o777_7777) as u64);
    write_octal_slice(&mut hdr[124..136], size.min(0o777_7777_7777));
    write_octal_slice(&mut hdr[136..148], mtime);

    hdr[148..156].fill(b' ');
    hdr[156] = typeflag;

    let link_bytes = linkname.as_bytes();
    let copy_link = link_bytes.len().min(100);
    hdr[157..157 + copy_link].copy_from_slice(&link_bytes[..copy_link]);

    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");

    write_octal_slice(&mut hdr[329..337], devmajor as u64);
    write_octal_slice(&mut hdr[337..345], devminor as u64);

    let csum: u32 = hdr.iter().map(|&b| b as u32).sum();
    write_octal_slice(&mut hdr[148..155], csum as u64);
    hdr[155] = b' ';

    writer.write_all(&hdr)?;
    Ok(())
}

#[inline]
fn write_octal_slice(dst: &mut [u8], mut val: u64) {
    let len = dst.len();
    dst[len - 1] = 0;
    for b in dst[..len - 1].iter_mut().rev() {
        *b = b'0' + ((val & 7) as u8);
        val >>= 3;
    }
}

#[inline]
fn format_u64_decimal(mut val: u64, buf: &mut [u8; 24]) -> &[u8] {
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + ((val % 10) as u8);
        val /= 10;
        if val == 0 {
            break;
        }
    }
    &buf[i..]
}

#[inline]
fn decimal_digits(n: usize) -> usize {
    if n < 10 {
        1
    } else if n < 100 {
        2
    } else if n < 1000 {
        3
    } else if n < 10000 {
        4
    } else {
        n.ilog10() as usize + 1
    }
}

fn append_pax_kv(out: &mut Vec<u8>, key_prefix: &str, key: &str, value: &[u8]) {
    // Format: "<len> <key_prefix><key>=<value>\n"
    let base_len = 1 + key_prefix.len() + key.len() + 1 + value.len() + 1;
    let mut digits = 1usize;
    loop {
        let total = digits + base_len;
        let actual_digits = decimal_digits(total);
        if actual_digits == digits {
            let mut num_buf = [0u8; 24];
            out.extend_from_slice(format_u64_decimal(total as u64, &mut num_buf));
            out.push(b' ');
            out.extend_from_slice(key_prefix.as_bytes());
            out.extend_from_slice(key.as_bytes());
            out.push(b'=');
            out.extend_from_slice(value);
            out.push(b'\n');
            break;
        }
        digits = actual_digits;
    }
}

fn decode_hex_into(hex: &str, out: &mut Vec<u8>) -> Result<()> {
    if !hex.len().is_multiple_of(2) {
        bail!("invalid hex string length {}", hex.len());
    }
    out.clear();
    out.reserve(hex.len() / 2);
    let bytes = hex.as_bytes();
    for &[hi_b, lo_b] in bytes.as_chunks::<2>().0 {
        let hi = hex_val(hi_b)?;
        let lo = hex_val(lo_b)?;
        out.push((hi << 4) | lo);
    }
    Ok(())
}

fn hex_val(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => bail!("invalid hex byte 0x{b:02x}"),
    }
}

fn run_lpmake(
    lp_meta: &LpMetadata,
    built_parts: &HashMap<&str, (&Path, u64)>,
    out_path: &Path,
    sparse: bool,
) -> Result<()> {
    let bdev = lp_meta
        .block_devices
        .first()
        .ok_or_else(|| anyhow::anyhow!("super_layout.json has no block_devices"))?;

    let mut cmd = Command::new("lpmake");
    cmd.arg(format!("--device-size={}", bdev.size))
        .arg(format!(
            "--metadata-size={}",
            lp_meta.geometry.metadata_max_size
        ))
        .arg(format!(
            "--metadata-slots={}",
            lp_meta.geometry.metadata_slot_count
        ))
        .arg(format!(
            "--block-size={}",
            lp_meta.geometry.logical_block_size
        ))
        .arg(format!("--alignment={}", bdev.alignment))
        .arg(format!("--alignment-offset={}", bdev.alignment_offset))
        .arg(format!("--super-name={}", bdev.partition_name));

    if (lp_meta.flags & 1) != 0 {
        cmd.arg("--virtual-ab");
    }

    for grp in &lp_meta.groups {
        if grp.name == "default" {
            continue;
        }
        cmd.arg(format!("--group={}:{}", grp.name, grp.maximum_size));
    }

    for part in &lp_meta.partitions {
        let attrs = if (part.attributes & 1) != 0 {
            "readonly"
        } else {
            "none"
        };
        let size = built_parts
            .get(part.name.as_str())
            .map(|(_, sz)| *sz)
            .unwrap_or(0);
        if part.group_name.is_empty() || part.group_name == "default" {
            cmd.arg(format!("--partition={}:{attrs}:{size}", part.name));
        } else {
            cmd.arg(format!(
                "--partition={}:{attrs}:{size}:{}",
                part.name, part.group_name
            ));
        }

        if let Some((img_path, _)) = built_parts.get(part.name.as_str()) {
            cmd.arg(format!("--image={}={}", part.name, img_path.display()));
        }
    }

    if sparse {
        cmd.arg("--sparse");
    }
    cmd.arg("--output").arg(out_path);

    let output = cmd.output().context("failed to run lpmake")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        bail!("lpmake failed:\n{stdout}\n{stderr}");
    }
    Ok(())
}

fn write_unsparsed(src: &ImageSource, out_path: &Path) -> Result<()> {
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let total = src.len();
    let mut writer = BufWriter::with_capacity(4 * 1024 * 1024, File::create(out_path)?);
    let mut buf = vec![0u8; 4 * 1024 * 1024];
    let mut offset = 0u64;
    while offset < total {
        let chunk = ((total - offset) as usize).min(buf.len());
        src.read_at(offset, &mut buf[..chunk])?;
        writer.write_all(&buf[..chunk])?;
        offset += chunk as u64;
    }
    writer.flush()?;
    Ok(())
}

fn run_repack_overlay(
    state_dir: &Path,
    out_path: &Path,
    compress_override: Option<&str>,
    sparse_override: Option<bool>,
    keep_partitions: bool,
) -> Result<()> {
    let total_t0 = Instant::now();
    let state = load_mount_state(state_dir)?;
    let delta_meta = DeltaMetadata::load(state_dir)?;
    let compress = compress_override.unwrap_or("lz4");
    let sparse = sparse_override.unwrap_or(state.image_is_sparse);

    let orig_meta = fs::metadata(&state.image_path)
        .with_context(|| format!("missing backing image {}", state.image_path.display()))?;
    if orig_meta.len() != state.image_size {
        bail!(
            "backing image {} size changed ({} -> {}); cannot safely surgical-repack",
            state.image_path.display(),
            state.image_size,
            orig_meta.len()
        );
    }

    let orig_file = File::open(&state.image_path)?;
    let src = ImageSource::open(&orig_file)?;
    let mod_parts = modified_partitions(state_dir, &state.partitions)?;

    info!(
        image = %state.image_path.display(),
        out = %out_path.display(),
        modified_partitions = mod_parts.len(),
        sparse,
        compress,
        "repack.overlay.start"
    );

    if mod_parts.is_empty() && compress_override.is_none() {
        if sparse == state.image_is_sparse {
            copy_file_fast_verified(&state.image_path, out_path, None)?;
            info!(
                out = %out_path.display(),
                total_ms = total_t0.elapsed().as_millis(),
                "repack.overlay.lossless_passthrough"
            );
            return Ok(());
        } else if !sparse && state.image_is_sparse {
            write_unsparsed(&src, out_path)?;
            info!(
                out = %out_path.display(),
                total_ms = total_t0.elapsed().as_millis(),
                "repack.overlay.lossless_unsparse"
            );
            return Ok(());
        }
    }

    if !state.is_super {
        if sparse_override == Some(true) && !state.image_is_sparse {
            bail!("--sparse is not supported for single-partition raw EROFS images");
        }
        let part_name = state
            .partitions
            .first()
            .map(String::as_str)
            .unwrap_or("partition");
        let reader = PartitionReader::from_whole_image(&src);
        let vol = ErofsVolume::open(&reader)?;
        let part_delta = delta_part_dir(state_dir, part_name);
        build_erofs_from_overlay(
            part_name,
            &vol,
            &part_delta,
            &delta_meta,
            out_path,
            compress,
            rayon::current_num_threads(),
        )?;
        info!(
            out = %out_path.display(),
            total_ms = total_t0.elapsed().as_millis(),
            "repack.overlay.complete"
        );
        return Ok(());
    }

    let lp_meta = parse_lp_metadata(&src)?;
    let non_empty: Vec<_> = lp_meta
        .partitions
        .iter()
        .filter(|p| p.size_bytes > 0)
        .collect();
    let total_threads = rayon::current_num_threads();
    let mod_count = mod_parts.len().max(1);
    let workers_per_part = (total_threads / mod_count).max(1);

    let part_tmp_dir = out_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(".opreker_repack_parts");
    fs::create_dir_all(&part_tmp_dir)?;

    let built_parts: Vec<(String, PathBuf, u64)> = non_empty
        .par_iter()
        .map(|part| -> Result<(String, PathBuf, u64)> {
            let t_part = Instant::now();
            let img_path = part_tmp_dir.join(format!("{}.img", part.name));
            let is_mod = mod_parts.contains(&part.name) || compress_override.is_some();
            if !is_mod {
                extract_partition_raw(&src, part, &img_path)?;
                let img_size = fs::metadata(&img_path)?.len();
                info!(
                    partition = %part.name,
                    size_mb = img_size / (1024 * 1024),
                    elapsed_ms = t_part.elapsed().as_millis(),
                    "partition.repack.surgical_reuse"
                );
                return Ok((part.name.clone(), img_path, img_size));
            }

            let reader = PartitionReader::from_partition(&src, part);
            if let Ok(vol) = ErofsVolume::open(&reader) {
                let part_delta = delta_part_dir(state_dir, &part.name);
                build_erofs_from_overlay(
                    &part.name,
                    &vol,
                    &part_delta,
                    &delta_meta,
                    &img_path,
                    compress,
                    workers_per_part,
                )?;
            } else {
                extract_partition_raw(&src, part, &img_path)?;
            }
            let img_size = fs::metadata(&img_path)?.len();
            info!(
                partition = %part.name,
                size_mb = img_size / (1024 * 1024),
                elapsed_ms = t_part.elapsed().as_millis(),
                "partition.repack.surgical_rebuilt"
            );
            Ok((part.name.clone(), img_path, img_size))
        })
        .collect::<Result<Vec<_>>>()?;

    let built_map: HashMap<&str, (&Path, u64)> = built_parts
        .iter()
        .map(|(name, path, sz)| (name.as_str(), (path.as_path(), *sz)))
        .collect();

    run_lpmake(&lp_meta, &built_map, out_path, sparse)?;
    if !keep_partitions {
        let _ = fs::remove_dir_all(&part_tmp_dir);
    }

    info!(
        out = %out_path.display(),
        total_ms = total_t0.elapsed().as_millis(),
        "repack.overlay.complete"
    );
    Ok(())
}

fn build_erofs_from_overlay(
    part_name: &str,
    vol: &ErofsVolume,
    part_delta: &Path,
    delta_meta: &DeltaMetadata,
    out_img: &Path,
    compress: &str,
    workers: usize,
) -> Result<()> {
    let manifests = vol.scan_manifests()?;

    let mut selinux_by_parent: HashMap<String, String> = HashMap::new();
    // Prefer regular-file sibling contexts over directory entries in the same parent.
    for m in &manifests {
        if (m.mode & S_IFMT) == S_IFREG
            && let Some(ref ctx) = m.selinux_context
        {
            let parent = Path::new(&m.path)
                .parent()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            selinux_by_parent
                .entry(parent)
                .or_insert_with(|| ctx.clone());
        }
    }
    for m in &manifests {
        if let Some(ref ctx) = m.selinux_context {
            let parent = Path::new(&m.path)
                .parent()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            selinux_by_parent
                .entry(parent)
                .or_insert_with(|| ctx.clone());
        }
    }

    let mut cmd = Command::new("mkfs.erofs");
    cmd.arg("--tar=f")
        .arg("--quiet")
        .arg("-z")
        .arg(compress)
        .arg(format!("--workers={workers}"))
        .arg(out_img)
        .stdin(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn mkfs.erofs for {part_name}"))?;
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| anyhow::anyhow!("failed to open mkfs.erofs stdin"))?;

    let write_res = (|| -> Result<()> {
        let mut writer = BufWriter::with_capacity(4 * 1024 * 1024, stdin);
        let mut tar_scratch = TarScratch::new();
        let mut seen_paths = HashSet::with_capacity(manifests.len());
        let has_delta_dir = part_delta.is_dir();
        let has_overrides = !delta_meta.overrides.is_empty();
        let mut erofs_out = Vec::with_capacity(64 * 1024);
        let mut erofs_scratch = Vec::with_capacity(256);
        let mut erofs_comp = Vec::with_capacity(8192);
        let mut erofs_decomp = vec![0u8; 65536];
        let mut key_buf = String::with_capacity(128);

        for orig_m in &manifests {
            if has_delta_dir
                && !orig_m.path.is_empty()
                && is_hidden_in_backing(part_delta, &orig_m.path)
            {
                continue;
            }

            let tar_path = if orig_m.path.is_empty() {
                "."
            } else {
                orig_m.path.as_str()
            };

            let ov = if has_overrides {
                key_buf.clear();
                key_buf.push_str(part_name);
                if !orig_m.path.is_empty() {
                    key_buf.push('/');
                    key_buf.push_str(&orig_m.path);
                }
                delta_meta.overrides.get(key_buf.as_str())
            } else {
                None
            };

            let delta_md = if has_delta_dir && !orig_m.path.is_empty() {
                fs::symlink_metadata(part_delta.join(&orig_m.path)).ok()
            } else {
                None
            };

            let needs_clone = ov.is_some()
                || delta_md.is_some()
                || orig_m
                    .hardlink_target
                    .as_ref()
                    .is_some_and(|hl| !seen_paths.contains(hl));

            let mut override_entry: Option<FileManifestEntry> = None;
            let m: &FileManifestEntry = if needs_clone {
                let mut cloned = orig_m.clone();
                if let Some(ov) = ov {
                    if let Some(mode) = ov.mode {
                        cloned.mode = (cloned.mode & S_IFMT) | (mode & 0o7777);
                    }
                    if let Some(uid) = ov.uid {
                        cloned.uid = uid;
                    }
                    if let Some(gid) = ov.gid {
                        cloned.gid = gid;
                    }
                    apply_xattr_overrides(&mut cloned.xattrs, ov);
                }
                if let Some(ref hl) = cloned.hardlink_target
                    && !seen_paths.contains(hl)
                {
                    cloned.hardlink_target = None;
                }
                override_entry = Some(cloned);
                override_entry.as_mut().unwrap()
            } else {
                orig_m
            };

            if let Some(md) = delta_md {
                let m_mut = override_entry.as_mut().unwrap();
                let delta_entry = part_delta.join(&orig_m.path);
                m_mut.hardlink_target = None;
                m_mut.mtime = md.mtime().max(0) as u64;
                m_mut.mtime_nsec = md.mtime_nsec().max(0) as u32;
                if md.is_dir() {
                    m_mut.mode = S_IFDIR | (m_mut.mode & 0o7777);
                    write_tar_entry(
                        &mut writer,
                        m_mut,
                        tar_path,
                        TarPayload::None,
                        &mut tar_scratch,
                    )?;
                } else if md.is_symlink() {
                    m_mut.mode = S_IFLNK | 0o777;
                    m_mut.symlink_target =
                        Some(fs::read_link(&delta_entry)?.to_string_lossy().into_owned());
                    write_tar_entry(
                        &mut writer,
                        m_mut,
                        tar_path,
                        TarPayload::None,
                        &mut tar_scratch,
                    )?;
                } else {
                    m_mut.mode = S_IFREG | (m_mut.mode & 0o7777);
                    m_mut.size = md.len();
                    let f = File::open(&delta_entry)?;
                    write_tar_entry(
                        &mut writer,
                        m_mut,
                        tar_path,
                        TarPayload::File(f, md.len()),
                        &mut tar_scratch,
                    )?;
                }
            } else {
                let ftype = m.mode & S_IFMT;
                let payload = if m.hardlink_target.is_some()
                    || matches!(
                        ftype,
                        S_IFDIR | S_IFLNK | S_IFCHR | S_IFBLK | S_IFIFO | S_IFSOCK
                    ) {
                    TarPayload::None
                } else {
                    erofs_out.clear();
                    vol.read_file_by_nid_into(
                        m.nid,
                        &mut erofs_out,
                        &mut erofs_scratch,
                        &mut erofs_comp,
                        &mut erofs_decomp,
                    )?;
                    TarPayload::Bytes(&erofs_out)
                };
                write_tar_entry(&mut writer, m, tar_path, payload, &mut tar_scratch)?;
            }

            seen_paths.insert(orig_m.path.clone());
        }

        if has_delta_dir {
            walk_delta_new_entries(
                part_name,
                part_delta,
                part_delta,
                &seen_paths,
                delta_meta,
                &selinux_by_parent,
                &mut writer,
                &mut tar_scratch,
            )?;
        }

        writer.write_all(&[0u8; 1024])?;
        writer.flush()?;
        Ok(())
    })();

    let output = child.wait_with_output()?;
    write_res?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("mkfs.erofs failed for {part_name}: {stderr}");
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn walk_delta_new_entries<W: Write>(
    part_name: &str,
    delta_root: &Path,
    dir: &Path,
    seen: &HashSet<String>,
    delta_meta: &DeltaMetadata,
    selinux_by_parent: &HashMap<String, String>,
    writer: &mut W,
    tar_scratch: &mut TarScratch,
) -> Result<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let fname = entry.file_name();
        let fname_str = fname.to_string_lossy();
        if is_whiteout_name(&fname_str) {
            continue;
        }
        let path = entry.path();
        let rel = path
            .strip_prefix(delta_root)
            .unwrap_or(&path)
            .to_string_lossy()
            .into_owned();
        let meta = fs::symlink_metadata(&path)?;

        if !seen.contains(&rel) {
            let ov = delta_meta
                .overrides
                .get(&DeltaMetadata::key(part_name, &rel));
            let perm = ov
                .and_then(|o| o.mode)
                .unwrap_or_else(|| (meta.permissions().mode() as u16) & 0o7777);
            let (def_uid, def_gid) = default_android_owner(&rel);
            let uid = ov.and_then(|o| o.uid).unwrap_or(def_uid);
            let gid = ov.and_then(|o| o.gid).unwrap_or(def_gid);

            let mode = if meta.is_dir() {
                S_IFDIR | perm
            } else if meta.is_symlink() {
                S_IFLNK | 0o777
            } else {
                S_IFREG | perm
            };
            let symlink_target = if meta.is_symlink() {
                Some(fs::read_link(&path)?.to_string_lossy().into_owned())
            } else {
                None
            };
            let mut xattrs = inherit_selinux_xattr(&rel, selinux_by_parent);
            if let Some(ov) = ov {
                apply_xattr_overrides(&mut xattrs, ov);
            }
            let synthetic = FileManifestEntry {
                path: rel.clone(),
                nid: 0,
                mode,
                uid,
                gid,
                size: meta.len(),
                mtime: meta.mtime().max(0) as u64,
                mtime_nsec: meta.mtime_nsec().max(0) as u32,
                rdev: None,
                symlink_target,
                hardlink_target: None,
                selinux_context: None,
                capabilities_hex: None,
                xattrs,
            };
            write_manifest_entry(writer, delta_root, &synthetic, &rel, tar_scratch)?;
        }

        if meta.is_dir() {
            walk_delta_new_entries(
                part_name,
                delta_root,
                &path,
                seen,
                delta_meta,
                selinux_by_parent,
                writer,
                tar_scratch,
            )?;
        }
    }
    Ok(())
}

fn inherit_selinux_xattr(
    rel: &str,
    selinux_by_parent: &HashMap<String, String>,
) -> Vec<XattrEntry> {
    let mut cur = Path::new(rel);
    while let Some(parent) = cur.parent() {
        let p_str = parent.to_string_lossy();
        if let Some(ctx) = selinux_by_parent.get(p_str.as_ref()) {
            let mut raw = ctx.as_bytes().to_vec();
            raw.push(0);
            let value_hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
            return vec![XattrEntry {
                name: "security.selinux".to_string(),
                value_hex,
                raw_value: raw,
            }];
        }
        if p_str.is_empty() {
            break;
        }
        cur = parent;
    }
    Vec::new()
}

fn apply_xattr_overrides(xattrs: &mut Vec<XattrEntry>, ov: &AttrOverride) {
    if !ov.removed_xattrs.is_empty() {
        xattrs.retain(|x| !ov.removed_xattrs.contains(&x.name));
    }
    for (name, value_hex) in &ov.xattrs {
        if let Some(existing) = xattrs.iter_mut().find(|x| x.name == *name) {
            existing.value_hex = value_hex.clone();
            existing.raw_value.clear();
        } else {
            xattrs.push(XattrEntry {
                name: name.clone(),
                value_hex: value_hex.clone(),
                raw_value: Vec::new(),
            });
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_repack_partition_in_super(
    part_dir: &Path,
    parent_dir: &Path,
    parent_config_dir: &Path,
    part_name: &str,
    manifest_path: &Path,
    out_path: &Path,
    compress_override: Option<&str>,
    sparse_override: Option<bool>,
    total_t0: Instant,
) -> Result<()> {
    if sparse_override == Some(true) {
        bail!("--sparse is not supported when rebuilding single-partition EROFS images");
    }

    let baseline_path = parent_config_dir.join("baseline.json");
    if compress_override.is_none() && baseline_path.is_file() {
        let b: BaselineMetadata = serde_json::from_slice(&fs::read(&baseline_path)?)
            .with_context(|| format!("failed to parse {}", baseline_path.display()))?;
        if let Some(pb) = b.partitions.iter().find(|p| p.name == part_name)
            && is_partition_unmodified(parent_config_dir, part_dir, pb)?
        {
            let part_img = parent_dir.join(format!("{part_name}.img"));
            if part_img.is_file() && is_partition_image_unmodified(&part_img, pb)? {
                copy_file_fast_verified(&part_img, out_path, pb.image_sha256.as_deref())?;
                info!(
                    partition = part_name,
                    out = %out_path.display(),
                    total_ms = total_t0.elapsed().as_millis(),
                    "partition.repack.lossless_passthrough"
                );
                return Ok(());
            }

            let baseline_img_path = parent_dir.join(&b.baseline_image_relpath);
            if baseline_img_path.is_file() {
                let f = File::open(&baseline_img_path)?;
                let src = ImageSource::open(&f)?;
                let orig_lp = parse_lp_metadata(&src)?;
                if let Some(orig_part) = orig_lp.partitions.iter().find(|p| p.name == part_name) {
                    extract_partition_raw(&src, orig_part, out_path)?;
                    info!(
                        partition = part_name,
                        out = %out_path.display(),
                        total_ms = total_t0.elapsed().as_millis(),
                        "partition.repack.lossless_passthrough"
                    );
                    return Ok(());
                }
            }
        }
    }

    let compress = compress_override.unwrap_or("lz4");
    let manifests: Vec<FileManifestEntry> = serde_json::from_slice(
        &fs::read(manifest_path)
            .with_context(|| format!("failed to read {}", manifest_path.display()))?,
    )
    .with_context(|| format!("failed to parse {}", manifest_path.display()))?;
    build_erofs_from_manifest(
        part_name,
        part_dir,
        &manifests,
        out_path,
        compress,
        rayon::current_num_threads(),
    )?;
    info!(
        partition = part_name,
        out = %out_path.display(),
        total_ms = total_t0.elapsed().as_millis(),
        "partition.repack.complete"
    );
    Ok(())
}

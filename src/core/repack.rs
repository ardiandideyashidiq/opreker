use crate::baseline::{
    BaselineMetadata, PartitionBaseline, copy_file_fast_verified, is_partition_image_unmodified,
    is_partition_unmodified, sha256_file,
};
use crate::erofs::{ErofsVolume, FileManifestEntry, XattrEntry};
use crate::erofs_build::{ErofsBuildEntry, ErofsPayload, build_erofs_image};
use crate::format::ImageKind;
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
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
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

#[derive(Debug, Clone, Default)]
pub struct RepackOptions<'a> {
    pub out: Option<&'a Path>,
    pub compress: Option<&'a str>,
    pub sparse: Option<bool>,
    pub keep_partitions: bool,
    pub jobs: Option<usize>,
    pub timestamp: Option<u64>,
    pub hash: bool,
}

#[allow(dead_code)]
pub fn run_repack(
    unpacked_dir: &Path,
    out_opt: Option<&Path>,
    compress_override: Option<&str>,
    sparse_override: Option<bool>,
    keep_partitions: bool,
    jobs: Option<usize>,
) -> Result<()> {
    run_repack_with_options(
        unpacked_dir,
        RepackOptions {
            out: out_opt,
            compress: compress_override,
            sparse: sparse_override,
            keep_partitions,
            jobs,
            timestamp: None,
            hash: false,
        },
    )
}

pub fn run_repack_with_options(unpacked_dir: &Path, opts: RepackOptions<'_>) -> Result<()> {
    let RepackOptions {
        out: out_opt,
        compress: compress_override,
        sparse: sparse_override,
        keep_partitions,
        jobs,
        timestamp,
        hash,
    } = opts;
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

    type ConfigRepacker = (
        &'static str,
        &'static str,
        &'static str,
        fn(&Path, &Path, bool) -> Result<()>,
    );
    const CONFIG_REPACKERS: &[ConfigRepacker] = &[
        (
            "boot.json",
            "boot",
            "img",
            crate::boot::repack_boot_with_hash,
        ),
        (
            "dtbo.json",
            "dtbo",
            "img",
            crate::dtbo::repack_dtbo_with_hash,
        ),
        (
            "logo.json",
            "logo",
            "img",
            crate::logo::repack_logo_with_hash,
        ),
        ("kdz.json", "firmware", "kdz", |dir, out, _| {
            crate::kdz::repack_kdz(dir, out)
        }),
        ("dz.json", "firmware", "dz", |dir, out, _| {
            crate::kdz::repack_dz(dir, out)
        }),
        (
            "amlogic.json",
            "amlogic",
            "img",
            crate::amlogic::repack_amlogic_with_hash,
        ),
        (
            "rockchip.json",
            "rockchip",
            "img",
            crate::rockchip::repack_rockchip_with_hash,
        ),
        (
            "romfs.json",
            "romfs",
            "img",
            crate::romfs::repack_romfs_with_hash,
        ),
    ];
    for &(cfg_file, fallback_stem, ext, repack_fn) in CONFIG_REPACKERS {
        if config_dir.join(cfg_file).is_file() {
            let out_path_buf = match out_opt {
                Some(p) => p.to_path_buf(),
                None => unpacked_dir
                    .parent()
                    .unwrap_or_else(|| Path::new("."))
                    .join(format!(
                        "{}-repacked.{ext}",
                        unpacked_dir
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or(fallback_stem)
                    )),
            };
            return repack_fn(unpacked_dir, &out_path_buf, hash);
        }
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
                timestamp,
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
            let unmodified = hash
                && compress_override.is_none()
                && timestamp.is_none()
                && is_partition_unmodified(&config_dir, &part_dir, pb)?;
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
                &config_dir,
                &part_dir,
                &manifests,
                out_path,
                compress,
                rayon::current_num_threads(),
                timestamp,
            )?;
            info!(
                out = %out_path.display(),
                total_ms = total_t0.elapsed().as_millis(),
                "repack.complete"
            );
            return Ok(());
        }
        // Normal editing workspaces retain the manifest and Android metadata
        // without a proof baseline. Discover that single-partition layout.
        if config_dir.is_dir() {
            let mut manifests = Vec::new();
            for entry in fs::read_dir(&config_dir)? {
                let entry = entry?;
                if entry.file_type()?.is_file()
                    && let Some(name) = entry.file_name().to_str()
                    && let Some(part_name) = name.strip_suffix("_manifest.json")
                {
                    manifests.push((part_name.to_string(), entry.path()));
                }
            }
            if let [(part_name, manifest_path)] = manifests.as_slice() {
                return run_repack_partition_in_super(
                    &unpacked_dir.join(part_name),
                    unpacked_dir,
                    &config_dir,
                    part_name,
                    manifest_path,
                    out_path,
                    compress_override,
                    sparse_override,
                    timestamp,
                    total_t0,
                    hash,
                );
            }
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
                    timestamp,
                    total_t0,
                    hash,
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

    if hash
        && let Some((ref b, _)) = baseline_ctx
        && compress_override.is_none()
        && timestamp.is_none()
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
                    &config_dir,
                    &part_dir,
                    &manifests,
                    &img_path,
                    compress,
                    workers_per_part,
                    timestamp,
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
    info!("super.lp_build.start");
    crate::lp::build_super_image(&lp_meta, &built_map, out_path, sparse)?;
    info!(
        elapsed_ms = t_lp.elapsed().as_millis(),
        "super.lp_build.complete"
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

struct FsConfigRule {
    uid: u32,
    gid: u32,
    perm: u16,
    capabilities_hex: Option<String>,
}

fn normalize_config_rel(raw_path: &str, part_name: &str) -> String {
    let trimmed = raw_path.trim_start_matches('/');
    if trimmed == part_name || trimmed == "." {
        String::new()
    } else if let Some(rest) = trimmed.strip_prefix(&format!("{part_name}/")) {
        rest.to_string()
    } else {
        trimmed.to_string()
    }
}

fn unescape_file_context_path(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\'
            && let Some(next) = chars.next()
        {
            out.push(next);
            continue;
        }
        out.push(c);
    }
    out
}

fn load_fs_config(config_dir: &Path, part_name: &str) -> HashMap<String, FsConfigRule> {
    let path = config_dir.join(format!("{part_name}_fs_config"));
    let Ok(text) = fs::read_to_string(&path) else {
        return HashMap::new();
    };
    let mut map = HashMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let (Some(raw_p), Some(uid_s), Some(gid_s), Some(mode_s)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let (Ok(uid), Ok(gid), Ok(perm)) = (
            uid_s.parse::<u32>(),
            gid_s.parse::<u32>(),
            u16::from_str_radix(mode_s, 8),
        ) else {
            continue;
        };
        let mut capabilities_hex = None;
        for extra in parts {
            if let Some(cap) = extra.strip_prefix("capabilities=") {
                let hex = cap
                    .strip_prefix("0x")
                    .or_else(|| cap.strip_prefix("0X"))
                    .unwrap_or(cap);
                if !hex.is_empty() {
                    capabilities_hex = Some(hex.to_string());
                }
            }
        }
        let rel = normalize_config_rel(raw_p, part_name);
        map.insert(
            rel,
            FsConfigRule {
                uid,
                gid,
                perm: perm & 0o7777,
                capabilities_hex,
            },
        );
    }
    map
}

fn load_file_contexts(config_dir: &Path, part_name: &str) -> HashMap<String, String> {
    let path = config_dir.join(format!("{part_name}_file_contexts"));
    let Ok(text) = fs::read_to_string(&path) else {
        return HashMap::new();
    };
    let mut map = HashMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let (Some(raw_p), Some(ctx)) = (parts.next(), parts.next()) else {
            continue;
        };
        let unescaped = unescape_file_context_path(raw_p);
        let rel = normalize_config_rel(&unescaped, part_name);
        map.insert(rel, ctx.to_string());
    }
    map
}

fn set_xattr_raw(xattrs: &mut Vec<XattrEntry>, name: &str, raw: Vec<u8>) {
    let value_hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    if let Some(existing) = xattrs.iter_mut().find(|x| x.name == name) {
        existing.value_hex = value_hex;
        existing.raw_value = raw;
    } else {
        xattrs.push(XattrEntry {
            name: name.to_string(),
            value_hex,
            raw_value: raw,
        });
    }
}

fn set_xattr_hex(xattrs: &mut Vec<XattrEntry>, name: &str, hex: &str) {
    if let Some(existing) = xattrs.iter_mut().find(|x| x.name == name) {
        existing.value_hex = hex.to_string();
        existing.raw_value.clear();
    } else {
        xattrs.push(XattrEntry {
            name: name.to_string(),
            value_hex: hex.to_string(),
            raw_value: Vec::new(),
        });
    }
}

fn apply_fs_config_and_contexts(
    m: &mut FileManifestEntry,
    fs_cfg: &HashMap<String, FsConfigRule>,
    fc: &HashMap<String, String>,
) {
    if let Some(rule) = fs_cfg.get(&m.path) {
        m.uid = rule.uid;
        m.gid = rule.gid;
        m.mode = (m.mode & S_IFMT) | rule.perm;
        if let Some(cap) = &rule.capabilities_hex {
            set_xattr_hex(&mut m.xattrs, "security.capability", cap);
        }
    }
    if let Some(ctx) = fc.get(&m.path) {
        let mut raw = ctx.as_bytes().to_vec();
        raw.push(0);
        set_xattr_raw(&mut m.xattrs, "security.selinux", raw);
    }
}

fn build_selinux_by_parent(
    manifests: &[FileManifestEntry],
    fc: &HashMap<String, String>,
) -> HashMap<String, String> {
    let mut map: HashMap<String, String> = HashMap::new();
    for m in manifests {
        if (m.mode & S_IFMT) == S_IFREG
            && let Some(ctx) = fc.get(&m.path).or(m.selinux_context.as_ref())
        {
            let parent = Path::new(&m.path)
                .parent()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            map.entry(parent).or_insert_with(|| ctx.clone());
        }
    }
    for m in manifests {
        if let Some(ctx) = fc.get(&m.path).or(m.selinux_context.as_ref()) {
            let parent = Path::new(&m.path)
                .parent()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            map.entry(parent).or_insert_with(|| ctx.clone());
        }
    }
    for (p, ctx) in fc {
        let parent = Path::new(p)
            .parent()
            .map(|pp| pp.to_string_lossy().into_owned())
            .unwrap_or_default();
        map.entry(parent).or_insert_with(|| ctx.clone());
    }
    map
}

fn apply_timestamp_override(entries: &mut [ErofsBuildEntry], timestamp: Option<u64>) {
    if let Some(ts) = timestamp {
        for entry in entries {
            entry.manifest.mtime = ts;
            entry.manifest.mtime_nsec = 0;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_entries_from_manifest(
    part_name: &str,
    config_dir: &Path,
    part_dir: &Path,
    manifests: &[FileManifestEntry],
) -> Result<Vec<ErofsBuildEntry>> {
    let fs_cfg = load_fs_config(config_dir, part_name);
    let fc = load_file_contexts(config_dir, part_name);
    let selinux_by_parent = build_selinux_by_parent(manifests, &fc);

    let mut entries = Vec::with_capacity(manifests.len());
    let mut seen_paths = HashSet::with_capacity(manifests.len());

    for orig_m in manifests {
        let mut m = orig_m.clone();
        apply_fs_config_and_contexts(&mut m, &fs_cfg, &fc);

        if m.path.is_empty() {
            entries.push(ErofsBuildEntry {
                manifest: m,
                payload: ErofsPayload::None,
            });
            seen_paths.insert(String::new());
            continue;
        }
        let full_path = part_dir.join(&m.path);
        let ftype = m.mode & S_IFMT;
        let is_special = matches!(ftype, S_IFCHR | S_IFBLK | S_IFIFO | S_IFSOCK);
        if full_path.symlink_metadata().is_err() {
            if is_special {
                // Unprivileged extraction cannot materialize device nodes; preserve the
                // manifest metadata so rebuilds still emit the original special file.
                entries.push(ErofsBuildEntry {
                    manifest: m,
                    payload: ErofsPayload::None,
                });
                seen_paths.insert(orig_m.path.clone());
                continue;
            }
            warn!(partition = part_name, path = %m.path, "repack.entry.missing_on_disk");
            continue;
        }
        let payload = if m.hardlink_target.is_some()
            || matches!(
                ftype,
                S_IFDIR | S_IFLNK | S_IFCHR | S_IFBLK | S_IFIFO | S_IFSOCK
            ) {
            ErofsPayload::None
        } else {
            ErofsPayload::File(full_path)
        };
        entries.push(ErofsBuildEntry {
            manifest: m,
            payload,
        });
        seen_paths.insert(orig_m.path.clone());
    }

    // Also include any user-added files on disk that were not in manifest.json.
    collect_new_entries(
        part_dir,
        part_dir,
        &seen_paths,
        &fs_cfg,
        &fc,
        &selinux_by_parent,
        &mut entries,
    )?;
    Ok(entries)
}

#[allow(clippy::too_many_arguments)]
fn build_from_manifest(
    part_name: &str,
    config_dir: &Path,
    part_dir: &Path,
    manifests: &[FileManifestEntry],
    out_img: &Path,
    compress: &str,
    timestamp: Option<u64>,
) -> Result<()> {
    let mut entries = collect_entries_from_manifest(part_name, config_dir, part_dir, manifests)?;
    apply_timestamp_override(&mut entries, timestamp);
    if config_dir.join("ext4.json").is_file()
        || config_dir.join(format!("ext4_{part_name}.json")).is_file()
    {
        crate::ext4_build::build_ext4_image(&entries, part_name, out_img, None).map(|_| ())
    } else if config_dir.join("f2fs.json").is_file()
        || config_dir.join(format!("f2fs_{part_name}.json")).is_file()
    {
        crate::f2fs_build::build_f2fs_image(&entries, part_name, out_img, None).map(|_| ())
    } else {
        build_erofs_image(part_name, entries, None, out_img, compress)
    }
}

#[allow(clippy::too_many_arguments)]
fn build_erofs_from_manifest(
    part_name: &str,
    config_dir: &Path,
    part_dir: &Path,
    manifests: &[FileManifestEntry],
    out_img: &Path,
    compress: &str,
    _workers: usize,
    timestamp: Option<u64>,
) -> Result<()> {
    build_from_manifest(
        part_name, config_dir, part_dir, manifests, out_img, compress, timestamp,
    )
}

/// Collects `ErofsBuildEntry` items from a directory on disk, applying any `fs_config` and `file_contexts`
/// found in `config_dir` (and inheriting `/bin/` SELinux contexts for entries without explicit rules).
pub(crate) fn collect_entries_from_dir(
    root: &Path,
    config_dir: Option<&Path>,
    part_name: &str,
) -> Result<Vec<ErofsBuildEntry>> {
    let fs_cfg = config_dir
        .map(|c| load_fs_config(c, part_name))
        .unwrap_or_default();
    let fc = config_dir
        .map(|c| load_file_contexts(c, part_name))
        .unwrap_or_default();
    let mut selinux_by_parent = HashMap::new();
    for (p, ctx) in &fc {
        let parent = Path::new(p)
            .parent()
            .map(|pp| pp.to_string_lossy().into_owned())
            .unwrap_or_default();
        selinux_by_parent
            .entry(parent)
            .or_insert_with(|| ctx.clone());
    }
    let seen = HashSet::new();
    let mut out = Vec::new();
    collect_new_entries(
        root,
        root,
        &seen,
        &fs_cfg,
        &fc,
        &selinux_by_parent,
        &mut out,
    )?;
    Ok(out)
}

fn meta_mtime(meta: &fs::Metadata) -> (u64, u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (meta.mtime().max(0) as u64, meta.mtime_nsec().max(0) as u32)
    }
    #[cfg(not(unix))]
    {
        meta.modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| (d.as_secs(), d.subsec_nanos()))
            .unwrap_or((0, 0))
    }
}

fn collect_new_entries(
    root: &Path,
    dir: &Path,
    seen: &HashSet<String>,
    fs_cfg: &HashMap<String, FsConfigRule>,
    fc: &HashMap<String, String>,
    selinux_by_parent: &HashMap<String, String>,
    entries_out: &mut Vec<ErofsBuildEntry>,
) -> Result<()> {
    let mut dir_entries: Vec<_> = fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
    dir_entries.sort_by_key(|e| e.file_name());
    for entry in dir_entries {
        let path = entry.path();
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .into_owned();
        let meta = fs::symlink_metadata(&path)?;
        if !seen.contains(&rel) {
            let perm = crate::util::posix::file_mode(&meta)
                .map(|m| (m as u16) & 0o7777)
                .unwrap_or(0o644);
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
            let payload = if meta.is_file() {
                ErofsPayload::File(path.clone())
            } else {
                ErofsPayload::None
            };
            let (def_uid, def_gid) = default_android_owner(&rel);
            let mut m = FileManifestEntry {
                path: rel.clone(),
                nid: 0,
                mode,
                uid: def_uid,
                gid: def_gid,
                size: meta.len(),
                mtime: meta_mtime(&meta).0,
                mtime_nsec: meta_mtime(&meta).1,
                rdev: None,
                symlink_target,
                hardlink_target: None,
                selinux_context: None,
                capabilities_hex: None,
                xattrs: inherit_selinux_xattr(&rel, selinux_by_parent),
            };
            apply_fs_config_and_contexts(&mut m, fs_cfg, fc);
            entries_out.push(ErofsBuildEntry {
                manifest: m,
                payload,
            });
        }
        if meta.is_dir() {
            collect_new_entries(
                root,
                &path,
                seen,
                fs_cfg,
                fc,
                selinux_by_parent,
                entries_out,
            )?;
        }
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
    timestamp: Option<u64>,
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
            timestamp,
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
            let is_mod = mod_parts.contains(&part.name)
                || compress_override.is_some()
                || timestamp.is_some();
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
                    timestamp,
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

    crate::lp::build_super_image(&lp_meta, &built_map, out_path, sparse)?;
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

#[allow(clippy::too_many_arguments)]
fn build_erofs_from_overlay(
    part_name: &str,
    vol: &ErofsVolume,
    part_delta: &Path,
    delta_meta: &DeltaMetadata,
    out_img: &Path,
    compress: &str,
    _workers: usize,
    timestamp: Option<u64>,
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

    let mut entries = Vec::with_capacity(manifests.len());
    let mut seen_paths = HashSet::with_capacity(manifests.len());
    let has_delta_dir = part_delta.is_dir();
    let has_overrides = !delta_meta.overrides.is_empty();
    let mut key_buf = String::with_capacity(128);

    for orig_m in &manifests {
        if has_delta_dir
            && !orig_m.path.is_empty()
            && is_hidden_in_backing(part_delta, &orig_m.path)
        {
            continue;
        }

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

        let mut m = orig_m.clone();
        if let Some(ov) = ov {
            if let Some(mode) = ov.mode {
                m.mode = (m.mode & S_IFMT) | (mode & 0o7777);
            }
            if let Some(uid) = ov.uid {
                m.uid = uid;
            }
            if let Some(gid) = ov.gid {
                m.gid = gid;
            }
            apply_xattr_overrides(&mut m.xattrs, ov);
        }
        if let Some(ref hl) = m.hardlink_target
            && !seen_paths.contains(hl)
        {
            m.hardlink_target = None;
        }

        let payload = if let Some(md) = delta_md {
            let delta_entry = part_delta.join(&orig_m.path);
            m.hardlink_target = None;
            let (mtime, mtime_nsec) = meta_mtime(&md);
            m.mtime = mtime;
            m.mtime_nsec = mtime_nsec;
            if md.is_dir() {
                m.mode = S_IFDIR | (m.mode & 0o7777);
                ErofsPayload::None
            } else if md.is_symlink() {
                m.mode = S_IFLNK | 0o777;
                m.symlink_target =
                    Some(fs::read_link(&delta_entry)?.to_string_lossy().into_owned());
                ErofsPayload::None
            } else {
                m.mode = S_IFREG | (m.mode & 0o7777);
                m.size = md.len();
                ErofsPayload::File(delta_entry)
            }
        } else {
            let ftype = m.mode & S_IFMT;
            if m.hardlink_target.is_some()
                || matches!(
                    ftype,
                    S_IFDIR | S_IFLNK | S_IFCHR | S_IFBLK | S_IFIFO | S_IFSOCK
                )
            {
                ErofsPayload::None
            } else {
                ErofsPayload::VolumeNid(m.nid)
            }
        };

        entries.push(ErofsBuildEntry {
            manifest: m,
            payload,
        });
        seen_paths.insert(orig_m.path.clone());
    }

    if has_delta_dir {
        collect_delta_new_entries(
            part_name,
            part_delta,
            part_delta,
            &seen_paths,
            delta_meta,
            &selinux_by_parent,
            &mut entries,
        )?;
    }

    apply_timestamp_override(&mut entries, timestamp);
    build_erofs_image(part_name, entries, Some(vol), out_img, compress)
}

fn collect_delta_new_entries(
    part_name: &str,
    delta_root: &Path,
    dir: &Path,
    seen: &HashSet<String>,
    delta_meta: &DeltaMetadata,
    selinux_by_parent: &HashMap<String, String>,
    entries_out: &mut Vec<ErofsBuildEntry>,
) -> Result<()> {
    let mut dir_entries: Vec<_> = fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
    dir_entries.sort_by_key(|e| e.file_name());

    for entry in dir_entries {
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
            let perm = ov.and_then(|o| o.mode).unwrap_or_else(|| {
                crate::util::posix::file_mode(&meta)
                    .map(|m| (m as u16) & 0o7777)
                    .unwrap_or(0o644)
            });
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
            let payload = if meta.is_file() {
                ErofsPayload::File(path.clone())
            } else {
                ErofsPayload::None
            };
            entries_out.push(ErofsBuildEntry {
                manifest: FileManifestEntry {
                    path: rel.clone(),
                    nid: 0,
                    mode,
                    uid,
                    gid,
                    size: meta.len(),
                    mtime: meta_mtime(&meta).0,
                    mtime_nsec: meta_mtime(&meta).1,
                    rdev: None,
                    symlink_target,
                    hardlink_target: None,
                    selinux_context: None,
                    capabilities_hex: None,
                    xattrs,
                },
                payload,
            });
        }

        if meta.is_dir() {
            collect_delta_new_entries(
                part_name,
                delta_root,
                &path,
                seen,
                delta_meta,
                selinux_by_parent,
                entries_out,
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
    // Fallback RomTools heuristic for executable binaries in */bin/* when no sibling context exists.
    if rel == "bin" || rel.starts_with("bin/") || rel.contains("/bin/") {
        let ctx = if rel.starts_with("vendor/") || rel.starts_with("odm/") {
            "u:object_r:vendor_qti_init_shell_exec:s0"
        } else {
            "u:object_r:system_file:s0"
        };
        let mut raw = ctx.as_bytes().to_vec();
        raw.push(0);
        let value_hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        return vec![XattrEntry {
            name: "security.selinux".to_string(),
            value_hex,
            raw_value: raw,
        }];
    }
    Vec::new()
}

/// Rewrites `<partition>/` -> `system/<partition>/` in `*_fs_config` and `/<partition>/` -> `/system/<partition>/`
/// in `*_file_contexts` when merging partitions into system (matching RomTools `patch_merge_fsconf_contexts`).
pub fn run_patch_contexts(dir: &Path, partition: &str) -> Result<usize> {
    let mut updated = 0usize;
    let config_dir = if dir.join("config").is_dir() {
        dir.join("config")
    } else {
        dir.to_path_buf()
    };
    let part_slash = format!("{partition}/");
    let sys_part_slash = format!("system/{partition}/");
    let slash_part_slash = format!("/{partition}/");
    let slash_sys_part_slash = format!("/system/{partition}/");

    for entry in fs::read_dir(&config_dir)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if name.ends_with("_fs_config") || name == "fs_config" {
            let text = fs::read_to_string(&path)?;
            let replaced = text.replace(&part_slash, &sys_part_slash);
            if replaced != text {
                fs::write(&path, replaced)?;
                updated += 1;
            }
        } else if name.ends_with("_file_contexts") || name == "file_contexts" {
            let text = fs::read_to_string(&path)?;
            let replaced = text.replace(&slash_part_slash, &slash_sys_part_slash);
            if replaced != text {
                fs::write(&path, replaced)?;
                updated += 1;
            }
        }
    }
    info!(dir = %config_dir.display(), partition, updated, "patch_contexts.complete");
    Ok(updated)
}

/// Converts a partition image between EROFS, Ext4, and F2FS in pure Rust.
pub fn run_convert_image(
    input: &Path,
    target_fs: &str,
    out_opt: Option<&Path>,
    compress: &str,
    size_mb: Option<u64>,
    sparse: bool,
) -> Result<PathBuf> {
    let target = target_fs.to_ascii_lowercase();
    if !matches!(target.as_str(), "erofs" | "ext4" | "f2fs") {
        bail!("unsupported target filesystem '{target_fs}' (expected erofs, ext4, or f2fs)");
    }

    let file = File::open(input).with_context(|| format!("failed to open {}", input.display()))?;
    let src = ImageSource::open(&file)?;
    let kind = crate::format::detect_kind(&src)?;
    if !matches!(kind, ImageKind::Erofs | ImageKind::Ext4 | ImageKind::F2fs) {
        bail!(
            "cannot convert '{}' (expected erofs, ext4, or f2fs image)",
            kind.as_str()
        );
    }

    let part_name = input
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("partition");
    let out_path = match out_opt {
        Some(p) => p.to_path_buf(),
        None => input
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(format!("{part_name}.{target}.img")),
    };

    let work = std::env::temp_dir().join(format!(
        "opreker_convert_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = fs::remove_dir_all(&work);
    let extract_dir = work.join("root");
    fs::create_dir_all(&extract_dir)?;

    let res = (|| -> Result<PathBuf> {
        let reader = PartitionReader::from_whole_image(&src);
        let entries: Vec<ErofsBuildEntry> = match kind {
            ImageKind::Erofs => {
                let vol = ErofsVolume::open(&reader)?;
                let manifests = vol.extract_all(part_name, &extract_dir, false)?;
                let mut out = Vec::with_capacity(manifests.len());
                for m in manifests {
                    let ftype = m.mode & S_IFMT;
                    let payload = if ftype == S_IFREG {
                        let p = if m.path.is_empty() {
                            extract_dir.clone()
                        } else {
                            extract_dir.join(&m.path)
                        };
                        if p.is_file() {
                            ErofsPayload::File(p)
                        } else {
                            ErofsPayload::None
                        }
                    } else {
                        ErofsPayload::None
                    };
                    out.push(ErofsBuildEntry {
                        manifest: m,
                        payload,
                    });
                }
                out
            }
            ImageKind::Ext4 => {
                let vol = crate::ext4::Ext4Volume::open(&reader)?;
                vol.extract_all(part_name, &extract_dir, false)?;
                collect_entries_from_dir(&extract_dir, None, part_name)?
            }
            ImageKind::F2fs => {
                let vol = crate::f2fs::F2fsVolume::open(&reader)?;
                vol.extract_all(part_name, &extract_dir)?;
                collect_entries_from_dir(&extract_dir, None, part_name)?
            }
            _ => unreachable!(),
        };

        let raw_out = if sparse {
            work.join("out.raw.img")
        } else {
            out_path.clone()
        };
        let min_bytes = size_mb.map(|mb| mb * 1024 * 1024);

        match target.as_str() {
            "erofs" => {
                crate::erofs_build::build_erofs_image(
                    part_name, entries, None, &raw_out, compress,
                )?;
            }
            "ext4" => {
                crate::ext4_build::build_ext4_image(&entries, part_name, &raw_out, min_bytes)?;
            }
            "f2fs" => {
                crate::f2fs_build::build_f2fs_image(&entries, part_name, &raw_out, min_bytes)?;
            }
            _ => unreachable!(),
        }

        if sparse {
            crate::sparse::run_img2simg(&raw_out, &out_path, 4096)?;
        }
        info!(
            from = kind.as_str(),
            to = %target,
            sparse,
            out = %out_path.display(),
            "convert.complete"
        );
        Ok(out_path.clone())
    })();

    let _ = fs::remove_dir_all(&work);
    res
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
    timestamp: Option<u64>,
    total_t0: Instant,
    hash: bool,
) -> Result<()> {
    if sparse_override == Some(true) {
        bail!("--sparse is not supported when rebuilding single-partition EROFS images");
    }

    let baseline_path = parent_config_dir.join("baseline.json");
    if hash && compress_override.is_none() && timestamp.is_none() && baseline_path.is_file() {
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
    let part_config_dir = manifest_path.parent().unwrap_or_else(|| Path::new("."));
    build_erofs_from_manifest(
        part_name,
        part_config_dir,
        part_dir,
        &manifests,
        out_path,
        compress,
        rayon::current_num_threads(),
        timestamp,
    )?;
    info!(
        partition = part_name,
        out = %out_path.display(),
        total_ms = total_t0.elapsed().as_millis(),
        "partition.repack.complete"
    );
    Ok(())
}

/// Returns structured status JSON for a FUSE mountpoint or unpacked workspace directory.
pub fn status_json(dir: &Path) -> Result<serde_json::Value> {
    status_json_with_hash(dir, false)
}

pub fn status_json_with_hash(dir: &Path, hash: bool) -> Result<serde_json::Value> {
    use crate::overlay::summarize_delta;
    use serde_json::json;

    let state_dir = state_dir_for_mount(dir);
    if state_dir.join("state.json").is_file() {
        let state = load_mount_state(&state_dir)?;
        let summary = summarize_delta(&state_dir, &state.partitions)?;
        let delta_map: HashMap<&str, (usize, usize)> = summary
            .iter()
            .map(|(name, writes, deletes)| (name.as_str(), (*writes, *deletes)))
            .collect();

        let partitions: Vec<serde_json::Value> = state
            .partitions
            .iter()
            .map(|part| {
                let (writes, deletes) = delta_map.get(part.as_str()).copied().unwrap_or((0, 0));
                let part_state = if writes > 0 || deletes > 0 {
                    "modified"
                } else {
                    "clean"
                };
                json!({
                    "name": part,
                    "state": part_state,
                    "format": "erofs",
                    "details": {
                        "writes": writes,
                        "deletes": deletes,
                        "is_super": state.is_super,
                    }
                })
            })
            .collect();

        return Ok(json!({
            "target": dir.display().to_string(),
            "mode": "fuse_mount",
            "lossless_passthrough": summary.is_empty(),
            "partitions": partitions,
        }));
    }

    let config_dir = dir.join("config");
    let layout_path = config_dir.join("super_layout.json");
    let baseline_path = config_dir.join("baseline.json");

    let parse_baseline = |path: &Path| -> Result<Option<(BaselineMetadata, bool)>> {
        if !hash || !path.is_file() {
            return Ok(None);
        }
        let b: BaselineMetadata = serde_json::from_slice(&fs::read(path)?)
            .with_context(|| format!("failed to parse {}", path.display()))?;
        let img_path = dir.join(&b.baseline_image_relpath);
        let img_ok = img_path.is_file()
            && fs::metadata(&img_path)
                .map(|m| m.len() == b.original_size)
                .unwrap_or(false);
        Ok(Some((b, img_ok)))
    };

    if layout_path.is_file() {
        let lp_meta: LpMetadata = serde_json::from_slice(&fs::read(&layout_path)?)
            .with_context(|| format!("failed to parse {}", layout_path.display()))?;
        let non_empty: Vec<_> = lp_meta
            .partitions
            .iter()
            .filter(|p| p.size_bytes > 0)
            .collect();

        let baseline_info = parse_baseline(&baseline_path)?;
        let (baseline_opt, baseline_img_ok) = match baseline_info {
            Some((b, ok)) => (Some(b), ok),
            None => (None, false),
        };

        let mut super_layout_unchanged = false;
        let pb_map: HashMap<&str, &PartitionBaseline> = if let Some(ref b) = baseline_opt
            && b.is_super
        {
            if let Some(ref expected_hash) = b.super_layout_sha256 {
                super_layout_unchanged = sha256_file(&layout_path)? == *expected_hash;
            }
            b.partitions
                .iter()
                .map(|pb| (pb.name.as_str(), pb))
                .collect()
        } else {
            HashMap::new()
        };

        let mut all_clean = true;
        let mut partitions = Vec::with_capacity(non_empty.len());

        for part in &non_empty {
            let part_dir = dir.join(&part.name);
            let manifest_path = config_dir.join(format!("{}_manifest.json", part.name));
            let part_img = dir.join(format!("{}.img", part.name));

            let has_dir = part_dir.is_dir();
            let has_manifest = manifest_path.is_file();
            let has_img = part_img.is_file();

            let detected_fmt: Option<String> = if has_manifest {
                Some("erofs".to_string())
            } else if has_img {
                File::open(&part_img)
                    .ok()
                    .and_then(|f| ImageSource::open(&f).ok())
                    .and_then(|src| crate::format::detect_kind(&src).ok())
                    .map(|k| k.as_str().to_string())
            } else {
                None
            };

            let (part_state, details) = if !has_dir && !has_img {
                all_clean = false;
                (
                    "missing",
                    json!({
                        "size_bytes": part.size_bytes,
                        "reason": "partition directory and image missing",
                    }),
                )
            } else if let Some(pb) = pb_map.get(part.name.as_str()) {
                let clean = if has_dir && has_manifest {
                    is_partition_unmodified(&config_dir, &part_dir, pb)?
                } else if pb.image_sha256.is_some() && has_img {
                    is_partition_image_unmodified(&part_img, pb)?
                } else {
                    false
                };
                if !clean {
                    all_clean = false;
                }
                (
                    if clean { "clean" } else { "modified" },
                    json!({
                        "size_bytes": part.size_bytes,
                        "unpacked_dir": has_dir,
                        "has_manifest": has_manifest,
                        "raw_image": has_img,
                    }),
                )
            } else {
                all_clean = false;
                (
                    if hash { "modified" } else { "unchecked" },
                    json!({
                        "size_bytes": part.size_bytes,
                        "unpacked_dir": has_dir,
                        "has_manifest": has_manifest,
                        "raw_image": has_img,
                        "reason": if !hash {
                            "proof hashing disabled; use --hash to compare a recorded baseline"
                        } else if baseline_opt.is_some() {
                            "partition missing from baseline"
                        } else {
                            "no baseline.json"
                        },
                    }),
                )
            };

            partitions.push(json!({
                "name": part.name,
                "state": part_state,
                "format": detected_fmt,
                "details": details,
            }));
        }

        let lossless_passthrough = baseline_img_ok
            && super_layout_unchanged
            && all_clean
            && baseline_opt
                .as_ref()
                .is_some_and(|b| b.is_super && b.partitions.len() == non_empty.len());

        return Ok(json!({
            "target": dir.display().to_string(),
            "mode": "super_unpacked",
            "lossless_passthrough": lossless_passthrough,
            "partitions": partitions,
        }));
    }

    if hash
        && let Some((b, baseline_img_ok)) = parse_baseline(&baseline_path)?
        && !b.is_super
        && b.partitions.len() == 1
    {
        let pb = &b.partitions[0];
        let part_dir = dir.join(&pb.name);
        let manifest_path = config_dir.join(format!("{}_manifest.json", pb.name));
        let (part_state, clean) = if !part_dir.is_dir() {
            ("missing", false)
        } else {
            let c = is_partition_unmodified(&config_dir, &part_dir, pb)?;
            (if c { "clean" } else { "modified" }, c)
        };
        let lossless_passthrough = baseline_img_ok && clean;
        return Ok(json!({
            "target": dir.display().to_string(),
            "mode": "partition_unpacked",
            "lossless_passthrough": lossless_passthrough,
            "partitions": [{
                "name": pb.name,
                "state": part_state,
                "format": "erofs",
                "details": {
                    "unpacked_dir": part_dir.is_dir(),
                    "has_manifest": manifest_path.is_file(),
                    "original_is_sparse": b.original_is_sparse,
                }
            }],
        }));
    }

    const CONFIG_MODES: &[(&str, &str)] = &[
        ("boot.json", "boot"),
        ("dtbo.json", "dtbo"),
        ("logo.json", "logo"),
        ("kdz.json", "kdz"),
        ("dz.json", "dz"),
        ("amlogic.json", "amlogic"),
        ("rockchip.json", "rockchip"),
        ("romfs.json", "romfs"),
    ];
    for &(cfg_file, kind) in CONFIG_MODES {
        if config_dir.join(cfg_file).is_file() {
            return Ok(json!({
                "target": dir.display().to_string(),
                "mode": format!("{kind}_unpacked"),
                "lossless_passthrough": false,
                "partitions": [{
                    "name": kind,
                    "state": "modified",
                    "format": kind,
                    "details": {
                        "config": cfg_file,
                    }
                }],
            }));
        }
    }

    if config_dir.is_dir() {
        let mut manifests = Vec::new();
        for entry in fs::read_dir(&config_dir)? {
            let entry = entry?;
            if entry.file_type()?.is_file()
                && let Some(name) = entry.file_name().to_str()
                && let Some(part_name) = name.strip_suffix("_manifest.json")
            {
                manifests.push((part_name.to_string(), entry.path()));
            }
        }
        if let [(part_name, manifest_path)] = manifests.as_slice() {
            let part_dir = dir.join(part_name);
            return Ok(json!({
                "target": dir.display().to_string(),
                "mode": "partition_unpacked",
                "lossless_passthrough": false,
                "partitions": [{
                    "name": part_name,
                    "state": if hash { "modified" } else { "unchecked" },
                    "format": "erofs",
                    "details": {
                        "unpacked_dir": part_dir.is_dir(),
                        "has_manifest": manifest_path.is_file(),
                        "reason": if hash {
                            "no matching proof baseline"
                        } else {
                            "proof hashing disabled; use --hash to compare a recorded baseline"
                        },
                    }
                }],
            }));
        }
    }

    if let Some(parent_dir) = dir.parent()
        && let Some(part_name) = dir.file_name().and_then(|s| s.to_str())
    {
        let parent_config_dir = parent_dir.join("config");
        let manifest_path = parent_config_dir.join(format!("{part_name}_manifest.json"));
        if dir.is_dir() && manifest_path.is_file() {
            let parent_baseline = parent_config_dir.join("baseline.json");
            let mut clean = false;
            if hash && parent_baseline.is_file() {
                let b: BaselineMetadata = serde_json::from_slice(&fs::read(&parent_baseline)?)
                    .with_context(|| format!("failed to parse {}", parent_baseline.display()))?;
                if let Some(pb) = b.partitions.iter().find(|p| p.name == part_name) {
                    clean = is_partition_unmodified(&parent_config_dir, dir, pb)?;
                }
            }
            return Ok(json!({
                "target": dir.display().to_string(),
                "mode": "super_partition_unpacked",
                "lossless_passthrough": clean,
                "partitions": [{
                    "name": part_name,
                    "state": if !hash { "unchecked" } else if clean { "clean" } else { "modified" },
                    "format": "erofs",
                    "details": {
                        "unpacked_dir": true,
                        "has_manifest": true,
                    }
                }],
            }));
        }
    }

    bail!(
        "no opreker workspace or mount state found at {}",
        dir.display()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_work(prefix: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("{prefix}_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn repack_applies_fs_config_file_contexts_and_inherits_new_files() {
        let work = temp_work("opreker_fscfg_patch");
        let cfg = work.join("config");
        let part_dir = work.join("system");
        fs::create_dir_all(&cfg).unwrap();
        fs::create_dir_all(part_dir.join("bin")).unwrap();
        fs::write(part_dir.join("bin/existing"), b"old").unwrap();
        fs::write(part_dir.join("bin/newtool"), b"new").unwrap();

        let manifests = vec![
            FileManifestEntry {
                path: String::new(),
                nid: 0,
                mode: S_IFDIR | 0o755,
                uid: 0,
                gid: 0,
                size: 0,
                mtime: 0,
                mtime_nsec: 0,
                rdev: None,
                symlink_target: None,
                hardlink_target: None,
                selinux_context: Some("u:object_r:system_file:s0".into()),
                capabilities_hex: None,
                xattrs: vec![],
            },
            FileManifestEntry {
                path: "bin/existing".into(),
                nid: 0,
                mode: S_IFREG | 0o644,
                uid: 0,
                gid: 0,
                size: 3,
                mtime: 0,
                mtime_nsec: 0,
                rdev: None,
                symlink_target: None,
                hardlink_target: None,
                selinux_context: Some("u:object_r:system_file:s0".into()),
                capabilities_hex: None,
                xattrs: vec![],
            },
        ];

        fs::write(
            cfg.join("system_fs_config"),
            "system 0 0 0755\nsystem/bin/existing 0 2000 0755 capabilities=0x0100000200000000\n",
        )
        .unwrap();
        fs::write(
            cfg.join("system_file_contexts"),
            "/system u:object_r:system_file:s0\n/system/bin/existing u:object_r:toolbox_exec:s0\n",
        )
        .unwrap();

        let out_img = work.join("rebuilt.img");
        build_erofs_from_manifest(
            "system", &cfg, &part_dir, &manifests, &out_img, "lz4", 1, None,
        )
        .unwrap();

        let f = File::open(&out_img).unwrap();
        let src = ImageSource::open(&f).unwrap();
        let reader = PartitionReader::from_whole_image(&src);
        let vol = ErofsVolume::open(&reader).unwrap();
        let rebuilt = vol.scan_manifests().unwrap();

        let ex = rebuilt.iter().find(|m| m.path == "bin/existing").unwrap();
        assert_eq!(ex.uid, 0);
        assert_eq!(ex.gid, 2000);
        assert_eq!(ex.mode & 0o7777, 0o755);
        assert_eq!(
            ex.selinux_context.as_deref(),
            Some("u:object_r:toolbox_exec:s0")
        );
        assert_eq!(ex.capabilities_hex.as_deref(), Some("0100000200000000"));

        let nt = rebuilt.iter().find(|m| m.path == "bin/newtool").unwrap();
        assert_eq!(nt.uid, 0);
        assert_eq!(nt.gid, 2000);
        assert_eq!(
            nt.selinux_context.as_deref(),
            Some("u:object_r:toolbox_exec:s0")
        );

        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn convert_ext4_erofs_f2fs_roundtrip() {
        let work = std::env::temp_dir().join(format!("opreker_convert_{}", std::process::id()));
        let _ = fs::remove_dir_all(&work);
        fs::create_dir_all(&work).unwrap();

        let entries = vec![ErofsBuildEntry {
            manifest: FileManifestEntry {
                path: "hello.txt".to_string(),
                nid: 0,
                mode: S_IFREG | 0o644,
                uid: 0,
                gid: 0,
                size: 13,
                mtime: 1,
                mtime_nsec: 0,
                rdev: None,
                symlink_target: None,
                hardlink_target: None,
                selinux_context: None,
                capabilities_hex: None,
                xattrs: vec![],
            },
            payload: ErofsPayload::Bytes(b"convert_works".to_vec()),
        }];

        let ext4_img = work.join("part.img");
        crate::ext4_build::build_ext4_image(&entries, "part", &ext4_img, None).unwrap();

        let erofs_img = work.join("part.erofs.img");
        run_convert_image(&ext4_img, "erofs", Some(&erofs_img), "lz4", None, false).unwrap();

        let f2fs_img = work.join("part.f2fs.img");
        run_convert_image(&erofs_img, "f2fs", Some(&f2fs_img), "lz4", None, false).unwrap();

        let ext4_back = work.join("part.back.img");
        run_convert_image(&f2fs_img, "ext4", Some(&ext4_back), "lz4", None, false).unwrap();

        let f = File::open(&ext4_back).unwrap();
        let src = ImageSource::open(&f).unwrap();
        assert_eq!(crate::format::detect_kind(&src).unwrap(), ImageKind::Ext4);
        let reader = PartitionReader::from_whole_image(&src);
        let vol = crate::ext4::Ext4Volume::open(&reader).unwrap();
        let verify_dir = work.join("verify");
        vol.extract_all("part", &verify_dir, false).unwrap();
        assert_eq!(
            fs::read(verify_dir.join("hello.txt")).unwrap(),
            b"convert_works"
        );

        let _ = fs::remove_dir_all(&work);
    }
}

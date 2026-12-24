use crate::baseline::{
    BaselineMetadata, PartitionBaseline, compute_partition_baseline, save_baseline_image_and_hash,
    sha256_file,
};
use crate::erofs::{ErofsVolume, FileManifestEntry};
use crate::ext4::Ext4Volume;
use crate::f2fs::F2fsVolume;
use crate::format::ImageKind;
use crate::lp::{
    LpMetadata, PartitionReader, extract_partition_raw, extract_partition_raw_with_hash,
    parse_lp_metadata,
};
use crate::sparse::ImageSource;
use anyhow::{Context, Result, bail};
use rayon::prelude::*;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Write};
use std::path::Path;
use std::time::Instant;
use tracing::{info, warn};

pub struct UnpackOptions<'a> {
    pub apply_xattrs: bool,
    pub jobs: Option<usize>,
    pub partitions: Option<&'a str>,
    pub verify_payload: bool,
    pub deep: bool,
    pub hash: bool,
}

pub fn run_unpack(
    image_path: &Path,
    out_opt: Option<&Path>,
    apply_xattrs: bool,
    jobs: Option<usize>,
    partitions: Option<&str>,
    verify_payload: bool,
    deep: bool,
) -> Result<()> {
    run_unpack_with_options(
        image_path,
        out_opt,
        UnpackOptions {
            apply_xattrs,
            jobs,
            partitions,
            verify_payload,
            deep,
            hash: false,
        },
    )
}

pub fn run_unpack_with_options(
    image_path: &Path,
    out_opt: Option<&Path>,
    options: UnpackOptions<'_>,
) -> Result<()> {
    let UnpackOptions {
        apply_xattrs,
        jobs,
        partitions,
        verify_payload,
        deep,
        hash,
    } = options;
    let total_t0 = Instant::now();

    if let Some(n) = jobs {
        rayon::ThreadPoolBuilder::new()
            .num_threads(n)
            .build_global()
            .context("failed to configure rayon thread pool")?;
    }

    let out_dir = match out_opt {
        Some(p) => p.to_path_buf(),
        None if image_path.is_dir() => image_path.to_path_buf(),
        None => {
            let stem = image_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("unpacked");
            image_path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(format!("{stem}_unpacked"))
        }
    };
    info!(
        image = %image_path.display(),
        out = %out_dir.display(),
        threads = rayon::current_num_threads(),
        "unpack.start"
    );
    let config_dir = out_dir.join("config");
    fs::create_dir_all(&config_dir)?;

    if image_path.is_dir() {
        if image_path
            .join("config")
            .join("super_layout.json")
            .is_file()
        {
            unpack_super_dir(image_path, &out_dir, &config_dir, apply_xattrs, hash)?;
        } else {
            unpack_image_dir(
                image_path,
                &out_dir,
                apply_xattrs,
                partitions,
                verify_payload,
                deep,
                hash,
            )?;
        }
        info!(
            out = %out_dir.display(),
            total_ms = total_t0.elapsed().as_millis(),
            "unpack.complete"
        );
        return Ok(());
    }

    let file = File::open(image_path)
        .with_context(|| format!("failed to open {}", image_path.display()))?;

    let t_sparse = Instant::now();
    let src = ImageSource::open(&file)?;
    info!(
        sparse = src.is_sparse(),
        chunks = src.chunk_count(),
        virtual_bytes = src.len(),
        elapsed_ms = t_sparse.elapsed().as_millis(),
        "image.indexed"
    );

    let kind = crate::format::detect_kind(&src)?;
    if kind == ImageKind::Payload {
        crate::payload::run_unpack_payload(
            image_path,
            &src,
            &out_dir,
            partitions,
            verify_payload,
            jobs,
        )?;
    } else if kind == ImageKind::Boot || kind == ImageKind::VendorBoot {
        let fmt = if kind == ImageKind::VendorBoot {
            "vendor_boot"
        } else {
            "boot"
        };
        crate::boot::unpack_boot_with_hash(image_path, &src, fmt, &out_dir, deep, hash)?;
    } else if kind == ImageKind::Dtbo {
        crate::dtbo::unpack_dtbo_with_hash(image_path, &src, &out_dir, hash)?;
    } else if kind == ImageKind::Logo {
        crate::logo::unpack_logo_with_hash(image_path, &src, &out_dir, hash)?;
    } else if kind == ImageKind::Amlogic {
        crate::amlogic::unpack_amlogic_with_hash(image_path, &src, &out_dir, hash)?;
    } else if kind == ImageKind::Rockchip {
        crate::rockchip::unpack_rockchip_with_hash(image_path, &src, &out_dir, hash)?;
    } else if kind == ImageKind::Romfs {
        crate::romfs::unpack_romfs_with_hash(image_path, &src, &out_dir, hash)?;
    } else if kind == ImageKind::Squashfs {
        crate::squashfs::unpack_squashfs(image_path, &src, &out_dir)?;
    } else if kind == ImageKind::Splash {
        crate::splash::unpack_splash(&src, &out_dir)?;
    } else if kind == ImageKind::Zip {
        crate::unzip::run_unzip(image_path, Some(&out_dir), None, false)?;
    } else if kind == ImageKind::SevenZ {
        crate::archive::unpack_7z(image_path, &out_dir)?;
    } else if kind == ImageKind::Tar {
        crate::archive::unpack_tar(image_path, &out_dir, false)?;
    } else if kind == ImageKind::TarGz {
        crate::archive::unpack_tar(image_path, &out_dir, true)?;
    } else if kind == ImageKind::Pac {
        crate::pac::unpack_pac(image_path, &src, &out_dir)?;
    } else if kind == ImageKind::Kdz {
        crate::kdz::unpack_kdz(image_path, &src, &out_dir)?;
    } else if kind == ImageKind::Dz {
        crate::kdz::unpack_dz(image_path, &src, &out_dir)?;
    } else if kind == ImageKind::Ozip {
        crate::ozip::unpack_ozip(image_path, &src, &out_dir)?;
    } else if kind == ImageKind::Ofp {
        crate::ofp::unpack_ofp(image_path, &src, &out_dir)?;
    } else if kind == ImageKind::Ops {
        crate::ofp::unpack_ops(image_path, &src, &out_dir)?;
    } else if kind == ImageKind::UpdateApp {
        crate::vendor_fmt::unpack_update_app(&src, &out_dir)?;
    } else if kind == ImageKind::Allwinner {
        crate::vendor_fmt::unpack_allwinner(&src, &out_dir)?;
    } else if kind == ImageKind::Nb0 {
        crate::vendor_fmt::unpack_nb0(&src, &out_dir)?;
    } else if kind == ImageKind::Gpt {
        crate::vendor_fmt::unpack_gpt(&src, &out_dir)?;
    } else if let Ok(lp_meta) = parse_lp_metadata(&src) {
        unpack_super(
            image_path,
            &out_dir,
            &config_dir,
            &src,
            &lp_meta,
            hash,
            jobs.unwrap_or(4),
        )?;
    } else {
        unpack_partition(image_path, &out_dir, &config_dir, &src, apply_xattrs, hash)?;
    }

    info!(
        out = %out_dir.display(),
        total_ms = total_t0.elapsed().as_millis(),
        "unpack.complete"
    );
    Ok(())
}

fn unpack_super(
    image_path: &Path,
    out_dir: &Path,
    config_dir: &Path,
    src: &ImageSource,
    lp_meta: &LpMetadata,
    hash: bool,
    max_writers: usize,
) -> Result<()> {
    let layout_path = config_dir.join("super_layout.json");
    src.advise_sequential();
    let layout_file = BufWriter::new(File::create(&layout_path)?);
    serde_json::to_writer_pretty(layout_file, lp_meta)?;

    let non_empty: Vec<_> = lp_meta
        .partitions
        .iter()
        .filter(|p| p.size_bytes > 0)
        .collect();
    // Pair large partitions across writer lanes so neither writer sits idle
    // behind a larger partition.
    let mut scheduled = non_empty.clone();
    scheduled.sort_by_key(|part| std::cmp::Reverse(part.size_bytes));
    info!(
        partitions = non_empty.len(),
        total_partitions = lp_meta.partitions.len(),
        "super.metadata.parsed"
    );

    let t_base = Instant::now();
    let baseline_img_path = config_dir.join(".baseline.img");
    // Bound competing streams independently of the CPU pool size. Two writers
    // can overlap writeback without launching one disk stream per CPU. Keep
    // the baseline pass separate from extraction.
    let writer_count = max_writers.clamp(1, 2);
    let mut lanes: Vec<Vec<_>> = vec![Vec::new(); writer_count];
    let mut lane_bytes = vec![0u64; writer_count];
    for &part in &scheduled {
        let lane = lane_bytes
            .iter()
            .enumerate()
            .min_by_key(|(_, bytes)| **bytes)
            .map(|(index, _)| index)
            .unwrap_or(0);
        lanes[lane].push(part);
        lane_bytes[lane] += part.size_bytes;
    }
    let extract_lane = |parts: &[&crate::lp::LpPartition]| -> Result<Vec<PartitionBaseline>> {
        let mut baselines = Vec::with_capacity(parts.len());
        for part in parts {
            let t_part = Instant::now();
            let part_img_path = out_dir.join(format!("{}.img", part.name));
            info!(
                partition = %part.name,
                size_mb = part.size_bytes / (1024 * 1024),
                out = %part_img_path.display(),
                "partition.extract.start"
            );
            let image_hash = if hash {
                Some(extract_partition_raw_with_hash(src, part, &part_img_path)?)
            } else {
                extract_partition_raw(src, part, &part_img_path)?;
                None
            };
            let pb = PartitionBaseline {
                name: part.name.clone(),
                dir_fingerprint: String::new(),
                manifest_sha256: String::new(),
                fs_config_sha256: String::new(),
                file_contexts_sha256: String::new(),
                image_sha256: image_hash,
                image_size: Some(part.size_bytes),
            };
            info!(
                partition = %part.name,
                size_mb = part.size_bytes / (1024 * 1024),
                elapsed_ms = t_part.elapsed().as_millis(),
                "partition.extracted"
            );
            baselines.push(pb);
        }
        Ok(baselines)
    };
    let results: Vec<Result<Vec<PartitionBaseline>>> =
        lanes.par_iter().map(|lane| extract_lane(lane)).collect();
    let mut part_baselines = Vec::with_capacity(non_empty.len());
    for lane in results {
        part_baselines.extend(lane?);
    }
    part_baselines.sort_by_key(|pb| {
        lp_meta
            .partitions
            .iter()
            .position(|part| part.name == pb.name)
            .unwrap_or(usize::MAX)
    });
    if !hash {
        return Ok(());
    }
    let (original_sha256, original_size) =
        save_baseline_image_and_hash(image_path, &baseline_img_path)?;
    let super_layout_sha256 = sha256_file(&layout_path)?;
    let baseline = BaselineMetadata {
        version: 1,
        original_sha256: original_sha256.clone(),
        original_size,
        original_is_sparse: src.is_sparse(),
        is_super: true,
        baseline_image_relpath: "config/.baseline.img".to_string(),
        super_layout_sha256: Some(super_layout_sha256),
        partitions: part_baselines,
    };
    let baseline_file = BufWriter::new(File::create(config_dir.join("baseline.json"))?);
    serde_json::to_writer_pretty(baseline_file, &baseline)?;
    info!(
        sha256 = %original_sha256,
        elapsed_ms = t_base.elapsed().as_millis(),
        "baseline.recorded"
    );
    Ok(())
}

fn unpack_image_dir(
    dir: &Path,
    out_dir: &Path,
    apply_xattrs: bool,
    partitions: Option<&str>,
    verify_payload: bool,
    deep: bool,
    hash: bool,
) -> Result<()> {
    let filter: Option<std::collections::HashSet<String>> = partitions.map(|raw| {
        raw.split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    });

    let mut images: Vec<(String, std::path::PathBuf)> = Vec::new();
    for entry in fs::read_dir(dir).with_context(|| format!("failed to read {}", dir.display()))? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if ext != "img" && ext != "bin" {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if let Some(ref f) = filter
            && !f.contains(stem)
        {
            continue;
        }
        images.push((stem.to_string(), path));
    }
    images.sort_by(|a, b| a.0.cmp(&b.0));

    if images.is_empty() {
        bail!("no .img or .bin files found in {}", dir.display());
    }

    info!(
        dir = %dir.display(),
        images = images.len(),
        "dir.unpack.discovered"
    );

    let unpacked = std::sync::atomic::AtomicUsize::new(0);
    let skipped = std::sync::atomic::AtomicUsize::new(0);

    images.par_iter().try_for_each(|(name, img_path)| {
        let file = File::open(img_path)
            .with_context(|| format!("failed to open {}", img_path.display()))?;
        let src = ImageSource::open(&file)?;
        let kind = crate::format::detect_kind(&src)?;
        let unpackable = matches!(
            kind,
            ImageKind::Super
                | ImageKind::Erofs
                | ImageKind::Ext4
                | ImageKind::F2fs
                | ImageKind::Boot
                | ImageKind::VendorBoot
                | ImageKind::Dtbo
                | ImageKind::Logo
                | ImageKind::Splash
                | ImageKind::Squashfs
                | ImageKind::Romfs
                | ImageKind::Payload
                | ImageKind::Amlogic
                | ImageKind::Rockchip
                | ImageKind::Kdz
                | ImageKind::Dz
                | ImageKind::Pac
                | ImageKind::Ofp
                | ImageKind::Ops
                | ImageKind::Ozip
                | ImageKind::UpdateApp
                | ImageKind::Allwinner
                | ImageKind::Nb0
                | ImageKind::Gpt
        );
        if !unpackable {
            info!(
                partition = %name,
                kind = kind.as_str(),
                "dir.unpack.skipped"
            );
            skipped.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return Ok::<(), anyhow::Error>(());
        }
        let target_out = out_dir.join(name);
        info!(
            partition = %name,
            kind = kind.as_str(),
            out = %target_out.display(),
            "dir.unpack.item.start"
        );
        run_unpack_with_options(
            img_path,
            Some(&target_out),
            UnpackOptions {
                apply_xattrs,
                jobs: None,
                partitions: None,
                verify_payload,
                deep,
                hash,
            },
        )?;
        unpacked.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    })?;

    info!(
        unpacked = unpacked.load(std::sync::atomic::Ordering::Relaxed),
        skipped = skipped.load(std::sync::atomic::Ordering::Relaxed),
        out = %out_dir.display(),
        "dir.unpack.complete"
    );
    Ok(())
}

fn unpack_super_dir(
    super_dir: &Path,
    out_dir: &Path,
    out_config_dir: &Path,
    apply_xattrs: bool,
    hash: bool,
) -> Result<()> {
    let src_config_dir = super_dir.join("config");
    let src_layout_path = src_config_dir.join("super_layout.json");
    if !src_layout_path.is_file() {
        bail!(
            "missing {}; expected an unpacked super directory",
            src_layout_path.display()
        );
    }

    let layout_file = BufReader::new(
        File::open(&src_layout_path)
            .with_context(|| format!("failed to open {}", src_layout_path.display()))?,
    );
    let lp_meta: LpMetadata = serde_json::from_reader(layout_file)
        .with_context(|| format!("failed to parse {}", src_layout_path.display()))?;

    let out_layout_path = out_config_dir.join("super_layout.json");
    if out_dir != super_dir && !out_layout_path.exists() {
        fs::copy(&src_layout_path, &out_layout_path)?;
    }

    let candidates: Vec<_> = lp_meta
        .partitions
        .iter()
        .filter(|p| p.size_bytes > 0 && super_dir.join(format!("{}.img", p.name)).is_file())
        .collect();
    if candidates.is_empty() {
        bail!("no partition .img files found in {}", super_dir.display());
    }

    info!(
        partitions = candidates.len(),
        "super_dir.partitions.discovered"
    );

    let unpacked_baselines: Vec<PartitionBaseline> = candidates
        .par_iter()
        .filter_map(|part| {
            let t_part = Instant::now();
            let part_img = super_dir.join(format!("{}.img", part.name));
            let res = (|| -> Result<Option<PartitionBaseline>> {
                let file = File::open(&part_img)
                    .with_context(|| format!("failed to open {}", part_img.display()))?;
                let src = ImageSource::open(&file)?;
                let reader = PartitionReader::from_whole_image(&src);
                let kind = crate::format::detect_kind(&src)?;
                let part_out = out_dir.join(&part.name);
                let manifests = if kind == ImageKind::Ext4 {
                    let vol = Ext4Volume::open(&reader)?;
                    fs::write(
                        out_config_dir.join(format!("ext4_{}.json", part.name)),
                        crate::ext4::unpack_metadata(&vol)?,
                    )?;
                    info!(partition = %part.name, "partition.unpack.start");
                    vol.extract_all(&part.name, &part_out, apply_xattrs)?
                } else if kind == ImageKind::F2fs {
                    let vol = F2fsVolume::open(&reader)?;
                    fs::write(
                        out_config_dir.join(format!("f2fs_{}.json", part.name)),
                        "{}\n",
                    )?;
                    info!(partition = %part.name, "partition.unpack.start");
                    vol.extract_all(&part.name, &part_out)?
                } else {
                    let vol = match ErofsVolume::open(&reader) {
                        Ok(v) => v,
                        Err(err) => {
                            warn!(
                                partition = %part.name,
                                error = %err,
                                "partition.unpack.skipped_non_erofs"
                            );
                            return Ok(None);
                        }
                    };
                    info!(partition = %part.name, "partition.unpack.start");
                    vol.extract_all(&part.name, &part_out, apply_xattrs)?
                };
                let count = manifests.len();
                write_partition_metadata(out_config_dir, &part.name, &manifests)?;
                let pb = if hash {
                    Some(compute_partition_baseline(
                        out_config_dir,
                        &part_out,
                        &part.name,
                    )?)
                } else {
                    None
                };
                info!(
                    partition = %part.name,
                    entries = count,
                    elapsed_ms = t_part.elapsed().as_millis(),
                    "partition.unpacked"
                );
                Ok(pb)
            })();
            res.transpose()
        })
        .collect::<Result<Vec<_>>>()?;

    let baseline_path = out_config_dir.join("baseline.json");
    if hash && baseline_path.is_file() {
        let mut baseline: BaselineMetadata = serde_json::from_reader(BufReader::new(
            File::open(&baseline_path)
                .with_context(|| format!("failed to open {}", baseline_path.display()))?,
        ))?;
        let mut updated: HashMap<String, PartitionBaseline> = unpacked_baselines
            .into_iter()
            .map(|pb| (pb.name.clone(), pb))
            .collect();
        for existing in &mut baseline.partitions {
            if let Some(pb) = updated.remove(&existing.name) {
                existing.dir_fingerprint = pb.dir_fingerprint;
                existing.manifest_sha256 = pb.manifest_sha256;
                existing.fs_config_sha256 = pb.fs_config_sha256;
                existing.file_contexts_sha256 = pb.file_contexts_sha256;
            }
        }
        let baseline_file = BufWriter::new(File::create(&baseline_path)?);
        serde_json::to_writer_pretty(baseline_file, &baseline)?;
    }

    Ok(())
}

fn unpack_partition(
    image_path: &Path,
    out_dir: &Path,
    config_dir: &Path,
    src: &ImageSource,
    apply_xattrs: bool,
    hash: bool,
) -> Result<()> {
    let t_part = Instant::now();
    let reader = PartitionReader::from_whole_image(src);
    let part_name = image_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("partition");
    let kind = crate::format::detect_kind(src)?;
    let part_out = out_dir.join(part_name);
    let manifests = if kind == ImageKind::Ext4 {
        let vol = Ext4Volume::open(&reader)?;
        fs::write(
            config_dir.join("ext4.json"),
            crate::ext4::unpack_metadata(&vol)?,
        )?;
        info!(partition = part_name, "partition.unpack.start");
        vol.extract_all(part_name, &part_out, apply_xattrs)?
    } else if kind == ImageKind::F2fs {
        let vol = F2fsVolume::open(&reader)?;
        fs::write(config_dir.join("f2fs.json"), "{}\n")?;
        info!(partition = part_name, "partition.unpack.start");
        vol.extract_all(part_name, &part_out)?
    } else {
        let vol = ErofsVolume::open(&reader)?;
        info!(partition = part_name, "partition.unpack.start");
        vol.extract_all(part_name, &part_out, apply_xattrs)?
    };
    let count = manifests.len();
    write_partition_metadata(config_dir, part_name, &manifests)?;
    if !hash {
        return Ok(());
    }
    let pb = compute_partition_baseline(config_dir, &part_out, part_name)?;
    let baseline_img_path = config_dir.join(".baseline.img");
    let (original_sha256, original_size) =
        save_baseline_image_and_hash(image_path, &baseline_img_path)?;
    let baseline = BaselineMetadata {
        version: 1,
        original_sha256: original_sha256.clone(),
        original_size,
        original_is_sparse: src.is_sparse(),
        is_super: false,
        baseline_image_relpath: "config/.baseline.img".to_string(),
        super_layout_sha256: None,
        partitions: vec![pb],
    };
    let baseline_file = BufWriter::new(File::create(config_dir.join("baseline.json"))?);
    serde_json::to_writer_pretty(baseline_file, &baseline)?;
    info!(
        partition = part_name,
        entries = count,
        sha256 = %original_sha256,
        elapsed_ms = t_part.elapsed().as_millis(),
        "partition.unpacked"
    );
    Ok(())
}

fn write_partition_metadata(
    config_dir: &Path,
    part_name: &str,
    manifests: &[FileManifestEntry],
) -> Result<()> {
    let fs_cfg_path = config_dir.join(format!("{part_name}_fs_config"));
    let fc_path = config_dir.join(format!("{part_name}_file_contexts"));
    let json_path = config_dir.join(format!("{part_name}_manifest.json"));

    let mut fs_cfg = BufWriter::new(File::create(fs_cfg_path)?);
    let mut fc = BufWriter::new(File::create(fc_path)?);

    for m in manifests {
        let rel = if m.path.is_empty() {
            part_name.to_string()
        } else {
            format!("{part_name}/{}", m.path)
        };
        let perm = m.mode & 0o7777;
        if let Some(cap) = &m.capabilities_hex {
            writeln!(
                fs_cfg,
                "{rel} {} {} {perm:04o} capabilities=0x{cap}",
                m.uid, m.gid
            )?;
        } else {
            writeln!(fs_cfg, "{rel} {} {} {perm:04o}", m.uid, m.gid)?;
        }

        if let Some(ctx) = &m.selinux_context {
            let escaped = escape_file_context_path(&rel);
            writeln!(fc, "/{escaped} {ctx}")?;
        }
    }
    fs_cfg.flush()?;
    fc.flush()?;

    let json_file = BufWriter::new(File::create(json_path)?);
    serde_json::to_writer(json_file, manifests)?;
    Ok(())
}

fn escape_file_context_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len() + 8);
    for ch in path.chars() {
        match ch {
            '.' | '+' | '*' | '?' | '[' | ']' | '(' | ')' | '{' | '}' | '^' | '$' | '|' | '\\' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

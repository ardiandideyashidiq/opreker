use crate::format::{ImageKind, detect_kind};
use crate::port::parse_props;
use crate::sparse::ImageSource;
use anyhow::{Context, Result};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use tracing::info;

fn collect_all_files(root: &Path, dir: &Path, out: &mut Vec<String>) -> Result<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let ftype = entry.file_type()?;
        if ftype.is_dir() {
            collect_all_files(root, &path, out)?;
        } else {
            out.push(rel);
        }
    }
    Ok(())
}

fn collect_device_info(root: &Path) -> BTreeMap<String, String> {
    let mut info_map = BTreeMap::new();
    let keys = [
        "ro.product.brand",
        "ro.product.manufacturer",
        "ro.product.model",
        "ro.product.device",
        "ro.product.name",
        "ro.build.version.release",
        "ro.build.version.sdk",
        "ro.build.version.security_patch",
        "ro.build.fingerprint",
        "ro.build.display.id",
        "ro.board.platform",
    ];
    let mut prop_files = Vec::new();
    collect_prop_files(root, &mut prop_files);
    for p in prop_files {
        if let Ok(text) = fs::read_to_string(&p) {
            let props = parse_props(&text);
            for &k in &keys {
                if !info_map.contains_key(k)
                    && let Some(v) = props.get(k)
                {
                    info_map.insert(k.to_string(), v.clone());
                }
            }
        }
    }
    info_map
}

fn collect_prop_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_prop_files(&p, out);
        } else if p.file_name().and_then(|s| s.to_str()) == Some("build.prop") {
            out.push(p);
        }
    }
}

/// One-shot firmware dump pipeline: unpacks archive/payload/super/sdat, extracts partitions,
/// and emits `device_info.json` + `all_files.txt`.
pub fn run_dump(
    input: &Path,
    out_opt: Option<&Path>,
    resume: bool,
    jobs: Option<usize>,
) -> Result<PathBuf> {
    run_dump_with_hash(input, out_opt, resume, jobs, false)
}

pub fn run_dump_with_hash(
    input: &Path,
    out_opt: Option<&Path>,
    resume: bool,
    jobs: Option<usize>,
    hash: bool,
) -> Result<PathBuf> {
    let unpack = |input: &Path, out: &Path, jobs| {
        super::unpack::run_unpack_with_options(
            input,
            Some(out),
            super::unpack::UnpackOptions {
                apply_xattrs: false,
                jobs,
                partitions: None,
                verify_payload: true,
                deep: true,
                hash,
            },
        )
    };
    let out_dir = match out_opt {
        Some(p) => p.to_path_buf(),
        None => {
            let stem = input.file_stem().and_then(|s| s.to_str()).unwrap_or("dump");
            input
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(format!("{stem}_dump"))
        }
    };
    fs::create_dir_all(&out_dir)?;

    let stage_dir = out_dir.join("_stage");
    if !resume || !stage_dir.is_dir() {
        fs::create_dir_all(&stage_dir)?;
        if input.is_file() {
            unpack(input, &stage_dir, jobs)?;
        }
    }

    // Convert any *.transfer.list + *.new.dat(.br|.xz) found in stage_dir.
    if let Ok(rd) = fs::read_dir(&stage_dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if let Some(name) = p.file_name().and_then(|s| s.to_str())
                && let Some(part) = name.strip_suffix(".transfer.list")
            {
                for ext in ["new.dat.br", "new.dat.xz", "new.dat"] {
                    let dat = stage_dir.join(format!("{part}.{ext}"));
                    if dat.is_file() {
                        let raw_img = stage_dir.join(format!("{part}.img"));
                        if !resume || !raw_img.is_file() {
                            let _ = crate::sdat::run_sdat2img(&p, &dat, Some(&raw_img));
                        }
                        break;
                    }
                }
            }
        }
    }

    // Unpack payload.bin or super.img if present in stage_dir.
    for container in ["payload.bin", "super.img"] {
        let cpath = stage_dir.join(container);
        if cpath.is_file() {
            let _ = unpack(&cpath, &out_dir, None);
        }
    }

    // Unpack any filesystem/boot images directly in stage_dir into out_dir/<stem>.
    if let Ok(rd) = fs::read_dir(&stage_dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if !p.is_file() || p.extension().and_then(|e| e.to_str()) != Some("img") {
                continue;
            }
            let Ok(f) = File::open(&p) else { continue };
            let Ok(src) = ImageSource::open(&f) else {
                continue;
            };
            let Ok(kind) = detect_kind(&src) else {
                continue;
            };
            if matches!(
                kind,
                ImageKind::Erofs
                    | ImageKind::Ext4
                    | ImageKind::F2fs
                    | ImageKind::Boot
                    | ImageKind::VendorBoot
            ) {
                let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("part");
                let part_out = out_dir.join(stem);
                if !resume || !part_out.is_dir() {
                    let _ = unpack(&p, &part_out, None);
                }
            }
        }
    }

    // Generate all_files.txt and device_info.json.
    let mut all_files = Vec::new();
    collect_all_files(&out_dir, &out_dir, &mut all_files)?;
    fs::write(out_dir.join("all_files.txt"), all_files.join("\n") + "\n")
        .with_context(|| format!("failed to write all_files.txt in {}", out_dir.display()))?;

    let device_info = collect_device_info(&out_dir);
    fs::write(
        out_dir.join("device_info.json"),
        serde_json::to_vec_pretty(&device_info)?,
    )?;

    info!(
        files = all_files.len(),
        props = device_info.len(),
        out = %out_dir.display(),
        "dump.complete"
    );
    Ok(out_dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::erofs::FileManifestEntry;
    use crate::erofs_build::{ErofsBuildEntry, ErofsPayload};
    use crate::util::posix::S_IFREG;

    #[test]
    fn dump_extracts_ext4_partition_and_emits_device_info() {
        let work = crate::util::temp::TempDir::new("opreker_dump_test").unwrap();
        let img = work.path().join("system.img");
        let entries = vec![ErofsBuildEntry {
            manifest: FileManifestEntry {
                path: "build.prop".to_string(),
                nid: 0,
                mode: S_IFREG | 0o644,
                uid: 0,
                gid: 0,
                size: 40,
                mtime: 1,
                mtime_nsec: 0,
                rdev: None,
                symlink_target: None,
                hardlink_target: None,
                selinux_context: None,
                capabilities_hex: None,
                xattrs: vec![],
            },
            payload: ErofsPayload::Bytes(
                b"ro.product.brand=Opreker\nro.product.model=TestPhone\n".to_vec(),
            ),
        }];
        crate::ext4_build::build_ext4_image(&entries, "system", &img, None).unwrap();

        let out = work.path().join("dump_out");
        run_dump(&img, Some(&out), false, None).unwrap();
        let dev_json: serde_json::Value =
            serde_json::from_slice(&fs::read(out.join("device_info.json")).unwrap()).unwrap();
        assert_eq!(dev_json["ro.product.brand"], "Opreker");
        assert_eq!(dev_json["ro.product.model"], "TestPhone");
        let all_files = fs::read_to_string(out.join("all_files.txt")).unwrap();
        assert!(all_files.contains("build.prop"));
    }
}

use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use tracing::info;

/// Standard OPLUS modular partitions (ColorOS / OxygenOS / RealmeUI).
pub const OPLUS_MY_PARTITIONS: &[&str] = &[
    "my_stock",
    "my_product",
    "my_region",
    "my_bigball",
    "my_manifest",
    "my_heytap",
    "my_carrier",
    "my_engineering",
    "my_company",
    "my_preload",
];

/// Hardware-specific build.prop prefixes that commonly break cross-device / GSI boots.
const CONFLICTING_PROP_PREFIXES: &[&str] = &[
    "persist.sys.force_sw_gles=",
    "dalvik.vm.heapsize=",
    "ro.sf.lcd_density=",
    "ro.oplus.sys.unirender.composeuni.enable=",
    "persist.sys.unirender.composeuni.enable=",
    "persist.sys.altair.composeuni.enable=",
    "ro.display.underscreen.lightsensor.",
    "ro.oplus.haptic.lra_",
    "ro.audio.spatializer_type=",
    "ro.audio.ihaladaptervendorextension_enabled=",
    "ro.oplus.audio.effect.type=",
    "ro.oplus.audio.product.para=",
    "ro.oplus.audio.holo_audio_version=",
    "ro.oplus.audio.support.stepless_volume=",
    "ro.oplus.audio.aidl_volume=",
];

/// OPLUS XML permission feature flags that break haptics/display/VRR on generic targets.
const DISABLE_OPLUS_FEATURES: &[(&str, &[&str])] = &[
    (
        "etc/permissions/oplus.product.display_features.xml",
        &[
            "oplus.software.display.origin_roundcorner_support",
            "oplus.software.display.screen_select",
        ],
    ),
    (
        "etc/permissions/oplus.feature.android.xml",
        &[
            "oplus.software.vibrator_qcom_lmvibrator",
            "oplus.software.vibrator_lmvibrator",
            "oplus.software.vibrator_richctap",
            "oplus.hardware.vibrator_oplus_v1",
            "oplus.software.vibration_keyboard_convert",
            "oplus.hardware.vibrator_xlinear_type",
            "oplus.hardware.vibrator_style_switch",
            "oplus.software.vibrator_luxunvibrator",
        ],
    ),
    (
        "etc/permissions/com.oppo.features_allnet_android.xml",
        &["oplus.software.vibrator_qcom_lmvibrator"],
    ),
    (
        "etc/permissions/oplus.product.feature_multimedia_unique.xml",
        &[
            "oplus.software.audio.haptic_channel_support",
            "oplus.software.haptic_vibrator_v1.support",
            "oplus.software.video.sr_support",
            "oplus.software.video.osie_support",
        ],
    ),
    (
        "etc/permissions/oplus.product.feature_video_unique.xml",
        &[
            "oplus.software.video.sr_support",
            "oplus.software.video.osie_support",
        ],
    ),
];

#[derive(Debug, Clone, Serialize)]
pub struct RomIdentity {
    pub vendor: String,
    pub display_name: String,
    pub version: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MergeOplusReport {
    pub target: PathBuf,
    pub merged_partitions: Vec<String>,
    pub files_copied: usize,
    pub props_merged: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct CleanVendorReport {
    pub target: PathBuf,
    pub prop_files_cleaned: usize,
    pub prop_lines_removed: usize,
    pub xml_files_patched: usize,
    pub features_disabled: usize,
}

/// Detects the Android ROM flavor and display name from `build.prop` files under `root`.
pub fn detect_rom_identity(root: &Path) -> RomIdentity {
    let mut props = BTreeMap::new();
    for rel in [
        "build.prop",
        "system/build.prop",
        "system/system/build.prop",
        "product/etc/build.prop",
        "my_product/build.prop",
        "my_manifest/build.prop",
    ] {
        let p = root.join(rel);
        if let Ok(text) = fs::read_to_string(&p) {
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                if let Some((k, v)) = line.split_once('=') {
                    props
                        .entry(k.trim().to_string())
                        .or_insert_with(|| v.trim().to_string());
                }
            }
        }
    }

    if let Some(v) = props.get("ro.build.version.oplusrom") {
        let ver = v.split('V').nth(1).unwrap_or(v).to_string();
        let brand = props
            .get("ro.product.brand")
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        let (vendor, name) = if brand.contains("oneplus") {
            ("oxygenos", format!("OxygenOS [{ver}]"))
        } else if brand.contains("realme") {
            ("realmeui", format!("RealmeUI [{ver}]"))
        } else {
            ("coloros", format!("ColorOS [{ver}]"))
        };
        return RomIdentity {
            vendor: vendor.to_string(),
            display_name: name,
            version: Some(ver),
        };
    }

    if let Some(v) = props.get("ro.mi.os.version.name") {
        return RomIdentity {
            vendor: "hyperos".to_string(),
            display_name: format!("HyperOS [{v}]"),
            version: Some(v.clone()),
        };
    }
    if let Some(v) = props.get("ro.miui.ui.version.name") {
        return RomIdentity {
            vendor: "miui".to_string(),
            display_name: format!("MIUI [{v}]"),
            version: Some(v.clone()),
        };
    }
    if let Some(v) = props.get("ro.build.version.oneui") {
        return RomIdentity {
            vendor: "samsung".to_string(),
            display_name: format!("OneUI [{v}]"),
            version: Some(v.clone()),
        };
    }
    if let Some(v) = props.get("ro.nothing.version.id") {
        return RomIdentity {
            vendor: "nothing".to_string(),
            display_name: format!("NothingOS [{v}]"),
            version: Some(v.clone()),
        };
    }
    if let Some(v) = props.get("ro.build.version.emui") {
        return RomIdentity {
            vendor: "huawei".to_string(),
            display_name: format!("EMUI [{v}]"),
            version: Some(v.clone()),
        };
    }
    if let Some(v) = props.get("ro.com.zui.version") {
        return RomIdentity {
            vendor: "lenovo".to_string(),
            display_name: format!("ZUI [{v}]"),
            version: Some(v.clone()),
        };
    }
    if let Some(v) = props.get("ro.build.MiFavor_version") {
        return RomIdentity {
            vendor: "zte".to_string(),
            display_name: format!("MyOS [{v}]"),
            version: Some(v.clone()),
        };
    }
    if props
        .get("ro.product.manufacturer")
        .is_some_and(|m| m.eq_ignore_ascii_case("Google"))
    {
        let ver = props.get("ro.build.version.release").cloned();
        return RomIdentity {
            vendor: "google".to_string(),
            display_name: format!("Pixel [{}]", ver.as_deref().unwrap_or("AOSP")),
            version: ver,
        };
    }

    let ver = props.get("ro.build.version.release").cloned();
    RomIdentity {
        vendor: "aosp".to_string(),
        display_name: format!("Android [{}]", ver.as_deref().unwrap_or("unknown")),
        version: ver,
    }
}

fn copy_tree_merging(src: &Path, dst: &Path, skip_root_prop: bool) -> Result<usize> {
    let mut copied = 0usize;
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src).with_context(|| format!("failed to read {}", src.display()))? {
        let entry = entry?;
        let name = entry.file_name();
        if skip_root_prop && name == "build.prop" {
            continue;
        }
        let sp = entry.path();
        let dp = dst.join(&name);
        let meta = fs::symlink_metadata(&sp)?;
        if meta.file_type().is_symlink() {
            let target = fs::read_link(&sp)?;
            let _ = fs::remove_file(&dp);
            crate::util::posix::symlink_file_or_dir(&target, &dp)?;
            copied += 1;
        } else if meta.is_dir() {
            copied += copy_tree_merging(&sp, &dp, false)?;
        } else if meta.is_file() {
            if let Some(parent) = dp.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(&sp, &dp)?;
            let _ = fs::set_permissions(&dp, meta.permissions());
            copied += 1;
        }
    }
    Ok(copied)
}

fn merge_build_prop(src_prop: &Path, dst_prop: &Path) -> Result<usize> {
    if !src_prop.is_file() {
        return Ok(0);
    }
    let src_text = fs::read_to_string(src_prop)?;
    let existing_text = if dst_prop.is_file() {
        fs::read_to_string(dst_prop)?
    } else {
        String::new()
    };
    let mut existing_keys: BTreeSet<String> = existing_text
        .lines()
        .filter_map(|l| l.trim().split_once('=').map(|(k, _)| k.trim().to_string()))
        .collect();

    let mut additions = Vec::new();
    for line in src_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, _)) = trimmed.split_once('=') {
            let key = k.trim().to_string();
            if existing_keys.insert(key) {
                additions.push(trimmed.to_string());
            }
        }
    }
    if additions.is_empty() {
        return Ok(0);
    }
    let mut out = existing_text;
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    for line in &additions {
        out.push_str(line);
        out.push('\n');
    }
    if let Some(parent) = dst_prop.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(dst_prop, out)?;
    Ok(additions.len())
}

/// Merges unpacked OPLUS `my_*` partition directories into `target_dir` (e.g. `system` or `product`).
pub fn run_merge_oplus(
    source_root: &Path,
    target_dir: &Path,
    partitions: Option<&[String]>,
) -> Result<MergeOplusReport> {
    if !source_root.is_dir() {
        bail!("source root {} is not a directory", source_root.display());
    }
    fs::create_dir_all(target_dir)?;

    let list: Vec<String> = match partitions {
        Some(custom) if !custom.is_empty() => custom.to_vec(),
        _ => OPLUS_MY_PARTITIONS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
    };

    let dst_prop = target_dir.join("build.prop");
    let mut merged_partitions = Vec::new();
    let mut files_copied = 0usize;
    let mut props_merged = 0usize;

    for part in list {
        let candidate = source_root.join(&part);
        let part_dir = if candidate.join(&part).is_dir() {
            candidate.join(&part)
        } else if candidate.is_dir() {
            candidate
        } else {
            continue;
        };

        let copied = copy_tree_merging(&part_dir, target_dir, true)?;
        let props = merge_build_prop(&part_dir.join("build.prop"), &dst_prop)?;
        info!(
            partition = %part,
            files_copied = copied,
            props_merged = props,
            "merge_oplus.partition.done"
        );
        files_copied += copied;
        props_merged += props;
        merged_partitions.push(part);
    }

    if merged_partitions.is_empty() {
        bail!(
            "no OPLUS my_* partition directories found under {}",
            source_root.display()
        );
    }

    Ok(MergeOplusReport {
        target: target_dir.to_path_buf(),
        merged_partitions,
        files_copied,
        props_merged,
    })
}

/// Strips conflicting vendor props and disables hardware-specific OPLUS XML features under `target_dir`.
pub fn run_clean_vendor(target_dir: &Path) -> Result<CleanVendorReport> {
    if !target_dir.is_dir() {
        bail!("target {} is not a directory", target_dir.display());
    }

    let mut prop_files_cleaned = 0usize;
    let mut prop_lines_removed = 0usize;
    let mut xml_files_patched = 0usize;
    let mut features_disabled = 0usize;

    // 1. Strip conflicting build.prop keys
    for rel in [
        "build.prop",
        "etc/build.prop",
        "system/build.prop",
        "product/etc/build.prop",
    ] {
        let p = target_dir.join(rel);
        if !p.is_file() {
            continue;
        }
        let text = fs::read_to_string(&p)?;
        let mut kept = Vec::new();
        let mut removed = 0usize;
        for line in text.lines() {
            let trimmed = line.trim();
            if CONFLICTING_PROP_PREFIXES
                .iter()
                .any(|pfx| trimmed.starts_with(pfx))
            {
                removed += 1;
            } else {
                kept.push(line);
            }
        }
        if removed > 0 {
            let mut out = kept.join("\n");
            out.push('\n');
            fs::write(&p, out)?;
            prop_files_cleaned += 1;
            prop_lines_removed += removed;
        }
    }

    // 2. Disable conflicting XML permission features
    for (rel, features) in DISABLE_OPLUS_FEATURES {
        let p = target_dir.join(rel);
        if !p.is_file() {
            continue;
        }
        let text = fs::read_to_string(&p)?;
        let mut kept = Vec::new();
        let mut disabled = 0usize;
        for line in text.lines() {
            if features.iter().any(|f| line.contains(f)) {
                disabled += 1;
            } else {
                kept.push(line);
            }
        }
        if disabled > 0 {
            let mut out = kept.join("\n");
            out.push('\n');
            fs::write(&p, out)?;
            xml_files_patched += 1;
            features_disabled += disabled;
        }
    }

    info!(
        target = %target_dir.display(),
        prop_files_cleaned,
        prop_lines_removed,
        xml_files_patched,
        features_disabled,
        "clean_vendor.done"
    );

    Ok(CleanVendorReport {
        target: target_dir.to_path_buf(),
        prop_files_cleaned,
        prop_lines_removed,
        xml_files_patched,
        features_disabled,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::temp::TempDir;

    #[test]
    fn detect_rom_identity_recognizes_coloros() {
        let td = TempDir::new("rom_id").unwrap();
        fs::write(
            td.path().join("build.prop"),
            "ro.product.brand=OPPO\nro.build.version.oplusrom=V16.0.0\n",
        )
        .unwrap();
        let id = detect_rom_identity(td.path());
        assert_eq!(id.vendor, "coloros");
        assert_eq!(id.display_name, "ColorOS [16.0.0]");
    }

    #[test]
    fn merge_oplus_and_clean_vendor_roundtrip() {
        let td = TempDir::new("merge_oplus").unwrap();
        let src = td.path().join("src");
        let dst = td.path().join("merged");
        fs::create_dir_all(src.join("my_product/etc/permissions")).unwrap();
        fs::write(
            src.join("my_product/build.prop"),
            "ro.sf.lcd_density=480\nro.custom.keep=1\n",
        )
        .unwrap();
        fs::write(
            src.join("my_product/etc/permissions/oplus.feature.android.xml"),
            "<permissions>\n  <feature name=\"oplus.software.vibrator_lmvibrator\" />\n  <feature name=\"oplus.keep.me\" />\n</permissions>\n",
        )
        .unwrap();

        let m = run_merge_oplus(&src, &dst, None).unwrap();
        assert_eq!(m.merged_partitions, vec!["my_product"]);
        assert_eq!(m.props_merged, 2);

        let c = run_clean_vendor(&dst).unwrap();
        assert_eq!(c.prop_lines_removed, 1);
        assert_eq!(c.features_disabled, 1);
        let prop = fs::read_to_string(dst.join("build.prop")).unwrap();
        assert!(prop.contains("ro.custom.keep=1"));
        assert!(!prop.contains("ro.sf.lcd_density"));
    }
}

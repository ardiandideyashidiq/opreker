use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};
use tracing::info;

const AVB_PREFIXES: &[&str] = &["avb=", "avb_keys="];
const AVB_EXACT: &[&str] = &["avb", "verify"];

const ENCRYPT_PREFIXES: &[&str] = &[
    "fileencryption=",
    "metadata_encryption=",
    "keydirectory=",
    "encryptable=",
];
const ENCRYPT_EXACT: &[&str] = &[
    "forceencrypt",
    "forcecrypt",
    "fsverity",
    "latemount",
    "inlinecrypt",
    "forcefdeorfbe",
    "wrappedkey",
    "encryptable",
];

#[derive(Debug, Default, Clone, serde::Serialize)]
pub struct FstabPatchReport {
    pub files_scanned: usize,
    pub files_modified: Vec<PathBuf>,
    pub lines_modified: usize,
}

/// Recursively finds fstab files under `target` (or returns `target` if it is a file).
pub fn find_fstab_files(target: &Path) -> Result<Vec<PathBuf>> {
    if target.is_file() {
        return Ok(vec![target.to_path_buf()]);
    }
    let mut out = Vec::new();
    collect_fstab_files(target, &mut out)?;
    out.sort();
    Ok(out)
}

fn collect_fstab_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    let entries =
        fs::read_dir(dir).with_context(|| format!("failed to read directory {}", dir.display()))?;
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let ftype = entry.file_type()?;
        if ftype.is_symlink() {
            continue;
        }
        if ftype.is_dir() {
            if name_str == "config" || name_str.starts_with(".opreker_") {
                continue;
            }
            collect_fstab_files(&path, out)?;
        } else if ftype.is_file() && name_str.to_ascii_lowercase().contains("fstab") {
            out.push(path);
        }
    }
    Ok(())
}

fn should_remove_flag(flag: &str, disable_avb: bool, disable_encrypt: bool) -> bool {
    let lower = flag.to_ascii_lowercase();
    if disable_avb
        && (AVB_EXACT.contains(&lower.as_str())
            || AVB_PREFIXES.iter().any(|p| lower.starts_with(p)))
    {
        return true;
    }
    if disable_encrypt
        && (ENCRYPT_EXACT.contains(&lower.as_str())
            || ENCRYPT_PREFIXES.iter().any(|p| lower.starts_with(p)))
    {
        return true;
    }
    false
}

fn clean_flag_group(group: &str, disable_avb: bool, disable_encrypt: bool) -> (String, bool) {
    let mut kept = Vec::new();
    let mut modified = false;
    for raw in group.split(',') {
        let token = raw.trim();
        if token.is_empty() {
            continue;
        }
        if should_remove_flag(token, disable_avb, disable_encrypt) {
            modified = true;
        } else {
            kept.push(token);
        }
    }
    if !modified {
        return (group.to_string(), false);
    }
    if kept.is_empty() {
        ("defaults".to_string(), true)
    } else {
        (kept.join(","), true)
    }
}

/// Patches AVB and/or encryption flags in fstab text, returning `(new_content, lines_modified)`.
pub fn patch_fstab_content(
    content: &str,
    disable_avb: bool,
    disable_encrypt: bool,
) -> (String, usize) {
    let mut out_lines = Vec::new();
    let mut lines_modified = 0usize;

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            out_lines.push(line.to_string());
            continue;
        }

        let fields: Vec<&str> = trimmed.split_whitespace().collect();
        if fields.len() < 4 {
            out_lines.push(line.to_string());
            continue;
        }

        let mut line_changed = false;
        let mut new_fields: Vec<String> = fields[..3].iter().map(|s| (*s).to_string()).collect();
        for &field in &fields[3..] {
            let (cleaned, changed) = clean_flag_group(field, disable_avb, disable_encrypt);
            if changed {
                line_changed = true;
            }
            new_fields.push(cleaned);
        }

        if line_changed {
            lines_modified += 1;
            out_lines.push(new_fields.join(" "));
        } else {
            out_lines.push(line.to_string());
        }
    }

    let mut result = out_lines.join("\n");
    if !result.is_empty() {
        result.push('\n');
    }
    (result, lines_modified)
}

/// Patches a single fstab file in place if any matching flags are found.
pub fn patch_fstab_file(path: &Path, disable_avb: bool, disable_encrypt: bool) -> Result<usize> {
    let raw = fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
    let (content, is_utf8) = match std::str::from_utf8(&raw) {
        Ok(s) => (s.to_string(), true),
        Err(_) => (raw.iter().map(|&b| b as char).collect(), false),
    };

    let (patched, lines_modified) = patch_fstab_content(&content, disable_avb, disable_encrypt);
    if lines_modified > 0 {
        let bytes = if is_utf8 {
            patched.into_bytes()
        } else {
            patched.chars().map(|c| c as u8).collect()
        };
        fs::write(path, bytes).with_context(|| format!("failed to write {}", path.display()))?;
        info!(
            file = %path.display(),
            lines_modified,
            avb = disable_avb,
            encrypt = disable_encrypt,
            "fstab.patched"
        );
    }
    Ok(lines_modified)
}

/// Scans `target` for fstab files and patches AVB and/or encryption flags.
pub fn run_patch_fstab(
    target: &Path,
    disable_avb: bool,
    disable_encrypt: bool,
) -> Result<FstabPatchReport> {
    let files = find_fstab_files(target)?;
    let mut report = FstabPatchReport {
        files_scanned: files.len(),
        ..Default::default()
    };
    for path in files {
        let modified = patch_fstab_file(&path, disable_avb, disable_encrypt)?;
        if modified > 0 {
            report.lines_modified += modified;
            report.files_modified.push(path);
        }
    }
    info!(
        scanned = report.files_scanned,
        modified_files = report.files_modified.len(),
        modified_lines = report.lines_modified,
        "fstab.patch.complete"
    );
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_FSTAB: &str = "\
# Android fstab
system /system ext4 ro,barrier=1 wait,slotselect,avb=vbmeta_system,logical,first_stage_mount
vendor /vendor erofs ro wait,slotselect,avb,logical,first_stage_mount
/dev/block/by-name/userdata /data f2fs noatime,nosuid,nodev,discard wait,check,fileencryption=aes-256-xts:aes-256-cts:v2+inlinecrypt_optimized,keydirectory=/metadata/vold/metadata_encryption,fsverity,latemount
/dev/block/by-name/misc /misc emmc defaults defaults
/dev/block/by-name/boot /boot emmc defaults verify
";

    #[test]
    fn patch_avb_only_preserves_encryption() {
        let (out, changed) = patch_fstab_content(SAMPLE_FSTAB, true, false);
        assert_eq!(changed, 3);
        assert!(!out.contains("avb=vbmeta_system"));
        assert!(!out.contains(",avb,"));
        assert!(!out.contains("verify"));
        assert!(out.contains("fileencryption=aes-256-xts"));
        assert!(out.contains("/boot emmc defaults defaults"));
    }

    #[test]
    fn patch_encrypt_only_preserves_avb() {
        let (out, changed) = patch_fstab_content(SAMPLE_FSTAB, false, true);
        assert_eq!(changed, 1);
        assert!(!out.contains("fileencryption="));
        assert!(!out.contains("keydirectory="));
        assert!(!out.contains("fsverity"));
        assert!(!out.contains("latemount"));
        assert!(out.contains("avb=vbmeta_system"));
        assert!(out.contains("wait,check"));
    }

    #[test]
    fn patch_both_avb_and_encrypt() {
        let (out, changed) = patch_fstab_content(SAMPLE_FSTAB, true, true);
        assert_eq!(changed, 4);
        assert!(!out.contains("avb"));
        assert!(!out.contains("verify"));
        assert!(!out.contains("fileencryption"));
        assert!(!out.contains("keydirectory"));
        assert!(!out.contains("fsverity"));
        assert!(!out.contains("latemount"));
    }
}

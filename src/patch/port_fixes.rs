use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use tracing::info;

const DEFAULT_PERMISSIVE_DOMAINS: &[&str] = &[
    "system_server",
    "adbd",
    "mediaswcodec",
    "hal_keymint_default",
    "hal_keymaster_default",
    "hal_gatekeeper_default",
];

#[derive(Debug, Clone, Serialize)]
pub struct Vendor64bitReport {
    pub vendor_dir: PathBuf,
    pub updated_props: Vec<String>,
    pub stripped_omx_manifest: bool,
    pub removed_omx_rc: bool,
    pub updated_c2_rc: bool,
    pub triple_sim: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SepolicyPermissiveReport {
    pub dir: PathBuf,
    pub domains: Vec<String>,
    pub cil_files_updated: usize,
    pub rules_added: usize,
    pub cmdline_updated: bool,
    pub boot_json_updated: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AdbOnBootReport {
    pub dir: PathBuf,
    pub rc_files_updated: usize,
    pub prop_files_updated: usize,
    pub installed_adb_keys: bool,
}

fn upsert_props(content: &str, updates: &[(&str, &str)]) -> String {
    let mut seen: HashSet<&str> = HashSet::new();
    let mut lines: Vec<String> = Vec::new();

    for line in content.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty()
            && !trimmed.starts_with('#')
            && let Some((key, _)) = trimmed.split_once('=')
        {
            let key_trimmed = key.trim();
            if let Some(&(_, new_val)) = updates.iter().find(|(k, _)| *k == key_trimmed) {
                lines.push(format!("{key_trimmed}={new_val}"));
                seen.insert(key_trimmed);
                continue;
            }
        }
        lines.push(line.to_string());
    }

    for &(k, v) in updates {
        if !seen.contains(k) {
            lines.push(format!("{k}={v}"));
        }
    }

    let mut out = lines.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    out
}

fn upsert_prop_file(path: &Path, updates: &[(&str, &str)]) -> Result<()> {
    let existing = if path.is_file() {
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?
    } else {
        String::new()
    };
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let updated = upsert_props(&existing, updates);
    fs::write(path, updated).with_context(|| format!("failed to write {}", path.display()))
}

fn strip_omx_from_manifest(xml: &str) -> (String, bool) {
    let mut out = String::with_capacity(xml.len());
    let mut rest = xml;
    let mut stripped = false;

    while let Some(hal_start) = rest.find("<hal") {
        out.push_str(&rest[..hal_start]);
        let after_start = &rest[hal_start..];
        if let Some(hal_end_rel) = after_start.find("</hal>") {
            let block_end = hal_end_rel + "</hal>".len();
            let block = &after_start[..block_end];
            if block.contains("android.hardware.media.omx") {
                stripped = true;
                let trailing = &after_start[block_end..];
                rest = trailing
                    .strip_prefix("\r\n")
                    .or_else(|| trailing.strip_prefix('\n'))
                    .unwrap_or(trailing);
            } else {
                out.push_str(block);
                rest = &after_start[block_end..];
            }
        } else {
            out.push_str(after_start);
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    (out, stripped)
}

/// Apply 64-bit vendor fixes (inspired by `Azinumbawan/Transsion-vendor64_32-to-vendor64-only-fix`).
pub fn run_vendor_64bit(vendor_dir: &Path, triple_sim: bool) -> Result<Vendor64bitReport> {
    if !vendor_dir.is_dir() {
        bail!("vendor directory {} does not exist", vendor_dir.display());
    }

    let odm_prop_updates = [
        ("ro.odm.product.cpu.abilist", "arm64-v8a"),
        ("ro.odm.product.cpu.abilist32", ""),
        ("ro.zygote", "zygote64"),
        ("dalvik.vm.dex2oat64.enabled", "true"),
    ];
    let odm_prop_path = vendor_dir.join("odm").join("build.prop");
    upsert_prop_file(&odm_prop_path, &odm_prop_updates)?;

    let mut updated_props: Vec<String> = odm_prop_updates
        .iter()
        .map(|(k, _)| (*k).to_string())
        .collect();

    if triple_sim {
        let sim_updates = [
            ("persist.radio.multisim.config", "tsts"),
            ("ro.telephony.sim_slots.count", "3"),
        ];
        let vendor_prop = vendor_dir.join("build.prop");
        let target_prop = if vendor_prop.is_file() {
            vendor_prop
        } else {
            odm_prop_path
        };
        upsert_prop_file(&target_prop, &sim_updates)?;
        for (k, _) in sim_updates {
            updated_props.push(k.to_string());
        }
    }

    let manifest_path = vendor_dir.join("etc").join("vintf").join("manifest.xml");
    let mut stripped_omx_manifest = false;
    if manifest_path.is_file() {
        let xml = fs::read_to_string(&manifest_path)?;
        let (new_xml, changed) = strip_omx_from_manifest(&xml);
        if changed {
            fs::write(&manifest_path, new_xml)?;
            stripped_omx_manifest = true;
        }
    }

    let omx_rc = vendor_dir
        .join("etc")
        .join("init")
        .join("android.hardware.media.omx@1.0-service.rc");
    let mut removed_omx_rc = false;
    if omx_rc.is_file() {
        fs::remove_file(&omx_rc)?;
        removed_omx_rc = true;
    }

    let c2_rc = vendor_dir
        .join("etc")
        .join("init")
        .join("android.hardware.media.c2@1.2-mediatek.rc");
    let mut updated_c2_rc = false;
    if c2_rc.is_file() {
        let content = fs::read_to_string(&c2_rc)?;
        let mut changed = false;
        let mut new_lines = Vec::new();
        for line in content.lines() {
            if line.contains("android.hardware.media.c2@1.2-mediatek")
                && !line.contains("android.hardware.media.c2@1.2-mediatek-64b")
            {
                new_lines.push(line.replace(
                    "android.hardware.media.c2@1.2-mediatek",
                    "android.hardware.media.c2@1.2-mediatek-64b",
                ));
                changed = true;
            } else {
                new_lines.push(line.to_string());
            }
        }
        if changed {
            let mut out = new_lines.join("\n");
            out.push('\n');
            fs::write(&c2_rc, out)?;
            updated_c2_rc = true;
        }
    }

    info!(
        vendor = %vendor_dir.display(),
        stripped_omx_manifest,
        removed_omx_rc,
        updated_c2_rc,
        triple_sim,
        "vendor_64bit.complete"
    );

    Ok(Vendor64bitReport {
        vendor_dir: vendor_dir.to_path_buf(),
        updated_props,
        stripped_omx_manifest,
        removed_omx_rc,
        updated_c2_rc,
        triple_sim,
    })
}

fn collect_matching_files(
    dir: &Path,
    predicate: &dyn Fn(&str) -> bool,
    out: &mut Vec<PathBuf>,
) -> Result<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_matching_files(&path, predicate, out)?;
        } else if path.is_file()
            && let Some(name) = path.file_name().and_then(|s| s.to_str())
            && predicate(name)
        {
            out.push(path);
        }
    }
    Ok(())
}

/// Inject `(typepermissive <domain>)` into `*_sepolicy.cil` files and
/// `androidboot.selinux=permissive` into `boot/cmdline` or `boot.json` if present.
pub fn run_sepolicy_permissive(
    dir: &Path,
    domains_csv: Option<&str>,
) -> Result<SepolicyPermissiveReport> {
    if !dir.is_dir() {
        bail!("target directory {} does not exist", dir.display());
    }

    let domains: Vec<String> = match domains_csv {
        Some(csv) if !csv.trim().is_empty() => csv
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect(),
        _ => DEFAULT_PERMISSIVE_DOMAINS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
    };

    let mut cil_files = Vec::new();
    collect_matching_files(dir, &|name| name.ends_with("_sepolicy.cil"), &mut cil_files)?;
    cil_files.sort();

    let mut cil_files_updated = 0usize;
    let mut rules_added = 0usize;

    for cil_path in &cil_files {
        let existing = fs::read_to_string(cil_path)?;
        let mut out = existing.clone();
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        let mut added_here = 0usize;
        for domain in &domains {
            let rule = format!("(typepermissive {domain})");
            if !existing.lines().any(|l| l.trim() == rule) {
                out.push_str(&rule);
                out.push('\n');
                added_here += 1;
            }
        }
        if added_here > 0 {
            fs::write(cil_path, out)?;
            cil_files_updated += 1;
            rules_added += added_here;
        }
    }

    let mut cmdline_updated = false;
    for candidate in [dir.join("boot").join("cmdline"), dir.join("cmdline")] {
        if candidate.is_file() {
            let text = fs::read_to_string(&candidate)?;
            let trimmed = text.trim();
            if !trimmed
                .split_whitespace()
                .any(|tok| tok == "androidboot.selinux=permissive")
            {
                let updated = if trimmed.is_empty() {
                    "androidboot.selinux=permissive\n".to_string()
                } else {
                    format!("{trimmed} androidboot.selinux=permissive\n")
                };
                fs::write(&candidate, updated)?;
                cmdline_updated = true;
            }
        }
    }

    let mut boot_json_updated = false;
    for candidate in [dir.join("boot.json"), dir.join("config").join("boot.json")] {
        if candidate.is_file() {
            let mut val: Value = serde_json::from_slice(&fs::read(&candidate)?)
                .with_context(|| format!("failed to parse {}", candidate.display()))?;
            if let Some(cmdline_val) = val.get("cmdline").and_then(Value::as_str) {
                let trimmed = cmdline_val.trim();
                if !trimmed
                    .split_whitespace()
                    .any(|tok| tok == "androidboot.selinux=permissive")
                {
                    let updated = if trimmed.is_empty() {
                        "androidboot.selinux=permissive".to_string()
                    } else {
                        format!("{trimmed} androidboot.selinux=permissive")
                    };
                    if let Some(obj) = val.as_object_mut() {
                        obj.insert("cmdline".to_string(), Value::String(updated));
                        fs::write(&candidate, serde_json::to_vec_pretty(&val)?)?;
                        boot_json_updated = true;
                    }
                }
            }
        }
    }

    info!(
        dir = %dir.display(),
        cil_files_updated,
        rules_added,
        cmdline_updated,
        boot_json_updated,
        "sepolicy_permissive.complete"
    );

    Ok(SepolicyPermissiveReport {
        dir: dir.to_path_buf(),
        domains,
        cil_files_updated,
        rules_added,
        cmdline_updated,
        boot_json_updated,
    })
}

fn inject_adb_into_rc(content: &str) -> (String, bool) {
    let mut lines: Vec<String> = Vec::new();
    let mut in_on_boot = false;
    let mut has_sys_usb = false;
    let mut has_persist_usb = false;
    let mut changed = false;

    let flush_missing =
        |lines: &mut Vec<String>, has_sys: bool, has_persist: bool, changed: &mut bool| {
            if !has_sys {
                lines.push("    setprop sys.usb.config adb".to_string());
                *changed = true;
            }
            if !has_persist {
                lines.push("    setprop persist.sys.usb.config adb".to_string());
                *changed = true;
            }
        };

    for line in content.lines() {
        let trimmed = line.trim();
        let is_section_header = !trimmed.is_empty()
            && !trimmed.starts_with('#')
            && !line.starts_with(' ')
            && !line.starts_with('\t')
            && (trimmed.starts_with("on ")
                || trimmed.starts_with("service ")
                || trimmed.starts_with("import "));

        if in_on_boot && is_section_header {
            flush_missing(&mut lines, has_sys_usb, has_persist_usb, &mut changed);
            in_on_boot = false;
        }

        if trimmed == "on boot" || trimmed.starts_with("on boot ") {
            in_on_boot = true;
            has_sys_usb = false;
            has_persist_usb = false;
        } else if in_on_boot {
            if trimmed == "setprop sys.usb.config adb" {
                has_sys_usb = true;
            } else if trimmed == "setprop persist.sys.usb.config adb" {
                has_persist_usb = true;
            }
        }

        lines.push(line.to_string());
    }

    if in_on_boot {
        flush_missing(&mut lines, has_sys_usb, has_persist_usb, &mut changed);
    }

    let mut out = lines.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    (out, changed)
}

fn decode_base64(input: &str) -> Result<Vec<u8>> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        bail!("invalid base64 length");
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for chunk in bytes.as_chunks::<4>().0 {
        let a = val(chunk[0]).context("invalid base64 char")?;
        let b = val(chunk[1]).context("invalid base64 char")?;
        let pad2 = chunk[2] == b'=';
        let pad3 = chunk[3] == b'=';
        if pad2 && !pad3 {
            bail!("invalid base64 padding");
        }
        let c = if pad2 {
            0
        } else {
            val(chunk[2]).context("invalid base64 char")?
        };
        let d = if pad3 {
            0
        } else {
            val(chunk[3]).context("invalid base64 char")?
        };
        out.push((a << 2) | (b >> 4));
        if !pad2 {
            out.push((b << 4) | (c >> 2));
        }
        if !pad3 {
            out.push((c << 6) | d);
        }
    }
    Ok(out)
}

/// Read and validate a single-line Android ADB RSA public key (`adbkey.pub`),
/// stripping any host `user@host` comment.
fn read_adb_public_key(path: &Path) -> Result<String> {
    let raw = fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
    if raw.len() > 4096 {
        bail!("expected one ADB public key (adbkey.pub), not a private key");
    }
    let text = std::str::from_utf8(&raw).context("adbkey.pub is not valid UTF-8")?;
    let mut lines = text.trim().lines();
    let first = lines
        .next()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .context("expected one ADB public key (adbkey.pub), file is empty")?;
    if lines.next().is_some() {
        bail!("expected one ADB public key (adbkey.pub), not a private key");
    }
    let token = first
        .split_whitespace()
        .next()
        .context("missing ADB public key token")?;
    let decoded = decode_base64(token)
        .context("expected one ADB public key (adbkey.pub), not a private key")?;
    // Android RSAPublicKey struct: <II256s256sI = 4 + 4 + 256 + 256 + 4 = 524 bytes
    if decoded.len() != 524 {
        bail!("unexpected ADB public key binary length {}", decoded.len());
    }
    let words = u32::from_le_bytes(decoded[0..4].try_into().unwrap());
    let modulus_lsb = decoded[8];
    let exponent = u32::from_le_bytes(decoded[520..524].try_into().unwrap());
    if words != 64 || (modulus_lsb & 1) == 0 || exponent < 3 || (exponent & 1) == 0 {
        bail!("invalid ADB RSA public key parameters");
    }
    Ok(format!("{token}\n"))
}

fn resolve_product_build_prop(dir: &Path) -> Option<PathBuf> {
    let mut product = dir.join("product");
    if let Ok(meta) = fs::symlink_metadata(&product)
        && meta.file_type().is_symlink()
    {
        if let Ok(target) = fs::read_link(&product)
            && target == Path::new("/system/product")
        {
            let sys = dir.join("system");
            if fs::symlink_metadata(&sys)
                .map(|m| m.is_dir() && !m.file_type().is_symlink())
                .unwrap_or(false)
            {
                product = sys.join("product");
            } else {
                return None;
            }
        } else {
            return None;
        }
    }
    let etc = product.join("etc");
    let props = etc.join("build.prop");
    for p in [&product, &etc, &props] {
        if fs::symlink_metadata(p)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            return None;
        }
    }
    props.is_file().then_some(props)
}

/// Enable ADB on boot in `init.*.rc` and set debuggable/logd props in `etc/build.prop` or `build.prop`.
#[cfg(test)]
pub fn run_adb_on_boot(dir: &Path) -> Result<AdbOnBootReport> {
    run_adb_on_boot_with_pubkey(dir, None)
}

/// Enable ADB on boot, optionally installing an authorized `adbkey.pub` into `/adb_keys`
/// (setting `ro.adb.secure=1` instead of `0`).
pub fn run_adb_on_boot_with_pubkey(
    dir: &Path,
    pubkey_path: Option<&Path>,
) -> Result<AdbOnBootReport> {
    if !dir.is_dir() {
        bail!("target directory {} does not exist", dir.display());
    }

    let mut installed_adb_keys = false;
    if let Some(pk) = pubkey_path {
        let key_line = read_adb_public_key(pk)?;
        let target = dir.join("adb_keys");
        if let Ok(meta) = fs::symlink_metadata(&target) {
            if meta.file_type().is_symlink() || meta.is_file() {
                fs::remove_file(&target)?;
            } else {
                bail!("{} exists and is not a regular file", target.display());
            }
        }
        fs::write(&target, key_line)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&target, fs::Permissions::from_mode(0o644));
        }
        installed_adb_keys = true;
    }

    let mut rc_files = Vec::new();
    collect_matching_files(
        dir,
        &|name| name.starts_with("init.") && name.ends_with(".rc"),
        &mut rc_files,
    )?;
    rc_files.sort();

    let mut rc_files_updated = 0usize;
    for rc_path in &rc_files {
        let content = fs::read_to_string(rc_path)?;
        let (updated, changed) = inject_adb_into_rc(&content);
        if changed {
            fs::write(rc_path, updated)?;
            rc_files_updated += 1;
        }
    }

    let adb_secure_val = if installed_adb_keys { "1" } else { "0" };
    let adb_props = [
        ("ro.secure", "0"),
        ("ro.adb.secure", adb_secure_val),
        ("ro.debuggable", "1"),
        ("ro.force.debuggable", "1"),
        ("ro.logd.auditd.main", "true"),
        ("ro.logd.auditd.events", "true"),
        ("ro.logd.kernel", "true"),
        ("persist.logd.audit.rate", "0"),
    ];

    let etc_prop = dir.join("etc").join("build.prop");
    let root_prop = dir.join("build.prop");
    let prop_target = if etc_prop.is_file() {
        etc_prop
    } else {
        root_prop
    };
    upsert_prop_file(&prop_target, &adb_props)?;
    let mut prop_files_updated = 1usize;

    if let Some(product_prop) = resolve_product_build_prop(dir)
        && product_prop != prop_target
    {
        upsert_prop_file(&product_prop, &[("ro.adb.secure", adb_secure_val)])?;
        prop_files_updated += 1;
    }

    info!(
        dir = %dir.display(),
        rc_files_updated,
        prop_files_updated,
        installed_adb_keys,
        "adb_on_boot.complete"
    );

    Ok(AdbOnBootReport {
        dir: dir.to_path_buf(),
        rc_files_updated,
        prop_files_updated,
        installed_adb_keys,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::temp::TempDir;

    #[test]
    fn vendor_64bit_rewrites_props_strips_omx_and_updates_c2() {
        let tmp = TempDir::new("vendor_64bit").unwrap();
        let v = tmp.path();
        fs::create_dir_all(v.join("odm")).unwrap();
        fs::create_dir_all(v.join("etc/vintf")).unwrap();
        fs::create_dir_all(v.join("etc/init")).unwrap();

        fs::write(
            v.join("odm/build.prop"),
            "ro.odm.product.cpu.abilist=arm64-v8a,armeabi-v7a,armeabi\nro.odm.product.cpu.abilist32=armeabi-v7a,armeabi\nro.zygote=zygote64_32\n",
        )
        .unwrap();
        fs::write(v.join("build.prop"), "ro.vendor.test=1\n").unwrap();
        fs::write(
            v.join("etc/vintf/manifest.xml"),
            "<manifest>\n  <hal format=\"hidl\">\n    <name>android.hardware.media.omx</name>\n  </hal>\n  <hal format=\"aidl\">\n    <name>android.hardware.audio</name>\n  </hal>\n</manifest>\n",
        )
        .unwrap();
        fs::write(
            v.join("etc/init/android.hardware.media.omx@1.0-service.rc"),
            "service vendor.media.omx /vendor/bin/hw/android.hardware.media.omx@1.0-service\n",
        )
        .unwrap();
        fs::write(
            v.join("etc/init/android.hardware.media.c2@1.2-mediatek.rc"),
            "service vendor.media.c2 /vendor/bin/hw/android.hardware.media.c2@1.2-mediatek\n",
        )
        .unwrap();

        let rep = run_vendor_64bit(v, true).unwrap();
        assert!(rep.stripped_omx_manifest);
        assert!(rep.removed_omx_rc);
        assert!(rep.updated_c2_rc);
        assert!(rep.triple_sim);

        let odm_prop = fs::read_to_string(v.join("odm/build.prop")).unwrap();
        assert!(odm_prop.contains("ro.odm.product.cpu.abilist=arm64-v8a\n"));
        assert!(odm_prop.contains("ro.odm.product.cpu.abilist32=\n"));
        assert!(odm_prop.contains("ro.zygote=zygote64\n"));
        assert!(odm_prop.contains("dalvik.vm.dex2oat64.enabled=true\n"));

        let vprop = fs::read_to_string(v.join("build.prop")).unwrap();
        assert!(vprop.contains("persist.radio.multisim.config=tsts\n"));
        assert!(vprop.contains("ro.telephony.sim_slots.count=3\n"));

        let manifest = fs::read_to_string(v.join("etc/vintf/manifest.xml")).unwrap();
        assert!(!manifest.contains("android.hardware.media.omx"));
        assert!(manifest.contains("android.hardware.audio"));

        assert!(
            !v.join("etc/init/android.hardware.media.omx@1.0-service.rc")
                .exists()
        );
        let c2 = fs::read_to_string(v.join("etc/init/android.hardware.media.c2@1.2-mediatek.rc"))
            .unwrap();
        assert!(c2.contains("android.hardware.media.c2@1.2-mediatek-64b"));
    }

    #[test]
    fn sepolicy_permissive_injects_cil_cmdline_and_boot_json_without_duplicates() {
        let tmp = TempDir::new("sepolicy_perm").unwrap();
        let d = tmp.path();
        fs::create_dir_all(d.join("etc/selinux")).unwrap();
        fs::create_dir_all(d.join("boot")).unwrap();

        let cil = d.join("etc/selinux/plat_sepolicy.cil");
        fs::write(&cil, "(typepermissive adbd)\n").unwrap();
        fs::write(d.join("boot/cmdline"), "console=tty0\n").unwrap();
        fs::write(d.join("boot.json"), r#"{"cmdline":"console=tty0"}"#).unwrap();

        let r1 = run_sepolicy_permissive(d, None).unwrap();
        assert_eq!(r1.cil_files_updated, 1);
        assert_eq!(r1.rules_added, 5); // 6 default minus existing adbd
        assert!(r1.cmdline_updated);
        assert!(r1.boot_json_updated);

        let cil_text = fs::read_to_string(&cil).unwrap();
        assert_eq!(cil_text.matches("(typepermissive adbd)").count(), 1);
        assert!(cil_text.contains("(typepermissive system_server)"));

        let cmdline = fs::read_to_string(d.join("boot/cmdline")).unwrap();
        assert!(cmdline.contains("androidboot.selinux=permissive"));

        let bjson: Value = serde_json::from_slice(&fs::read(d.join("boot.json")).unwrap()).unwrap();
        assert!(
            bjson["cmdline"]
                .as_str()
                .unwrap()
                .contains("androidboot.selinux=permissive")
        );

        // Idempotent second run.
        let r2 = run_sepolicy_permissive(d, None).unwrap();
        assert_eq!(r2.rules_added, 0);
        assert!(!r2.cmdline_updated);
        assert!(!r2.boot_json_updated);
    }

    #[test]
    fn adb_on_boot_injects_rc_and_props() {
        let tmp = TempDir::new("adb_on_boot").unwrap();
        let d = tmp.path();
        fs::create_dir_all(d.join("etc/init")).unwrap();

        let rc = d.join("etc/init/init.usb.rc");
        fs::write(
            &rc,
            "on boot\n    chown system system /sys/class/android_usb/android0/enable\n\non property:sys.boot_completed=1\n    start adbd\n",
        )
        .unwrap();
        fs::write(d.join("etc/build.prop"), "ro.secure=1\nro.debuggable=0\n").unwrap();

        let rep = run_adb_on_boot(d).unwrap();
        assert_eq!(rep.rc_files_updated, 1);
        assert_eq!(rep.prop_files_updated, 1);

        let rc_text = fs::read_to_string(&rc).unwrap();
        assert!(rc_text.contains("setprop sys.usb.config adb"));
        assert!(rc_text.contains("setprop persist.sys.usb.config adb"));

        let prop_text = fs::read_to_string(d.join("etc/build.prop")).unwrap();
        assert!(prop_text.contains("ro.secure=0\n"));
        assert!(prop_text.contains("ro.adb.secure=0\n"));
        assert!(prop_text.contains("ro.debuggable=1\n"));
        assert!(prop_text.contains("ro.force.debuggable=1\n"));
        assert!(prop_text.contains("persist.logd.audit.rate=0\n"));

        // Idempotent second run for rc.
        let rep2 = run_adb_on_boot(d).unwrap();
        assert_eq!(rep2.rc_files_updated, 0);
        assert!(!rep2.installed_adb_keys);
    }

    #[test]
    fn adb_on_boot_with_pubkey_installs_adb_keys_and_sets_secure_1() {
        const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        fn encode_b64(data: &[u8]) -> String {
            let mut out = String::new();
            for chunk in data.chunks(3) {
                let b0 = chunk[0] as u32;
                let b1 = *chunk.get(1).unwrap_or(&0) as u32;
                let b2 = *chunk.get(2).unwrap_or(&0) as u32;
                let n = (b0 << 16) | (b1 << 8) | b2;
                out.push(B64[((n >> 18) & 63) as usize] as char);
                out.push(B64[((n >> 12) & 63) as usize] as char);
                out.push(if chunk.len() > 1 {
                    B64[((n >> 6) & 63) as usize] as char
                } else {
                    '='
                });
                out.push(if chunk.len() > 2 {
                    B64[(n & 63) as usize] as char
                } else {
                    '='
                });
            }
            out
        }

        let tmp = TempDir::new("adb_pubkey").unwrap();
        let d = tmp.path().join("system_root");
        fs::create_dir_all(d.join("product/etc")).unwrap();
        fs::write(d.join("product/etc/build.prop"), "ro.adb.secure=0\n").unwrap();

        let mut raw_key = vec![0u8; 524];
        raw_key[0..4].copy_from_slice(&64u32.to_le_bytes());
        raw_key[8] = 1; // odd modulus
        raw_key[520..524].copy_from_slice(&65537u32.to_le_bytes());
        let pub_file = tmp.path().join("adbkey.pub");
        let token = encode_b64(&raw_key);
        fs::write(&pub_file, format!("{token} user@host\n")).unwrap();

        let rep = run_adb_on_boot_with_pubkey(&d, Some(&pub_file)).unwrap();
        assert!(rep.installed_adb_keys);
        assert_eq!(rep.prop_files_updated, 2);
        assert_eq!(
            fs::read_to_string(d.join("adb_keys")).unwrap(),
            format!("{token}\n")
        );
        assert!(
            fs::read_to_string(d.join("product/etc/build.prop"))
                .unwrap()
                .contains("ro.adb.secure=1\n")
        );
    }
}

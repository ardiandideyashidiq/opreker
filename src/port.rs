use crate::boot::{repack_boot, unpack_boot};
use crate::format::{BOOT_MAGIC, VENDOR_BOOT_MAGIC};
use crate::sparse::ImageSource;
use anyhow::{Context, Result, bail};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use tracing::info;

pub const DEFAULT_MTK_COPY_PATHS: &[&str] =
    &["etc/firmware", "etc/mddb", "usr/keylayout/mtk-kpd.kl"];
pub const DEFAULT_SYNC_PROPS: &[&str] = &[
    "ro.sf.lcd_density",
    "ro.product.model",
    "persist.sys.timezone",
    "ro.product.locale",
];

fn copy_recursive(src: &Path, dst: &Path) -> Result<usize> {
    if src.is_file() {
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(src, dst)?;
        return Ok(1);
    }
    if !src.is_dir() {
        return Ok(0);
    }
    if dst.exists() {
        fs::remove_dir_all(dst)?;
    }
    fs::create_dir_all(dst)?;
    let mut copied = 0usize;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let s = entry.path();
        let d = dst.join(entry.file_name());
        if s.is_dir() {
            copied += copy_recursive(&s, &d)?;
        } else if s.is_file() {
            fs::copy(&s, &d)?;
            copied += 1;
        }
    }
    Ok(copied)
}

pub fn parse_props(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}

pub fn update_props_text(text: &str, updates: &BTreeMap<String, String>) -> String {
    let mut seen = BTreeMap::<String, bool>::new();
    let mut out_lines = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty()
            && !trimmed.starts_with('#')
            && let Some((k, _)) = trimmed.split_once('=')
        {
            let key = k.trim();
            if let Some(new_val) = updates.get(key) {
                out_lines.push(format!("{key}={new_val}"));
                seen.insert(key.to_string(), true);
                continue;
            }
        }
        out_lines.push(line.to_string());
    }
    for (k, v) in updates {
        if !seen.contains_key(k) {
            out_lines.push(format!("{k}={v}"));
        }
    }
    let mut out = out_lines.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    out
}

pub fn port_boot_image(
    base_boot: &Path,
    port_boot: &Path,
    out_boot: &Path,
    replace_fstab: bool,
    enable_adb: bool,
) -> Result<()> {
    let work = std::env::temp_dir().join(format!("opreker_port_boot_{}", std::process::id()));
    let _ = fs::remove_dir_all(&work);
    let base_dir = work.join("base");
    let port_dir = work.join("port");
    fs::create_dir_all(&base_dir)?;
    fs::create_dir_all(&port_dir)?;

    let res = (|| -> Result<()> {
        for (img, dir) in [(base_boot, &base_dir), (port_boot, &port_dir)] {
            let head =
                fs::read(img).with_context(|| format!("failed to read {}", img.display()))?;
            let fmt = if head.starts_with(VENDOR_BOOT_MAGIC) {
                "vendor_boot"
            } else if head.starts_with(BOOT_MAGIC) {
                "boot"
            } else {
                bail!("unsupported boot image {}", img.display());
            };
            let f = File::open(img)?;
            let src = ImageSource::open(&f)?;
            unpack_boot(img, &src, fmt, dir, true)?;
        }

        let base_kernel = base_dir.join("boot").join("kernel");
        let port_kernel = port_dir.join("boot").join("kernel");
        if base_kernel.is_file() && port_kernel.is_file() {
            fs::copy(&base_kernel, &port_kernel)?;
        }

        if replace_fstab {
            let base_rd = base_dir.join("ramdisk");
            let port_rd = port_dir.join("ramdisk");
            if base_rd.is_dir() && port_rd.is_dir() {
                for entry in fs::read_dir(&base_rd)? {
                    let entry = entry?;
                    let name = entry.file_name().to_string_lossy().to_string();
                    if name.to_ascii_lowercase().contains("fstab") && entry.path().is_file() {
                        fs::copy(entry.path(), port_rd.join(&name))?;
                    }
                }
            }
        }

        if enable_adb {
            for prop_rel in ["ramdisk/default.prop", "ramdisk/prop.default"] {
                let p = port_dir.join(prop_rel);
                if p.is_file() {
                    let text = fs::read_to_string(&p)?;
                    let mut updates = BTreeMap::new();
                    updates.insert("ro.secure".to_string(), "0".to_string());
                    updates.insert("ro.adb.secure".to_string(), "0".to_string());
                    updates.insert("ro.debuggable".to_string(), "1".to_string());
                    updates.insert("persist.sys.usb.config".to_string(), "mtp,adb".to_string());
                    fs::write(&p, update_props_text(&text, &updates))?;
                }
            }
        }

        repack_boot(&port_dir, out_boot)?;
        info!(out = %out_boot.display(), "port.boot.complete");
        Ok(())
    })();

    let _ = fs::remove_dir_all(&work);
    res
}

pub fn port_system_dir(
    base_dir: &Path,
    port_dir: &Path,
    extra_paths: &[String],
    sync_props: bool,
) -> Result<usize> {
    let mut copied_files = 0usize;
    let paths: Vec<&str> = if extra_paths.is_empty() {
        DEFAULT_MTK_COPY_PATHS.to_vec()
    } else {
        extra_paths.iter().map(String::as_str).collect()
    };

    for rel in paths {
        let s = base_dir.join(rel);
        let d = port_dir.join(rel);
        if s.exists() {
            copied_files += copy_recursive(&s, &d)?;
        }
    }

    if sync_props {
        let base_prop = base_dir.join("build.prop");
        let port_prop = port_dir.join("build.prop");
        if base_prop.is_file() && port_prop.is_file() {
            let base_map = parse_props(&fs::read_to_string(&base_prop)?);
            let mut updates = BTreeMap::new();
            for &key in DEFAULT_SYNC_PROPS {
                if let Some(val) = base_map.get(key) {
                    updates.insert(key.to_string(), val.clone());
                }
            }
            if !updates.is_empty() {
                let port_text = fs::read_to_string(&port_prop)?;
                fs::write(&port_prop, update_props_text(&port_text, &updates))?;
            }
        }
    }

    info!(
        copied_files,
        sync_props,
        port = %port_dir.display(),
        "port.system.complete"
    );
    Ok(copied_files)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_system_copies_firmware_and_syncs_build_prop() {
        let work = std::env::temp_dir().join(format!("opreker_port_sys_{}", std::process::id()));
        let _ = fs::remove_dir_all(&work);
        let base = work.join("base");
        let port = work.join("port");
        fs::create_dir_all(base.join("etc/firmware")).unwrap();
        fs::create_dir_all(&port).unwrap();
        fs::write(base.join("etc/firmware/wifi.bin"), b"BASE_FW").unwrap();
        fs::write(
            base.join("build.prop"),
            "ro.sf.lcd_density=480\nro.product.model=BasePhone\n",
        )
        .unwrap();
        fs::write(
            port.join("build.prop"),
            "ro.sf.lcd_density=320\nro.product.model=PortPhone\n",
        )
        .unwrap();

        let copied = port_system_dir(&base, &port, &[], true).unwrap();
        assert_eq!(copied, 1);
        assert_eq!(
            fs::read(port.join("etc/firmware/wifi.bin")).unwrap(),
            b"BASE_FW"
        );
        let prop = fs::read_to_string(port.join("build.prop")).unwrap();
        assert!(prop.contains("ro.sf.lcd_density=480"));
        assert!(prop.contains("ro.product.model=BasePhone"));

        let _ = fs::remove_dir_all(&work);
    }
}

use crate::boot::unpack_boot;
use crate::format::{BOOT_MAGIC, VENDOR_BOOT_MAGIC};
use crate::sparse::ImageSource;
use anyhow::{Context, Result, anyhow, bail};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use tracing::info;
use zip::ZipArchive;

#[derive(Debug, Clone)]
pub struct KsuPatchOptions {
    pub apk: Option<PathBuf>,
    pub kmod: Option<PathBuf>,
    pub init: Option<PathBuf>,
    pub kmi: Option<String>,
    pub arch: String,
}

impl Default for KsuPatchOptions {
    fn default() -> Self {
        Self {
            apk: None,
            kmod: None,
            init: None,
            kmi: None,
            arch: "arm64-v8a".to_string(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct KsuPatchReport {
    pub output_path: PathBuf,
    pub kmi: Option<String>,
    pub already_patched: bool,
}

fn read_zip_entry(archive: &mut ZipArchive<File>, name: &str) -> Result<Option<Vec<u8>>> {
    match archive.by_name(name) {
        Ok(mut f) => {
            let mut buf = Vec::with_capacity(f.size() as usize);
            f.read_to_end(&mut buf)?;
            Ok(Some(buf))
        }
        Err(zip::result::ZipError::FileNotFound) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Attempts to extract `X.Y` kernel version from `Linux version X.Y.Z-...` in `kernel` bytes.
pub fn detect_kmi_from_kernel(kernel: &[u8]) -> Option<String> {
    const PREFIX: &[u8] = b"Linux version ";
    let pos = kernel.windows(PREFIX.len()).position(|w| w == PREFIX)?;
    let tail = &kernel[pos + PREFIX.len()..];
    let end = tail
        .iter()
        .position(|&b| b == 0 || b == b' ' || b == b'\n')
        .unwrap_or(tail.len().min(96));
    let ver_str = std::str::from_utf8(&tail[..end]).ok()?;
    let mut nums = ver_str.split('.');
    let major = nums.next()?.parse::<u32>().ok()?;
    let minor = nums.next()?.parse::<u32>().ok()?;
    for token in ver_str.split('-') {
        if let Some(android_ver) = token.strip_prefix("android") {
            let digits: String = android_ver
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if !digits.is_empty() {
                return Some(format!("android{digits}-{major}.{minor}"));
            }
        }
    }
    None
}

fn resolve_ksu_assets(
    opts: &KsuPatchOptions,
    detected_kmi: Option<&str>,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let kmi = opts.kmi.as_deref().or(detected_kmi);

    let mut archive = match &opts.apk {
        Some(apk_path) => {
            let file = File::open(apk_path)
                .with_context(|| format!("failed to open KernelSU APK {}", apk_path.display()))?;
            Some(ZipArchive::new(file).with_context(|| {
                format!("{} is not a valid APK/ZIP archive", apk_path.display())
            })?)
        }
        None => None,
    };

    let ksu_init = if let Some(init_path) = &opts.init {
        fs::read(init_path)
            .with_context(|| format!("failed to read ksuinit {}", init_path.display()))?
    } else if let Some(arch_archive) = archive.as_mut() {
        let arch = &opts.arch;
        let candidates = [
            format!("lib/{arch}/libksuinit.so"),
            format!("assets/{arch}/ksuinit"),
            "assets/ksuinit".to_string(),
        ];
        let mut found = None;
        for name in &candidates {
            if let Some(bytes) = read_zip_entry(arch_archive, name)? {
                found = Some(bytes);
                break;
            }
        }
        found.ok_or_else(|| {
            anyhow!(
                "KernelSU APK missing ksuinit (tried {})",
                candidates.join(", ")
            )
        })?
    } else {
        bail!("provide either --init <ksuinit> or --apk <kernelsu.apk>");
    };

    let kernelsu_ko = if let Some(kmod_path) = &opts.kmod {
        fs::read(kmod_path)
            .with_context(|| format!("failed to read kernelsu.ko {}", kmod_path.display()))?
    } else if let Some(arch_archive) = archive.as_mut() {
        let arch = &opts.arch;
        let mut candidates = Vec::new();
        if let Some(kmi_val) = kmi {
            candidates.push(format!("assets/{arch}/{kmi_val}_kernelsu.ko"));
            candidates.push(format!("assets/{kmi_val}_kernelsu.ko"));
        }
        candidates.push(format!("lib/{arch}/libkernelsu.so"));
        candidates.push("assets/kernelsu.ko".to_string());
        let mut found = None;
        for name in &candidates {
            if let Some(bytes) = read_zip_entry(arch_archive, name)? {
                found = Some(bytes);
                break;
            }
        }
        found.ok_or_else(|| {
            anyhow!(
                "KernelSU APK missing kernelsu.ko (tried {}; pass --kmi or --kmod if needed)",
                candidates.join(", ")
            )
        })?
    } else {
        bail!("provide either --kmod <kernelsu.ko> or --apk <kernelsu.apk>");
    };

    Ok((ksu_init, kernelsu_ko))
}

fn find_ramdisk_dir(work_dir: &Path) -> Result<PathBuf> {
    let direct = work_dir.join("ramdisk");
    if !direct.is_dir() {
        bail!("boot image has no extracted ramdisk directory");
    }
    if direct.join("init").exists()
        || (!direct.join("vendor").is_dir() && !direct.join("vendor_0").is_dir())
    {
        return Ok(direct);
    }
    if direct.join("vendor").is_dir() {
        return Ok(direct.join("vendor"));
    }
    Ok(direct.join("vendor_0"))
}

fn set_exec_mode(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Patches a boot/init_boot/vendor_boot image with KernelSU LKM (`ksuinit` + `kernelsu.ko`).
pub fn run_ksu_patch(
    boot_img: &Path,
    out_opt: Option<&Path>,
    opts: &KsuPatchOptions,
) -> Result<KsuPatchReport> {
    let raw_boot = fs::read(boot_img)
        .with_context(|| format!("failed to read boot image {}", boot_img.display()))?;

    let out_path = match out_opt {
        Some(p) => p.to_path_buf(),
        None => {
            let stem = boot_img
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("boot");
            boot_img
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(format!("{stem}_kernelsu_patched.img"))
        }
    };

    let work_dir = std::env::temp_dir().join(format!(
        "opreker_ksu_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = fs::remove_dir_all(&work_dir);
    fs::create_dir_all(&work_dir)?;

    let res = (|| -> Result<KsuPatchReport> {
        let fmt = if raw_boot.starts_with(VENDOR_BOOT_MAGIC) {
            "vendor_boot"
        } else if raw_boot.starts_with(BOOT_MAGIC) {
            "boot"
        } else {
            bail!("unsupported boot image format for {}", boot_img.display());
        };

        let file = File::open(boot_img)?;
        let src = ImageSource::open(&file)?;
        unpack_boot(boot_img, &src, fmt, &work_dir, true)?;

        let kernel_path = work_dir.join("boot").join("kernel");
        let detected_kmi = if kernel_path.is_file() {
            let kernel = fs::read(&kernel_path)?;
            detect_kmi_from_kernel(&kernel)
        } else {
            None
        };

        let (ksu_init, kernelsu_ko) = resolve_ksu_assets(opts, detected_kmi.as_deref())?;
        let ramdisk_dir = find_ramdisk_dir(&work_dir)?;

        if ramdisk_dir.join(".backup").join(".magisk").exists() {
            bail!("cannot patch a Magisk-patched image with KernelSU");
        }

        let ko_path = ramdisk_dir.join("kernelsu.ko");
        let already_patched = ko_path.exists();
        let init_path = ramdisk_dir.join("init");
        let init_real_path = ramdisk_dir.join("init.real");

        if !already_patched && init_path.exists() {
            fs::rename(&init_path, &init_real_path)?;
        }

        fs::write(&init_path, &ksu_init)?;
        set_exec_mode(&init_path)?;
        fs::write(&ko_path, &kernelsu_ko)?;
        set_exec_mode(&ko_path)?;

        crate::boot::repack_boot(&work_dir, &out_path)?;
        let effective_kmi = opts.kmi.clone().or(detected_kmi);
        info!(
            out = %out_path.display(),
            kmi = ?effective_kmi,
            already_patched,
            "kernelsu.patch.complete"
        );
        Ok(KsuPatchReport {
            output_path: out_path,
            kmi: effective_kmi,
            already_patched,
        })
    })();

    let _ = fs::remove_dir_all(&work_dir);
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_kmi_from_linux_version_banner() {
        let banner = b"\x00\x00Linux version 6.1.75-android14-11-g1234abcd (builder@host)\x00";
        assert_eq!(
            detect_kmi_from_kernel(banner).as_deref(),
            Some("android14-6.1")
        );
    }
}

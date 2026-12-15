use crate::boot::unpack_boot;
use crate::format::{BOOT_MAGIC, VENDOR_BOOT_MAGIC};
use crate::fstab::run_patch_fstab;
use crate::ramdisk::{Compression, compress};
use crate::sparse::ImageSource;
use anyhow::{Context, Result, anyhow, bail};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use tracing::info;
use zip::ZipArchive;

#[derive(Debug, Clone)]
pub struct MagiskPatchOptions {
    pub arch: String,
    pub is_64bit: bool,
    pub keep_verity: bool,
    pub keep_force_encrypt: bool,
    pub recovery_mode: bool,
}

impl Default for MagiskPatchOptions {
    fn default() -> Self {
        Self {
            arch: "arm64-v8a".to_string(),
            is_64bit: true,
            keep_verity: true,
            keep_force_encrypt: true,
            recovery_mode: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct MagiskPatchReport {
    pub output_path: PathBuf,
    pub kernel_patches_applied: usize,
    pub fstab_lines_patched: usize,
    pub sha1: String,
}

struct MagiskPayloads {
    magiskinit: Vec<u8>,
    magisk32_xz: Option<Vec<u8>>,
    magisk64_xz: Option<Vec<u8>>,
    stub_xz: Option<Vec<u8>>,
}

/// Minimal pure-Rust SHA-1 for Magisk `.backup/.magisk` `SHA1=` metadata.
fn sha1_hex(data: &[u8]) -> String {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64) * 8;
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes(word.try_into().unwrap());
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    format!(
        "{:08x}{:08x}{:08x}{:08x}{:08x}",
        h[0], h[1], h[2], h[3], h[4]
    )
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

fn extract_magisk_payloads(apk_path: &Path, arch: &str, is_64bit: bool) -> Result<MagiskPayloads> {
    let file = File::open(apk_path)
        .with_context(|| format!("failed to open Magisk APK {}", apk_path.display()))?;
    let mut archive = ZipArchive::new(file)
        .with_context(|| format!("{} is not a valid APK/ZIP archive", apk_path.display()))?;

    let init_name = format!("lib/{arch}/libmagiskinit.so");
    let magiskinit = read_zip_entry(&mut archive, &init_name)?
        .ok_or_else(|| anyhow!("Magisk APK missing '{init_name}'"))?;

    let magisk64 = if is_64bit {
        read_zip_entry(&mut archive, &format!("lib/{arch}/libmagisk64.so"))?.or(read_zip_entry(
            &mut archive,
            &format!("lib/{arch}/libmagisk.so"),
        )?)
    } else {
        None
    };

    let compat_32_arch = match arch {
        "arm64-v8a" => "armeabi-v7a",
        "x86_64" => "x86",
        other => other,
    };
    let magisk32 = read_zip_entry(
        &mut archive,
        &format!("lib/{compat_32_arch}/libmagisk32.so"),
    )?
    .or(read_zip_entry(
        &mut archive,
        &format!("lib/{arch}/libmagisk32.so"),
    )?);

    let stub = read_zip_entry(&mut archive, "assets/stub.apk")?;

    let magisk32_xz = match magisk32 {
        Some(raw) => Some(compress(&raw, Compression::Xz)?),
        None => None,
    };
    let magisk64_xz = match magisk64 {
        Some(raw) => Some(compress(&raw, Compression::Xz)?),
        None => None,
    };
    let stub_xz = match stub {
        Some(raw) => Some(compress(&raw, Compression::Xz)?),
        None => None,
    };

    Ok(MagiskPayloads {
        magiskinit,
        magisk32_xz,
        magisk64_xz,
        stub_xz,
    })
}

fn replace_all_bytes(haystack: &mut [u8], needle: &[u8], replacement: &[u8]) -> usize {
    if needle.len() != replacement.len() || needle.is_empty() || haystack.len() < needle.len() {
        return 0;
    }
    let mut count = 0usize;
    let mut i = 0usize;
    while i + needle.len() <= haystack.len() {
        if &haystack[i..i + needle.len()] == needle {
            haystack[i..i + needle.len()].copy_from_slice(replacement);
            count += 1;
            i += needle.len();
        } else {
            i += 1;
        }
    }
    count
}

const KERNEL_HEX_PATCHES: &[(&[u8], &[u8])] = &[
    (
        &[
            0x49, 0x01, 0x00, 0x54, 0x01, 0x14, 0x40, 0xB9, 0x3F, 0xA0, 0x0F, 0x71, 0xE9, 0x00,
            0x00, 0x54, 0x01, 0x08, 0x40, 0xB9, 0x3F, 0xA0, 0x0F, 0x71, 0x89, 0x00, 0x00, 0x54,
            0x00, 0x18, 0x40, 0xB9, 0x1F, 0xA0, 0x0F, 0x71, 0x88, 0x01, 0x00, 0x54,
        ],
        &[
            0xA1, 0x02, 0x00, 0x54, 0x01, 0x14, 0x40, 0xB9, 0x3F, 0xA0, 0x0F, 0x71, 0x40, 0x02,
            0x00, 0x54, 0x01, 0x08, 0x40, 0xB9, 0x3F, 0xA0, 0x0F, 0x71, 0xE0, 0x01, 0x00, 0x54,
            0x00, 0x18, 0x40, 0xB9, 0x1F, 0xA0, 0x0F, 0x71, 0x81, 0x01, 0x00, 0x54,
        ],
    ),
    (&[0x82, 0x1B, 0x80, 0x12], &[0xE2, 0xFF, 0x8F, 0x12]),
    (b"skip_initramfs\0", b"want_initramfs\0"),
];

pub fn apply_kernel_hexpatches(kernel: &mut [u8]) -> usize {
    let mut total = 0usize;
    for &(needle, repl) in KERNEL_HEX_PATCHES {
        total += replace_all_bytes(kernel, needle, repl);
    }
    total
}

fn find_ramdisk_dir(work_dir: &Path) -> Result<PathBuf> {
    let direct = work_dir.join("ramdisk");
    if !direct.is_dir() {
        bail!("boot image has no extracted ramdisk directory");
    }
    if direct.join("init").exists()
        || !direct.join("vendor").is_dir() && !direct.join("vendor_0").is_dir()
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
        fs::set_permissions(path, fs::Permissions::from_mode(0o750))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Patches `boot_img` with Magisk binaries from `magisk_apk` in pure Rust.
pub fn run_magisk_patch(
    boot_img: &Path,
    magisk_apk: &Path,
    out_opt: Option<&Path>,
    opts: &MagiskPatchOptions,
) -> Result<MagiskPatchReport> {
    let raw_boot = fs::read(boot_img)
        .with_context(|| format!("failed to read boot image {}", boot_img.display()))?;
    let sha1 = sha1_hex(&raw_boot);
    let payloads = extract_magisk_payloads(magisk_apk, &opts.arch, opts.is_64bit)?;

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
                .join(format!("{stem}_magisk_patched.img"))
        }
    };

    let work_dir = std::env::temp_dir().join(format!(
        "opreker_magisk_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = fs::remove_dir_all(&work_dir);
    fs::create_dir_all(&work_dir)?;

    let res = (|| -> Result<MagiskPatchReport> {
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

        let ramdisk_dir = find_ramdisk_dir(&work_dir)?;
        let backup_dir = ramdisk_dir.join(".backup");
        fs::create_dir_all(&backup_dir)?;

        let init_path = ramdisk_dir.join("init");
        let backup_init = backup_dir.join("init");
        if init_path.is_file() && !backup_init.exists() {
            fs::copy(&init_path, &backup_init)?;
        }

        let magisk_cfg = format!(
            "KEEPVERITY={}\nKEEPFORCEENCRYPT={}\nRECOVERYMODE={}\nSHA1={sha1}\n",
            opts.keep_verity, opts.keep_force_encrypt, opts.recovery_mode
        );
        fs::write(backup_dir.join(".magisk"), magisk_cfg)?;

        fs::write(&init_path, &payloads.magiskinit)?;
        set_exec_mode(&init_path)?;

        let sbin_dir = ramdisk_dir.join("overlay.d").join("sbin");
        fs::create_dir_all(&sbin_dir)?;
        if let Some(b) = &payloads.magisk32_xz {
            fs::write(sbin_dir.join("magisk32.xz"), b)?;
        }
        if let Some(b) = &payloads.magisk64_xz {
            fs::write(sbin_dir.join("magisk64.xz"), b)?;
        }
        if let Some(b) = &payloads.stub_xz {
            fs::write(sbin_dir.join("stub.xz"), b)?;
        }

        let mut fstab_lines_patched = 0usize;
        if !opts.keep_verity || !opts.keep_force_encrypt {
            let fstab_report =
                run_patch_fstab(&ramdisk_dir, !opts.keep_verity, !opts.keep_force_encrypt)?;
            fstab_lines_patched += fstab_report.lines_modified;
        }

        let mut kernel_patches_applied = 0usize;
        let kernel_path = work_dir.join("boot").join("kernel");
        if kernel_path.is_file() {
            let mut kernel = fs::read(&kernel_path)?;
            kernel_patches_applied = apply_kernel_hexpatches(&mut kernel);
            if kernel_patches_applied > 0 {
                fs::write(&kernel_path, &kernel)?;
            }
        }

        crate::boot::repack_boot(&work_dir, &out_path)?;
        info!(
            out = %out_path.display(),
            kernel_patches = kernel_patches_applied,
            fstab_lines = fstab_lines_patched,
            "magisk.patch.complete"
        );
        Ok(MagiskPatchReport {
            output_path: out_path,
            kernel_patches_applied,
            fstab_lines_patched,
            sha1,
        })
    })();

    let _ = fs::remove_dir_all(&work_dir);
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_matches_known_vector() {
        assert_eq!(sha1_hex(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
    }

    #[test]
    fn kernel_hexpatch_replaces_skip_initramfs() {
        let mut kernel = b"AAAskp_skip_initramfs\0BBB".to_vec();
        let n = apply_kernel_hexpatches(&mut kernel);
        assert_eq!(n, 1);
        assert_eq!(&kernel, b"AAAskp_want_initramfs\0BBB");
    }
}

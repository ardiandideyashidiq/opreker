use anyhow::{Result, bail};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use zip::ZipArchive;

/// Reads a single entry from an opened `ZipArchive`, returning `Ok(None)` when absent.
pub fn read_zip_entry(archive: &mut ZipArchive<File>, name: &str) -> Result<Option<Vec<u8>>> {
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

/// Sets Unix executable permissions on `path` (no-op on non-Unix).
pub fn set_exec_mode(path: &Path, mode: u32) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
    Ok(())
}

/// Locates the extracted ramdisk root inside an unpacked boot/vendor_boot workspace.
pub fn find_ramdisk_dir(work_dir: &Path) -> Result<PathBuf> {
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

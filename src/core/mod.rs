pub mod baseline;
pub mod format;
pub mod inspect;
#[cfg(target_os = "linux")]
pub mod mount;
#[cfg(not(target_os = "linux"))]
pub mod mount {
    use anyhow::{Result, bail};
    use std::path::Path;

    pub fn run_mount(
        _image_path: &Path,
        _mountpoint_opt: Option<&Path>,
        _read_only: bool,
        _foreground: bool,
        _ready_file: Option<&Path>,
    ) -> Result<()> {
        bail!("FUSE mount is only supported on Linux")
    }

    pub fn run_umount(_mountpoint: &Path, _discard: bool) -> Result<()> {
        bail!("FUSE mount is only supported on Linux")
    }

    pub fn run_status(_mountpoint: &Path) -> Result<()> {
        bail!("FUSE mount is only supported on Linux")
    }
}
pub mod overlay;
pub mod repack;
pub mod workspace;

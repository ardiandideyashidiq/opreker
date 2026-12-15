use crate::sparse::ImageSource;
use anyhow::{Context, Result};
use backhand::{FilesystemReader, InnerNode};
use serde_json::Value;
use std::fs::{self, File};
use std::io::{BufReader, Cursor, Read, Write};
use std::path::Path;
use tracing::info;

pub const SQUASHFS_MAGIC: &[u8; 4] = b"hsqs";

fn open_squashfs_reader(image_path: &Path, src: &ImageSource) -> Result<FilesystemReader<'static>> {
    if !src.is_sparse() {
        let file = File::open(image_path)
            .with_context(|| format!("failed to open {}", image_path.display()))?;
        return FilesystemReader::from_reader(BufReader::new(file))
            .map_err(|e| anyhow::anyhow!("failed to parse SquashFS: {e}"));
    }
    let total = usize::try_from(src.len()).context("SquashFS image too large for memory")?;
    let mut buf = vec![0u8; total];
    src.read_at(0, &mut buf)?;
    FilesystemReader::from_reader(Cursor::new(buf))
        .map_err(|e| anyhow::anyhow!("failed to parse sparse SquashFS: {e}"))
}

pub fn inspect_squashfs(image_path: &Path, src: &ImageSource) -> Result<Value> {
    let fs = open_squashfs_reader(image_path, src)?;
    let mut files = 0usize;
    let mut dirs = 0usize;
    let mut symlinks = 0usize;
    for node in fs.files() {
        match &node.inner {
            InnerNode::File(_) => files += 1,
            InnerNode::Dir(_) => dirs += 1,
            InnerNode::Symlink(_) => symlinks += 1,
            _ => {}
        }
    }
    Ok(serde_json::json!({
        "format": "squashfs",
        "block_size": fs.block_size,
        "compressor": format!("{:?}", fs.compressor),
        "files": files,
        "dirs": dirs,
        "symlinks": symlinks,
    }))
}

pub fn unpack_squashfs(image_path: &Path, src: &ImageSource, out_dir: &Path) -> Result<()> {
    let fs = open_squashfs_reader(image_path, src)?;
    let root_out = out_dir.join("squashfs");
    fs::create_dir_all(&root_out)?;

    let mut extracted = 0usize;
    for node in fs.files() {
        let rel = node.fullpath.strip_prefix("/").unwrap_or(&node.fullpath);
        if rel.as_os_str().is_empty() {
            continue;
        }
        let dest = root_out.join(rel);
        match &node.inner {
            InnerNode::Dir(_) => {
                fs::create_dir_all(&dest)?;
            }
            InnerNode::File(file_node) => {
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)?;
                }
                let mut reader = fs.file(file_node).reader();
                let mut out = File::create(&dest)?;
                let mut buf = [0u8; 65536];
                loop {
                    let n = reader.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    out.write_all(&buf[..n])?;
                }
                extracted += 1;
            }
            InnerNode::Symlink(sym) => {
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)?;
                }
                let _ = fs::remove_file(&dest);
                #[cfg(unix)]
                std::os::unix::fs::symlink(&sym.link, &dest)?;
            }
            _ => {}
        }
    }
    info!(files = extracted, out = %root_out.display(), "squashfs.unpacked");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use backhand::compression::Compressor;
    use backhand::{FilesystemCompressor, FilesystemWriter, NodeHeader};

    #[test]
    fn squashfs_inspect_and_unpack_roundtrip() {
        let work = std::env::temp_dir().join(format!("opreker_sqfs_{}", std::process::id()));
        let _ = fs::remove_dir_all(&work);
        fs::create_dir_all(&work).unwrap();
        let img = work.join("test.sqfs");

        let mut writer = FilesystemWriter::default();
        writer.set_compressor(FilesystemCompressor::new(Compressor::Gzip, None).unwrap());
        writer
            .push_file(
                Cursor::new(b"hello squashfs"),
                "hello.txt",
                NodeHeader::default(),
            )
            .unwrap();
        let mut out_f = File::create(&img).unwrap();
        writer.write(&mut out_f).unwrap();
        drop(out_f);

        let f = File::open(&img).unwrap();
        let src = ImageSource::open(&f).unwrap();
        let meta = inspect_squashfs(&img, &src).unwrap();
        assert_eq!(meta["format"], "squashfs");

        let unpacked = work.join("unpacked");
        unpack_squashfs(&img, &src, &unpacked).unwrap();
        assert_eq!(
            fs::read(unpacked.join("squashfs/hello.txt")).unwrap(),
            b"hello squashfs"
        );

        let _ = fs::remove_dir_all(&work);
    }
}

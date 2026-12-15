use crate::sparse::ImageSource;
use anyhow::{Context, Result, bail};
use flate2::read::GzDecoder;
use md5::{Digest, Md5};
use serde::Serialize;
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::Path;
use tracing::info;
use zip::ZipArchive;

#[derive(Debug, Clone, Serialize)]
pub struct ArchiveEntryInfo {
    pub path: String,
    pub size: u64,
    pub is_dir: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ArchiveMetadata {
    pub format: String,
    pub md5_verified: Option<bool>,
    pub entries: Vec<ArchiveEntryInfo>,
}

pub fn inspect_zip(image_path: &Path) -> Result<serde_json::Value> {
    let file = File::open(image_path)?;
    let mut archive = ZipArchive::new(BufReader::new(file))?;
    let mut entries = Vec::with_capacity(archive.len());
    for i in 0..archive.len() {
        let f = archive.by_index(i)?;
        entries.push(ArchiveEntryInfo {
            path: f.name()?.into_owned(),
            size: f.size(),
            is_dir: f.is_dir(),
        });
    }
    serde_json::to_value(ArchiveMetadata {
        format: "zip".to_string(),
        md5_verified: None,
        entries,
    })
    .map_err(Into::into)
}

pub fn is_tar_header(buf: &[u8]) -> bool {
    buf.len() >= 263 && &buf[257..262] == b"ustar"
}

pub fn is_gzip_tar(src: &ImageSource) -> bool {
    let mut head = [0u8; 2];
    if src.len() < 32 || src.read_at(0, &mut head).is_err() {
        return false;
    }
    if head != [0x1F, 0x8B] {
        return false;
    }
    let read_len = src.len().min(64 * 1024) as usize;
    let mut comp = vec![0u8; read_len];
    if src.read_at(0, &mut comp).is_err() {
        return false;
    }
    let mut dec = GzDecoder::new(&comp[..]);
    let mut tar_hdr = [0u8; 512];
    dec.read_exact(&mut tar_hdr).is_ok() && is_tar_header(&tar_hdr)
}

fn check_tar_md5_footer(image_path: &Path) -> Result<(u64, Option<bool>)> {
    let file_len = fs::metadata(image_path)?.len();
    if file_len < 512 {
        return Ok((file_len, None));
    }
    let tail_read = file_len.min(512) as usize;
    let mut f = File::open(image_path)?;
    use std::io::{Seek, SeekFrom};
    f.seek(SeekFrom::End(-(tail_read as i64)))?;
    let mut tail = vec![0u8; tail_read];
    f.read_exact(&mut tail)?;

    // Samsung .tar.md5 appends "<32-hex-md5>  <filename>\n" after the 512-byte-aligned tar stream.
    let trimmed_end = tail
        .iter()
        .rposition(|&b| b != 0 && b != b'\n' && b != b'\r')
        .map(|i| i + 1)
        .unwrap_or(0);
    if trimmed_end > 34 {
        let line_start = tail[..trimmed_end]
            .iter()
            .rposition(|&b| b == 0 || b == b'\n')
            .map(|i| i + 1)
            .unwrap_or(0);
        let line = &tail[line_start..trimmed_end];
        if line.len() >= 34
            && line[32..34] == *b"  "
            && line[..32].iter().all(|b| b.is_ascii_hexdigit())
        {
            let expected_hex = std::str::from_utf8(&line[..32])?.to_ascii_lowercase();
            let tar_end = file_len - tail_read as u64 + line_start as u64;
            f.seek(SeekFrom::Start(0))?;
            let mut hasher = Md5::new();
            let mut buf = vec![0u8; 1024 * 1024];
            let mut rem = tar_end;
            while rem > 0 {
                let take = rem.min(buf.len() as u64) as usize;
                f.read_exact(&mut buf[..take])?;
                hasher.update(&buf[..take]);
                rem -= take as u64;
            }
            let actual_hex: String = hasher
                .finalize()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            return Ok((tar_end, Some(actual_hex == expected_hex)));
        }
    }
    Ok((file_len, None))
}

pub fn inspect_tar(image_path: &Path, is_gzip: bool) -> Result<serde_json::Value> {
    let (tar_end, md5_verified) = if is_gzip {
        (fs::metadata(image_path)?.len(), None)
    } else {
        check_tar_md5_footer(image_path)?
    };

    let file = File::open(image_path)?;
    let reader: Box<dyn Read> = if is_gzip {
        Box::new(GzDecoder::new(BufReader::new(file)))
    } else {
        Box::new(BufReader::new(file).take(tar_end))
    };
    let mut archive = tar::Archive::new(reader);
    let mut entries = Vec::new();
    for entry_res in archive.entries()? {
        let entry = entry_res?;
        let path = entry.path()?.to_string_lossy().into_owned();
        let size = entry.header().size()?;
        let is_dir = entry.header().entry_type().is_dir();
        entries.push(ArchiveEntryInfo { path, size, is_dir });
    }
    let format = if is_gzip {
        "tar.gz"
    } else if md5_verified.is_some() {
        "tar.md5"
    } else {
        "tar"
    };
    serde_json::to_value(ArchiveMetadata {
        format: format.to_string(),
        md5_verified,
        entries,
    })
    .map_err(Into::into)
}

pub fn unpack_7z(archive_path: &Path, out_dir: &Path) -> Result<()> {
    fs::create_dir_all(out_dir)?;
    sevenz_rust2::decompress_file(archive_path, out_dir)
        .map_err(|e| anyhow::anyhow!("failed to extract 7z {}: {e}", archive_path.display()))?;
    info!(out = %out_dir.display(), "7z.unpacked");
    Ok(())
}

pub fn unpack_tar(image_path: &Path, out_dir: &Path, is_gzip: bool) -> Result<()> {
    let (tar_end, md5_verified) = if is_gzip {
        (fs::metadata(image_path)?.len(), None)
    } else {
        check_tar_md5_footer(image_path)?
    };
    if md5_verified == Some(false) {
        bail!(
            "tar.md5 checksum verification failed for {}",
            image_path.display()
        );
    }

    fs::create_dir_all(out_dir)?;
    let file = File::open(image_path)
        .with_context(|| format!("failed to open {}", image_path.display()))?;
    let reader: Box<dyn Read> = if is_gzip {
        Box::new(GzDecoder::new(BufReader::with_capacity(1024 * 1024, file)))
    } else {
        Box::new(BufReader::with_capacity(1024 * 1024, file).take(tar_end))
    };
    let mut archive = tar::Archive::new(reader);
    archive.unpack(out_dir)?;
    info!(
        path = %image_path.display(),
        out = %out_dir.display(),
        gzip = is_gzip,
        md5_verified = ?md5_verified,
        "tar.unpacked"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_work(prefix: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("{prefix}_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn tar_gz_and_tar_md5_unpack_and_verify() {
        let work = temp_work("opreker_archive_test");
        let src_dir = work.join("src");
        fs::create_dir_all(&src_dir).unwrap();
        fs::write(src_dir.join("boot.img"), b"ANDROID!-dummy-boot").unwrap();

        // 1. tar.gz
        let tgz_path = work.join("fw.tar.gz");
        {
            let gz = GzEncoder::new(File::create(&tgz_path).unwrap(), Compression::fast());
            let mut tb = tar::Builder::new(gz);
            tb.append_path_with_name(src_dir.join("boot.img"), "boot.img")
                .unwrap();
            let gz = tb.into_inner().unwrap();
            gz.finish().unwrap();
        }
        let f = File::open(&tgz_path).unwrap();
        let src = ImageSource::open(&f).unwrap();
        assert!(is_gzip_tar(&src));
        let out_tgz = work.join("out_tgz");
        unpack_tar(&tgz_path, &out_tgz, true).unwrap();
        assert_eq!(
            fs::read(out_tgz.join("boot.img")).unwrap(),
            b"ANDROID!-dummy-boot"
        );

        // 2. Samsung tar.md5
        let tmd5_path = work.join("AP_test.tar.md5");
        let mut tar_bytes = Vec::new();
        {
            let mut tb = tar::Builder::new(&mut tar_bytes);
            tb.append_path_with_name(src_dir.join("boot.img"), "boot.img")
                .unwrap();
            tb.finish().unwrap();
        }
        let digest: String = Md5::digest(&tar_bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        tar_bytes.extend_from_slice(format!("{digest}  AP_test.tar\n").as_bytes());
        fs::write(&tmd5_path, &tar_bytes).unwrap();

        let out_tmd5 = work.join("out_tmd5");
        unpack_tar(&tmd5_path, &out_tmd5, false).unwrap();
        assert_eq!(
            fs::read(out_tmd5.join("boot.img")).unwrap(),
            b"ANDROID!-dummy-boot"
        );
        let info = inspect_tar(&tmd5_path, false).unwrap();
        assert_eq!(info["format"], "tar.md5");
        assert_eq!(info["md5_verified"], true);

        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn tar_md5_rejects_corrupted_digest() {
        let work = crate::util::temp::TempDir::new("opreker_bad_md5").unwrap();
        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(4);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            builder
                .append_data(&mut hdr, "boot.img", &b"BOOT"[..])
                .unwrap();
            builder.finish().unwrap();
        }
        tar_bytes.extend_from_slice(b"00000000000000000000000000000000  bad.tar\n");
        let path = work.path().join("bad.tar.md5");
        fs::write(&path, tar_bytes).unwrap();
        let err = unpack_tar(&path, &work.path().join("out"), false).unwrap_err();
        assert!(err.to_string().to_lowercase().contains("md5"));
    }
}

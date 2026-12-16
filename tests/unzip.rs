use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
use std::process::Command;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

fn opreker_bin() -> &'static str {
    env!("CARGO_BIN_EXE_opreker")
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "opreker_test_{name}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn unzip_stored_and_deflated_entries() {
    let work = temp_dir("unzip_mixed");
    let zip_path = work.join("test.zip");
    let out_dir = work.join("out");

    let stored_payload = vec![0xABu8; 256 * 1024];
    let deflated_payload = b"hello opreker pure rust unzip! ".repeat(2048);

    {
        let file = File::create(&zip_path).unwrap();
        let mut zw = ZipWriter::new(file);

        zw.add_directory("nested/dir/", SimpleFileOptions::default())
            .unwrap();

        zw.start_file(
            "nested/dir/stored.bin",
            SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
        )
        .unwrap();
        zw.write_all(&stored_payload).unwrap();

        zw.start_file(
            "deflated.txt",
            SimpleFileOptions::default().compression_method(CompressionMethod::Deflated),
        )
        .unwrap();
        zw.write_all(&deflated_payload).unwrap();

        zw.start_file(
            "empty.txt",
            SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
        )
        .unwrap();

        zw.finish().unwrap();
    }

    let output = Command::new(opreker_bin())
        .args([
            "unzip",
            zip_path.to_str().unwrap(),
            "-o",
            out_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "opreker unzip failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    assert_eq!(
        fs::read(out_dir.join("nested/dir/stored.bin")).unwrap(),
        stored_payload
    );
    assert_eq!(
        fs::read(out_dir.join("deflated.txt")).unwrap(),
        deflated_payload
    );
    assert_eq!(fs::read(out_dir.join("empty.txt")).unwrap(), b"");

    let _ = fs::remove_dir_all(&work);
}

#[test]
fn unzip_detects_crc32_corruption_and_allows_no_verify() {
    let work = temp_dir("unzip_crc");
    let zip_path = work.join("corrupt.zip");
    let out_verify = work.join("out_verify");
    let out_noverify = work.join("out_noverify");

    let marker = b"OPREKER_CRC_MARKER_PAYLOAD_1234567890";
    {
        let file = File::create(&zip_path).unwrap();
        let mut zw = ZipWriter::new(file);
        zw.start_file(
            "data.bin",
            SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
        )
        .unwrap();
        zw.write_all(marker).unwrap();
        zw.finish().unwrap();
    }

    let mut raw = fs::read(&zip_path).unwrap();
    let pos = raw
        .windows(marker.len())
        .position(|w| w == marker)
        .expect("marker not found in stored zip");
    raw[pos] ^= 0xFF;
    fs::write(&zip_path, &raw).unwrap();

    let failed = Command::new(opreker_bin())
        .args([
            "unzip",
            zip_path.to_str().unwrap(),
            "-o",
            out_verify.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!failed.status.success(), "expected CRC32 mismatch failure");

    let ok = Command::new(opreker_bin())
        .args([
            "unzip",
            zip_path.to_str().unwrap(),
            "-o",
            out_noverify.to_str().unwrap(),
            "--no-verify",
        ])
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "expected --no-verify to succeed: {}",
        String::from_utf8_lossy(&ok.stderr)
    );

    let _ = fs::remove_dir_all(&work);
}

#[test]
fn unzip_skips_zip_slip_paths() {
    let work = temp_dir("unzip_slip");
    let zip_path = work.join("slip.zip");
    let out_dir = work.join("out");

    {
        let file = File::create(&zip_path).unwrap();
        let mut zw = ZipWriter::new(file);
        zw.start_file(
            "../escaped.txt",
            SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
        )
        .unwrap();
        zw.write_all(b"bad").unwrap();

        zw.start_file(
            "safe.txt",
            SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
        )
        .unwrap();
        zw.write_all(b"good").unwrap();
        zw.finish().unwrap();
    }

    let output = Command::new(opreker_bin())
        .args([
            "unzip",
            zip_path.to_str().unwrap(),
            "-o",
            out_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(!work.join("escaped.txt").exists());
    assert_eq!(fs::read(out_dir.join("safe.txt")).unwrap(), b"good");

    let _ = fs::remove_dir_all(&work);
}

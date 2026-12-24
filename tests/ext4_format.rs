use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("{prefix}_{}_{nanos}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn opreker_bin() -> &'static str {
    env!("CARGO_BIN_EXE_opreker")
}

fn make_ext4_img(src_dir: &Path, out_img: &Path) {
    let status = Command::new("mke2fs")
        .args(["-q", "-t", "ext4", "-d"])
        .arg(src_dir)
        .arg(out_img)
        .arg("16M")
        .status()
        .expect("failed to run mke2fs");
    assert!(status.success(), "mke2fs failed");
}

#[test]
fn ext4_unpack_inspect_and_lossless_repack() {
    let work = temp_dir("opreker_it_ext4");
    let src_dir = work.join("src");
    fs::create_dir_all(src_dir.join("etc")).unwrap();
    fs::write(src_dir.join("etc/hello.txt"), b"hello-ext4").unwrap();
    fs::hard_link(src_dir.join("etc/hello.txt"), src_dir.join("etc/hardlink")).unwrap();
    std::os::unix::fs::symlink("hello.txt", src_dir.join("etc/link")).unwrap();
    let sparse_path = src_dir.join("sparse.bin");
    fs::write(&sparse_path, b"DATA").unwrap();
    let f = fs::OpenOptions::new()
        .write(true)
        .open(&sparse_path)
        .unwrap();
    f.set_len(256 * 1024).unwrap();
    drop(f);

    let orig_img = work.join("orig.img");
    make_ext4_img(&src_dir, &orig_img);

    let inspect = Command::new(opreker_bin())
        .args(["inspect", orig_img.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(inspect.status.success());
    let inspect_json: serde_json::Value = serde_json::from_slice(&inspect.stdout).unwrap();
    assert_eq!(inspect_json["kind"], "ext4");
    assert_eq!(inspect_json["details"]["format"], "ext4");

    let unpacked = work.join("unpacked");
    let st = Command::new(opreker_bin())
        .args([
            "unpack",
            "--hash",
            orig_img.to_str().unwrap(),
            "-o",
            unpacked.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success(), "ext4 unpack failed");
    let part_dir = unpacked.join("orig");
    assert_eq!(
        fs::read(part_dir.join("etc/hello.txt")).unwrap(),
        b"hello-ext4"
    );
    assert_eq!(
        fs::read_link(part_dir.join("etc/link")).unwrap(),
        PathBuf::from("hello.txt")
    );
    assert_eq!(
        fs::metadata(part_dir.join("etc/hardlink")).unwrap().ino(),
        fs::metadata(part_dir.join("etc/hello.txt")).unwrap().ino()
    );
    assert_eq!(
        fs::metadata(part_dir.join("sparse.bin")).unwrap().len(),
        256 * 1024
    );

    let repacked = work.join("repacked.img");
    let st = Command::new(opreker_bin())
        .args([
            "repack",
            "--hash",
            unpacked.to_str().unwrap(),
            "-o",
            repacked.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success(), "ext4 repack failed");
    assert_eq!(fs::read(&repacked).unwrap(), fs::read(&orig_img).unwrap());

    let _ = fs::remove_dir_all(&work);
}

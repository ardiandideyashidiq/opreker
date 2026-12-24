use std::fs;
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

fn mkfs_erofs(src_dir: &Path, out_img: &Path) {
    let status = Command::new("mkfs.erofs")
        .arg("--quiet")
        .arg("-z")
        .arg("lz4")
        .arg(out_img)
        .arg(src_dir)
        .status()
        .expect("failed to run mkfs.erofs");
    assert!(status.success(), "mkfs.erofs failed");
}

#[test]
fn debloat_compact_erofs_image_stays_valid_and_removes_paths() {
    let work = temp_dir("opreker_debloat_it");
    let src = work.join("src");
    fs::create_dir_all(src.join("app/Keep")).unwrap();
    fs::create_dir_all(src.join("app/Drop")).unwrap();
    let keep = vec![b'K'; 64 * 1024];
    let mut x = 0x1234_5678u32;
    let drop_data: Vec<u8> = (0..128 * 1024)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            (x & 0xFF) as u8
        })
        .collect();
    fs::write(src.join("app/Keep/keep.bin"), &keep).unwrap();
    fs::write(src.join("app/Drop/drop.bin"), &drop_data).unwrap();
    fs::write(src.join("app/note.txt"), b"hello").unwrap();

    let img = work.join("product.img");
    mkfs_erofs(&src, &img);
    let old_size = fs::metadata(&img).unwrap().len();

    let out = work.join("product_debloat.img");
    let st = Command::new(opreker_bin())
        .args([
            "debloat",
            img.to_str().unwrap(),
            "--remove",
            "app/Drop",
            "-o",
            out.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success(), "debloat failed");
    assert!(fs::metadata(&out).unwrap().len() < old_size);

    if let Ok(version) = Command::new("fsck.erofs").arg("-V").output()
        && version.status.success()
    {
        let fsck = Command::new("fsck.erofs").arg(&out).status().unwrap();
        assert!(fsck.success(), "fsck.erofs rejected debloated image");
    }

    let unpacked = work.join("unpacked");
    let st = Command::new(opreker_bin())
        .args([
            "unpack",
            out.to_str().unwrap(),
            "-o",
            unpacked.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success(), "unpack of debloated image failed");
    let part = unpacked.join("product_debloat");
    assert!(!part.join("app/Drop").exists());
    assert_eq!(fs::read(part.join("app/Keep/keep.bin")).unwrap(), keep);
    assert_eq!(fs::read(part.join("app/note.txt")).unwrap(), b"hello");

    let _ = fs::remove_dir_all(&work);
}

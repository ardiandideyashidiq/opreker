use sha2::{Digest, Sha256};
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

fn sha256_file(path: &Path) -> String {
    let bytes = fs::read(path).unwrap();
    let digest = Sha256::digest(&bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn opreker_bin() -> &'static str {
    env!("CARGO_BIN_EXE_opreker")
}

fn make_erofs_img(src_dir: &Path, out_img: &Path) {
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
fn single_erofs_unpack_repack_lossless_and_detects_edits() {
    let work = temp_dir("opreker_it_single");
    let src_dir = work.join("src");
    fs::create_dir_all(src_dir.join("etc")).unwrap();
    fs::write(src_dir.join("etc/hello.txt"), b"hello-world-1234").unwrap();

    let orig_img = work.join("orig.img");
    make_erofs_img(&src_dir, &orig_img);
    let orig_hash = sha256_file(&orig_img);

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
    assert!(st.success(), "unpack failed");
    assert!(unpacked.join("config/baseline.json").is_file());

    // Unmodified repack -> exact same SHA-256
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
    assert!(st.success(), "repack failed");
    assert_eq!(sha256_file(&repacked), orig_hash);

    // Modify file in-place (same length) -> repack must rebuild & differ
    fs::write(unpacked.join("orig/etc/hello.txt"), b"HELLO-WORLD-5678").unwrap();
    let repacked_mod = work.join("repacked_mod.img");
    let st = Command::new(opreker_bin())
        .args([
            "repack",
            "--hash",
            unpacked.to_str().unwrap(),
            "-o",
            repacked_mod.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success(), "repack after edit failed");
    assert_ne!(sha256_file(&repacked_mod), orig_hash);

    // Re-unpack modified image and verify updated file content
    let unpacked2 = work.join("unpacked2");
    let st = Command::new(opreker_bin())
        .args([
            "unpack",
            repacked_mod.to_str().unwrap(),
            "-o",
            unpacked2.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success(), "re-unpack failed");
    assert!(
        !unpacked2.join("config/baseline.json").exists(),
        "proof hashing should be off by default"
    );
    assert_eq!(
        fs::read(unpacked2.join("repacked_mod/etc/hello.txt")).unwrap(),
        b"HELLO-WORLD-5678"
    );

    let _ = fs::remove_dir_all(&work);
}

#[test]
fn super_sparse_unpack_repack_lossless_and_partial_edit() {
    let work = temp_dir("opreker_it_super");
    let sys_src = work.join("sys_src");
    let ven_src = work.join("ven_src");
    fs::create_dir_all(sys_src.join("bin")).unwrap();
    fs::create_dir_all(ven_src.join("etc")).unwrap();
    fs::write(sys_src.join("bin/app"), vec![0x41u8; 4096]).unwrap();
    fs::write(ven_src.join("etc/prop"), b"ro.vendor=1\n").unwrap();

    let sys_img = work.join("system_a.img");
    let ven_img = work.join("vendor_a.img");
    make_erofs_img(&sys_src, &sys_img);
    make_erofs_img(&ven_src, &ven_img);

    let sys_sz = fs::metadata(&sys_img).unwrap().len();
    let ven_sz = fs::metadata(&ven_img).unwrap().len();

    let super_img = work.join("super.img");
    let st = Command::new("lpmake")
        .args([
            "--device-size=67108864",
            "--metadata-size=65536",
            "--metadata-slots=2",
            "--block-size=4096",
            "--alignment=1048576",
            "--group=main_a:67108864",
            &format!("--partition=system_a:readonly:{sys_sz}:main_a"),
            &format!("--image=system_a={}", sys_img.display()),
            &format!("--partition=vendor_a:readonly:{ven_sz}:main_a"),
            &format!("--image=vendor_a={}", ven_img.display()),
            "--sparse",
            "--output",
            super_img.to_str().unwrap(),
        ])
        .status()
        .expect("failed to run lpmake");
    assert!(st.success(), "lpmake failed");
    let orig_hash = sha256_file(&super_img);

    let unpacked = work.join("unpacked");
    let st = Command::new(opreker_bin())
        .args([
            "unpack",
            "--hash",
            super_img.to_str().unwrap(),
            "-o",
            unpacked.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success(), "super unpack failed");
    assert!(unpacked.join("config/baseline.json").is_file());
    assert!(
        unpacked.join("system_a.img").is_file(),
        "system_a.img should be extracted"
    );
    assert!(
        unpacked.join("vendor_a.img").is_file(),
        "vendor_a.img should be extracted"
    );
    assert!(
        !unpacked.join("system_a").exists(),
        "super unpack should stop at partition images"
    );
    assert!(
        !unpacked.join("vendor_a").exists(),
        "super unpack should stop at partition images"
    );

    // 1. Unmodified repack -> exact same SHA-256
    let repacked = work.join("super_repacked.img");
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
    assert!(st.success(), "super repack failed");
    assert_eq!(sha256_file(&repacked), orig_hash);

    // 2. Unmodified repack with --no-sparse -> raw image (different hash, not sparse magic)
    let repacked_raw = work.join("super_raw.img");
    let st = Command::new(opreker_bin())
        .args([
            "repack",
            "--hash",
            unpacked.to_str().unwrap(),
            "--no-sparse",
            "-o",
            repacked_raw.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success(), "super repack --no-sparse failed");
    let raw_head = &fs::read(&repacked_raw).unwrap()[..4];
    assert_ne!(raw_head, &[0x3a, 0xff, 0x26, 0xed]);

    // 3. Unpack only system_a.img, modify it, repack system_a.img, then repack super
    let sys_unpacked = work.join("sys_unpacked");
    let st = Command::new(opreker_bin())
        .args([
            "unpack",
            unpacked.join("system_a.img").to_str().unwrap(),
            "-o",
            sys_unpacked.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success(), "partition unpack failed");
    assert_eq!(
        fs::read(sys_unpacked.join("system_a/bin/app")).unwrap(),
        vec![0x41u8; 4096]
    );

    fs::write(sys_unpacked.join("system_a/bin/app"), vec![0x42u8; 4096]).unwrap();
    let st = Command::new(opreker_bin())
        .args([
            "repack",
            sys_unpacked.to_str().unwrap(),
            "-o",
            unpacked.join("system_a.img").to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success(), "partition repack failed");

    let repacked_mod = work.join("super_mod.img");
    let st = Command::new(opreker_bin())
        .args([
            "repack",
            "--hash",
            unpacked.to_str().unwrap(),
            "-o",
            repacked_mod.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success(), "super repack after edit failed");
    assert_ne!(sha256_file(&repacked_mod), orig_hash);

    let unpacked2 = work.join("unpacked2");
    let st = Command::new(opreker_bin())
        .args([
            "unpack",
            repacked_mod.to_str().unwrap(),
            "-o",
            unpacked2.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success(), "re-unpack super_mod failed");

    let sys_unpacked2 = work.join("sys_unpacked2");
    let st = Command::new(opreker_bin())
        .args([
            "unpack",
            unpacked2.join("system_a.img").to_str().unwrap(),
            "-o",
            sys_unpacked2.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success(), "re-unpack system_a.img failed");
    assert_eq!(
        fs::read(sys_unpacked2.join("system_a/bin/app")).unwrap(),
        vec![0x42u8; 4096]
    );

    let ven_unpacked2 = work.join("ven_unpacked2");
    let st = Command::new(opreker_bin())
        .args([
            "unpack",
            unpacked2.join("vendor_a.img").to_str().unwrap(),
            "-o",
            ven_unpacked2.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success(), "re-unpack vendor_a.img failed");
    assert_eq!(
        fs::read(ven_unpacked2.join("vendor_a/etc/prop")).unwrap(),
        b"ro.vendor=1\n"
    );

    let _ = fs::remove_dir_all(&work);
}

#[test]
fn super_raw_unpack_repack_lossless_and_sparse_flag_and_config_edits() {
    let work = temp_dir("opreker_it_raw_super");
    let sys_src = work.join("sys_src");
    fs::create_dir_all(sys_src.join("bin")).unwrap();
    fs::write(sys_src.join("bin/app"), vec![0x33u8; 4096]).unwrap();

    let sys_img = work.join("system_a.img");
    make_erofs_img(&sys_src, &sys_img);
    let sys_sz = fs::metadata(&sys_img).unwrap().len();

    let raw_super = work.join("raw_super.img");
    let st = Command::new("lpmake")
        .args([
            "--device-size=67108864",
            "--metadata-size=65536",
            "--metadata-slots=2",
            "--block-size=4096",
            "--alignment=1048576",
            "--group=main_a:67108864",
            &format!("--partition=system_a:readonly:{sys_sz}:main_a"),
            &format!("--image=system_a={}", sys_img.display()),
            "--output",
            raw_super.to_str().unwrap(),
        ])
        .status()
        .expect("failed to run lpmake");
    assert!(st.success(), "lpmake raw failed");
    let orig_hash = sha256_file(&raw_super);

    let unpacked = work.join("unpacked");
    let st = Command::new(opreker_bin())
        .args([
            "unpack",
            "--hash",
            raw_super.to_str().unwrap(),
            "-o",
            unpacked.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success(), "raw super unpack failed");
    assert!(
        unpacked.join("system_a.img").is_file(),
        "system_a.img should be extracted"
    );
    assert!(
        !unpacked.join("system_a").exists(),
        "raw super unpack should stop at partition images"
    );

    // 1. Default repack (no flags) on raw super.img -> exact same SHA-256
    let repacked = work.join("repacked_raw.img");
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
    assert!(st.success(), "raw super repack failed");
    assert_eq!(sha256_file(&repacked), orig_hash);

    // 2. Explicit --sparse on raw super.img -> produces sparse image (sparse magic)
    let repacked_sparse = work.join("repacked_sparse.img");
    let st = Command::new(opreker_bin())
        .args([
            "repack",
            "--hash",
            unpacked.to_str().unwrap(),
            "--sparse",
            "-o",
            repacked_sparse.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success(), "raw super repack --sparse failed");
    let sparse_head = &fs::read(&repacked_sparse).unwrap()[..4];
    assert_eq!(sparse_head, &[0x3a, 0xff, 0x26, 0xed]);

    // 3. Unpack system_a.img, then test -z lz4hc override & fs_config edit on partition
    let sys_unpacked = work.join("sys_unpacked");
    let st = Command::new(opreker_bin())
        .args([
            "unpack",
            "--hash",
            unpacked.join("system_a.img").to_str().unwrap(),
            "-o",
            sys_unpacked.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success(), "partition unpack failed");
    let orig_sys_hash = sha256_file(&unpacked.join("system_a.img"));

    let repacked_z = work.join("repacked_z.img");
    let st = Command::new(opreker_bin())
        .args([
            "repack",
            sys_unpacked.to_str().unwrap(),
            "-z",
            "lz4hc",
            "-o",
            repacked_z.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success(), "partition repack -z lz4hc failed");
    assert_ne!(sha256_file(&repacked_z), orig_sys_hash);

    // 4. Editing *_fs_config invalidates passthrough
    let fs_cfg = sys_unpacked.join("config/system_a_fs_config");
    let orig_cfg = fs::read_to_string(&fs_cfg).unwrap();
    fs::write(&fs_cfg, format!("{orig_cfg}# comment\n")).unwrap();
    let repacked_cfg = work.join("repacked_cfg.img");
    let st = Command::new(opreker_bin())
        .args([
            "repack",
            "--hash",
            sys_unpacked.to_str().unwrap(),
            "-o",
            repacked_cfg.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success(), "repack after fs_config edit failed");
    assert_ne!(sha256_file(&repacked_cfg), orig_sys_hash);

    let _ = fs::remove_dir_all(&work);
}

#[test]
fn rebuilt_erofs_full_index_passes_reference_fsck() {
    let work = temp_dir("opreker_it_erofs_fsck");
    let src_dir = work.join("src");
    fs::create_dir_all(src_dir.join("etc/nested")).unwrap();
    fs::write(src_dir.join("etc/compressible.bin"), vec![b'A'; 256 * 1024]).unwrap();
    let mut patterned = Vec::with_capacity(100_000);
    for i in 0..100_000usize {
        patterned.push(((i * 37 + i / 251) % 256) as u8);
    }
    fs::write(src_dir.join("etc/nested/patterned.bin"), &patterned).unwrap();
    fs::write(src_dir.join("etc/small.txt"), b"small").unwrap();
    fs::write(src_dir.join("!leading-punctuation"), b"sorted-before-dot").unwrap();
    fs::create_dir_all(src_dir.join("many")).unwrap();
    for i in 0..80 {
        fs::write(
            src_dir.join(format!("many/entry_{i:03}.txt")),
            format!("entry {i}\n").repeat(20),
        )
        .unwrap();
    }
    std::os::unix::fs::symlink("etc/small.txt", src_dir.join("short-link")).unwrap();
    std::os::unix::fs::symlink("target".repeat(400), src_dir.join("long-link")).unwrap();
    fs::hard_link(
        src_dir.join("etc/small.txt"),
        src_dir.join("etc/small-hardlink.txt"),
    )
    .unwrap();
    let fifo_path = src_dir.join("special_fifo");
    let fifo_c = std::ffi::CString::new(fifo_path.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o640) }, 0);

    let orig_img = work.join("orig.img");
    make_erofs_img(&src_dir, &orig_img);

    let unpacked = work.join("unpacked");
    let st = Command::new(opreker_bin())
        .args([
            "unpack",
            orig_img.to_str().unwrap(),
            "-o",
            unpacked.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success(), "unpack failed");
    {
        use std::os::unix::fs::FileTypeExt;
        let fifo_meta = fs::symlink_metadata(unpacked.join("orig/special_fifo"))
            .expect("unpack should materialize FIFO nodes");
        assert!(fifo_meta.file_type().is_fifo());
    }

    fs::write(
        unpacked.join("orig/etc/small.txt"),
        b"edited-small-content-for-rebuild",
    )
    .unwrap();

    let repacked_lz4 = work.join("repacked_lz4.img");
    let st = Command::new(opreker_bin())
        .args([
            "repack",
            unpacked.to_str().unwrap(),
            "-z",
            "lz4",
            "-o",
            repacked_lz4.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success(), "repack lz4 failed");

    let repacked_none = work.join("repacked_none.img");
    let st = Command::new(opreker_bin())
        .args([
            "repack",
            unpacked.to_str().unwrap(),
            "-z",
            "none",
            "-o",
            repacked_none.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success(), "repack none failed");

    for img in [&repacked_lz4, &repacked_none] {
        let fsck = Command::new("fsck.erofs")
            .arg(img)
            .output()
            .expect("failed to run fsck.erofs");
        assert!(
            fsck.status.success(),
            "fsck.erofs rejected {}: {}{}",
            img.display(),
            String::from_utf8_lossy(&fsck.stdout),
            String::from_utf8_lossy(&fsck.stderr)
        );
        let dump = Command::new("dump.erofs")
            .arg("--path=/special_fifo")
            .arg(img)
            .output()
            .expect("failed to run dump.erofs");
        assert!(
            dump.status.success(),
            "dump.erofs failed for {}: {}{}",
            img.display(),
            String::from_utf8_lossy(&dump.stdout),
            String::from_utf8_lossy(&dump.stderr)
        );
        assert!(
            String::from_utf8_lossy(&dump.stdout).contains("FIFO"),
            "dump.erofs did not report FIFO for {}: {}",
            img.display(),
            String::from_utf8_lossy(&dump.stdout)
        );
    }

    let extract_dir = work.join("fsck_extract");
    fs::create_dir_all(&extract_dir).unwrap();
    let st = Command::new("fsck.erofs")
        .arg(format!("--extract={}", extract_dir.display()))
        .arg(&repacked_lz4)
        .status()
        .expect("failed to run fsck.erofs --extract");
    assert!(st.success(), "fsck.erofs extract failed");
    assert_eq!(
        fs::read(extract_dir.join("etc/small.txt")).unwrap(),
        b"edited-small-content-for-rebuild"
    );
    assert_eq!(
        fs::read(extract_dir.join("etc/compressible.bin")).unwrap(),
        vec![b'A'; 256 * 1024]
    );
    assert_eq!(
        fs::read(extract_dir.join("etc/nested/patterned.bin")).unwrap(),
        patterned
    );
    assert_eq!(
        fs::read_link(extract_dir.join("long-link")).unwrap(),
        PathBuf::from("target".repeat(400))
    );

    let _ = fs::remove_dir_all(&work);
}

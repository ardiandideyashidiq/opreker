use sha2::{Digest, Sha256};
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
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

struct MountGuard {
    mnt: PathBuf,
}

impl Drop for MountGuard {
    fn drop(&mut self) {
        let _ = Command::new(opreker_bin())
            .args(["umount", "--discard", self.mnt.to_str().unwrap()])
            .status();
    }
}

#[test]
fn mount_edit_and_surgical_repack_single_erofs() {
    let work = temp_dir("opreker_mnt_single");
    let src = work.join("src");
    fs::create_dir_all(src.join("bin")).unwrap();
    fs::create_dir_all(src.join("app/BloatApp")).unwrap();
    fs::write(src.join("build.prop"), b"ro.product.model=TestPhone\n").unwrap();
    fs::write(src.join("app/BloatApp/Bloat.apk"), b"bloatware-payload").unwrap();
    fs::write(src.join("keep.txt"), b"untouched-content").unwrap();

    let orig_img = work.join("vendor.img");
    make_erofs_img(&src, &orig_img);
    let orig_hash = sha256_file(&orig_img);

    let mnt = work.join("mnt");
    let st = Command::new(opreker_bin())
        .args(["mount", orig_img.to_str().unwrap(), mnt.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(st.success(), "mount failed");
    let _guard = MountGuard { mnt: mnt.clone() };

    // 1. Read-only inspection works immediately
    let bp = fs::read_to_string(mnt.join("build.prop")).unwrap();
    assert_eq!(bp, "ro.product.model=TestPhone\n");

    // 2. Unmodified repack -> lossless passthrough (identical SHA-256)
    let passthrough = work.join("passthrough.img");
    let st = Command::new(opreker_bin())
        .args([
            "repack",
            mnt.to_str().unwrap(),
            "-o",
            passthrough.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success(), "passthrough repack failed");
    assert_eq!(sha256_file(&passthrough), orig_hash);

    // 3. Edit build.prop, insert a binary with chmod +x, remove bloatware
    fs::write(
        mnt.join("build.prop"),
        format!("{bp}ro.opreker.patched=1\n"),
    )
    .unwrap();
    let bin_path = mnt.join("bin/mytool");
    fs::write(&bin_path, b"#!/system/bin/sh\necho hi\n").unwrap();
    fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o755)).unwrap();
    let c_path = CString::new(bin_path.as_os_str().as_bytes()).unwrap();
    let c_name = CString::new("user.opreker.selinux").unwrap();
    let selinux_val = b"u:object_r:mytool_exec:s0";
    let rc = unsafe {
        libc::setxattr(
            c_path.as_ptr(),
            c_name.as_ptr(),
            selinux_val.as_ptr() as *const libc::c_void,
            selinux_val.len(),
            0,
        )
    };
    assert_eq!(rc, 0, "setxattr failed");
    fs::write(mnt.join("custom.conf"), b"foo=bar\n").unwrap();
    fs::remove_dir_all(mnt.join("app/BloatApp")).unwrap();

    // Verify live mounted view reflects edits
    assert!(!mnt.join("app/BloatApp").exists());
    assert!(mnt.join("bin/mytool").exists());

    // 4. Surgical repack while mounted
    let repacked = work.join("vendor_mod.img");
    let st = Command::new(opreker_bin())
        .args([
            "repack",
            mnt.to_str().unwrap(),
            "-o",
            repacked.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success(), "surgical repack failed");
    assert_ne!(sha256_file(&repacked), orig_hash);

    // 5. Unmount (keeping delta), then verify repacked image by mounting it read-only
    let st = Command::new(opreker_bin())
        .args(["umount", mnt.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(st.success(), "umount failed");

    let verify_mnt = work.join("verify_mnt");
    let st = Command::new(opreker_bin())
        .args([
            "mount",
            "--ro",
            repacked.to_str().unwrap(),
            verify_mnt.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success(), "verify mount failed");
    let _verify_guard = MountGuard {
        mnt: verify_mnt.clone(),
    };

    assert_eq!(
        fs::read_to_string(verify_mnt.join("build.prop")).unwrap(),
        "ro.product.model=TestPhone\nro.opreker.patched=1\n"
    );
    assert_eq!(
        fs::read_to_string(verify_mnt.join("keep.txt")).unwrap(),
        "untouched-content"
    );
    assert!(!verify_mnt.join("app/BloatApp").exists());
    let tool_md = fs::metadata(verify_mnt.join("bin/mytool")).unwrap();
    assert_eq!(tool_md.permissions().mode() & 0o777, 0o755);
    assert_eq!(tool_md.uid(), 0);
    assert_eq!(tool_md.gid(), 2000);

    let conf_md = fs::metadata(verify_mnt.join("custom.conf")).unwrap();
    assert_eq!(conf_md.uid(), 0);
    assert_eq!(conf_md.gid(), 0);

    // Verify security.selinux stored inside the repacked EROFS image directly
    let unpacked_verify = work.join("unpacked_verify");
    let st = Command::new(opreker_bin())
        .args([
            "unpack",
            repacked.to_str().unwrap(),
            "-o",
            unpacked_verify.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success(), "unpack verify failed");
    let manifest_json =
        fs::read_to_string(unpacked_verify.join("config/vendor_mod_manifest.json")).unwrap();
    assert!(
        manifest_json.contains("\"path\":\"bin/mytool\"")
            && manifest_json.contains("\"selinux_context\":\"u:object_r:mytool_exec:s0\""),
        "expected custom selinux_context in manifest: {manifest_json}"
    );

    // Read-only mount rejects writes
    assert!(fs::write(verify_mnt.join("new.txt"), b"nope").is_err());

    drop(_verify_guard);
    drop(_guard);
    let _ = fs::remove_dir_all(&work);
}

#[test]
fn mount_edit_and_surgical_repack_super_img() {
    let work = temp_dir("opreker_mnt_super");
    let sys_src = work.join("sys_src");
    let ven_src = work.join("ven_src");
    fs::create_dir_all(sys_src.join("app/Bloat")).unwrap();
    fs::create_dir_all(ven_src.join("etc")).unwrap();
    fs::write(sys_src.join("app/Bloat/Bloat.apk"), b"bloat-apk").unwrap();
    fs::write(sys_src.join("framework.txt"), b"untouched-system").unwrap();
    fs::write(ven_src.join("build.prop"), b"ro.vendor.build=1\n").unwrap();

    let sys_img = work.join("system.img");
    let ven_img = work.join("vendor.img");
    make_erofs_img(&sys_src, &sys_img);
    make_erofs_img(&ven_src, &ven_img);

    let sys_sz = fs::metadata(&sys_img).unwrap().len();
    let ven_sz = fs::metadata(&ven_img).unwrap().len();

    let super_img = work.join("super.img");
    let st = Command::new("lpmake")
        .args([
            "--metadata-size",
            "65536",
            "--super-name",
            "super",
            "--metadata-slots",
            "2",
            "--device",
            "super:33554432",
            "--group",
            "main:33554432",
            "--partition",
            &format!("system:readonly:{sys_sz}:main"),
            "--image",
            &format!("system={}", sys_img.display()),
            "--partition",
            &format!("vendor:readonly:{ven_sz}:main"),
            "--image",
            &format!("vendor={}", ven_img.display()),
            "--sparse",
            "--output",
            super_img.to_str().unwrap(),
        ])
        .status()
        .expect("lpmake failed");
    assert!(st.success(), "lpmake failed");
    let orig_hash = sha256_file(&super_img);

    let mnt = work.join("mnt");
    let st = Command::new(opreker_bin())
        .args(["mount", super_img.to_str().unwrap(), mnt.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(st.success(), "mount super failed");
    let _guard = MountGuard { mnt: mnt.clone() };

    // Edit only vendor/build.prop (system stays untouched and will be reused raw!)
    fs::write(
        mnt.join("vendor/build.prop"),
        b"ro.vendor.build=1\nro.vendor.tweaked=true\n",
    )
    .unwrap();

    let repacked = work.join("super_mod.img");
    let st = Command::new(opreker_bin())
        .args([
            "repack",
            mnt.to_str().unwrap(),
            "-o",
            repacked.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success(), "surgical super repack failed");
    assert_ne!(sha256_file(&repacked), orig_hash);

    // Mount repacked super.img and verify both vendor edit and untouched system
    let verify_mnt = work.join("verify_mnt");
    let st = Command::new(opreker_bin())
        .args([
            "mount",
            "--ro",
            repacked.to_str().unwrap(),
            verify_mnt.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success(), "verify super mount failed");
    let _vguard = MountGuard {
        mnt: verify_mnt.clone(),
    };

    assert_eq!(
        fs::read_to_string(verify_mnt.join("vendor/build.prop")).unwrap(),
        "ro.vendor.build=1\nro.vendor.tweaked=true\n"
    );
    assert_eq!(
        fs::read_to_string(verify_mnt.join("system/framework.txt")).unwrap(),
        "untouched-system"
    );

    drop(_vguard);
    drop(_guard);
    let _ = fs::remove_dir_all(&work);
}

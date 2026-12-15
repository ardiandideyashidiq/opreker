mod amlogic;
mod archive;
mod baseline;
mod boot;
mod dtbo;
mod erofs;
mod erofs_build;
mod ext4;
mod ext4_build;
mod f2fs;
mod f2fs_build;
mod format;
mod fstab;
mod inspect;
mod kdz;
mod kernelsu;
mod lk;
mod logo;
mod lp;
mod magisk;
mod merge;
mod mount;
mod ofp;
mod overlay;
mod ozip;
mod pac;
mod payload;
mod port;
mod ramdisk;
mod repack;
mod rockchip;
mod romfs;
mod sdat;
mod selinux;
mod sparse;
mod splash;
mod squashfs;
mod unzip;
mod util;
mod vendor_fmt;

use crate::baseline::{
    BaselineMetadata, PartitionBaseline, compute_partition_baseline, save_baseline_image_and_hash,
    sha256_file,
};

use crate::erofs::{ErofsVolume, FileManifestEntry};
use crate::ext4::Ext4Volume;
use crate::f2fs::F2fsVolume;
use crate::format::ImageKind;
use crate::lp::{LpMetadata, PartitionReader, extract_partition_raw_with_hash, parse_lp_metadata};
use crate::sparse::ImageSource;
use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use rayon::prelude::*;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "opreker",
    about = "Blazing-fast lossless Android image unpacker"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Inspect an Android image and print its detected format and metadata
    Inspect {
        /// Path to the image file
        image: PathBuf,
        /// Emit machine-readable JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Unpack a sparse/raw super.img or EROFS partition image losslessly
    Unpack {
        /// Path to super.img or partition image
        image: PathBuf,
        /// Output directory (defaults to <image_stem>_unpacked next to current dir or tmp)
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Attempt to apply xattrs (e.g. security.selinux) directly on extracted files
        #[arg(long, default_value_t = false)]
        apply_xattrs: bool,
        /// Number of rayon worker threads (defaults to all logical CPUs)
        #[arg(short, long)]
        jobs: Option<usize>,
        /// Comma-separated partition names to extract (payload images only)
        #[arg(long)]
        partitions: Option<String>,
        /// Skip SHA-256 verification of extracted payload partitions
        #[arg(long, default_value_t = false)]
        no_verify: bool,
        /// Recursively extract nested content (e.g. boot ramdisk cpio; enabled by default)
        #[arg(long, conflicts_with = "no_deep", hide = true)]
        deep: bool,
        /// Skip recursive extraction of nested content (e.g. keep boot ramdisk raw)
        #[arg(long, conflicts_with = "deep")]
        no_deep: bool,
    },
    /// Repack an unpacked directory back into a lossless super.img
    Repack {
        /// Path to unpacked directory (containing config/super_layout.json)
        dir: PathBuf,
        /// Output super.img path
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// EROFS compression algorithm when rebuilding (e.g. lz4, lz4hc, zstd; defaults to lz4)
        #[arg(short = 'z', long)]
        compress: Option<String>,
        /// Output Android sparse image (default: preserve baseline format, or sparse if no baseline)
        #[arg(long, conflicts_with = "no_sparse")]
        sparse: bool,
        /// Output raw image instead of Android sparse image
        #[arg(long, conflicts_with = "sparse")]
        no_sparse: bool,
        /// Keep intermediate partition .img files
        #[arg(long, default_value_t = false)]
        keep_partitions: bool,
        /// Number of rayon worker threads (defaults to all logical CPUs)
        #[arg(short, long)]
        jobs: Option<usize>,
    },
    /// Instantly mount a super.img or EROFS partition image via FUSE (with CoW delta overlay)
    Mount {
        /// Path to super.img or EROFS partition image
        image: PathBuf,
        /// Mountpoint directory (defaults to <image_stem>_mnt)
        mountpoint: Option<PathBuf>,
        /// Mount strictly read-only (disallow edits)
        #[arg(long, default_value_t = false)]
        ro: bool,
        /// Run FUSE session in foreground instead of daemonizing
        #[arg(short, long, default_value_t = false)]
        foreground: bool,
        /// Internal readiness notification file for daemon startup
        #[arg(long, hide = true)]
        ready_file: Option<PathBuf>,
    },
    /// Unmount an opreker FUSE mountpoint (preserves delta edits for repack unless --discard)
    Umount {
        /// Mountpoint directory
        mountpoint: PathBuf,
        /// Discard delta edits and remove sidecar state directory
        #[arg(long, default_value_t = false)]
        discard: bool,
    },
    /// Show modified partitions and delta summary for a mounted/unmounted workspace
    Status {
        /// Mountpoint directory
        mountpoint: PathBuf,
    },
    /// Extract a ZIP archive in parallel using pure Rust
    Unzip {
        /// Path to .zip archive
        archive: PathBuf,
        /// Output directory (defaults to <archive_stem> next to the archive)
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Number of rayon worker threads (defaults to all logical CPUs)
        #[arg(short, long)]
        jobs: Option<usize>,
        /// Skip CRC32 verification for maximum extraction speed
        #[arg(long, default_value_t = false)]
        no_verify: bool,
    },
    /// Patch fstab files to disable AVB and/or forced data encryption
    PatchFstab {
        /// Unpacked directory or fstab file path
        target: PathBuf,
        /// Remove AVB/verity flags (avb, avb=..., avb_keys=..., verify)
        #[arg(long, default_value_t = false)]
        avb: bool,
        /// Remove encryption flags (fileencryption=..., forceencrypt, etc.)
        #[arg(long, default_value_t = false)]
        encrypt: bool,
        /// Remove both AVB and encryption flags (default when neither --avb nor --encrypt is set)
        #[arg(long, default_value_t = false)]
        all: bool,
    },
    /// Generate SELinux allow rules (sepolicy.rule and sepolicy.cil) from AVC denied logs
    SelinuxAudit {
        /// Path to audit/dmesg/logcat log file containing avc: denied lines
        log: PathBuf,
        /// Output directory for sepolicy.rule and sepolicy.cil (defaults to current directory)
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Optional target .cil file to append missing allow rules into
        #[arg(long)]
        apply: Option<PathBuf>,
        /// Include untrusted_app denials (skipped by default)
        #[arg(long, default_value_t = false)]
        include_untrusted: bool,
    },
    /// Merge split super/sparsechunk segments (e.g. super.img.0, super_sparsechunk.0) into one image
    MergeSuper {
        /// Directory containing split segments, or path to one segment file
        target: PathBuf,
        /// Output image path (defaults to <dir>/super.img or <prefix>.img)
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Delete source segment files after a successful merge
        #[arg(long, default_value_t = false)]
        delete_sources: bool,
    },
    /// Merge Qualcomm split partition images referenced by rawprogram*.xml
    MergeQcom {
        /// Path to rawprogram*.xml
        xml: PathBuf,
        /// Partition prefix (e.g. userdata, system, vendor)
        partition: String,
        /// Output directory or image file path (defaults to <xml_dir>/<partition>.img)
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Patch a boot/vendor_boot image with Magisk binaries from a Magisk APK (pure Rust)
    MagiskPatch {
        /// Path to boot.img (or vendor_boot.img / init_boot.img)
        boot: PathBuf,
        /// Path to Magisk APK (.apk)
        #[arg(long)]
        apk: PathBuf,
        /// Output patched image path (defaults to <boot_stem>_magisk_patched.img)
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Target ABI inside APK (arm64-v8a, armeabi-v7a, x86, x86_64)
        #[arg(long, default_value = "arm64-v8a")]
        arch: String,
        /// Disable 64-bit magisk64 injection
        #[arg(long, default_value_t = false)]
        no_64bit: bool,
        /// Keep dm-verity/AVB flags in ramdisk fstab
        #[arg(long, default_value_t = false)]
        keep_verity: bool,
        /// Keep forced encryption flags in ramdisk fstab
        #[arg(long, default_value_t = false)]
        keep_force_encrypt: bool,
        /// Patch in recovery mode (RECOVERYMODE=true)
        #[arg(long, default_value_t = false)]
        recovery_mode: bool,
    },
    /// Patch a boot/init_boot/vendor_boot image with KernelSU LKM (pure Rust)
    KsuPatch {
        /// Path to boot.img (or init_boot.img / vendor_boot.img)
        boot: PathBuf,
        /// Optional KernelSU Manager APK (.apk) to extract ksuinit and kernelsu.ko from
        #[arg(long)]
        apk: Option<PathBuf>,
        /// Optional path to kernelsu.ko (overrides APK asset)
        #[arg(long)]
        kmod: Option<PathBuf>,
        /// Optional path to ksuinit (overrides APK asset)
        #[arg(long)]
        init: Option<PathBuf>,
        /// Optional KMI string (e.g. android14-6.1; auto-detected from kernel when omitted)
        #[arg(long)]
        kmi: Option<String>,
        /// Target ABI inside APK (arm64-v8a, armeabi-v7a, x86, x86_64)
        #[arg(long, default_value = "arm64-v8a")]
        arch: String,
        /// Output patched image path (defaults to <boot_stem>_kernelsu_patched.img)
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Convert SELinux .te allow rules to .cil format
    Te2Cil {
        /// Input .te file path
        input: PathBuf,
        /// Output .cil file path (defaults to <input_stem>.cil)
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Trim trailing zero bytes from a raw image file in place
    TrimRaw {
        /// Path to raw .img file
        image: PathBuf,
        /// Optional byte alignment for trimmed size (e.g. 4096; defaults to 1)
        #[arg(long, default_value_t = 1)]
        align: u64,
    },
    /// Convert Android OTA transfer.list + new.dat(.br) into a raw .img
    Sdat2Img {
        /// Path to <part>.transfer.list
        transfer_list: PathBuf,
        /// Path to <part>.new.dat or <part>.new.dat.br
        new_dat: PathBuf,
        /// Output raw .img path (defaults to <part>.img)
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Convert a raw/sparse .img into Android OTA transfer.list + new.dat(.br)
    Img2Sdat {
        /// Input .img path
        image: PathBuf,
        /// Output directory (defaults to input image directory)
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Output file prefix (defaults to input image stem)
        #[arg(long)]
        prefix: Option<String>,
        /// Compress output as .new.dat.br using Brotli
        #[arg(long, default_value_t = false)]
        br: bool,
        /// Brotli compression quality (0..11, default 6)
        #[arg(long, default_value_t = 6)]
        quality: u32,
    },
    /// Pack a directory of *.img files into a CrAU v2 OTA payload.bin
    PackPayload {
        /// Directory containing *.img partition images
        dir: PathBuf,
        /// Output payload.bin path (defaults to <dir>/payload.bin)
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Store uncompressed Replace operations instead of Zstd
        #[arg(long, default_value_t = false)]
        no_compress: bool,
    },
    /// Port boot.img kernel/fstab and/or unpacked system firmware/props from Base ROM to Port ROM
    PortRom {
        /// Base ROM boot.img (when porting boot)
        #[arg(long)]
        base_boot: Option<PathBuf>,
        /// Port ROM boot.img (when porting boot)
        #[arg(long)]
        port_boot: Option<PathBuf>,
        /// Output patched port boot.img path
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Copy ramdisk fstab files from base boot to port boot
        #[arg(long, default_value_t = false)]
        replace_fstab: bool,
        /// Enable insecure/debuggable ADB props in ramdisk default.prop
        #[arg(long, default_value_t = false)]
        enable_adb: bool,
        /// Base unpacked system directory (when porting system files/props)
        #[arg(long)]
        base_dir: Option<PathBuf>,
        /// Port unpacked system directory (when porting system files/props)
        #[arg(long)]
        port_dir: Option<PathBuf>,
        /// Comma-separated relative paths to copy from base_dir to port_dir
        #[arg(long)]
        copy: Option<String>,
        /// Sync density/model/timezone/locale in build.prop (omit to sync)
        #[arg(long, default_value_t = false)]
        no_props: bool,
    },
    /// Convert Android sparse image to raw image (pure Rust simg2img)
    Simg2Img {
        /// Input sparse .img path
        input: PathBuf,
        /// Output raw .img path
        out: PathBuf,
    },
    /// Convert raw image to Android sparse image (pure Rust img2simg)
    Img2Simg {
        /// Input raw .img path
        input: PathBuf,
        /// Output sparse .img path
        out: PathBuf,
        /// Sparse block size in bytes (default 4096)
        #[arg(long, default_value_t = 4096)]
        block_size: u32,
    },
    /// Split a raw or sparse image into *_sparsechunk.N files
    SplitSparse {
        /// Input raw or sparse .img path
        input: PathBuf,
        /// Output directory for sparsechunk files
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Max decoded chunk size in MiB per sparsechunk (default 512)
        #[arg(long, default_value_t = 512)]
        chunk_mb: u64,
        /// Output filename prefix (defaults to input stem)
        #[arg(long)]
        prefix: Option<String>,
    },
    /// Rewrite fs_config and file_contexts prefixes when merging a partition into /system/<part>
    PatchContexts {
        /// Unpacked directory or config directory
        dir: PathBuf,
        /// Partition name (e.g. vendor, product, system_ext)
        partition: String,
    },
    /// Rebuild/resize an ext4 image to minimum size or a target size in MiB (pure Rust)
    ResizeExt4 {
        /// Input ext4 .img path
        image: PathBuf,
        /// Optional output path (overwrites input image if omitted)
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Target minimum size in MiB (omitted = shrink to smallest)
        #[arg(long)]
        size_mb: Option<u64>,
    },
    /// Convert a partition image between EROFS, Ext4, and F2FS (pure Rust)
    Convert {
        /// Input partition image (.img, raw or sparse)
        image: PathBuf,
        /// Target filesystem: erofs, ext4, or f2fs
        #[arg(long)]
        to: String,
        /// Output image path (defaults to <stem>.<to>.img)
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// EROFS compression algorithm when --to erofs (default lz4)
        #[arg(short = 'z', long, default_value = "lz4")]
        compress: String,
        /// Optional minimum size in MiB when --to ext4 or f2fs
        #[arg(long)]
        size_mb: Option<u64>,
        /// Output Android sparse image
        #[arg(long, default_value_t = false)]
        sparse: bool,
    },
    /// Patch MediaTek LK bootloader images (port of R0rt1z2/lkpatcher in pure Rust)
    LkPatch {
        /// Path to lk.img / bootloader image
        image: PathBuf,
        /// Output patched image path (defaults to <stem>_patched.img)
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// List partitions in the LK image
        #[arg(short, long, default_value_t = false)]
        list: bool,
        /// Dump a specific partition by name
        #[arg(short, long)]
        dump: Option<String>,
        /// Analyze security policies in the LK partition
        #[arg(long, default_value_t = false)]
        analyze_policies: bool,
        /// Patch security policies to disable verification
        #[arg(long, default_value_t = false)]
        patch_policies: bool,
        /// Re-sign modified partitions with cert2 bypass (override or wrap)
        #[arg(long)]
        cert_bypass: Option<String>,
        /// Patch category to apply (repeatable)
        #[arg(long)]
        category: Vec<String>,
        /// Patch category to exclude (repeatable)
        #[arg(long)]
        exclude: Vec<String>,
        /// Custom patches.json file
        #[arg(short = 'j', long)]
        patches: Option<PathBuf>,
        /// Perform a dry run without writing output
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
}

fn main() -> Result<()> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();

    let cli = Cli::parse();
    match cli.command {
        Commands::Inspect { image, json } => inspect::run_inspect(&image, json),
        Commands::Unpack {
            image,
            out,
            apply_xattrs,
            jobs,
            partitions,
            no_verify,
            deep: _,
            no_deep,
        } => run_unpack(
            &image,
            out.as_deref(),
            apply_xattrs,
            jobs,
            partitions.as_deref(),
            !no_verify,
            !no_deep,
        ),
        Commands::Repack {
            dir,
            out,
            compress,
            sparse,
            no_sparse,
            keep_partitions,
            jobs,
        } => {
            let sparse_override = if sparse {
                Some(true)
            } else if no_sparse {
                Some(false)
            } else {
                None
            };
            repack::run_repack(
                &dir,
                out.as_deref(),
                compress.as_deref(),
                sparse_override,
                keep_partitions,
                jobs,
            )
        }
        Commands::Mount {
            image,
            mountpoint,
            ro,
            foreground,
            ready_file,
        } => mount::run_mount(
            &image,
            mountpoint.as_deref(),
            ro,
            foreground,
            ready_file.as_deref(),
        ),
        Commands::Umount {
            mountpoint,
            discard,
        } => mount::run_umount(&mountpoint, discard),
        Commands::Status { mountpoint } => mount::run_status(&mountpoint),
        Commands::Unzip {
            archive,
            out,
            jobs,
            no_verify,
        } => unzip::run_unzip(&archive, out.as_deref(), jobs, no_verify),
        Commands::PatchFstab {
            target,
            avb,
            encrypt,
            all,
        } => {
            let (do_avb, do_encrypt) = if all || (!avb && !encrypt) {
                (true, true)
            } else {
                (avb, encrypt)
            };
            fstab::run_patch_fstab(&target, do_avb, do_encrypt).map(|_| ())
        }
        Commands::SelinuxAudit {
            log,
            out,
            apply,
            include_untrusted,
        } => {
            let out_dir = out.unwrap_or_else(|| PathBuf::from("."));
            selinux::run_selinux_audit(&log, &out_dir, apply.as_deref(), include_untrusted)
                .map(|_| ())
        }
        Commands::MergeSuper {
            target,
            out,
            delete_sources,
        } => merge::run_merge_super(&target, out.as_deref(), delete_sources).map(|_| ()),
        Commands::MergeQcom {
            xml,
            partition,
            out,
        } => merge::run_merge_qcom(&xml, &partition, out.as_deref()).map(|_| ()),
        Commands::MagiskPatch {
            boot,
            apk,
            out,
            arch,
            no_64bit,
            keep_verity,
            keep_force_encrypt,
            recovery_mode,
        } => {
            let opts = magisk::MagiskPatchOptions {
                arch,
                is_64bit: !no_64bit,
                keep_verity,
                keep_force_encrypt,
                recovery_mode,
            };
            let r = magisk::run_magisk_patch(&boot, &apk, out.as_deref(), &opts)?;
            info!(
                out = %r.output_path.display(),
                kernel_patches = r.kernel_patches_applied,
                fstab_lines = r.fstab_lines_patched,
                sha1 = %r.sha1,
                "magisk-patch.done"
            );
            Ok(())
        }
        Commands::KsuPatch {
            boot,
            apk,
            kmod,
            init,
            kmi,
            arch,
            out,
        } => {
            let opts = kernelsu::KsuPatchOptions {
                apk,
                kmod,
                init,
                kmi,
                arch,
            };
            let r = kernelsu::run_ksu_patch(&boot, out.as_deref(), &opts)?;
            info!(
                out = %r.output_path.display(),
                kmi = ?r.kmi,
                already_patched = r.already_patched,
                "ksu-patch.done"
            );
            Ok(())
        }
        Commands::Te2Cil { input, out } => selinux::run_te2cil(&input, out.as_deref()),
        Commands::TrimRaw { image, align } => merge::run_trim_raw(&image, align).map(|_| ()),
        Commands::Sdat2Img {
            transfer_list,
            new_dat,
            out,
        } => sdat::run_sdat2img(&transfer_list, &new_dat, out.as_deref()).map(|_| ()),
        Commands::Img2Sdat {
            image,
            out,
            prefix,
            br,
            quality,
        } => sdat::run_img2sdat(&image, out.as_deref(), prefix.as_deref(), br, quality).map(|_| ()),
        Commands::PackPayload {
            dir,
            out,
            no_compress,
        } => {
            let out_path = out.unwrap_or_else(|| dir.join("payload.bin"));
            payload::run_pack_payload(&dir, &out_path, !no_compress)
        }
        Commands::PortRom {
            base_boot,
            port_boot,
            out,
            replace_fstab,
            enable_adb,
            base_dir,
            port_dir,
            copy,
            no_props,
        } => {
            if let (Some(bb), Some(pb)) = (base_boot.as_deref(), port_boot.as_deref()) {
                let out_boot = out.unwrap_or_else(|| {
                    pb.parent()
                        .unwrap_or_else(|| Path::new("."))
                        .join("boot_ported.img")
                });
                port::port_boot_image(bb, pb, &out_boot, replace_fstab, enable_adb)?;
            }
            if let (Some(bd), Some(pd)) = (base_dir.as_deref(), port_dir.as_deref()) {
                let extra: Vec<String> = copy
                    .map(|c| {
                        c.split(',')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect()
                    })
                    .unwrap_or_default();
                port::port_system_dir(bd, pd, &extra, !no_props)?;
            }
            Ok(())
        }
        Commands::Simg2Img { input, out } => sparse::run_simg2img(&input, &out).map(|_| ()),
        Commands::Img2Simg {
            input,
            out,
            block_size,
        } => sparse::run_img2simg(&input, &out, block_size).map(|_| ()),
        Commands::SplitSparse {
            input,
            out,
            chunk_mb,
            prefix,
        } => {
            let out_dir = out.unwrap_or_else(|| {
                input
                    .parent()
                    .unwrap_or_else(|| Path::new("."))
                    .to_path_buf()
            });
            sparse::run_split_sparse(&input, &out_dir, chunk_mb * 1024 * 1024, prefix.as_deref())
                .map(|_| ())
        }
        Commands::PatchContexts { dir, partition } => {
            repack::run_patch_contexts(&dir, &partition).map(|_| ())
        }
        Commands::ResizeExt4 {
            image,
            out,
            size_mb,
        } => ext4_build::run_resize_ext4(&image, out.as_deref(), size_mb).map(|_| ()),
        Commands::Convert {
            image,
            to,
            out,
            compress,
            size_mb,
            sparse,
        } => repack::run_convert_image(&image, &to, out.as_deref(), &compress, size_mb, sparse)
            .map(|_| ()),
        Commands::LkPatch {
            image,
            out,
            list,
            dump,
            analyze_policies,
            patch_policies,
            cert_bypass,
            category,
            exclude,
            patches,
            dry_run,
        } => {
            let bypass = cert_bypass
                .as_deref()
                .map(lk::CertBypassMode::parse)
                .transpose()?;
            let opts = lk::LkPatchOptions {
                out,
                list,
                dump,
                analyze_policies,
                patch_policies,
                cert_bypass: bypass,
                categories: category,
                exclude,
                patches_json: patches,
                dry_run,
            };
            lk::run_lk_patch(&image, &opts)
        }
    }
}

fn run_unpack(
    image_path: &Path,
    out_opt: Option<&Path>,
    apply_xattrs: bool,
    jobs: Option<usize>,
    partitions: Option<&str>,
    verify_payload: bool,
    deep: bool,
) -> Result<()> {
    let total_t0 = Instant::now();

    if let Some(n) = jobs {
        rayon::ThreadPoolBuilder::new()
            .num_threads(n)
            .build_global()
            .context("failed to configure rayon thread pool")?;
    }

    let out_dir = match out_opt {
        Some(p) => p.to_path_buf(),
        None if image_path.is_dir() => image_path.to_path_buf(),
        None => {
            let stem = image_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("unpacked");
            image_path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(format!("{stem}_unpacked"))
        }
    };
    info!(
        image = %image_path.display(),
        out = %out_dir.display(),
        threads = rayon::current_num_threads(),
        "unpack.start"
    );
    let config_dir = out_dir.join("config");
    fs::create_dir_all(&config_dir)?;

    if image_path.is_dir() {
        unpack_super_dir(image_path, &out_dir, &config_dir, apply_xattrs)?;
        info!(
            out = %out_dir.display(),
            total_ms = total_t0.elapsed().as_millis(),
            "unpack.complete"
        );
        return Ok(());
    }

    let file = File::open(image_path)
        .with_context(|| format!("failed to open {}", image_path.display()))?;

    let t_sparse = Instant::now();
    let src = ImageSource::open(&file)?;
    info!(
        sparse = src.is_sparse(),
        chunks = src.chunk_count(),
        virtual_bytes = src.len(),
        elapsed_ms = t_sparse.elapsed().as_millis(),
        "image.indexed"
    );

    let kind = crate::format::detect_kind(&src)?;
    if kind == ImageKind::Payload {
        crate::payload::run_unpack_payload(
            image_path,
            &src,
            &out_dir,
            partitions,
            verify_payload,
            jobs,
        )?;
    } else if kind == ImageKind::Boot || kind == ImageKind::VendorBoot {
        let fmt = if kind == ImageKind::VendorBoot {
            "vendor_boot"
        } else {
            "boot"
        };
        crate::boot::unpack_boot(image_path, &src, fmt, &out_dir, deep)?;
    } else if kind == ImageKind::Dtbo {
        crate::dtbo::unpack_dtbo(image_path, &src, &out_dir)?;
    } else if kind == ImageKind::Logo {
        crate::logo::unpack_logo(image_path, &src, &out_dir)?;
    } else if kind == ImageKind::Amlogic {
        crate::amlogic::unpack_amlogic(image_path, &src, &out_dir)?;
    } else if kind == ImageKind::Rockchip {
        crate::rockchip::unpack_rockchip(image_path, &src, &out_dir)?;
    } else if kind == ImageKind::Romfs {
        crate::romfs::unpack_romfs(image_path, &src, &out_dir)?;
    } else if kind == ImageKind::Squashfs {
        crate::squashfs::unpack_squashfs(image_path, &src, &out_dir)?;
    } else if kind == ImageKind::Splash {
        crate::splash::unpack_splash(&src, &out_dir)?;
    } else if kind == ImageKind::Zip {
        crate::unzip::run_unzip(image_path, Some(&out_dir), None, false)?;
    } else if kind == ImageKind::Tar {
        crate::archive::unpack_tar(image_path, &out_dir, false)?;
    } else if kind == ImageKind::TarGz {
        crate::archive::unpack_tar(image_path, &out_dir, true)?;
    } else if kind == ImageKind::Pac {
        crate::pac::unpack_pac(image_path, &src, &out_dir)?;
    } else if kind == ImageKind::Kdz {
        crate::kdz::unpack_kdz(image_path, &src, &out_dir)?;
    } else if kind == ImageKind::Dz {
        crate::kdz::unpack_dz(image_path, &src, &out_dir)?;
    } else if kind == ImageKind::Ozip {
        crate::ozip::unpack_ozip(image_path, &src, &out_dir)?;
    } else if kind == ImageKind::Ofp {
        crate::ofp::unpack_ofp(image_path, &src, &out_dir)?;
    } else if kind == ImageKind::Ops {
        crate::ofp::unpack_ops(image_path, &src, &out_dir)?;
    } else if kind == ImageKind::UpdateApp {
        crate::vendor_fmt::unpack_update_app(&src, &out_dir)?;
    } else if kind == ImageKind::Allwinner {
        crate::vendor_fmt::unpack_allwinner(&src, &out_dir)?;
    } else if kind == ImageKind::Nb0 {
        crate::vendor_fmt::unpack_nb0(&src, &out_dir)?;
    } else if kind == ImageKind::Gpt {
        crate::vendor_fmt::unpack_gpt(&src, &out_dir)?;
    } else if let Ok(lp_meta) = parse_lp_metadata(&src) {
        unpack_super(image_path, &out_dir, &config_dir, &src, &lp_meta)?;
    } else {
        unpack_partition(image_path, &out_dir, &config_dir, &src, apply_xattrs)?;
    }

    info!(
        out = %out_dir.display(),
        total_ms = total_t0.elapsed().as_millis(),
        "unpack.complete"
    );
    Ok(())
}

fn unpack_super(
    image_path: &Path,
    out_dir: &Path,
    config_dir: &Path,
    src: &ImageSource,
    lp_meta: &LpMetadata,
) -> Result<()> {
    let layout_path = config_dir.join("super_layout.json");
    let layout_file = BufWriter::new(File::create(&layout_path)?);
    serde_json::to_writer_pretty(layout_file, lp_meta)?;

    let non_empty: Vec<_> = lp_meta
        .partitions
        .iter()
        .filter(|p| p.size_bytes > 0)
        .collect();
    info!(
        partitions = non_empty.len(),
        total_partitions = lp_meta.partitions.len(),
        "super.metadata.parsed"
    );

    let t_base = Instant::now();
    let baseline_img_path = config_dir.join(".baseline.img");
    let (part_baselines_res, (baseline_res, layout_sha_res)) = rayon::join(
        || {
            non_empty
                .par_iter()
                .map(|part| -> Result<PartitionBaseline> {
                    let t_part = Instant::now();
                    let part_img_path = out_dir.join(format!("{}.img", part.name));
                    info!(
                        partition = %part.name,
                        size_mb = part.size_bytes / (1024 * 1024),
                        out = %part_img_path.display(),
                        "partition.extract.start"
                    );
                    let image_hash = extract_partition_raw_with_hash(src, part, &part_img_path)?;
                    let pb = PartitionBaseline {
                        name: part.name.clone(),
                        dir_fingerprint: String::new(),
                        manifest_sha256: String::new(),
                        fs_config_sha256: String::new(),
                        file_contexts_sha256: String::new(),
                        image_sha256: Some(image_hash),
                        image_size: Some(part.size_bytes),
                    };
                    info!(
                        partition = %part.name,
                        size_mb = part.size_bytes / (1024 * 1024),
                        elapsed_ms = t_part.elapsed().as_millis(),
                        "partition.extracted"
                    );
                    Ok(pb)
                })
                .collect::<Result<Vec<_>>>()
        },
        || {
            rayon::join(
                || save_baseline_image_and_hash(image_path, &baseline_img_path),
                || sha256_file(&layout_path),
            )
        },
    );
    let part_baselines = part_baselines_res?;
    let (original_sha256, original_size) = baseline_res?;
    let super_layout_sha256 = layout_sha_res?;
    let baseline = BaselineMetadata {
        version: 1,
        original_sha256: original_sha256.clone(),
        original_size,
        original_is_sparse: src.is_sparse(),
        is_super: true,
        baseline_image_relpath: "config/.baseline.img".to_string(),
        super_layout_sha256: Some(super_layout_sha256),
        partitions: part_baselines,
    };
    let baseline_file = BufWriter::new(File::create(config_dir.join("baseline.json"))?);
    serde_json::to_writer_pretty(baseline_file, &baseline)?;
    info!(
        sha256 = %original_sha256,
        elapsed_ms = t_base.elapsed().as_millis(),
        "baseline.recorded"
    );
    Ok(())
}

fn unpack_super_dir(
    super_dir: &Path,
    out_dir: &Path,
    out_config_dir: &Path,
    apply_xattrs: bool,
) -> Result<()> {
    let src_config_dir = super_dir.join("config");
    let src_layout_path = src_config_dir.join("super_layout.json");
    if !src_layout_path.is_file() {
        bail!(
            "missing {}; expected an unpacked super directory",
            src_layout_path.display()
        );
    }

    let layout_file = BufReader::new(
        File::open(&src_layout_path)
            .with_context(|| format!("failed to open {}", src_layout_path.display()))?,
    );
    let lp_meta: LpMetadata = serde_json::from_reader(layout_file)
        .with_context(|| format!("failed to parse {}", src_layout_path.display()))?;

    let out_layout_path = out_config_dir.join("super_layout.json");
    if out_dir != super_dir && !out_layout_path.exists() {
        fs::copy(&src_layout_path, &out_layout_path)?;
    }

    let candidates: Vec<_> = lp_meta
        .partitions
        .iter()
        .filter(|p| p.size_bytes > 0 && super_dir.join(format!("{}.img", p.name)).is_file())
        .collect();
    if candidates.is_empty() {
        bail!("no partition .img files found in {}", super_dir.display());
    }

    info!(
        partitions = candidates.len(),
        "super_dir.partitions.discovered"
    );

    let unpacked_baselines: Vec<PartitionBaseline> = candidates
        .par_iter()
        .filter_map(|part| {
            let t_part = Instant::now();
            let part_img = super_dir.join(format!("{}.img", part.name));
            let res = (|| -> Result<Option<PartitionBaseline>> {
                let file = File::open(&part_img)
                    .with_context(|| format!("failed to open {}", part_img.display()))?;
                let src = ImageSource::open(&file)?;
                let reader = PartitionReader::from_whole_image(&src);
                let kind = crate::format::detect_kind(&src)?;
                let part_out = out_dir.join(&part.name);
                let manifests = if kind == ImageKind::Ext4 {
                    let vol = Ext4Volume::open(&reader)?;
                    fs::write(
                        out_config_dir.join(format!("ext4_{}.json", part.name)),
                        crate::ext4::unpack_metadata(&vol)?,
                    )?;
                    info!(partition = %part.name, "partition.unpack.start");
                    vol.extract_all(&part.name, &part_out, apply_xattrs)?
                } else if kind == ImageKind::F2fs {
                    let vol = F2fsVolume::open(&reader)?;
                    info!(partition = %part.name, "partition.unpack.start");
                    vol.extract_all(&part.name, &part_out)?
                } else {
                    let vol = match ErofsVolume::open(&reader) {
                        Ok(v) => v,
                        Err(err) => {
                            warn!(
                                partition = %part.name,
                                error = %err,
                                "partition.unpack.skipped_non_erofs"
                            );
                            return Ok(None);
                        }
                    };
                    info!(partition = %part.name, "partition.unpack.start");
                    vol.extract_all(&part.name, &part_out, apply_xattrs)?
                };
                let count = manifests.len();
                write_partition_metadata(out_config_dir, &part.name, &manifests)?;
                let pb = compute_partition_baseline(out_config_dir, &part_out, &part.name)?;
                info!(
                    partition = %part.name,
                    entries = count,
                    elapsed_ms = t_part.elapsed().as_millis(),
                    "partition.unpacked"
                );
                Ok(Some(pb))
            })();
            res.transpose()
        })
        .collect::<Result<Vec<_>>>()?;

    let baseline_path = out_config_dir.join("baseline.json");
    if baseline_path.is_file() {
        let mut baseline: BaselineMetadata = serde_json::from_reader(BufReader::new(
            File::open(&baseline_path)
                .with_context(|| format!("failed to open {}", baseline_path.display()))?,
        ))?;
        let mut updated: HashMap<String, PartitionBaseline> = unpacked_baselines
            .into_iter()
            .map(|pb| (pb.name.clone(), pb))
            .collect();
        for existing in &mut baseline.partitions {
            if let Some(pb) = updated.remove(&existing.name) {
                existing.dir_fingerprint = pb.dir_fingerprint;
                existing.manifest_sha256 = pb.manifest_sha256;
                existing.fs_config_sha256 = pb.fs_config_sha256;
                existing.file_contexts_sha256 = pb.file_contexts_sha256;
            }
        }
        let baseline_file = BufWriter::new(File::create(&baseline_path)?);
        serde_json::to_writer_pretty(baseline_file, &baseline)?;
    }

    Ok(())
}

fn unpack_partition(
    image_path: &Path,
    out_dir: &Path,
    config_dir: &Path,
    src: &ImageSource,
    apply_xattrs: bool,
) -> Result<()> {
    let t_part = Instant::now();
    let reader = PartitionReader::from_whole_image(src);
    let part_name = image_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("partition");
    let kind = crate::format::detect_kind(src)?;
    let part_out = out_dir.join(part_name);
    let manifests = if kind == ImageKind::Ext4 {
        let vol = Ext4Volume::open(&reader)?;
        fs::write(
            config_dir.join("ext4.json"),
            crate::ext4::unpack_metadata(&vol)?,
        )?;
        info!(partition = part_name, "partition.unpack.start");
        vol.extract_all(part_name, &part_out, apply_xattrs)?
    } else if kind == ImageKind::F2fs {
        let vol = F2fsVolume::open(&reader)?;
        info!(partition = part_name, "partition.unpack.start");
        vol.extract_all(part_name, &part_out)?
    } else {
        let vol = ErofsVolume::open(&reader)?;
        info!(partition = part_name, "partition.unpack.start");
        vol.extract_all(part_name, &part_out, apply_xattrs)?
    };
    let count = manifests.len();
    write_partition_metadata(config_dir, part_name, &manifests)?;
    let pb = compute_partition_baseline(config_dir, &part_out, part_name)?;
    let baseline_img_path = config_dir.join(".baseline.img");
    let (original_sha256, original_size) =
        save_baseline_image_and_hash(image_path, &baseline_img_path)?;
    let baseline = BaselineMetadata {
        version: 1,
        original_sha256: original_sha256.clone(),
        original_size,
        original_is_sparse: src.is_sparse(),
        is_super: false,
        baseline_image_relpath: "config/.baseline.img".to_string(),
        super_layout_sha256: None,
        partitions: vec![pb],
    };
    let baseline_file = BufWriter::new(File::create(config_dir.join("baseline.json"))?);
    serde_json::to_writer_pretty(baseline_file, &baseline)?;
    info!(
        partition = part_name,
        entries = count,
        sha256 = %original_sha256,
        elapsed_ms = t_part.elapsed().as_millis(),
        "partition.unpacked"
    );
    Ok(())
}

fn write_partition_metadata(
    config_dir: &Path,
    part_name: &str,
    manifests: &[FileManifestEntry],
) -> Result<()> {
    let fs_cfg_path = config_dir.join(format!("{part_name}_fs_config"));
    let fc_path = config_dir.join(format!("{part_name}_file_contexts"));
    let json_path = config_dir.join(format!("{part_name}_manifest.json"));

    let mut fs_cfg = BufWriter::new(File::create(fs_cfg_path)?);
    let mut fc = BufWriter::new(File::create(fc_path)?);

    for m in manifests {
        let rel = if m.path.is_empty() {
            part_name.to_string()
        } else {
            format!("{part_name}/{}", m.path)
        };
        let perm = m.mode & 0o7777;
        if let Some(cap) = &m.capabilities_hex {
            writeln!(
                fs_cfg,
                "{rel} {} {} {perm:04o} capabilities=0x{cap}",
                m.uid, m.gid
            )?;
        } else {
            writeln!(fs_cfg, "{rel} {} {} {perm:04o}", m.uid, m.gid)?;
        }

        if let Some(ctx) = &m.selinux_context {
            let escaped = escape_file_context_path(&rel);
            writeln!(fc, "/{escaped} {ctx}")?;
        }
    }
    fs_cfg.flush()?;
    fc.flush()?;

    let json_file = BufWriter::new(File::create(json_path)?);
    serde_json::to_writer(json_file, manifests)?;
    Ok(())
}

fn escape_file_context_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len() + 8);
    for ch in path.chars() {
        match ch {
            '.' | '+' | '*' | '?' | '[' | ']' | '(' | ')' | '{' | '}' | '^' | '$' | '|' | '\\' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

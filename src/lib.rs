pub mod cli;
pub mod core;
pub mod debug;
pub mod device;
pub mod formats;
pub mod fs;
#[cfg(feature = "mcp")]
mod mcp;
pub mod patch;
pub mod util;

pub(crate) use core::{baseline, format, inspect, mount, overlay, repack, workspace};
pub(crate) use formats::{
    amlogic, archive, avb, boot, boot_artifacts, dtbo, kdz, logo, lp, merge, ofp, ozip, pac,
    payload, ramdisk, rockchip, sdat, sparse, splash, unzip, vendor_fmt,
};
pub(crate) use fs::{erofs, erofs_build, ext4, ext4_build, f2fs, f2fs_build, romfs, squashfs};
pub(crate) use patch::{
    binary, fstab, kernelsu, lk, magisk, port, port_fixes, selinux, vendor_port,
};

use anyhow::{Result, bail};
use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "opreker",
    about = "Pure-Rust Android firmware, filesystem, and bootloader toolkit"
)]
struct Cli {
    /// Record proof hashes and check them during repack/status (disabled by default)
    #[arg(long, global = true)]
    hash: bool,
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
    /// Unpack an Android firmware, filesystem, or bootloader image (super, erofs, ext4, f2fs, boot, payload, kdz, ofp, etc.)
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
    /// Repack an unpacked directory or FUSE mountpoint back into an image (lossless passthrough when unmodified)
    Repack {
        /// Path to unpacked directory or mountpoint
        dir: PathBuf,
        /// Output image path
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
        /// Override all filesystem entry timestamps (Unix epoch seconds, e.g. 1760268600)
        #[arg(long)]
        timestamp: Option<u64>,
    },
    /// Debloat an EROFS image surgically by removing paths without full unpack
    Debloat {
        /// Path to EROFS image
        image: PathBuf,
        /// Output image path (defaults to <image_stem>_debloat.img)
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Path inside image to remove (repeatable or comma-separated)
        #[arg(long = "remove", value_name = "PATH")]
        remove: Vec<String>,
        /// Show what would be removed without writing an image
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        /// List largest files inside the image instead of modifying it
        #[arg(long, default_value_t = false)]
        list: bool,
        /// Number of largest files to display with --list
        #[arg(long, default_value_t = 20)]
        top: usize,
        /// Interactive APK selector with a removal-size target (e.g. 1g, 500m)
        #[arg(long, value_name = "SIZE")]
        target_size: Option<String>,
        /// Extract file/directory directly from the image without rebuilding it
        #[arg(long = "dump", value_name = "PATH")]
        dump: Vec<String>,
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
        /// Mountpoint or unpacked workspace directory
        mountpoint: PathBuf,
        /// Emit machine-readable JSON
        #[arg(long, default_value_t = false)]
        json: bool,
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
        #[arg(long)]
        patches: Option<PathBuf>,
        /// Perform a dry run without writing output
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
    /// One-shot firmware dump pipeline (archive -> sdat/payload/super -> partitions + device_info.json)
    Dump {
        /// Firmware archive, payload.bin, or super.img
        input: PathBuf,
        /// Output directory (defaults to <stem>_dump)
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Resume from existing staging directory without re-extracting
        #[arg(short, long, default_value_t = false)]
        resume: bool,
        /// Number of rayon worker threads
        #[arg(short, long)]
        jobs: Option<usize>,
    },
    /// Pure-Rust Android Fastboot client over USB (nusb)
    Fastboot {
        /// Target device serial number (optional)
        #[arg(short, long)]
        serial: Option<String>,
        #[command(subcommand)]
        action: FastbootCmd,
    },
    /// Pure-Rust Android Debug Bridge (ADB) client (TCP/IP + ADB server + USB enumeration)
    Adb {
        /// Target device serial number (optional)
        #[arg(short, long)]
        serial: Option<String>,
        /// Connect directly via ADB over TCP/IP (e.g. 192.168.1.50:5555)
        #[arg(long)]
        tcp: Option<String>,
        #[command(subcommand)]
        action: AdbCmd,
    },
    /// Merge unpacked OPLUS my_* partitions (my_stock, my_product, etc.) into a target system/product directory
    MergeOplus {
        /// Root directory containing unpacked my_* partition directories
        source: PathBuf,
        /// Target directory to merge files and build.prop into
        #[arg(short, long)]
        out: PathBuf,
        /// Optional comma-separated list of my_* partition names (defaults to all standard my_* partitions)
        #[arg(long)]
        partitions: Option<String>,
    },
    /// Merge Transsion tr_* partitions (tr_carrier, tr_company, tr_mi, tr_preload, tr_product, tr_region, tr_theme) into system/
    MergeTranssion {
        /// Unpacked ROM directory containing system/ and tr_* partition directories
        dir: PathBuf,
    },
    /// Apply 64-bit-only vendor fixes (odm/build.prop, strip OMX from vintf/init, update MTK C2 to -64b)
    Vendor64bit {
        /// Unpacked vendor directory
        vendor_dir: PathBuf,
        /// Also add triple-SIM telephony properties
        #[arg(long, default_value_t = false)]
        triple_sim: bool,
    },
    /// Inject (typepermissive <domain>) into *_sepolicy.cil and androidboot.selinux=permissive into boot cmdline/boot.json
    SepolicyPermissive {
        /// Target unpacked directory
        dir: PathBuf,
        /// Comma-separated SELinux domains (defaults to system_server,adbd,mediaswcodec,hal_keymint_default,hal_keymaster_default,hal_gatekeeper_default)
        #[arg(long)]
        domains: Option<String>,
    },
    /// Inject ADB on boot in init.*.rc and set debuggable/logd props in build.prop
    AdbOnBoot {
        /// Target unpacked directory
        dir: PathBuf,
        /// Optional adbkey.pub path to install as /adb_keys (sets ro.adb.secure=1)
        #[arg(long)]
        pubkey: Option<PathBuf>,
    },
    /// Strip conflicting hardware-specific vendor props and disable problematic OPLUS XML features
    CleanVendor {
        /// Target unpacked partition directory
        target: PathBuf,
    },
    /// Detect Android ROM flavor and version (ColorOS, OxygenOS, HyperOS, OneUI, Pixel, etc.) from build.prop
    DetectRom {
        /// Root directory of unpacked ROM / dump
        dir: PathBuf,
    },
    /// Patch a binary file by hex pattern search-and-replace
    HexPatch {
        /// Target binary file
        file: PathBuf,
        /// Hex byte pattern to search for
        #[arg(long)]
        pattern: String,
        /// Hex byte replacement (same length as pattern)
        #[arg(long)]
        replace: String,
        /// Replace all occurrences instead of only the first
        #[arg(long, default_value_t = false)]
        all: bool,
        /// Dry run without modifying the file
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
    /// Stub an ARM64 ELF64 function symbol (ret, ret0, ret1) in pure Rust
    ElfStub {
        /// Target ELF64 binary (.so or executable)
        file: PathBuf,
        /// Symbol name (exact or substring match)
        #[arg(long)]
        symbol: String,
        /// Stub kind: ret, ret0, or ret1 (default ret0)
        #[arg(long, default_value = "ret0")]
        stub: String,
        /// Dry run without modifying the file
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
    /// Extract apex_payload.img from an Android .apex package (and optionally unpack its filesystem)
    ExtractApex {
        /// Input .apex file
        apex: PathBuf,
        /// Optional output directory
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Also unpack the inner apex_payload.img filesystem
        #[arg(long, default_value_t = false)]
        unpack: bool,
    },
    /// Scan an unpacked ROM/partition directory for ELF64 binaries with missing DT_NEEDED shared libraries
    CheckDeps {
        /// Root directory to scan
        root: PathBuf,
        /// Additional library search directories (repeatable)
        #[arg(long)]
        lib_dir: Vec<PathBuf>,
    },
    /// Analyze an Android logcat dump for FATAL exceptions, native crashes, linker errors, and AVC denials
    TriageLogcat {
        /// Path to logcat text file
        log: PathBuf,
    },
    /// Analyze a Linux pstore / console-ramoops log for kernel panics, oopses, watchdogs, and call traces
    TriagePstore {
        /// Path to pstore / console-ramoops file
        log: PathBuf,
    },
    /// Inspect a .dex, .jar, or .apk file in pure Rust (headers, class counts, class name search)
    InspectDex {
        /// Path to .dex, .jar, or .apk file
        file: PathBuf,
        /// Optional substring filter for class names
        #[arg(long)]
        filter: Option<String>,
    },
    /// Generate a pure-Rust AVB0 vbmeta.img (e.g. with --disable-verity --disable-verification)
    AvbMakeVbmeta {
        /// Output vbmeta.img path
        #[arg(short, long)]
        out: PathBuf,
        /// Set AVB_VBMETA_IMAGE_FLAGS_HASHTREE_DISABLED
        #[arg(long, default_value_t = false)]
        disable_verity: bool,
        /// Set AVB_VBMETA_IMAGE_FLAGS_VERIFICATION_DISABLED
        #[arg(long, default_value_t = false)]
        disable_verification: bool,
        /// Rollback index (default 0)
        #[arg(long, default_value_t = 0)]
        rollback_index: u64,
    },
    /// Append an AVB0 SHA-256 hash descriptor and AVBf footer to an image (boot, vendor_boot, dtbo)
    AvbAddHashFooter {
        /// Target image file (modified in place)
        image: PathBuf,
        /// Partition name recorded in the hash descriptor (e.g. boot, vendor_boot)
        #[arg(long)]
        partition_name: String,
        /// Optional total partition size in bytes
        #[arg(long)]
        partition_size: Option<u64>,
        /// Rollback index (default 0)
        #[arg(long, default_value_t = 0)]
        rollback_index: u64,
    },
    /// Manage opreker ROM project workspaces (origin/, work/, out/, logs/)
    Project {
        /// Custom projects root directory (overrides $OPREKER_PROJECTS_DIR / XDG default)
        #[arg(long, global = true)]
        root: Option<PathBuf>,
        /// Emit machine-readable JSON
        #[arg(long, global = true, default_value_t = false)]
        json: bool,
        #[command(subcommand)]
        action: ProjectCmd,
    },
    /// Start an agent-native Model Context Protocol (MCP) server over stdio
    #[cfg(feature = "mcp")]
    Mcp {
        /// Disable all mutating tools (expose read-only inspection/discovery only)
        #[arg(long, default_value_t = false)]
        read_only: bool,
        /// Allow device-mutating ADB/Fastboot tools (flash, erase, reboot, push, shell, install)
        #[arg(long, default_value_t = false)]
        allow_device_write: bool,
    },
}

#[derive(Subcommand)]
enum FastbootCmd {
    /// List connected fastboot devices
    Devices,
    /// Query a bootloader variable (e.g. all, product, current-slot, unlocked)
    Getvar { var: String },
    /// Flash an image file to a partition
    Flash { partition: String, image: PathBuf },
    /// Erase a partition
    Erase { partition: String },
    /// Temporarily boot a boot.img without flashing
    Boot { image: PathBuf },
    /// Reboot device (optional target: bootloader, fastboot, recovery)
    Reboot { target: Option<String> },
    /// Set active A/B slot (a or b)
    SetActive { slot: String },
    /// Run a fastboot oem command
    Oem { args: Vec<String> },
    /// Run a fastboot flashing command (unlock, lock, get_unlock_ability)
    Flashing { args: Vec<String> },
    /// Send a raw fastboot protocol command
    Raw { command: String },
}

#[derive(Subcommand)]
enum AdbCmd {
    /// List connected ADB devices
    Devices,
    /// Run a shell command on the device
    Shell { cmd: Vec<String> },
    /// Push a local file to the device
    Push { local: PathBuf, remote: String },
    /// Pull a remote file from the device
    Pull { remote: String, local: PathBuf },
    /// Install an APK on the device
    Install { apk: PathBuf },
    /// Reboot device (optional target: system, bootloader, recovery, fastboot, sideload)
    Reboot { target: Option<String> },
}

#[derive(Subcommand)]
enum ProjectCmd {
    /// Initialize a new project workspace
    Init {
        /// Project name
        name: String,
        /// Optional super partition size in bytes
        #[arg(long)]
        super_size: Option<u64>,
        /// Optional active A/B slot (e.g. a, b)
        #[arg(long)]
        active_slot: Option<String>,
    },
    /// List existing projects in the workspace root
    List,
    /// Open an existing project and update workspace recents
    Open {
        /// Project name
        name: String,
    },
    /// Scan a project's origin/, work/, and out/ directories
    Scan {
        /// Project name
        name: String,
    },
    /// Delete a project workspace
    Delete {
        /// Project name
        name: String,
    },
}

pub fn run() -> Result<()> {
    let cli = Cli::parse();
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    #[cfg(feature = "mcp")]
    let is_mcp = matches!(cli.command, Commands::Mcp { .. });
    #[cfg(not(feature = "mcp"))]
    let is_mcp = false;

    if is_mcp {
        // MCP stdio transport owns stdout exclusively for JSON-RPC frames.
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_target(false)
            .with_writer(std::io::stderr)
            .init();
    } else {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_target(false)
            .init();
    }

    dispatch(cli.command, cli.hash)
}

/// Execute an `opreker` CLI command in-process from argument strings (without re-initializing tracing).
pub fn run_with_args(args: &[String]) -> Result<()> {
    let cli =
        Cli::try_parse_from(std::iter::once("opreker").chain(args.iter().map(String::as_str)))?;
    dispatch(cli.command, cli.hash)
}

fn dispatch(command: Commands, hash: bool) -> Result<()> {
    match command {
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
        } => cli::unpack::run_unpack_with_options(
            &image,
            out.as_deref(),
            cli::unpack::UnpackOptions {
                apply_xattrs,
                jobs,
                partitions: partitions.as_deref(),
                verify_payload: !no_verify,
                deep: !no_deep,
                hash,
            },
        ),
        Commands::Repack {
            dir,
            out,
            compress,
            sparse,
            no_sparse,
            keep_partitions,
            jobs,
            timestamp,
        } => {
            let sparse_override = if sparse {
                Some(true)
            } else if no_sparse {
                Some(false)
            } else {
                None
            };
            repack::run_repack_with_options(
                &dir,
                repack::RepackOptions {
                    out: out.as_deref(),
                    compress: compress.as_deref(),
                    sparse: sparse_override,
                    keep_partitions,
                    jobs,
                    timestamp,
                    hash,
                },
            )
        }
        Commands::Debloat {
            image,
            out,
            remove,
            dry_run,
            list,
            top,
            target_size,
            dump,
        } => cli::debloat::run_debloat(
            &image,
            out.as_deref(),
            &remove,
            dry_run,
            list,
            top,
            target_size.as_deref(),
            &dump,
        ),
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
        Commands::Status { mountpoint, json } => {
            if json {
                let status_json = repack::status_json_with_hash(&mountpoint, hash)?;
                println!("{}", serde_json::to_string_pretty(&status_json)?);
                Ok(())
            } else {
                mount::run_status(&mountpoint)
            }
        }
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
            let mut did_work = false;
            if let (Some(bb), Some(pb)) = (base_boot.as_deref(), port_boot.as_deref()) {
                let out_boot = out.unwrap_or_else(|| {
                    pb.parent()
                        .unwrap_or_else(|| Path::new("."))
                        .join("boot_ported.img")
                });
                port::port_boot_image(bb, pb, &out_boot, replace_fstab, enable_adb)?;
                did_work = true;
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
                did_work = true;
            }
            if !did_work {
                bail!("specify --base-boot & --port-boot and/or --base-dir & --port-dir");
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
        Commands::Dump {
            input,
            out,
            resume,
            jobs,
        } => cli::dump::run_dump_with_hash(&input, out.as_deref(), resume, jobs, hash).map(|_| ()),
        Commands::Fastboot { serial, action } => {
            let s = serial.as_deref();
            match action {
                FastbootCmd::Devices => device::fastboot::run_fastboot_devices(),
                FastbootCmd::Getvar { var } => device::fastboot::run_fastboot_getvar(s, &var),
                FastbootCmd::Flash { partition, image } => {
                    device::fastboot::run_fastboot_flash(s, &partition, &image)
                }
                FastbootCmd::Erase { partition } => {
                    device::fastboot::run_fastboot_erase(s, &partition)
                }
                FastbootCmd::Boot { image } => device::fastboot::run_fastboot_boot(s, &image),
                FastbootCmd::Reboot { target } => {
                    device::fastboot::run_fastboot_reboot(s, target.as_deref())
                }
                FastbootCmd::SetActive { slot } => {
                    device::fastboot::run_fastboot_raw(s, &format!("set_active:{slot}"))
                }
                FastbootCmd::Oem { args } => {
                    device::fastboot::run_fastboot_raw(s, &format!("oem {}", args.join(" ")))
                }
                FastbootCmd::Flashing { args } => {
                    device::fastboot::run_fastboot_raw(s, &format!("flashing {}", args.join(" ")))
                }
                FastbootCmd::Raw { command } => device::fastboot::run_fastboot_raw(s, &command),
            }
        }
        Commands::Adb {
            serial,
            tcp,
            action,
        } => {
            let s = serial.as_deref();
            let t = tcp.as_deref();
            match action {
                AdbCmd::Devices => device::adb::run_adb_devices(),
                AdbCmd::Shell { cmd } => device::adb::run_adb_shell(s, t, &cmd),
                AdbCmd::Push { local, remote } => device::adb::run_adb_push(s, t, &local, &remote),
                AdbCmd::Pull { remote, local } => device::adb::run_adb_pull(s, t, &remote, &local),
                AdbCmd::Install { apk } => device::adb::run_adb_install(s, t, &apk),
                AdbCmd::Reboot { target } => device::adb::run_adb_reboot(s, t, target.as_deref()),
            }
        }
        Commands::MergeOplus {
            source,
            out,
            partitions,
        } => {
            let list: Option<Vec<String>> = partitions.map(|raw| {
                raw.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            });
            vendor_port::run_merge_oplus(&source, &out, list.as_deref()).map(|_| ())
        }
        Commands::MergeTranssion { dir } => merge::merge_transsion(&dir).map(|_| ()),
        Commands::Vendor64bit {
            vendor_dir,
            triple_sim,
        } => port_fixes::run_vendor_64bit(&vendor_dir, triple_sim).map(|_| ()),
        Commands::SepolicyPermissive { dir, domains } => {
            port_fixes::run_sepolicy_permissive(&dir, domains.as_deref()).map(|_| ())
        }
        Commands::AdbOnBoot { dir, pubkey } => {
            port_fixes::run_adb_on_boot_with_pubkey(&dir, pubkey.as_deref()).map(|_| ())
        }
        Commands::CleanVendor { target } => vendor_port::run_clean_vendor(&target).map(|_| ()),
        Commands::DetectRom { dir } => {
            let id = vendor_port::detect_rom_identity(&dir);
            println!("{}", serde_json::to_string_pretty(&id)?);
            Ok(())
        }
        Commands::HexPatch {
            file,
            pattern,
            replace,
            all,
            dry_run,
        } => binary::run_hex_patch(&file, &pattern, &replace, all, dry_run).map(|_| ()),
        Commands::ElfStub {
            file,
            symbol,
            stub,
            dry_run,
        } => binary::run_elf_stub(&file, &symbol, &stub, dry_run).map(|_| ()),
        Commands::ExtractApex { apex, out, unpack } => {
            binary::run_extract_apex(&apex, out.as_deref(), unpack).map(|_| ())
        }
        Commands::CheckDeps { root, lib_dir } => {
            let r = debug::deps::run_check_deps(&root, &lib_dir)?;
            println!("{}", serde_json::to_string_pretty(&r)?);
            Ok(())
        }
        Commands::TriageLogcat { log } => {
            let r = debug::logcat::run_triage_logcat(&log)?;
            println!("{}", serde_json::to_string_pretty(&r)?);
            Ok(())
        }
        Commands::TriagePstore { log } => {
            let r = debug::pstore::run_triage_pstore(&log)?;
            println!("{}", serde_json::to_string_pretty(&r)?);
            Ok(())
        }
        Commands::InspectDex { file, filter } => {
            let r = debug::dex::run_inspect_dex(&file, filter.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&r)?);
            Ok(())
        }
        Commands::AvbMakeVbmeta {
            out,
            disable_verity,
            disable_verification,
            rollback_index,
        } => avb::run_make_vbmeta(&out, disable_verity, disable_verification, rollback_index),
        Commands::AvbAddHashFooter {
            image,
            partition_name,
            partition_size,
            rollback_index,
        } => avb::run_add_hash_footer(&image, &partition_name, partition_size, rollback_index),
        Commands::Project { root, json, action } => run_project_cmd(root.as_deref(), json, action),
        #[cfg(feature = "mcp")]
        Commands::Mcp {
            read_only,
            allow_device_write,
        } => mcp::run_mcp_server(read_only, allow_device_write),
    }
}

fn run_project_cmd(root: Option<&Path>, json: bool, action: ProjectCmd) -> Result<()> {
    match action {
        ProjectCmd::Init {
            name,
            super_size,
            active_slot,
        } => {
            let meta = workspace::init_project(&name, root, None, super_size, active_slot)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&meta)?);
            } else {
                println!("Initialized project '{}' ({})", meta.name, meta.created_at);
            }
        }
        ProjectCmd::List => {
            let list = workspace::list_projects(root)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&list)?);
            } else {
                println!("Projects root: {}", list.root.display());
                if let Some(ref last) = list.last_project {
                    println!("Last project:  {last}");
                }
                if list.projects.is_empty() {
                    println!("No projects found.");
                } else {
                    for p in &list.projects {
                        println!("  - {} (updated {})", p.name, p.updated_at);
                    }
                }
            }
        }
        ProjectCmd::Open { name } => {
            let meta = workspace::open_project(&name, root)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&meta)?);
            } else {
                println!(
                    "Opened project '{}' (updated {})",
                    meta.name, meta.updated_at
                );
            }
        }
        ProjectCmd::Scan { name } => {
            let scan = workspace::scan_project(&name, root)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&scan)?);
            } else {
                println!(
                    "Project: {} ({})",
                    scan.project.name,
                    scan.project_dir.display()
                );
                println!("  origin/: {} file(s)", scan.origin.len());
                for f in &scan.origin {
                    println!("    - {} ({} bytes)", f.name, f.size_bytes);
                }
                println!("  work/:   {} dir(s)", scan.work.len());
                for w in &scan.work {
                    println!(
                        "    - {} (format: {}, baseline: {})",
                        w.name,
                        w.detected_format.as_deref().unwrap_or("unknown"),
                        w.has_baseline
                    );
                }
                println!("  out/:    {} file(s)", scan.out.len());
                for f in &scan.out {
                    println!("    - {} ({} bytes)", f.name, f.size_bytes);
                }
            }
        }
        ProjectCmd::Delete { name } => {
            workspace::delete_project(&name, root)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "status": "deleted",
                        "name": name,
                    }))?
                );
            } else {
                println!("Deleted project '{name}'");
            }
        }
    }
    Ok(())
}

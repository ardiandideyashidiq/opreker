use crate::{
    avb, binary, cli, debug, device, ext4_build, fstab, inspect, kernelsu, lk, magisk, merge,
    mount, payload, port, port_fixes, repack, sdat, selinux, sparse, unzip, vendor_port, workspace,
};
use anyhow::Result;
use rmcp::{
    ServerHandler, ServiceExt,
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{CallToolResult, Implementation, ServerCapabilities, ServerConfig},
    tool, tool_handler, tool_router,
    transport::stdio,
};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

#[derive(Clone)]
pub struct OprekerMcpServer {
    read_only: bool,
    allow_device_write: bool,
    #[allow(dead_code)]
    tool_router: ToolRouter<Self>,
}

impl OprekerMcpServer {
    pub fn new(read_only: bool, allow_device_write: bool) -> Self {
        Self {
            read_only,
            allow_device_write,
            tool_router: Self::tool_router(),
        }
    }

    fn require_write(&self, tool: &str) -> Result<(), CallToolResult> {
        if self.read_only {
            return Err(CallToolResult::structured_error(json!({
                "code": "READ_ONLY_MODE",
                "tool": tool,
                "message": "MCP server is running in --read-only mode; mutating tools are disabled."
            })));
        }
        Ok(())
    }

    fn require_device_write(&self, tool: &str) -> Result<(), CallToolResult> {
        self.require_write(tool)?;
        if !self.allow_device_write {
            return Err(CallToolResult::structured_error(json!({
                "code": "DEVICE_WRITE_DISABLED",
                "tool": tool,
                "message": "Device-mutating ADB/Fastboot tools require launching `opreker mcp --allow-device-write`."
            })));
        }
        Ok(())
    }
}

async fn run_blocking<F>(tool: &'static str, f: F) -> CallToolResult
where
    F: FnOnce() -> Result<Value> + Send + 'static,
{
    match tokio::task::spawn_blocking(f).await {
        Ok(Ok(val)) => CallToolResult::structured(val),
        Ok(Err(err)) => CallToolResult::structured_error(json!({
            "code": "EXECUTION_ERROR",
            "tool": tool,
            "message": format!("{err:#}")
        })),
        Err(join_err) => CallToolResult::structured_error(json!({
            "code": "TASK_PANICKED",
            "tool": tool,
            "message": format!("{join_err}")
        })),
    }
}

// ---------------------------------------------------------------------------
// Parameter structs (JSON Schema auto-generated via schemars)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
struct InspectParams {
    /// Path to the Android image, archive, or firmware file
    image: PathBuf,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct UnpackParams {
    /// Record optional proof hashes and a lossless baseline (default false)
    #[serde(default)]
    hash: bool,
    /// Path to image or firmware package (super, erofs, ext4, f2fs, boot, vendor_boot, dtbo, payload, logo, splash, kdz, pac, ofp, ozip, etc.)
    image: PathBuf,
    /// Optional output directory
    out: Option<PathBuf>,
    /// Attempt to apply xattrs (e.g. security.selinux) directly on extracted files
    #[serde(default)]
    apply_xattrs: bool,
    /// Optional comma-separated partition names (payload images only)
    partitions: Option<String>,
    /// Verify SHA-256 of extracted payload partitions (default true)
    #[serde(default = "default_true")]
    verify: bool,
    /// Recursively extract nested content such as boot ramdisk cpio and DTBs (default true)
    #[serde(default = "default_true")]
    deep: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct RepackParams {
    /// Check proof hashes to enable unchanged-image reuse (default false)
    #[serde(default)]
    hash: bool,
    /// Path to unpacked directory or FUSE mountpoint
    dir: PathBuf,
    /// Optional output image path
    out: Option<PathBuf>,
    /// EROFS compression algorithm when rebuilding (e.g. lz4, lz4hc, zstd)
    compress: Option<String>,
    /// Force Android sparse output (true), raw output (false), or preserve baseline (omit)
    sparse: Option<bool>,
    /// Keep intermediate partition .img files
    #[serde(default)]
    keep_partitions: bool,
    /// Override all filesystem entry timestamps (Unix epoch seconds)
    timestamp: Option<u64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct DebloatParams {
    /// Path to raw EROFS image
    image: PathBuf,
    /// Optional output image path (default <image_stem>_debloat.img)
    out: Option<PathBuf>,
    /// Paths inside the image to remove (repeatable or comma-separated)
    #[serde(default)]
    remove: Vec<String>,
    /// Show what would be removed without writing an image
    #[serde(default)]
    dry_run: bool,
    /// List largest files instead of modifying the image
    #[serde(default)]
    list: bool,
    /// Number of largest files to show with list
    top: Option<usize>,
    /// Interactive APK selector target size (e.g. 1g); requires a TTY
    target_size: Option<String>,
    /// Paths to extract directly from the image (repeatable or comma-separated)
    #[serde(default)]
    dump: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct MountParams {
    /// Path to super.img or EROFS partition image
    image: PathBuf,
    /// Optional mountpoint directory
    mountpoint: Option<PathBuf>,
    /// Mount strictly read-only
    #[serde(default)]
    ro: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct UmountParams {
    /// Mountpoint directory
    mountpoint: PathBuf,
    /// Discard delta edits and remove sidecar state directory
    #[serde(default)]
    discard: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct StatusParams {
    /// Compare proof hashes against a recorded baseline (default false)
    #[serde(default)]
    hash: bool,
    /// Mountpoint or unpacked workspace directory
    mountpoint: PathBuf,
    /// Return structured workspace/partition status JSON via repack::status_json
    #[serde(default)]
    json: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct ProjectInitParams {
    /// Project name
    name: String,
    /// Optional custom projects root directory
    root: Option<PathBuf>,
    /// Optional ROM metadata JSON
    rom_info: Option<Value>,
    /// Optional super partition size in bytes
    super_size: Option<u64>,
    /// Optional active A/B slot (e.g. "a", "b")
    active_slot: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct ProjectListParams {
    /// Optional custom projects root directory
    root: Option<PathBuf>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct ProjectNameParams {
    /// Project name
    name: String,
    /// Optional custom projects root directory
    root: Option<PathBuf>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct UnzipParams {
    /// Path to archive (.zip, .tar, .tar.gz, .tar.md5, .7z, .ozip)
    archive: PathBuf,
    /// Optional output directory
    out: Option<PathBuf>,
    /// Skip verification
    #[serde(default)]
    no_verify: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct DumpParams {
    /// Record proof hashes during dump (default false)
    #[serde(default)]
    hash: bool,
    /// Firmware archive, payload.bin, or super.img
    input: PathBuf,
    /// Optional output directory
    out: Option<PathBuf>,
    /// Resume from existing staging directory
    #[serde(default)]
    resume: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct ConvertParams {
    /// Input partition image (.img, raw or sparse)
    image: PathBuf,
    /// Target filesystem: erofs, ext4, or f2fs
    to: String,
    /// Optional output image path
    out: Option<PathBuf>,
    /// EROFS compression algorithm when to=erofs (default lz4)
    #[serde(default = "default_lz4")]
    compress: String,
    /// Optional minimum size in MiB when to=ext4 or f2fs
    size_mb: Option<u64>,
    /// Output Android sparse image
    #[serde(default)]
    sparse: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct ResizeExt4Params {
    /// Input Ext4 image
    image: PathBuf,
    /// Optional output image path
    out: Option<PathBuf>,
    /// Optional target size in MiB (omit for auto-fit)
    size_mb: Option<u64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct TrimRawParams {
    /// Raw image path
    image: PathBuf,
    /// Alignment in bytes (default 4096)
    #[serde(default = "default_4096")]
    align: u64,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct Simg2ImgParams {
    /// Input Android sparse image
    input: PathBuf,
    /// Output raw image path
    out: PathBuf,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct Img2SimgParams {
    /// Input raw image
    input: PathBuf,
    /// Output Android sparse image path
    out: PathBuf,
    /// Sparse block size in bytes (default 4096)
    #[serde(default = "default_4096_u32")]
    block_size: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct SplitSparseParams {
    /// Input image (raw or sparse)
    input: PathBuf,
    /// Optional output directory
    out: Option<PathBuf>,
    /// Maximum chunk size in MiB
    chunk_mb: u64,
    /// Optional output filename prefix
    prefix: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct Sdat2ImgParams {
    /// Path to *.transfer.list
    transfer_list: PathBuf,
    /// Path to *.new.dat, *.new.dat.br, or *.new.dat.xz
    new_dat: PathBuf,
    /// Optional output raw image path
    out: Option<PathBuf>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct Img2SdatParams {
    /// Input raw or sparse partition image
    image: PathBuf,
    /// Optional output directory
    out: Option<PathBuf>,
    /// Optional output prefix (e.g. system, vendor)
    prefix: Option<String>,
    /// Compress output with Brotli (.new.dat.br)
    #[serde(default)]
    br: bool,
    /// Brotli quality 0-11 (default 6)
    #[serde(default = "default_brotli_q")]
    quality: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct MergeSuperParams {
    /// Directory containing super*.img chunks
    target: PathBuf,
    /// Optional output super.img path
    out: Option<PathBuf>,
    /// Delete source chunk files after merging
    #[serde(default)]
    delete_sources: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct MergeQcomParams {
    /// Path to Qualcomm rawprogram*.xml
    xml: PathBuf,
    /// Partition name to merge
    partition: String,
    /// Optional output image path
    out: Option<PathBuf>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct PackPayloadParams {
    /// Directory containing partition .img files
    dir: PathBuf,
    /// Optional output payload.bin path
    out: Option<PathBuf>,
    /// Disable compression (store raw blocks)
    #[serde(default)]
    no_compress: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct PatchFstabParams {
    /// Path to fstab file or unpacked directory containing fstab files
    target: PathBuf,
    /// Remove AVB verification flags (default true)
    #[serde(default = "default_true")]
    avb: bool,
    /// Remove encryption flags (default true)
    #[serde(default = "default_true")]
    encrypt: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct PatchContextsParams {
    /// Unpacked partition directory
    dir: PathBuf,
    /// Partition name (e.g. system, vendor, product)
    partition: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct SelinuxAuditParams {
    /// Path to audit.log or dmesg file
    log: PathBuf,
    /// Optional output directory for generated rules
    out: Option<PathBuf>,
    /// Optional target .cil file to append generated rules to
    apply: Option<PathBuf>,
    /// Include untrusted_app denials
    #[serde(default)]
    include_untrusted: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct Te2CilParams {
    /// Input SELinux .te file
    input: PathBuf,
    /// Optional output .cil file
    out: Option<PathBuf>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct MagiskPatchParams {
    /// Input boot.img or init_boot.img
    boot: PathBuf,
    /// Path to Magisk APK/ZIP
    apk: PathBuf,
    /// Optional output patched boot image path
    out: Option<PathBuf>,
    /// Target architecture (default arm64)
    #[serde(default = "default_arm64")]
    arch: String,
    /// Target is 64-bit (default true)
    #[serde(default = "default_true")]
    is_64bit: bool,
    /// Keep dm-verity
    #[serde(default)]
    keep_verity: bool,
    /// Keep forceencrypt
    #[serde(default)]
    keep_force_encrypt: bool,
    /// Patch in recovery mode
    #[serde(default)]
    recovery_mode: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct KsuPatchParams {
    /// Input boot.img or init_boot.img
    boot: PathBuf,
    /// Optional KernelSU APK path
    apk: Option<PathBuf>,
    /// Optional kernelsu.ko path
    kmod: Option<PathBuf>,
    /// Optional ksuinit binary path
    init: Option<PathBuf>,
    /// Optional KMI string override (e.g. android13-5.15)
    kmi: Option<String>,
    /// Target architecture (default arm64)
    #[serde(default = "default_arm64")]
    arch: String,
    /// Optional output patched boot image path
    out: Option<PathBuf>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct LkPatchParams {
    /// Path to MediaTek lk.img
    image: PathBuf,
    /// Optional output patched image path
    out: Option<PathBuf>,
    /// List partitions in the LK image
    #[serde(default)]
    list: bool,
    /// Dump a specific partition by name
    dump: Option<String>,
    /// Analyze security policies in the LK partition
    #[serde(default)]
    analyze_policies: bool,
    /// Patch security policies to disable verification
    #[serde(default)]
    patch_policies: bool,
    /// Re-sign modified partitions with cert2 bypass ("override" or "wrap")
    cert_bypass: Option<String>,
    /// Patch categories to apply
    #[serde(default)]
    categories: Vec<String>,
    /// Patch categories to exclude
    #[serde(default)]
    exclude: Vec<String>,
    /// Optional custom patches.json file
    patches: Option<PathBuf>,
    /// Perform a dry run without writing output
    #[serde(default)]
    dry_run: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct PortRomParams {
    /// Base device boot.img
    base_boot: Option<PathBuf>,
    /// Port ROM boot.img
    port_boot: Option<PathBuf>,
    /// Optional output ported boot.img path
    out: Option<PathBuf>,
    /// Replace fstab from base boot
    #[serde(default)]
    replace_fstab: bool,
    /// Enable ADB in boot ramdisk
    #[serde(default)]
    enable_adb: bool,
    /// Base unpacked system directory
    base_dir: Option<PathBuf>,
    /// Port unpacked system directory
    port_dir: Option<PathBuf>,
    /// Extra relative paths to copy from base_dir to port_dir
    #[serde(default)]
    copy: Vec<String>,
    /// Sync build.prop properties (default true)
    #[serde(default = "default_true")]
    sync_props: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct EmptyParams {}

#[derive(Debug, Deserialize, JsonSchema)]
struct FastbootGetvarParams {
    /// Optional device serial
    serial: Option<String>,
    /// Bootloader variable name (e.g. all, product, current-slot, unlocked)
    var: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct FastbootFlashParams {
    /// Optional device serial
    serial: Option<String>,
    /// Target partition name (e.g. boot, super, vendor_boot)
    partition: String,
    /// Local image file path
    image: PathBuf,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct FastbootEraseParams {
    /// Optional device serial
    serial: Option<String>,
    /// Target partition name
    partition: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct FastbootBootParams {
    /// Optional device serial
    serial: Option<String>,
    /// Local boot.img path
    image: PathBuf,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct FastbootRebootParams {
    /// Optional device serial
    serial: Option<String>,
    /// Optional reboot target (bootloader, fastboot, recovery)
    target: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct FastbootSetActiveParams {
    /// Optional device serial
    serial: Option<String>,
    /// Slot name ("a" or "b")
    slot: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct FastbootRawParams {
    /// Optional device serial
    serial: Option<String>,
    /// Raw fastboot command string (e.g. "oem device-info", "flashing get_unlock_ability")
    command: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct AdbShellParams {
    /// Optional device serial
    serial: Option<String>,
    /// Optional TCP/IP address (e.g. 192.168.1.50:5555)
    tcp: Option<String>,
    /// Command arguments to execute on device
    cmd: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct AdbPushParams {
    /// Optional device serial
    serial: Option<String>,
    /// Optional TCP/IP address
    tcp: Option<String>,
    /// Local file path
    local: PathBuf,
    /// Remote destination path on device
    remote: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct AdbPullParams {
    /// Optional device serial
    serial: Option<String>,
    /// Optional TCP/IP address
    tcp: Option<String>,
    /// Remote file path on device
    remote: String,
    /// Local destination path
    local: PathBuf,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct AdbInstallParams {
    /// Optional device serial
    serial: Option<String>,
    /// Optional TCP/IP address
    tcp: Option<String>,
    /// Local APK file path
    apk: PathBuf,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct AdbRebootParams {
    /// Optional device serial
    serial: Option<String>,
    /// Optional TCP/IP address
    tcp: Option<String>,
    /// Optional reboot target (system, bootloader, recovery, fastboot, sideload)
    target: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct MergeOplusParams {
    /// Root directory containing unpacked my_* partition directories
    source: PathBuf,
    /// Target directory to merge files and build.prop into
    out: PathBuf,
    /// Optional list of my_* partition names
    partitions: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct MergeTranssionParams {
    /// Unpacked ROM directory containing system/ and tr_* partition directories
    dir: PathBuf,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct Vendor64bitParams {
    /// Unpacked vendor directory
    vendor_dir: PathBuf,
    /// Also add triple-SIM telephony properties
    #[serde(default)]
    triple_sim: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct SepolicyPermissiveParams {
    /// Target unpacked directory
    dir: PathBuf,
    /// Optional comma-separated SELinux domains
    domains: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct AdbOnBootParams {
    /// Target unpacked directory
    dir: PathBuf,
    /// Optional adbkey.pub path to install as /adb_keys (sets ro.adb.secure=1)
    pubkey: Option<PathBuf>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct CleanVendorParams {
    /// Target unpacked partition directory
    target: PathBuf,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct DetectRomParams {
    /// Root directory of unpacked ROM / dump
    dir: PathBuf,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct HexPatchParams {
    /// Target binary file
    file: PathBuf,
    /// Hex byte pattern to search for
    pattern: String,
    /// Hex byte replacement (same length as pattern)
    replace: String,
    /// Replace all occurrences instead of only the first
    #[serde(default)]
    all: bool,
    /// Dry run without modifying the file
    #[serde(default)]
    dry_run: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct ElfStubParams {
    /// Target ELF64 binary (.so or executable)
    file: PathBuf,
    /// Symbol name (exact or substring match)
    symbol: String,
    /// Stub kind: ret, ret0, or ret1 (default ret0)
    #[serde(default = "default_ret0")]
    stub: String,
    /// Dry run without modifying the file
    #[serde(default)]
    dry_run: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct ExtractApexParams {
    /// Input .apex file
    apex: PathBuf,
    /// Optional output directory
    out: Option<PathBuf>,
    /// Also unpack the inner apex_payload.img filesystem
    #[serde(default)]
    unpack: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct CheckDepsParams {
    /// Root directory of unpacked ROM/partition to scan
    root: PathBuf,
    /// Optional additional library search directories
    #[serde(default)]
    lib_dirs: Vec<PathBuf>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct LogPathParams {
    /// Path to logcat or pstore log file
    log: PathBuf,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct InspectDexParams {
    /// Path to .dex, .jar, or .apk file
    file: PathBuf,
    /// Optional substring filter for class names
    filter: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct AvbMakeVbmetaParams {
    /// Output vbmeta.img path
    out: PathBuf,
    /// Disable dm-verity hashtree
    #[serde(default)]
    disable_verity: bool,
    /// Disable AVB verification
    #[serde(default)]
    disable_verification: bool,
    /// Rollback index (default 0)
    #[serde(default)]
    rollback_index: u64,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct AvbAddHashFooterParams {
    /// Target image path
    image: PathBuf,
    /// Partition name (e.g. boot, vendor_boot)
    partition_name: String,
    /// Optional total partition size in bytes
    partition_size: Option<u64>,
    /// Rollback index (default 0)
    #[serde(default)]
    rollback_index: u64,
}

fn default_ret0() -> String {
    "ret0".to_string()
}

fn default_true() -> bool {
    true
}
fn default_lz4() -> String {
    "lz4".to_string()
}
fn default_4096() -> u64 {
    4096
}
fn default_4096_u32() -> u32 {
    4096
}
fn default_brotli_q() -> u32 {
    6
}
fn default_arm64() -> String {
    "arm64".to_string()
}

// ---------------------------------------------------------------------------
// Full-feature MCP Tool Router
// ---------------------------------------------------------------------------

#[tool_router]
impl OprekerMcpServer {
    // --- Inspection & Workspace ---

    #[tool(
        name = "inspect_image",
        description = "Inspect any Android firmware, filesystem, bootloader, or archive image and return structured metadata JSON",
        annotations(read_only_hint = true, idempotent_hint = true)
    )]
    async fn inspect_image(&self, Parameters(p): Parameters<InspectParams>) -> CallToolResult {
        run_blocking("inspect_image", move || {
            inspect::inspect_image_json(&p.image)
        })
        .await
    }

    #[tool(
        name = "workspace_status",
        description = "Show modified partitions and delta summary for an opreker FUSE mountpoint or unpacked workspace. Set hash: true to compare recorded proof baselines.",
        annotations(read_only_hint = true, idempotent_hint = true)
    )]
    async fn workspace_status(&self, Parameters(p): Parameters<StatusParams>) -> CallToolResult {
        run_blocking("workspace_status", move || {
            if p.json {
                repack::status_json_with_hash(&p.mountpoint, p.hash)
            } else {
                mount::run_status(&p.mountpoint)?;
                Ok(json!({ "status": "ok", "mountpoint": p.mountpoint }))
            }
        })
        .await
    }

    #[tool(
        name = "project_init",
        description = "Initialize a new opreker ROM project workspace (origin/, work/, out/, logs/)",
        annotations(read_only_hint = false)
    )]
    async fn project_init(&self, Parameters(p): Parameters<ProjectInitParams>) -> CallToolResult {
        if let Err(e) = self.require_write("project_init") {
            return e;
        }
        run_blocking("project_init", move || {
            let meta = workspace::init_project(
                &p.name,
                p.root.as_deref(),
                p.rom_info,
                p.super_size,
                p.active_slot,
            )?;
            Ok(serde_json::to_value(meta)?)
        })
        .await
    }

    #[tool(
        name = "project_list",
        description = "List opreker project workspaces and recent workspace history",
        annotations(read_only_hint = true, idempotent_hint = true)
    )]
    async fn project_list(&self, Parameters(p): Parameters<ProjectListParams>) -> CallToolResult {
        run_blocking("project_list", move || {
            let list = workspace::list_projects(p.root.as_deref())?;
            Ok(serde_json::to_value(list)?)
        })
        .await
    }

    #[tool(
        name = "project_open",
        description = "Open an existing opreker project workspace and update recents",
        annotations(read_only_hint = false)
    )]
    async fn project_open(&self, Parameters(p): Parameters<ProjectNameParams>) -> CallToolResult {
        if let Err(e) = self.require_write("project_open") {
            return e;
        }
        run_blocking("project_open", move || {
            let meta = workspace::open_project(&p.name, p.root.as_deref())?;
            Ok(serde_json::to_value(meta)?)
        })
        .await
    }

    #[tool(
        name = "project_scan",
        description = "Scan an opreker project's origin/, work/ (with status_json & format), and out/ directories",
        annotations(read_only_hint = true, idempotent_hint = true)
    )]
    async fn project_scan(&self, Parameters(p): Parameters<ProjectNameParams>) -> CallToolResult {
        run_blocking("project_scan", move || {
            let scan = workspace::scan_project(&p.name, p.root.as_deref())?;
            Ok(serde_json::to_value(scan)?)
        })
        .await
    }

    #[tool(
        name = "project_delete",
        description = "Delete an opreker project workspace directory and remove it from workspace recents",
        annotations(read_only_hint = false, destructive_hint = true)
    )]
    async fn project_delete(&self, Parameters(p): Parameters<ProjectNameParams>) -> CallToolResult {
        if let Err(e) = self.require_write("project_delete") {
            return e;
        }
        run_blocking("project_delete", move || {
            workspace::delete_project(&p.name, p.root.as_deref())?;
            Ok(json!({ "status": "deleted", "name": p.name }))
        })
        .await
    }

    // --- Extraction, Repack, Dump, Archives ---

    #[tool(
        name = "unpack_image",
        description = "Unpack an Android firmware, filesystem, or bootloader image (super, erofs, ext4, f2fs, boot, vendor_boot, dtbo, payload, logo, splash, kdz, pac, ofp, ozip, etc.). Super extraction uses up to two balanced partition writers, bounded hash/write windows, and periodic output syncs. Set hash: true to record optional proof baselines.",
        annotations(read_only_hint = false)
    )]
    async fn unpack_image(&self, Parameters(p): Parameters<UnpackParams>) -> CallToolResult {
        if let Err(e) = self.require_write("unpack_image") {
            return e;
        }
        run_blocking("unpack_image", move || {
            cli::unpack::run_unpack_with_options(
                &p.image,
                p.out.as_deref(),
                cli::unpack::UnpackOptions {
                    apply_xattrs: p.apply_xattrs,
                    jobs: None,
                    partitions: p.partitions.as_deref(),
                    verify_payload: p.verify,
                    deep: p.deep,
                    hash: p.hash,
                },
            )?;
            Ok(json!({
                "status": "ok",
                "image": p.image,
                "out": p.out
            }))
        })
        .await
    }

    #[tool(
        name = "repack_image",
        description = "Repack an unpacked directory or FUSE mountpoint back into an Android image. Set hash: true to check proof baselines and enable unchanged-image lossless passthrough.",
        annotations(read_only_hint = false)
    )]
    async fn repack_image(&self, Parameters(p): Parameters<RepackParams>) -> CallToolResult {
        if let Err(e) = self.require_write("repack_image") {
            return e;
        }
        run_blocking("repack_image", move || {
            repack::run_repack_with_options(
                &p.dir,
                repack::RepackOptions {
                    out: p.out.as_deref(),
                    compress: p.compress.as_deref(),
                    sparse: p.sparse,
                    keep_partitions: p.keep_partitions,
                    jobs: None,
                    timestamp: p.timestamp,
                    hash: p.hash,
                },
            )?;
            Ok(json!({
                "status": "ok",
                "dir": p.dir,
                "out": p.out
            }))
        })
        .await
    }

    #[tool(
        name = "dump_firmware",
        description = "Run one-shot firmware dump pipeline (archive -> sdat/payload/super -> partitions + device_info.json + all_files.txt). Set hash: true to record optional proof baselines.",
        annotations(read_only_hint = false)
    )]
    async fn dump_firmware(&self, Parameters(p): Parameters<DumpParams>) -> CallToolResult {
        if let Err(e) = self.require_write("dump_firmware") {
            return e;
        }
        run_blocking("dump_firmware", move || {
            cli::dump::run_dump_with_hash(&p.input, p.out.as_deref(), p.resume, None, p.hash)?;
            Ok(json!({
                "status": "ok",
                "input": p.input,
                "out": p.out
            }))
        })
        .await
    }

    #[tool(
        name = "unzip_archive",
        description = "Extract firmware archives (.zip, .tar, .tar.gz, .tar.md5, .7z, .ozip)",
        annotations(read_only_hint = false)
    )]
    async fn unzip_archive(&self, Parameters(p): Parameters<UnzipParams>) -> CallToolResult {
        if let Err(e) = self.require_write("unzip_archive") {
            return e;
        }
        run_blocking("unzip_archive", move || {
            unzip::run_unzip(&p.archive, p.out.as_deref(), None, p.no_verify)?;
            Ok(json!({
                "status": "ok",
                "archive": p.archive,
                "out": p.out
            }))
        })
        .await
    }

    // --- FUSE Mount ---

    #[tool(
        name = "debloat_image",
        description = "Debloat a raw EROFS image by removing selected files/directories and rebuilding metadata while copying retained payload/clusters verbatim (no full unpack or recompression). Use list: true to inspect largest files, target_size for the interactive TTY APK selector, or dump to extract paths directly.",
        annotations(read_only_hint = false)
    )]
    async fn debloat_image(&self, Parameters(p): Parameters<DebloatParams>) -> CallToolResult {
        if let Err(e) = self.require_write("debloat_image") {
            return e;
        }
        run_blocking("debloat_image", move || {
            cli::debloat::debloat_erofs_image(
                &p.image,
                p.out.as_deref(),
                &p.remove,
                p.dry_run,
                p.list,
                p.top.unwrap_or(20),
                p.target_size.as_deref(),
                &p.dump,
            )
        })
        .await
    }

    #[tool(
        name = "mount_image",
        description = "Mount a super.img or EROFS partition image via FUSE with CoW delta overlay",
        annotations(read_only_hint = false)
    )]
    async fn mount_image(&self, Parameters(p): Parameters<MountParams>) -> CallToolResult {
        if !p.ro
            && let Err(e) = self.require_write("mount_image")
        {
            return e;
        }
        run_blocking("mount_image", move || {
            mount::run_mount(&p.image, p.mountpoint.as_deref(), p.ro, false, None)?;
            Ok(json!({
                "status": "ok",
                "image": p.image,
                "mountpoint": p.mountpoint,
                "ro": p.ro
            }))
        })
        .await
    }

    #[tool(
        name = "umount_image",
        description = "Unmount an opreker FUSE mountpoint",
        annotations(read_only_hint = false)
    )]
    async fn umount_image(&self, Parameters(p): Parameters<UmountParams>) -> CallToolResult {
        if let Err(e) = self.require_write("umount_image") {
            return e;
        }
        run_blocking("umount_image", move || {
            mount::run_umount(&p.mountpoint, p.discard)?;
            Ok(json!({
                "status": "ok",
                "mountpoint": p.mountpoint,
                "discard": p.discard
            }))
        })
        .await
    }

    // --- Filesystem, Sparse, OTA & Super Utilities ---

    #[tool(
        name = "convert_fs",
        description = "Convert a partition image between EROFS, Ext4, and F2FS in pure Rust",
        annotations(read_only_hint = false)
    )]
    async fn convert_fs(&self, Parameters(p): Parameters<ConvertParams>) -> CallToolResult {
        if let Err(e) = self.require_write("convert_fs") {
            return e;
        }
        run_blocking("convert_fs", move || {
            let out_path = repack::run_convert_image(
                &p.image,
                &p.to,
                p.out.as_deref(),
                &p.compress,
                p.size_mb,
                p.sparse,
            )?;
            Ok(json!({
                "status": "ok",
                "output": out_path,
                "target_fs": p.to
            }))
        })
        .await
    }

    #[tool(
        name = "resize_ext4",
        description = "Resize an Ext4 partition image in pure Rust",
        annotations(read_only_hint = false)
    )]
    async fn resize_ext4(&self, Parameters(p): Parameters<ResizeExt4Params>) -> CallToolResult {
        if let Err(e) = self.require_write("resize_ext4") {
            return e;
        }
        run_blocking("resize_ext4", move || {
            let out_path = ext4_build::run_resize_ext4(&p.image, p.out.as_deref(), p.size_mb)?;
            Ok(json!({
                "status": "ok",
                "output": out_path,
                "size_mb": p.size_mb
            }))
        })
        .await
    }

    #[tool(
        name = "trim_raw",
        description = "Trim trailing zero blocks from a raw image",
        annotations(read_only_hint = false)
    )]
    async fn trim_raw(&self, Parameters(p): Parameters<TrimRawParams>) -> CallToolResult {
        if let Err(e) = self.require_write("trim_raw") {
            return e;
        }
        run_blocking("trim_raw", move || {
            let new_size = merge::run_trim_raw(&p.image, p.align)?;
            Ok(json!({
                "status": "ok",
                "image": p.image,
                "new_size_bytes": new_size
            }))
        })
        .await
    }

    #[tool(
        name = "simg2img",
        description = "Convert an Android sparse image to a raw image",
        annotations(read_only_hint = false)
    )]
    async fn simg2img(&self, Parameters(p): Parameters<Simg2ImgParams>) -> CallToolResult {
        if let Err(e) = self.require_write("simg2img") {
            return e;
        }
        run_blocking("simg2img", move || {
            let bytes = sparse::run_simg2img(&p.input, &p.out)?;
            Ok(json!({
                "status": "ok",
                "output": p.out,
                "bytes": bytes
            }))
        })
        .await
    }

    #[tool(
        name = "img2simg",
        description = "Convert a raw image to an Android sparse image",
        annotations(read_only_hint = false)
    )]
    async fn img2simg(&self, Parameters(p): Parameters<Img2SimgParams>) -> CallToolResult {
        if let Err(e) = self.require_write("img2simg") {
            return e;
        }
        run_blocking("img2simg", move || {
            let bytes = sparse::run_img2simg(&p.input, &p.out, p.block_size)?;
            Ok(json!({
                "status": "ok",
                "output": p.out,
                "bytes": bytes
            }))
        })
        .await
    }

    #[tool(
        name = "split_sparse",
        description = "Split an image into size-capped Android sparse chunks",
        annotations(read_only_hint = false)
    )]
    async fn split_sparse(&self, Parameters(p): Parameters<SplitSparseParams>) -> CallToolResult {
        if let Err(e) = self.require_write("split_sparse") {
            return e;
        }
        run_blocking("split_sparse", move || {
            let out_dir = p.out.unwrap_or_else(|| {
                p.input
                    .parent()
                    .unwrap_or_else(|| Path::new("."))
                    .to_path_buf()
            });
            let parts = sparse::run_split_sparse(
                &p.input,
                &out_dir,
                p.chunk_mb * 1024 * 1024,
                p.prefix.as_deref(),
            )?;
            Ok(json!({
                "status": "ok",
                "parts": parts
            }))
        })
        .await
    }

    #[tool(
        name = "sdat2img",
        description = "Reconstruct a raw partition image from Android OTA transfer.list + *.new.dat(.br|.xz)",
        annotations(read_only_hint = false)
    )]
    async fn sdat2img(&self, Parameters(p): Parameters<Sdat2ImgParams>) -> CallToolResult {
        if let Err(e) = self.require_write("sdat2img") {
            return e;
        }
        run_blocking("sdat2img", move || {
            let out_path = sdat::run_sdat2img(&p.transfer_list, &p.new_dat, p.out.as_deref())?;
            Ok(json!({
                "status": "ok",
                "output": out_path
            }))
        })
        .await
    }

    #[tool(
        name = "img2sdat",
        description = "Pack a raw or sparse partition image into Android OTA transfer.list + *.new.dat(.br)",
        annotations(read_only_hint = false)
    )]
    async fn img2sdat(&self, Parameters(p): Parameters<Img2SdatParams>) -> CallToolResult {
        if let Err(e) = self.require_write("img2sdat") {
            return e;
        }
        run_blocking("img2sdat", move || {
            let (transfer_list, new_dat) = sdat::run_img2sdat(
                &p.image,
                p.out.as_deref(),
                p.prefix.as_deref(),
                p.br,
                p.quality,
            )?;
            Ok(json!({
                "status": "ok",
                "transfer_list": transfer_list,
                "new_dat": new_dat
            }))
        })
        .await
    }

    #[tool(
        name = "merge_super",
        description = "Merge split super*.img chunks into a single super.img",
        annotations(read_only_hint = false)
    )]
    async fn merge_super(&self, Parameters(p): Parameters<MergeSuperParams>) -> CallToolResult {
        if let Err(e) = self.require_write("merge_super") {
            return e;
        }
        run_blocking("merge_super", move || {
            let out_path = merge::run_merge_super(&p.target, p.out.as_deref(), p.delete_sources)?;
            Ok(json!({
                "status": "ok",
                "output": out_path
            }))
        })
        .await
    }

    #[tool(
        name = "merge_qcom",
        description = "Merge Qualcomm rawprogram*.xml partition chunks into a single image",
        annotations(read_only_hint = false)
    )]
    async fn merge_qcom(&self, Parameters(p): Parameters<MergeQcomParams>) -> CallToolResult {
        if let Err(e) = self.require_write("merge_qcom") {
            return e;
        }
        run_blocking("merge_qcom", move || {
            let out_path = merge::run_merge_qcom(&p.xml, &p.partition, p.out.as_deref())?;
            Ok(json!({
                "status": "ok",
                "output": out_path
            }))
        })
        .await
    }

    #[tool(
        name = "pack_payload",
        description = "Pack partition .img files in a directory into an Android OTA payload.bin (CrAU v2)",
        annotations(read_only_hint = false)
    )]
    async fn pack_payload(&self, Parameters(p): Parameters<PackPayloadParams>) -> CallToolResult {
        if let Err(e) = self.require_write("pack_payload") {
            return e;
        }
        run_blocking("pack_payload", move || {
            let out_path = p.out.unwrap_or_else(|| p.dir.join("payload.bin"));
            payload::run_pack_payload(&p.dir, &out_path, !p.no_compress)?;
            Ok(json!({
                "status": "ok",
                "output": out_path
            }))
        })
        .await
    }

    // --- ROM & Bootloader Patching ---

    #[tool(
        name = "patch_fstab",
        description = "Patch Android fstab files to remove AVB verification and/or encryption flags",
        annotations(read_only_hint = false)
    )]
    async fn patch_fstab(&self, Parameters(p): Parameters<PatchFstabParams>) -> CallToolResult {
        if let Err(e) = self.require_write("patch_fstab") {
            return e;
        }
        run_blocking("patch_fstab", move || {
            let patched = fstab::run_patch_fstab(&p.target, p.avb, p.encrypt)?;
            Ok(json!({
                "status": "ok",
                "files_patched": patched
            }))
        })
        .await
    }

    #[tool(
        name = "patch_contexts",
        description = "Auto-generate missing file_contexts and fs_config entries for an unpacked partition",
        annotations(read_only_hint = false)
    )]
    async fn patch_contexts(
        &self,
        Parameters(p): Parameters<PatchContextsParams>,
    ) -> CallToolResult {
        if let Err(e) = self.require_write("patch_contexts") {
            return e;
        }
        run_blocking("patch_contexts", move || {
            let added = repack::run_patch_contexts(&p.dir, &p.partition)?;
            Ok(json!({
                "status": "ok",
                "entries_added": added
            }))
        })
        .await
    }

    #[tool(
        name = "selinux_audit",
        description = "Generate SELinux allow rules from audit.log or dmesg",
        annotations(read_only_hint = false)
    )]
    async fn selinux_audit(&self, Parameters(p): Parameters<SelinuxAuditParams>) -> CallToolResult {
        if let Err(e) = self.require_write("selinux_audit") {
            return e;
        }
        run_blocking("selinux_audit", move || {
            let out_dir = p.out.unwrap_or_else(|| PathBuf::from("."));
            let count = selinux::run_selinux_audit(
                &p.log,
                &out_dir,
                p.apply.as_deref(),
                p.include_untrusted,
            )?;
            Ok(json!({
                "status": "ok",
                "rules_generated": count,
                "out_dir": out_dir
            }))
        })
        .await
    }

    #[tool(
        name = "te2cil",
        description = "Convert SELinux .te policy rules to .cil format",
        annotations(read_only_hint = false)
    )]
    async fn te2cil(&self, Parameters(p): Parameters<Te2CilParams>) -> CallToolResult {
        if let Err(e) = self.require_write("te2cil") {
            return e;
        }
        run_blocking("te2cil", move || {
            selinux::run_te2cil(&p.input, p.out.as_deref())?;
            Ok(json!({
                "status": "ok",
                "input": p.input,
                "out": p.out
            }))
        })
        .await
    }

    #[tool(
        name = "magisk_patch",
        description = "Patch an Android boot.img or init_boot.img with Magisk in pure Rust",
        annotations(read_only_hint = false)
    )]
    async fn magisk_patch(&self, Parameters(p): Parameters<MagiskPatchParams>) -> CallToolResult {
        if let Err(e) = self.require_write("magisk_patch") {
            return e;
        }
        run_blocking("magisk_patch", move || {
            let opts = magisk::MagiskPatchOptions {
                arch: p.arch,
                is_64bit: p.is_64bit,
                keep_verity: p.keep_verity,
                keep_force_encrypt: p.keep_force_encrypt,
                recovery_mode: p.recovery_mode,
            };
            let r = magisk::run_magisk_patch(&p.boot, &p.apk, p.out.as_deref(), &opts)?;
            Ok(json!({
                "status": "ok",
                "output": r.output_path,
                "kernel_patches_applied": r.kernel_patches_applied,
                "fstab_lines_patched": r.fstab_lines_patched,
                "sha1": r.sha1
            }))
        })
        .await
    }

    #[tool(
        name = "ksu_patch",
        description = "Patch an Android boot.img or init_boot.img with KernelSU LKM in pure Rust",
        annotations(read_only_hint = false)
    )]
    async fn ksu_patch(&self, Parameters(p): Parameters<KsuPatchParams>) -> CallToolResult {
        if let Err(e) = self.require_write("ksu_patch") {
            return e;
        }
        run_blocking("ksu_patch", move || {
            let opts = kernelsu::KsuPatchOptions {
                apk: p.apk,
                kmod: p.kmod,
                init: p.init,
                kmi: p.kmi,
                arch: p.arch,
            };
            let r = kernelsu::run_ksu_patch(&p.boot, p.out.as_deref(), &opts)?;
            Ok(json!({
                "status": "ok",
                "output": r.output_path,
                "kmi": r.kmi,
                "already_patched": r.already_patched
            }))
        })
        .await
    }

    #[tool(
        name = "lk_patch",
        description = "Inspect, analyze security policies, or patch MediaTek LK bootloader images (pure-Rust port of lkpatcher)",
        annotations(read_only_hint = false)
    )]
    async fn lk_patch(&self, Parameters(p): Parameters<LkPatchParams>) -> CallToolResult {
        let is_read_only_op = p.dry_run || (p.list && !p.patch_policies && p.dump.is_none());
        if !is_read_only_op && let Err(e) = self.require_write("lk_patch") {
            return e;
        }
        run_blocking("lk_patch", move || {
            let bypass = p
                .cert_bypass
                .as_deref()
                .map(lk::CertBypassMode::parse)
                .transpose()?;
            let opts = lk::LkPatchOptions {
                out: p.out.clone(),
                list: p.list,
                dump: p.dump,
                analyze_policies: p.analyze_policies,
                patch_policies: p.patch_policies,
                cert_bypass: bypass,
                categories: p.categories,
                exclude: p.exclude,
                patches_json: p.patches,
                dry_run: p.dry_run,
            };
            lk::run_lk_patch(&p.image, &opts)?;
            Ok(json!({
                "status": "ok",
                "image": p.image,
                "out": p.out,
                "dry_run": p.dry_run
            }))
        })
        .await
    }

    #[tool(
        name = "port_rom",
        description = "Automated Android ROM porting workflow (boot image porting and/or system directory overlay & build.prop sync)",
        annotations(read_only_hint = false)
    )]
    async fn port_rom(&self, Parameters(p): Parameters<PortRomParams>) -> CallToolResult {
        if let Err(e) = self.require_write("port_rom") {
            return e;
        }
        run_blocking("port_rom", move || {
            let mut did_work = false;
            if let (Some(bb), Some(pb)) = (p.base_boot.as_deref(), p.port_boot.as_deref()) {
                let out_boot = p.out.unwrap_or_else(|| {
                    pb.parent()
                        .unwrap_or_else(|| Path::new("."))
                        .join("boot_ported.img")
                });
                port::port_boot_image(bb, pb, &out_boot, p.replace_fstab, p.enable_adb)?;
                did_work = true;
            }
            if let (Some(bd), Some(pd)) = (p.base_dir.as_deref(), p.port_dir.as_deref()) {
                port::port_system_dir(bd, pd, &p.copy, p.sync_props)?;
                did_work = true;
            }
            if !did_work {
                anyhow::bail!("specify base_boot & port_boot and/or base_dir & port_dir");
            }
            Ok(json!({ "status": "ok" }))
        })
        .await
    }

    #[tool(
        name = "merge_oplus",
        description = "Merge unpacked OPLUS my_* partitions (my_stock, my_product, my_region, etc.) into a target system/product directory",
        annotations(read_only_hint = false)
    )]
    async fn merge_oplus(&self, Parameters(p): Parameters<MergeOplusParams>) -> CallToolResult {
        if let Err(e) = self.require_write("merge_oplus") {
            return e;
        }
        run_blocking("merge_oplus", move || {
            let r = vendor_port::run_merge_oplus(&p.source, &p.out, p.partitions.as_deref())?;
            Ok(serde_json::to_value(r)?)
        })
        .await
    }

    #[tool(
        name = "merge_transsion",
        description = "Merge Transsion tr_* partitions (tr_carrier, tr_company, tr_mi, tr_preload, tr_product, tr_region, tr_theme) into system/ with build.prop imports and fs_config/file_contexts",
        annotations(read_only_hint = false)
    )]
    async fn merge_transsion(
        &self,
        Parameters(p): Parameters<MergeTranssionParams>,
    ) -> CallToolResult {
        if let Err(e) = self.require_write("merge_transsion") {
            return e;
        }
        run_blocking("merge_transsion", move || {
            let r = merge::merge_transsion(&p.dir)?;
            Ok(serde_json::to_value(r)?)
        })
        .await
    }

    #[tool(
        name = "vendor_64bit",
        description = "Apply 64-bit-only vendor fixes (odm/build.prop, strip OMX from vintf/init, update MTK C2 to -64b, optional triple-SIM props)",
        annotations(read_only_hint = false)
    )]
    async fn vendor_64bit(&self, Parameters(p): Parameters<Vendor64bitParams>) -> CallToolResult {
        if let Err(e) = self.require_write("vendor_64bit") {
            return e;
        }
        run_blocking("vendor_64bit", move || {
            let r = port_fixes::run_vendor_64bit(&p.vendor_dir, p.triple_sim)?;
            Ok(serde_json::to_value(r)?)
        })
        .await
    }

    #[tool(
        name = "sepolicy_permissive",
        description = "Inject (typepermissive <domain>) into *_sepolicy.cil and androidboot.selinux=permissive into boot cmdline/boot.json",
        annotations(read_only_hint = false)
    )]
    async fn sepolicy_permissive(
        &self,
        Parameters(p): Parameters<SepolicyPermissiveParams>,
    ) -> CallToolResult {
        if let Err(e) = self.require_write("sepolicy_permissive") {
            return e;
        }
        run_blocking("sepolicy_permissive", move || {
            let r = port_fixes::run_sepolicy_permissive(&p.dir, p.domains.as_deref())?;
            Ok(serde_json::to_value(r)?)
        })
        .await
    }

    #[tool(
        name = "adb_on_boot",
        description = "Inject ADB on boot in init.*.rc and set debuggable/logd props in build.prop",
        annotations(read_only_hint = false)
    )]
    async fn adb_on_boot(&self, Parameters(p): Parameters<AdbOnBootParams>) -> CallToolResult {
        if let Err(e) = self.require_write("adb_on_boot") {
            return e;
        }
        run_blocking("adb_on_boot", move || {
            let r = port_fixes::run_adb_on_boot_with_pubkey(&p.dir, p.pubkey.as_deref())?;
            Ok(serde_json::to_value(r)?)
        })
        .await
    }

    #[tool(
        name = "clean_vendor",
        description = "Strip conflicting hardware-specific vendor props and disable problematic OPLUS XML features",
        annotations(read_only_hint = false)
    )]
    async fn clean_vendor(&self, Parameters(p): Parameters<CleanVendorParams>) -> CallToolResult {
        if let Err(e) = self.require_write("clean_vendor") {
            return e;
        }
        run_blocking("clean_vendor", move || {
            let r = vendor_port::run_clean_vendor(&p.target)?;
            Ok(serde_json::to_value(r)?)
        })
        .await
    }

    #[tool(
        name = "detect_rom",
        description = "Detect Android ROM flavor and version (ColorOS, OxygenOS, RealmeUI, HyperOS, MIUI, OneUI, Pixel, EMUI, NothingOS, ZUI, MyOS) from build.prop",
        annotations(read_only_hint = true, idempotent_hint = true)
    )]
    async fn detect_rom(&self, Parameters(p): Parameters<DetectRomParams>) -> CallToolResult {
        run_blocking("detect_rom", move || {
            let id = vendor_port::detect_rom_identity(&p.dir);
            Ok(serde_json::to_value(id)?)
        })
        .await
    }

    #[tool(
        name = "hex_patch",
        description = "Patch a binary file by hex byte pattern search-and-replace",
        annotations(read_only_hint = false)
    )]
    async fn hex_patch(&self, Parameters(p): Parameters<HexPatchParams>) -> CallToolResult {
        if !p.dry_run
            && let Err(e) = self.require_write("hex_patch")
        {
            return e;
        }
        run_blocking("hex_patch", move || {
            let r = binary::run_hex_patch(&p.file, &p.pattern, &p.replace, p.all, p.dry_run)?;
            Ok(serde_json::to_value(r)?)
        })
        .await
    }

    #[tool(
        name = "elf_stub",
        description = "Stub an ARM64 ELF64 function symbol (ret, ret0, ret1) in pure Rust",
        annotations(read_only_hint = false)
    )]
    async fn elf_stub(&self, Parameters(p): Parameters<ElfStubParams>) -> CallToolResult {
        if !p.dry_run
            && let Err(e) = self.require_write("elf_stub")
        {
            return e;
        }
        run_blocking("elf_stub", move || {
            let r = binary::run_elf_stub(&p.file, &p.symbol, &p.stub, p.dry_run)?;
            Ok(serde_json::to_value(r)?)
        })
        .await
    }

    #[tool(
        name = "extract_apex",
        description = "Extract apex_payload.img from an Android .apex package and optionally unpack its filesystem",
        annotations(read_only_hint = false)
    )]
    async fn extract_apex(&self, Parameters(p): Parameters<ExtractApexParams>) -> CallToolResult {
        if let Err(e) = self.require_write("extract_apex") {
            return e;
        }
        run_blocking("extract_apex", move || {
            let r = binary::run_extract_apex(&p.apex, p.out.as_deref(), p.unpack)?;
            Ok(serde_json::to_value(r)?)
        })
        .await
    }

    #[tool(
        name = "check_deps",
        description = "Scan an unpacked ROM/partition directory for ELF64 binaries with missing DT_NEEDED shared libraries",
        annotations(read_only_hint = true, idempotent_hint = true)
    )]
    async fn check_deps(&self, Parameters(p): Parameters<CheckDepsParams>) -> CallToolResult {
        run_blocking("check_deps", move || {
            let r = debug::deps::run_check_deps(&p.root, &p.lib_dirs)?;
            Ok(serde_json::to_value(r)?)
        })
        .await
    }

    #[tool(
        name = "triage_logcat",
        description = "Analyze an Android logcat dump for FATAL exceptions, native crashes, linker errors, and AVC denials",
        annotations(read_only_hint = true, idempotent_hint = true)
    )]
    async fn triage_logcat(&self, Parameters(p): Parameters<LogPathParams>) -> CallToolResult {
        run_blocking("triage_logcat", move || {
            let r = debug::logcat::run_triage_logcat(&p.log)?;
            Ok(serde_json::to_value(r)?)
        })
        .await
    }

    #[tool(
        name = "triage_pstore",
        description = "Analyze a Linux pstore / console-ramoops log for kernel panics, oopses, watchdogs, and call traces",
        annotations(read_only_hint = true, idempotent_hint = true)
    )]
    async fn triage_pstore(&self, Parameters(p): Parameters<LogPathParams>) -> CallToolResult {
        run_blocking("triage_pstore", move || {
            let r = debug::pstore::run_triage_pstore(&p.log)?;
            Ok(serde_json::to_value(r)?)
        })
        .await
    }

    #[tool(
        name = "inspect_dex",
        description = "Inspect a .dex, .jar, or .apk file in pure Rust (headers, class/method counts, class name search)",
        annotations(read_only_hint = true, idempotent_hint = true)
    )]
    async fn inspect_dex(&self, Parameters(p): Parameters<InspectDexParams>) -> CallToolResult {
        run_blocking("inspect_dex", move || {
            let r = debug::dex::run_inspect_dex(&p.file, p.filter.as_deref())?;
            Ok(serde_json::to_value(r)?)
        })
        .await
    }

    #[tool(
        name = "avb_make_vbmeta",
        description = "Generate a pure-Rust AVB0 vbmeta.img (with optional --disable-verity / --disable-verification)",
        annotations(read_only_hint = false)
    )]
    async fn avb_make_vbmeta(
        &self,
        Parameters(p): Parameters<AvbMakeVbmetaParams>,
    ) -> CallToolResult {
        if let Err(e) = self.require_write("avb_make_vbmeta") {
            return e;
        }
        run_blocking("avb_make_vbmeta", move || {
            avb::run_make_vbmeta(
                &p.out,
                p.disable_verity,
                p.disable_verification,
                p.rollback_index,
            )?;
            Ok(json!({ "status": "ok", "out": p.out }))
        })
        .await
    }

    #[tool(
        name = "avb_add_hash_footer",
        description = "Append an AVB0 SHA-256 hash descriptor and AVBf footer to an Android image",
        annotations(read_only_hint = false)
    )]
    async fn avb_add_hash_footer(
        &self,
        Parameters(p): Parameters<AvbAddHashFooterParams>,
    ) -> CallToolResult {
        if let Err(e) = self.require_write("avb_add_hash_footer") {
            return e;
        }
        run_blocking("avb_add_hash_footer", move || {
            avb::run_add_hash_footer(
                &p.image,
                &p.partition_name,
                p.partition_size,
                p.rollback_index,
            )?;
            Ok(json!({ "status": "ok", "image": p.image, "partition_name": p.partition_name }))
        })
        .await
    }

    // --- Pure-Rust Fastboot ---

    #[tool(
        name = "fastboot_devices",
        description = "List connected Android Fastboot devices over USB (pure Rust via nusb)",
        annotations(read_only_hint = true, idempotent_hint = true)
    )]
    async fn fastboot_devices(&self, Parameters(_): Parameters<EmptyParams>) -> CallToolResult {
        run_blocking("fastboot_devices", move || {
            let devs = device::fastboot::list_fastboot_devices()?;
            let list: Vec<Value> = devs
                .into_iter()
                .map(|d| {
                    json!({
                        "serial": d.serial,
                        "vid": format!("{:04x}", d.vendor_id),
                        "pid": format!("{:04x}", d.product_id),
                    })
                })
                .collect();
            Ok(json!({ "devices": list }))
        })
        .await
    }

    #[tool(
        name = "fastboot_getvar",
        description = "Query a bootloader variable from a connected Fastboot device",
        annotations(read_only_hint = true, idempotent_hint = true)
    )]
    async fn fastboot_getvar(
        &self,
        Parameters(p): Parameters<FastbootGetvarParams>,
    ) -> CallToolResult {
        run_blocking("fastboot_getvar", move || {
            device::fastboot::run_fastboot_getvar(p.serial.as_deref(), &p.var)?;
            Ok(json!({ "status": "ok", "var": p.var }))
        })
        .await
    }

    #[tool(
        name = "fastboot_flash",
        description = "Flash an image file to a partition on a connected Fastboot device (requires --allow-device-write)",
        annotations(read_only_hint = false, destructive_hint = true)
    )]
    async fn fastboot_flash(
        &self,
        Parameters(p): Parameters<FastbootFlashParams>,
    ) -> CallToolResult {
        if let Err(e) = self.require_device_write("fastboot_flash") {
            return e;
        }
        run_blocking("fastboot_flash", move || {
            device::fastboot::run_fastboot_flash(p.serial.as_deref(), &p.partition, &p.image)?;
            Ok(json!({ "status": "ok", "partition": p.partition, "image": p.image }))
        })
        .await
    }

    #[tool(
        name = "fastboot_erase",
        description = "Erase a partition on a connected Fastboot device (requires --allow-device-write)",
        annotations(read_only_hint = false, destructive_hint = true)
    )]
    async fn fastboot_erase(
        &self,
        Parameters(p): Parameters<FastbootEraseParams>,
    ) -> CallToolResult {
        if let Err(e) = self.require_device_write("fastboot_erase") {
            return e;
        }
        run_blocking("fastboot_erase", move || {
            device::fastboot::run_fastboot_erase(p.serial.as_deref(), &p.partition)?;
            Ok(json!({ "status": "ok", "partition": p.partition }))
        })
        .await
    }

    #[tool(
        name = "fastboot_boot",
        description = "Temporarily boot a boot.img on a Fastboot device without flashing (requires --allow-device-write)",
        annotations(read_only_hint = false, destructive_hint = true)
    )]
    async fn fastboot_boot(&self, Parameters(p): Parameters<FastbootBootParams>) -> CallToolResult {
        if let Err(e) = self.require_device_write("fastboot_boot") {
            return e;
        }
        run_blocking("fastboot_boot", move || {
            device::fastboot::run_fastboot_boot(p.serial.as_deref(), &p.image)?;
            Ok(json!({ "status": "ok", "image": p.image }))
        })
        .await
    }

    #[tool(
        name = "fastboot_reboot",
        description = "Reboot a connected Fastboot device (requires --allow-device-write)",
        annotations(read_only_hint = false, destructive_hint = true)
    )]
    async fn fastboot_reboot(
        &self,
        Parameters(p): Parameters<FastbootRebootParams>,
    ) -> CallToolResult {
        if let Err(e) = self.require_device_write("fastboot_reboot") {
            return e;
        }
        run_blocking("fastboot_reboot", move || {
            device::fastboot::run_fastboot_reboot(p.serial.as_deref(), p.target.as_deref())?;
            Ok(json!({ "status": "ok", "target": p.target }))
        })
        .await
    }

    #[tool(
        name = "fastboot_set_active",
        description = "Set the active A/B slot on a connected Fastboot device (requires --allow-device-write)",
        annotations(read_only_hint = false, destructive_hint = true)
    )]
    async fn fastboot_set_active(
        &self,
        Parameters(p): Parameters<FastbootSetActiveParams>,
    ) -> CallToolResult {
        if let Err(e) = self.require_device_write("fastboot_set_active") {
            return e;
        }
        run_blocking("fastboot_set_active", move || {
            device::fastboot::run_fastboot_raw(
                p.serial.as_deref(),
                &format!("set_active:{}", p.slot),
            )?;
            Ok(json!({ "status": "ok", "slot": p.slot }))
        })
        .await
    }

    #[tool(
        name = "fastboot_raw",
        description = "Send a raw fastboot protocol command (including oem/flashing commands; requires --allow-device-write)",
        annotations(read_only_hint = false, destructive_hint = true)
    )]
    async fn fastboot_raw(&self, Parameters(p): Parameters<FastbootRawParams>) -> CallToolResult {
        if let Err(e) = self.require_device_write("fastboot_raw") {
            return e;
        }
        run_blocking("fastboot_raw", move || {
            device::fastboot::run_fastboot_raw(p.serial.as_deref(), &p.command)?;
            Ok(json!({ "status": "ok", "command": p.command }))
        })
        .await
    }

    // --- Pure-Rust ADB ---

    #[tool(
        name = "adb_devices",
        description = "List connected Android ADB devices (via ADB server and USB enumeration)",
        annotations(read_only_hint = true, idempotent_hint = true)
    )]
    async fn adb_devices(&self, Parameters(_): Parameters<EmptyParams>) -> CallToolResult {
        run_blocking("adb_devices", move || {
            device::adb::run_adb_devices()?;
            Ok(json!({ "status": "ok" }))
        })
        .await
    }

    #[tool(
        name = "adb_shell",
        description = "Execute a shell command on a connected ADB device (requires --allow-device-write)",
        annotations(read_only_hint = false, destructive_hint = true)
    )]
    async fn adb_shell(&self, Parameters(p): Parameters<AdbShellParams>) -> CallToolResult {
        if let Err(e) = self.require_device_write("adb_shell") {
            return e;
        }
        run_blocking("adb_shell", move || {
            device::adb::run_adb_shell(p.serial.as_deref(), p.tcp.as_deref(), &p.cmd)?;
            Ok(json!({ "status": "ok", "cmd": p.cmd }))
        })
        .await
    }

    #[tool(
        name = "adb_push",
        description = "Push a local file to a connected ADB device (requires --allow-device-write)",
        annotations(read_only_hint = false, destructive_hint = true)
    )]
    async fn adb_push(&self, Parameters(p): Parameters<AdbPushParams>) -> CallToolResult {
        if let Err(e) = self.require_device_write("adb_push") {
            return e;
        }
        run_blocking("adb_push", move || {
            device::adb::run_adb_push(p.serial.as_deref(), p.tcp.as_deref(), &p.local, &p.remote)?;
            Ok(json!({ "status": "ok", "local": p.local, "remote": p.remote }))
        })
        .await
    }

    #[tool(
        name = "adb_pull",
        description = "Pull a remote file from a connected ADB device to a local path",
        annotations(read_only_hint = false)
    )]
    async fn adb_pull(&self, Parameters(p): Parameters<AdbPullParams>) -> CallToolResult {
        if let Err(e) = self.require_write("adb_pull") {
            return e;
        }
        run_blocking("adb_pull", move || {
            device::adb::run_adb_pull(p.serial.as_deref(), p.tcp.as_deref(), &p.remote, &p.local)?;
            Ok(json!({ "status": "ok", "remote": p.remote, "local": p.local }))
        })
        .await
    }

    #[tool(
        name = "adb_install",
        description = "Install an APK on a connected ADB device (requires --allow-device-write)",
        annotations(read_only_hint = false, destructive_hint = true)
    )]
    async fn adb_install(&self, Parameters(p): Parameters<AdbInstallParams>) -> CallToolResult {
        if let Err(e) = self.require_device_write("adb_install") {
            return e;
        }
        run_blocking("adb_install", move || {
            device::adb::run_adb_install(p.serial.as_deref(), p.tcp.as_deref(), &p.apk)?;
            Ok(json!({ "status": "ok", "apk": p.apk }))
        })
        .await
    }

    #[tool(
        name = "adb_reboot",
        description = "Reboot a connected ADB device (requires --allow-device-write)",
        annotations(read_only_hint = false, destructive_hint = true)
    )]
    async fn adb_reboot(&self, Parameters(p): Parameters<AdbRebootParams>) -> CallToolResult {
        if let Err(e) = self.require_device_write("adb_reboot") {
            return e;
        }
        run_blocking("adb_reboot", move || {
            device::adb::run_adb_reboot(
                p.serial.as_deref(),
                p.tcp.as_deref(),
                p.target.as_deref(),
            )?;
            Ok(json!({ "status": "ok", "target": p.target }))
        })
        .await
    }
}

#[tool_handler]
impl ServerHandler for OprekerMcpServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("opreker", env!("CARGO_PKG_VERSION")))
            .with_instructions(
                "Pure-Rust Android firmware, filesystem, bootloader, and device MCP server. \
                 Use inspect_image first to identify image formats before unpacking, converting, \
                 or patching. Device-mutating ADB/Fastboot tools require --allow-device-write.",
            )
    }
}

/// Starts the stdio MCP server on a dedicated Tokio runtime.
pub fn run_mcp_server(read_only: bool, allow_device_write: bool) -> Result<()> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(async move {
        let server = OprekerMcpServer::new(read_only, allow_device_write);
        let service = server.serve(stdio()).await?;
        service.waiting().await?;
        Ok(())
    })
}

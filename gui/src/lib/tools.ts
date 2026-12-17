import type { ProjectScan } from "@/lib/project";

export type ToolCategory = "root" | "security" | "porting" | "utilities";

export type ToolFieldType = "file" | "dir" | "text" | "number" | "select" | "switch";

export interface ToolField {
  key: string;
  label: string;
  type: ToolFieldType;
  required?: boolean;
  placeholder?: string;
  description?: string;
  defaultValue?: string | boolean;
  /** Positional arg (emitted as value directly) or CLI flag (e.g. "--apk") */
  positional?: boolean;
  flag?: string;
  options?: { value: string; label: string }[];
  /** Hint for quick-pick suggestions from active project */
  quickPickFrom?: "origin" | "work" | "out" | "origin-boot" | "work-dir";
}

export interface ToolDefinition {
  id: string;
  cliCommand: string;
  name: string;
  category: ToolCategory;
  summary: string;
  destructive?: boolean;
  fields: ToolField[];
}

export const TOOL_CATEGORIES: { id: "all" | ToolCategory; label: string }[] = [
  { id: "all", label: "All Tools" },
  { id: "root", label: "Root & Boot" },
  { id: "security", label: "System & Security" },
  { id: "porting", label: "ROM Porting" },
  { id: "utilities", label: "Image & Binary Utilities" },
];

export const TOOLS: ToolDefinition[] = [
  // --- ROOT & BOOT ---
  {
    id: "magisk-patch",
    cliCommand: "magisk-patch",
    name: "Magisk Patch",
    category: "root",
    summary: "Patch boot/init_boot/vendor_boot ramdisk with Magisk from an APK.",
    destructive: true,
    fields: [
      {
        key: "boot",
        label: "Boot Image",
        type: "file",
        required: true,
        positional: true,
        placeholder: "/path/to/boot.img",
        quickPickFrom: "origin-boot",
      },
      {
        key: "apk",
        label: "Magisk APK",
        type: "file",
        required: true,
        flag: "--apk",
        placeholder: "/path/to/Magisk.apk",
      },
      {
        key: "out",
        label: "Output Image (optional)",
        type: "file",
        flag: "--out",
        placeholder: "Defaults to <boot>_magisk_patched.img",
      },
      {
        key: "arch",
        label: "Target ABI",
        type: "select",
        flag: "--arch",
        defaultValue: "arm64-v8a",
        options: [
          { value: "arm64-v8a", label: "arm64-v8a (64-bit)" },
          { value: "armeabi-v7a", label: "armeabi-v7a (32-bit)" },
          { value: "x86_64", label: "x86_64" },
          { value: "x86", label: "x86" },
        ],
      },
      {
        key: "keepVerity",
        label: "Keep dm-verity / AVB",
        type: "switch",
        flag: "--keep-verity",
        defaultValue: false,
      },
      {
        key: "keepForceEncrypt",
        label: "Keep Force Encryption",
        type: "switch",
        flag: "--keep-force-encrypt",
        defaultValue: false,
      },
      {
        key: "recoveryMode",
        label: "Recovery Mode",
        type: "switch",
        flag: "--recovery-mode",
        defaultValue: false,
      },
      {
        key: "no64bit",
        label: "Disable 64-bit magisk64",
        type: "switch",
        flag: "--no-64bit",
        defaultValue: false,
      },
    ],
  },
  {
    id: "ksu-patch",
    cliCommand: "ksu-patch",
    name: "KernelSU LKM Patch",
    category: "root",
    summary: "Inject KernelSU LKM (kernelsu.ko + ksuinit) into boot/init_boot.",
    destructive: true,
    fields: [
      {
        key: "boot",
        label: "Boot / init_boot Image",
        type: "file",
        required: true,
        positional: true,
        placeholder: "/path/to/init_boot.img",
        quickPickFrom: "origin-boot",
      },
      {
        key: "apk",
        label: "KernelSU Manager APK",
        type: "file",
        flag: "--apk",
        placeholder: "/path/to/KernelSU.apk (or supply kmod/init below)",
      },
      {
        key: "kmod",
        label: "kernelsu.ko (optional override)",
        type: "file",
        flag: "--kmod",
        placeholder: "/path/to/kernelsu.ko",
      },
      {
        key: "init",
        label: "ksuinit (optional override)",
        type: "file",
        flag: "--init",
        placeholder: "/path/to/ksuinit",
      },
      {
        key: "kmi",
        label: "KMI String (optional)",
        type: "text",
        flag: "--kmi",
        placeholder: "auto-detected (e.g. android14-6.1)",
      },
      {
        key: "out",
        label: "Output Image (optional)",
        type: "file",
        flag: "--out",
        placeholder: "Defaults to <boot>_kernelsu_patched.img",
      },
    ],
  },
  {
    id: "lk-patch",
    cliCommand: "lk-patch",
    name: "LK Bootloader Patch",
    category: "root",
    summary: "Patch MediaTek LK bootloader orange-state / unlock & security policies.",
    destructive: true,
    fields: [
      {
        key: "image",
        label: "LK Image",
        type: "file",
        required: true,
        positional: true,
        placeholder: "/path/to/lk.img",
        quickPickFrom: "origin",
      },
      {
        key: "out",
        label: "Output Image (optional)",
        type: "file",
        flag: "--out",
        placeholder: "Defaults to <stem>_patched.img",
      },
      {
        key: "certBypass",
        label: "Cert2 Bypass Mode",
        type: "select",
        flag: "--cert-bypass",
        defaultValue: "",
        options: [
          { value: "", label: "None" },
          { value: "override", label: "override" },
          { value: "wrap", label: "wrap" },
        ],
      },
      {
        key: "patchPolicies",
        label: "Patch Security Policies",
        type: "switch",
        flag: "--patch-policies",
        defaultValue: false,
      },
      {
        key: "analyzePolicies",
        label: "Analyze Security Policies Only",
        type: "switch",
        flag: "--analyze-policies",
        defaultValue: false,
      },
      {
        key: "dryRun",
        label: "Dry Run (no file written)",
        type: "switch",
        flag: "--dry-run",
        defaultValue: false,
      },
    ],
  },
  {
    id: "avb-make-vbmeta",
    cliCommand: "avb-make-vbmeta",
    name: "Create Disabled VBMeta",
    category: "root",
    summary: "Generate a pure-Rust AVB0 vbmeta.img with verity/verification disabled.",
    fields: [
      {
        key: "out",
        label: "Output vbmeta.img",
        type: "file",
        required: true,
        flag: "--out",
        placeholder: "/path/to/out/vbmeta.img",
        quickPickFrom: "out",
      },
      {
        key: "disableVerity",
        label: "Disable Verity (hashtree)",
        type: "switch",
        flag: "--disable-verity",
        defaultValue: true,
      },
      {
        key: "disableVerification",
        label: "Disable Verification",
        type: "switch",
        flag: "--disable-verification",
        defaultValue: true,
      },
      {
        key: "rollbackIndex",
        label: "Rollback Index",
        type: "number",
        flag: "--rollback-index",
        defaultValue: "0",
      },
    ],
  },
  {
    id: "avb-add-hash-footer",
    cliCommand: "avb-add-hash-footer",
    name: "AVB Add Hash Footer",
    category: "root",
    summary: "Append an AVB0 SHA-256 hash descriptor & AVBf footer to boot/dtbo.",
    destructive: true,
    fields: [
      {
        key: "image",
        label: "Target Image (modified in place)",
        type: "file",
        required: true,
        positional: true,
        placeholder: "/path/to/boot.img",
        quickPickFrom: "out",
      },
      {
        key: "partitionName",
        label: "Partition Name",
        type: "text",
        required: true,
        flag: "--partition-name",
        defaultValue: "boot",
        placeholder: "boot, vendor_boot, dtbo",
      },
      {
        key: "partitionSize",
        label: "Partition Size in Bytes (optional)",
        type: "number",
        flag: "--partition-size",
        placeholder: "Auto if omitted",
      },
    ],
  },

  // --- SYSTEM & SECURITY ---
  {
    id: "patch-fstab",
    cliCommand: "patch-fstab",
    name: "Patch fstab (AVB / Encryption)",
    category: "security",
    summary: "Strip dm-verity/AVB and forceencrypt/fileencryption flags from fstab.",
    destructive: true,
    fields: [
      {
        key: "target",
        label: "Unpacked Directory or fstab File",
        type: "dir",
        required: true,
        positional: true,
        placeholder: "/path/to/work/vendor",
        quickPickFrom: "work-dir",
      },
      {
        key: "avb",
        label: "Remove AVB / Verity flags",
        type: "switch",
        flag: "--avb",
        defaultValue: true,
      },
      {
        key: "encrypt",
        label: "Remove Encryption flags",
        type: "switch",
        flag: "--encrypt",
        defaultValue: true,
      },
    ],
  },
  {
    id: "selinux-audit",
    cliCommand: "selinux-audit",
    name: "SELinux Audit (AVC -> Rules)",
    category: "security",
    summary: "Generate sepolicy.rule & sepolicy.cil from AVC denied log lines.",
    fields: [
      {
        key: "log",
        label: "Audit / Logcat / Dmesg File",
        type: "file",
        required: true,
        positional: true,
        placeholder: "/path/to/logcat.txt",
      },
      {
        key: "out",
        label: "Output Directory (optional)",
        type: "dir",
        flag: "--out",
        placeholder: "Defaults to current directory",
      },
      {
        key: "apply",
        label: "Target .cil to Append Rules (optional)",
        type: "file",
        flag: "--apply",
        placeholder: "/path/to/plat_sepolicy.cil",
      },
      {
        key: "includeUntrusted",
        label: "Include untrusted_app denials",
        type: "switch",
        flag: "--include-untrusted",
        defaultValue: false,
      },
    ],
  },
  {
    id: "sepolicy-permissive",
    cliCommand: "sepolicy-permissive",
    name: "SEPolicy Permissive",
    category: "security",
    summary: "Inject typepermissive domains into *_sepolicy.cil and boot cmdline.",
    destructive: true,
    fields: [
      {
        key: "dir",
        label: "Unpacked Target Directory",
        type: "dir",
        required: true,
        positional: true,
        placeholder: "/path/to/work/system",
        quickPickFrom: "work-dir",
      },
      {
        key: "domains",
        label: "Comma-separated Domains (optional)",
        type: "text",
        flag: "--domains",
        placeholder: "Defaults to system_server,adbd,mediaswcodec,...",
      },
    ],
  },
  {
    id: "adb-on-boot",
    cliCommand: "adb-on-boot",
    name: "Enable ADB on Boot",
    category: "security",
    summary: "Enable early ADB USB config in init.*.rc & debuggable build.prop.",
    destructive: true,
    fields: [
      {
        key: "dir",
        label: "Unpacked Target Directory",
        type: "dir",
        required: true,
        positional: true,
        placeholder: "/path/to/work/system",
        quickPickFrom: "work-dir",
      },
      {
        key: "pubkey",
        label: "adbkey.pub Path (optional)",
        type: "file",
        flag: "--pubkey",
        placeholder: "Installs /adb_keys & sets ro.adb.secure=1",
      },
    ],
  },

  // --- ROM PORTING ---
  {
    id: "detect-rom",
    cliCommand: "detect-rom",
    name: "Detect ROM Flavor",
    category: "porting",
    summary: "Identify ColorOS, HyperOS, OneUI, Pixel, SDK level, and build props.",
    fields: [
      {
        key: "dir",
        label: "Unpacked ROM / Partition Directory",
        type: "dir",
        required: true,
        positional: true,
        placeholder: "/path/to/work",
        quickPickFrom: "work-dir",
      },
    ],
  },
  {
    id: "port-rom",
    cliCommand: "port-rom",
    name: "Port ROM (Boot / System)",
    category: "porting",
    summary: "Port kernel/fstab between Base & Port boot.img or sync system props.",
    destructive: true,
    fields: [
      {
        key: "baseBoot",
        label: "Base ROM boot.img (optional)",
        type: "file",
        flag: "--base-boot",
        placeholder: "/path/to/base_boot.img",
      },
      {
        key: "portBoot",
        label: "Port ROM boot.img (optional)",
        type: "file",
        flag: "--port-boot",
        placeholder: "/path/to/port_boot.img",
      },
      {
        key: "out",
        label: "Output Patched boot.img (optional)",
        type: "file",
        flag: "--out",
        placeholder: "/path/to/out/boot_ported.img",
      },
      {
        key: "replaceFstab",
        label: "Copy Ramdisk fstab from Base",
        type: "switch",
        flag: "--replace-fstab",
        defaultValue: false,
      },
      {
        key: "enableAdb",
        label: "Enable Insecure ADB in Ramdisk",
        type: "switch",
        flag: "--enable-adb",
        defaultValue: false,
      },
      {
        key: "baseDir",
        label: "Base Unpacked System Dir (optional)",
        type: "dir",
        flag: "--base-dir",
        placeholder: "/path/to/base_system",
      },
      {
        key: "portDir",
        label: "Port Unpacked System Dir (optional)",
        type: "dir",
        flag: "--port-dir",
        placeholder: "/path/to/port_system",
      },
    ],
  },
  {
    id: "merge-transsion",
    cliCommand: "merge-transsion",
    name: "Merge Transsion (tr_*)",
    category: "porting",
    summary: "Merge tr_* dynamic partitions into system/ and update contexts.",
    destructive: true,
    fields: [
      {
        key: "dir",
        label: "Unpacked ROM Root Directory",
        type: "dir",
        required: true,
        positional: true,
        placeholder: "/path/to/work",
        quickPickFrom: "work-dir",
      },
    ],
  },
  {
    id: "merge-oplus",
    cliCommand: "merge-oplus",
    name: "Merge OPLUS (my_*)",
    category: "porting",
    summary: "Merge my_stock, my_product, etc. into a target system/product dir.",
    destructive: true,
    fields: [
      {
        key: "source",
        label: "Source Dir with my_* Partitions",
        type: "dir",
        required: true,
        positional: true,
        placeholder: "/path/to/work",
        quickPickFrom: "work-dir",
      },
      {
        key: "out",
        label: "Target System/Product Directory",
        type: "dir",
        required: true,
        flag: "--out",
        placeholder: "/path/to/work/system",
        quickPickFrom: "work-dir",
      },
      {
        key: "partitions",
        label: "Specific my_* Partitions (optional)",
        type: "text",
        flag: "--partitions",
        placeholder: "Comma-separated (defaults to all standard my_*)",
      },
    ],
  },
  {
    id: "vendor-64bit",
    cliCommand: "vendor-64bit",
    name: "Vendor 64-bit Fix",
    category: "porting",
    summary: "Strip 32-bit OMX/zygote and switch vendor/odm props to 64-bit only.",
    destructive: true,
    fields: [
      {
        key: "vendorDir",
        label: "Unpacked Vendor Directory",
        type: "dir",
        required: true,
        positional: true,
        placeholder: "/path/to/work/vendor",
        quickPickFrom: "work-dir",
      },
      {
        key: "tripleSim",
        label: "Add Triple-SIM Telephony Props",
        type: "switch",
        flag: "--triple-sim",
        defaultValue: false,
      },
    ],
  },
  {
    id: "clean-vendor",
    cliCommand: "clean-vendor",
    name: "Clean Vendor Props",
    category: "porting",
    summary: "Strip conflicting hardware-specific vendor props & OPLUS XML features.",
    destructive: true,
    fields: [
      {
        key: "target",
        label: "Unpacked Vendor / Target Directory",
        type: "dir",
        required: true,
        positional: true,
        placeholder: "/path/to/work/vendor",
        quickPickFrom: "work-dir",
      },
    ],
  },

  // --- IMAGE & BINARY UTILITIES ---
  {
    id: "convert",
    cliCommand: "convert",
    name: "Filesystem Convert (EROFS/Ext4/F2FS)",
    category: "utilities",
    summary: "Convert a partition .img between EROFS, Ext4, and F2FS in pure Rust.",
    fields: [
      {
        key: "image",
        label: "Source Partition Image",
        type: "file",
        required: true,
        positional: true,
        placeholder: "/path/to/system.img",
        quickPickFrom: "origin",
      },
      {
        key: "to",
        label: "Target Filesystem",
        type: "select",
        required: true,
        flag: "--to",
        defaultValue: "erofs",
        options: [
          { value: "erofs", label: "EROFS (read-only compact)" },
          { value: "ext4", label: "EXT4 (read-write)" },
          { value: "f2fs", label: "F2FS" },
        ],
      },
      {
        key: "compress",
        label: "EROFS Compression",
        type: "select",
        flag: "--compress",
        defaultValue: "lz4",
        options: [
          { value: "lz4", label: "lz4" },
          { value: "lz4hc", label: "lz4hc" },
          { value: "zstd", label: "zstd" },
        ],
      },
      {
        key: "out",
        label: "Output Image (optional)",
        type: "file",
        flag: "--out",
        placeholder: "Defaults to <stem>.<to>.img",
      },
      {
        key: "sparse",
        label: "Output Android Sparse Image",
        type: "switch",
        flag: "--sparse",
        defaultValue: false,
      },
    ],
  },
  {
    id: "simg2img",
    cliCommand: "simg2img",
    name: "Sparse -> Raw (simg2img)",
    category: "utilities",
    summary: "Convert Android sparse .img to raw .img in pure Rust.",
    fields: [
      {
        key: "input",
        label: "Input Sparse Image",
        type: "file",
        required: true,
        positional: true,
        placeholder: "/path/to/sparse.img",
        quickPickFrom: "origin",
      },
      {
        key: "out",
        label: "Output Raw Image",
        type: "file",
        required: true,
        positional: true,
        placeholder: "/path/to/raw.img",
      },
    ],
  },
  {
    id: "img2simg",
    cliCommand: "img2simg",
    name: "Raw -> Sparse (img2simg)",
    category: "utilities",
    summary: "Convert raw .img to Android sparse .img in pure Rust.",
    fields: [
      {
        key: "input",
        label: "Input Raw Image",
        type: "file",
        required: true,
        positional: true,
        placeholder: "/path/to/raw.img",
        quickPickFrom: "origin",
      },
      {
        key: "out",
        label: "Output Sparse Image",
        type: "file",
        required: true,
        positional: true,
        placeholder: "/path/to/sparse.img",
      },
      {
        key: "blockSize",
        label: "Sparse Block Size",
        type: "number",
        flag: "--block-size",
        defaultValue: "4096",
      },
    ],
  },
  {
    id: "sdat2img",
    cliCommand: "sdat2img",
    name: "sdat2img (OTA -> Raw .img)",
    category: "utilities",
    summary: "Convert transfer.list + new.dat(.br) into a raw partition .img.",
    fields: [
      {
        key: "transferList",
        label: "transfer.list File",
        type: "file",
        required: true,
        positional: true,
        placeholder: "/path/to/system.transfer.list",
        quickPickFrom: "origin",
      },
      {
        key: "newDat",
        label: "new.dat or new.dat.br File",
        type: "file",
        required: true,
        positional: true,
        placeholder: "/path/to/system.new.dat.br",
        quickPickFrom: "origin",
      },
      {
        key: "out",
        label: "Output .img (optional)",
        type: "file",
        flag: "--out",
        placeholder: "Defaults to <part>.img",
      },
    ],
  },
  {
    id: "img2sdat",
    cliCommand: "img2sdat",
    name: "img2sdat (.img -> OTA sdat)",
    category: "utilities",
    summary: "Convert raw/sparse .img to transfer.list + new.dat(.br).",
    fields: [
      {
        key: "image",
        label: "Input .img File",
        type: "file",
        required: true,
        positional: true,
        placeholder: "/path/to/system.img",
        quickPickFrom: "out",
      },
      {
        key: "out",
        label: "Output Directory (optional)",
        type: "dir",
        flag: "--out",
        placeholder: "Defaults to input image directory",
      },
      {
        key: "br",
        label: "Brotli Compress (.new.dat.br)",
        type: "switch",
        flag: "--br",
        defaultValue: true,
      },
      {
        key: "quality",
        label: "Brotli Quality (0-11)",
        type: "number",
        flag: "--quality",
        defaultValue: "6",
      },
    ],
  },
  {
    id: "merge-super",
    cliCommand: "merge-super",
    name: "Merge Split Super / Sparsechunk",
    category: "utilities",
    summary: "Merge super.img.0 / super_sparsechunk.0 segments into one image.",
    fields: [
      {
        key: "target",
        label: "Directory or First Segment File",
        type: "file",
        required: true,
        positional: true,
        placeholder: "/path/to/super.img.0",
        quickPickFrom: "origin",
      },
      {
        key: "out",
        label: "Output super.img (optional)",
        type: "file",
        flag: "--out",
        placeholder: "Defaults to <dir>/super.img",
      },
      {
        key: "deleteSources",
        label: "Delete Source Segments After Merge",
        type: "switch",
        flag: "--delete-sources",
        defaultValue: false,
      },
    ],
  },
  {
    id: "merge-qcom",
    cliCommand: "merge-qcom",
    name: "Merge Qualcomm rawprogram",
    category: "utilities",
    summary: "Merge split Qualcomm partition images referenced by rawprogram*.xml.",
    fields: [
      {
        key: "xml",
        label: "rawprogram*.xml File",
        type: "file",
        required: true,
        positional: true,
        placeholder: "/path/to/rawprogram0.xml",
        quickPickFrom: "origin",
      },
      {
        key: "partition",
        label: "Partition Prefix",
        type: "text",
        required: true,
        positional: true,
        defaultValue: "super",
        placeholder: "super, userdata, system, vendor",
      },
      {
        key: "out",
        label: "Output Path (optional)",
        type: "file",
        flag: "--out",
        placeholder: "Defaults to <xml_dir>/<partition>.img",
      },
    ],
  },
  {
    id: "trim-raw",
    cliCommand: "trim-raw",
    name: "Trim Raw Image",
    category: "utilities",
    summary: "Trim trailing zero bytes from a raw .img file in place.",
    destructive: true,
    fields: [
      {
        key: "image",
        label: "Raw .img File",
        type: "file",
        required: true,
        positional: true,
        placeholder: "/path/to/image.img",
        quickPickFrom: "origin",
      },
      {
        key: "align",
        label: "Byte Alignment",
        type: "number",
        flag: "--align",
        defaultValue: "4096",
      },
    ],
  },
  {
    id: "resize-ext4",
    cliCommand: "resize-ext4",
    name: "Resize Ext4 Image",
    category: "utilities",
    summary: "Shrink an ext4 image to minimum size or resize to target MiB.",
    fields: [
      {
        key: "image",
        label: "Ext4 .img File",
        type: "file",
        required: true,
        positional: true,
        placeholder: "/path/to/system.img",
        quickPickFrom: "origin",
      },
      {
        key: "out",
        label: "Output Path (optional)",
        type: "file",
        flag: "--out",
        placeholder: "Overwrites input if omitted",
      },
      {
        key: "sizeMb",
        label: "Target Size in MiB (optional)",
        type: "number",
        flag: "--size-mb",
        placeholder: "Omit to shrink to minimum",
      },
    ],
  },
  {
    id: "extract-apex",
    cliCommand: "extract-apex",
    name: "Extract APEX Package",
    category: "utilities",
    summary: "Extract apex_payload.img from an Android .apex package.",
    fields: [
      {
        key: "apex",
        label: ".apex File",
        type: "file",
        required: true,
        positional: true,
        placeholder: "/path/to/com.android.art.apex",
      },
      {
        key: "out",
        label: "Output Directory (optional)",
        type: "dir",
        flag: "--out",
      },
      {
        key: "unpack",
        label: "Also Unpack Inner Payload Filesystem",
        type: "switch",
        flag: "--unpack",
        defaultValue: true,
      },
    ],
  },
  {
    id: "hex-patch",
    cliCommand: "hex-patch",
    name: "Hex Pattern Patch",
    category: "utilities",
    summary: "Search-and-replace hex byte patterns in any binary file.",
    destructive: true,
    fields: [
      {
        key: "file",
        label: "Target Binary File",
        type: "file",
        required: true,
        positional: true,
        placeholder: "/path/to/binary",
      },
      {
        key: "pattern",
        label: "Hex Pattern",
        type: "text",
        required: true,
        flag: "--pattern",
        placeholder: "e.g. 00 01 02 ff",
      },
      {
        key: "replace",
        label: "Hex Replacement (same length)",
        type: "text",
        required: true,
        flag: "--replace",
        placeholder: "e.g. 00 00 00 00",
      },
      {
        key: "all",
        label: "Replace All Occurrences",
        type: "switch",
        flag: "--all",
        defaultValue: false,
      },
      {
        key: "dryRun",
        label: "Dry Run",
        type: "switch",
        flag: "--dry-run",
        defaultValue: false,
      },
    ],
  },
  {
    id: "elf-stub",
    cliCommand: "elf-stub",
    name: "ARM64 ELF64 Function Stub",
    category: "utilities",
    summary: "Stub an ARM64 ELF64 symbol with ret, ret0, or ret1 in pure Rust.",
    destructive: true,
    fields: [
      {
        key: "file",
        label: "Target ELF64 Binary (.so / bin)",
        type: "file",
        required: true,
        positional: true,
        placeholder: "/path/to/libfoo.so",
      },
      {
        key: "symbol",
        label: "Symbol Name",
        type: "text",
        required: true,
        flag: "--symbol",
        placeholder: "Exact or substring match",
      },
      {
        key: "stub",
        label: "Stub Kind",
        type: "select",
        flag: "--stub",
        defaultValue: "ret0",
        options: [
          { value: "ret0", label: "ret0 (return 0)" },
          { value: "ret1", label: "ret1 (return 1)" },
          { value: "ret", label: "ret (void return)" },
        ],
      },
      {
        key: "dryRun",
        label: "Dry Run",
        type: "switch",
        flag: "--dry-run",
        defaultValue: false,
      },
    ],
  },
];

export function buildToolArgs(
  tool: ToolDefinition,
  values: Record<string, string | boolean>
): string[] {
  const args: string[] = [tool.cliCommand];
  for (const field of tool.fields) {
    const val = values[field.key];
    if (field.type === "switch") {
      if (val === true && field.flag) {
        args.push(field.flag);
      }
      continue;
    }
    const strVal = typeof val === "string" ? val.trim() : "";
    if (!strVal) continue;
    if (field.positional) {
      args.push(strVal);
    } else if (field.flag) {
      args.push(field.flag, strVal);
    }
  }
  return args;
}

export function getQuickPicks(
  field: ToolField,
  project: ProjectScan | null
): { label: string; value: string }[] {
  if (!project || !field.quickPickFrom) return [];
  if (field.quickPickFrom === "origin") {
    return project.origin.slice(0, 5).map((f) => ({ label: f.name, value: f.path }));
  }
  if (field.quickPickFrom === "origin-boot") {
    const boots = project.origin.filter((f) => /boot/i.test(f.name));
    const list = boots.length > 0 ? boots : project.origin;
    return list.slice(0, 5).map((f) => ({ label: f.name, value: f.path }));
  }
  if (field.quickPickFrom === "work-dir") {
    const items = project.work.slice(0, 4).map((w) => ({ label: w.name, value: w.path }));
    return [{ label: "work/", value: project.work_dir }, ...items];
  }
  if (field.quickPickFrom === "out") {
    return project.out.slice(0, 5).map((f) => ({ label: f.name, value: f.path }));
  }
  return [];
}

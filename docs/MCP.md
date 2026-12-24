# Agent-Native MCP Server (`opreker mcp`)

`opreker` includes a built-in, full-feature **Model Context Protocol (MCP)** server over `stdio` powered by [`rmcp`](https://github.com/modelcontextprotocol/rust-sdk), `schemars`, and `tokio`. It exposes all **57 `opreker` capabilities** as typed JSON-RPC tools with structured JSON outputs and safety guardrails.

---

## Quick Start

```bash
# Default: local firmware/image tools enabled, device-mutating ADB/Fastboot tools blocked
opreker mcp

# Read-only mode: only inspection and device discovery tools are allowed
opreker mcp --read-only

# Full device control: enables fastboot flash/erase/boot/reboot & adb shell/push/install/reboot
opreker mcp --allow-device-write
```

> **Note**: In `opreker mcp` mode, all `tracing` logs are routed exclusively to `stderr` so `stdout` carries pure JSON-RPC frames.

### Building Without MCP

The MCP server is enabled by default via the `mcp` Cargo feature. To build a smaller CLI-only binary without `rmcp`/`tokio`:

```bash
cargo build --release --no-default-features
```

---

## MCP Client Configuration

Add `opreker` to your MCP client configuration (Claude Desktop, Cursor, Antigravity, etc.):

```json
{
  "mcpServers": {
    "opreker": {
      "command": "/path/to/opreker",
      "args": ["mcp"]
    }
  }
}
```

For read-only firmware auditing:

```json
{
  "mcpServers": {
    "opreker-readonly": {
      "command": "/path/to/opreker",
      "args": ["mcp", "--read-only"]
    }
  }
}
```

---

## Safety Guardrails & Error Codes

Every tool declares MCP `ToolAnnotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`) and enforces runtime policy checks:

| Mode | Allowed Tools | Blocked Tools | Error Code |
| --- | --- | --- | --- |
| `--read-only` | `inspect_image`, `workspace_status`, `project_list`, `project_scan`, `adb_devices`, `fastboot_devices`, `fastboot_getvar`, `mount_image` (`ro: true`), `lk_patch` (`dry_run: true` / `list: true`) | All file/image/device mutating tools | `READ_ONLY_MODE` |
| Default (`opreker mcp`) | All local firmware, filesystem, archive, project, and patch tools + read-only device discovery + `adb_pull` | `fastboot_flash`, `fastboot_erase`, `fastboot_boot`, `fastboot_reboot`, `fastboot_set_active`, `fastboot_raw`, `adb_shell`, `adb_push`, `adb_install`, `adb_reboot` | `DEVICE_WRITE_DISABLED` |
| `--allow-device-write` | All 57 tools | None | — |

All tool errors return structured JSON in `structuredContent`:

```json
{
  "code": "EXECUTION_ERROR",
  "tool": "inspect_image",
  "message": "failed to open /path/to/missing.img: No such file or directory"
}
```

---

## Complete Tool Reference (57 Tools)

### Inspection & Workspace
| Tool | Read-Only | Description |
| --- | --- | --- |
| `inspect_image` | Yes | Detect image format and return full structured metadata JSON (LP partitions, boot headers, AVB, ext4/f2fs/erofs, payload, vendor containers). |
| `workspace_status` | Yes | Show modified partitions and delta summary for a FUSE mountpoint or unpacked workspace (supports `json: true` for structured `status_json`; set `hash: true` to compare recorded proof baselines). |
| `project_init` | No | Initialize a new ROM project workspace (`origin/`, `work/`, `out/`, `logs/`) and record it in `workspace.json`. |
| `project_list` | Yes | List project workspaces and recent workspace history from `workspace.json`. |
| `project_open` | No | Open an existing project workspace and update `updated_at` and recents. |
| `project_scan` | Yes | Scan a project's `origin/`, `work/` (with `status_json` & detected format/baseline), and `out/` directories. |
| `project_delete` | No | Delete a project workspace directory and remove it from `workspace.json` recents. |

### Extraction, Repacking, Dumping & Mounting
| Tool | Read-Only | Description |
| --- | --- | --- |
| `unpack_image` | No | Unpack any supported firmware, filesystem, or bootloader image (auto-extracts boot ramdisk cpio, DTBs, `ikconfig`, and `avb.txt` when `deep: true`). Super extraction uses up to two balanced partition writers, bounded hash/write windows, and periodic output syncs. Set `hash: true` to record optional proof baselines. |
| `repack_image` | No | Lossless repack of an unpacked directory or FUSE mountpoint back into an image (supports `timestamp` override for fixed mtimes; set `hash: true` to check proof baselines and enable unchanged-image passthrough). |
| `debloat_image` | No | Remove selected paths from a raw EROFS image while copying retained payload/compressed clusters verbatim; `list: true` shows largest files, `target_size` requests the interactive APK selector, `dump` extracts paths directly. |
| `dump_firmware` | No | One-shot dump pipeline (`archive -> sdat/payload/super -> partitions + device_info.json + all_files.txt`). Set `hash: true` to record optional proof baselines. |
| `unzip_archive` | No | Extract `.zip`, `.tar`, `.tar.gz`, `.tar.md5`, `.7z`, and `.ozip` archives. |
| `mount_image` | Conditional | Mount `super.img` or EROFS via FUSE with CoW delta overlay (`ro: true` allowed in `--read-only`). |
| `umount_image` | No | Unmount an `opreker` FUSE mountpoint (optionally `discard: true` to remove delta state). |

### Filesystem, Sparse, OTA & Super Utilities
| Tool | Read-Only | Description |
| --- | --- | --- |
| `convert_fs` | No | Convert a partition image between `erofs`, `ext4`, and `f2fs` in pure Rust. |
| `resize_ext4` | No | Resize an Ext4 image (`size_mb` optional for auto-fit). |
| `trim_raw` | No | Trim trailing zero blocks from a raw image. |
| `simg2img` | No | Convert Android sparse image to raw image. |
| `img2simg` | No | Convert raw image to Android sparse image. |
| `split_sparse` | No | Split an image into size-capped Android sparse chunks. |
| `sdat2img` | No | Reconstruct raw partition image from `transfer.list` + `*.new.dat(.br|.xz)`. |
| `img2sdat` | No | Pack raw/sparse image into `transfer.list` + `*.new.dat(.br)`. |
| `merge_super` | No | Merge split `super*.img` chunks into a single `super.img`. |
| `merge_qcom` | No | Merge Qualcomm `rawprogram*.xml` partition chunks. |
| `pack_payload` | No | Pack partition `.img` files into an Android OTA `payload.bin` (`CrAU` v2). |

### ROM & Bootloader Patching
| Tool | Read-Only | Description |
| --- | --- | --- |
| `patch_fstab` | No | Remove AVB (`avb`, `avb_keys`, `verify`) and/or encryption (`fileencryption`, `forceencrypt`, etc.) flags from fstab files. |
| `patch_contexts` | No | Auto-generate missing `file_contexts` and `fs_config` entries for an unpacked partition. |
| `selinux_audit` | No | Parse `audit.log` / `dmesg` AVC denials and generate SELinux `.te`/`.cil` allow rules. |
| `te2cil` | No | Convert SELinux `.te` rules to `.cil`. |
| `magisk_patch` | No | Patch `boot.img` or `init_boot.img` with Magisk in pure Rust. |
| `ksu_patch` | No | Patch `boot.img` or `init_boot.img` with KernelSU LKM in pure Rust. |
| `lk_patch` | Conditional | Inspect, analyze security policies, or patch MediaTek `lk.img` (`dry_run`/`list` allowed in `--read-only`). |
| `port_rom` | No | Automated boot image porting and/or system directory overlay + `build.prop` sync. |
| `merge_oplus` | No | Merge unpacked OPLUS `my_*` partitions (`my_stock`, `my_product`, etc.) into a target directory with deduplicated `build.prop`. |
| `merge_transsion` | No | Merge Transsion `tr_*` partitions (`tr_carrier`, `tr_company`, `tr_mi`, `tr_preload`, `tr_product`, `tr_region`, `tr_theme`) into `system/` with `build.prop` imports and `fs_config`/`file_contexts`. |
| `vendor_64bit` | No | Apply 64-bit-only vendor fixes (`odm/build.prop`, strip OMX from `vintf`/`init`, update MTK C2 to `-64b`, optional `triple_sim` props). |
| `sepolicy_permissive` | No | Inject `(typepermissive <domain>)` into `*_sepolicy.cil` and `androidboot.selinux=permissive` into `boot/cmdline` or `boot.json`. |
| `adb_on_boot` | No | Inject ADB on boot in `init.*.rc` and set debuggable/logd props in `build.prop` (optional `pubkey` installs `/adb_keys` with `ro.adb.secure=1`). |
| `clean_vendor` | No | Strip conflicting hardware-specific vendor props and disable problematic OPLUS XML features. |
| `detect_rom` | Yes | Auto-detect ROM flavor & version (ColorOS, OxygenOS, RealmeUI, HyperOS, MIUI, OneUI, Pixel, EMUI, NothingOS, ZUI, MyOS) from `build.prop`. |
| `hex_patch` | Conditional | Patch any binary by hex byte pattern search-and-replace (`dry_run: true` allowed in `--read-only`). |
| `elf_stub` | Conditional | Pure-Rust ARM64 ELF64 symbol stubber (`ret`, `ret0`, `ret1`; `dry_run: true` allowed in `--read-only`). |
| `extract_apex` | No | Extract `apex_payload.img` from an Android `.apex` package (and optionally unpack its inner filesystem). |

### Debugging, Triage, DEX & AVB
| Tool | Read-Only | Description |
| --- | --- | --- |
| `check_deps` | Yes | Pure-Rust ELF64 `PT_DYNAMIC`/`DT_NEEDED` scanner reporting missing `.so` shared libraries across unpacked partitions. |
| `triage_logcat` | Yes | Analyze Android `logcat` dumps for `FATAL EXCEPTION`, native crashes, linker errors, AVC denials, and top error tags. |
| `triage_pstore` | Yes | Analyze Linux `pstore` / `console-ramoops` for kernel panics, oopses/BUGs, watchdogs, and call traces. |
| `inspect_dex` | Yes | Pure-Rust `.dex`/`.jar`/`.apk` inspector (headers, counts, and class name filtering). |
| `avb_make_vbmeta` | No | Generate a pure-Rust AVB0 `vbmeta.img` (with optional `disable_verity` / `disable_verification`). |
| `avb_add_hash_footer` | No | Append an AVB0 SHA-256 hash descriptor and 64-byte `AVBf` footer to an Android image. |

### Pure-Rust Fastboot & ADB
| Tool | Policy | Description |
| --- | --- | --- |
| `fastboot_devices` | Read-only | List connected Fastboot USB devices (`nusb`). |
| `fastboot_getvar` | Read-only | Query a bootloader variable (`all`, `product`, `current-slot`, `unlocked`, etc.). |
| `fastboot_flash` | `--allow-device-write` | Flash an image to a partition. |
| `fastboot_erase` | `--allow-device-write` | Erase a partition. |
| `fastboot_boot` | `--allow-device-write` | Temporarily boot a `boot.img` without flashing. |
| `fastboot_reboot` | `--allow-device-write` | Reboot device (`bootloader`, `fastboot`, `recovery`, or normal). |
| `fastboot_set_active` | `--allow-device-write` | Switch active A/B slot (`a` or `b`). |
| `fastboot_raw` | `--allow-device-write` | Send a raw fastboot command (including `oem ...` and `flashing ...`). |
| `adb_devices` | Read-only | List connected ADB devices. |
| `adb_pull` | Write (local) | Pull a remote file from the device to a local path. |
| `adb_shell` | `--allow-device-write` | Execute a shell command on the device. |
| `adb_push` | `--allow-device-write` | Push a local file to the device. |
| `adb_install` | `--allow-device-write` | Install an APK on the device. |
| `adb_reboot` | `--allow-device-write` | Reboot device (`system`, `bootloader`, `recovery`, `fastboot`, `sideload`). |

---

## Recommended Agent Workflow

1. **Always start with `inspect_image`** to detect the exact container/filesystem type before unpacking.
2. **Unpack or dump**: use `unpack_image` for single images/partitions or `dump_firmware` for full OTA/vendor packages.
3. **Modify / Patch**: apply `patch_fstab`, `patch_contexts`, `magisk_patch`, `ksu_patch`, `lk_patch`, or edit extracted files directly.
4. **Repack (optionally prove losslessness)**: call `repack_image` — with `hash: true` on both unpack and repack, unchanged partitions pass through byte-for-byte identically via `config/baseline.json`. Without hashing, partitions are rebuilt from files and metadata.

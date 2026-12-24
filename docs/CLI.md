# CLI Reference (`opreker` / `opr`)

`opreker` installs both `opreker` and its short alias `opr` with identical functionality.

---

## Core Workflow Commands

### `inspect`
Detect image format and print metadata (or machine-readable JSON with `--json`):
```bash
opreker inspect super.img
opreker inspect boot.img --json
```

### `unpack`
Unpack any supported image or firmware container:
```bash
opreker unpack super.img -o ./work
opreker unpack payload.bin --partitions boot,vendor_boot,system
opreker unpack boot.img          # auto-extracts ramdisk/, dtb/, boot/ikconfig, boot/avb.txt
opreker unpack boot.img --no-deep # skip nested ramdisk/DTB extraction
opreker unpack --hash super.img   # also record proof hashes and lossless baseline
```

Optional proof hashing is **off by default** across opreker. Pass the global
`--hash` flag to `unpack`, `dump`, `repack`, or `status` to record and check
baseline hashes for byte-for-byte proof checks. Normal editing and repacking do
not hash file contents. SELinux contexts, xattrs, and filesystem metadata are
preserved independently of `--hash`.

Super images are extracted with up to two balanced partition writers, hashing and writing raw data
in 1 MiB windows. The baseline-image pass runs afterward to reduce competing
disk streams. Output is synced every 64 MiB to bound dirty pages, and
baseline hashing uses a streaming buffer. `--jobs 1` serializes partition writes;
larger values do not raise the two-writer limit.

### `repack`
Losslessly repack an unpacked directory or FUSE mountpoint:
```bash
opreker repack ./work -o super_new.img
opreker repack ./system_unpacked -z zstd --no-sparse -o system.img
```

### `debloat`
Remove files/directories directly from a raw EROFS image without full unpack:
```bash
opreker debloat product_a.img --list --top 20
opreker debloat product_a.img --remove app/YouTube --remove priv-app/Velvet \
  -o product_a_debloat.img
opreker debloat product_a.img --remove app/YouTube --dry-run
opreker debloat product_a.img --target-size 1g
opreker debloat product_a.img --dump app/Camon40Wallpaper/Camon40Wallpaper.apk
opreker debloat product_a.img --dump app/Camon40Wallpaper -o ./camon_dump
```
`--target-size` opens an interactive APK selector: arrows/PgUp/PgDn to move,
Space to toggle, Enter to finish and automatically write `<image>_debloat.img`,
`q` to cancel. `--dump PATH` extracts a file directly without rebuilding the
image; with a single file and no `-o`, it writes to the current directory using
the basename. Use `-o FILE` for one file or `-o DIR` for multiple files/a
directory dump. Retained files are copied as raw blocks/compressed clusters
verbatim (no decompression/recompression); only metadata/directory structures
are rebuilt. Paths are relative to the image root; removing a directory removes
its subtree.

### `dump`
One-shot firmware dump pipeline (`archive -> sdat/payload/super -> partitions + device_info.json + all_files.txt`):
```bash
opreker dump firmware.zip -o ./device_dump
opreker dump firmware.zip -o ./device_dump --resume
```

### `mount` / `umount` / `status`
Instantly mount `super.img` or EROFS images via FUSE with Copy-on-Write delta overlay:
```bash
opreker mount super.img ./mnt
opreker status ./mnt
opreker repack ./mnt -o super_modified.img
opreker umount ./mnt             # preserves delta edits
opreker umount ./mnt --discard   # removes delta edits
```

---

## Filesystem, Sparse, OTA & Super Utilities

| Command | Example | Description |
| --- | --- | --- |
| `debloat` | `opreker debloat product.img --remove app/YouTube -o product_slim.img` | Surgically remove EROFS paths while copying retained payload/compressed clusters verbatim (no full unpack/recompression). |
| `convert` | `opreker convert system.img --to erofs -z lz4 --sparse` | Cross-FS convert between `erofs`, `ext4`, and `f2fs`. |
| `resize-ext4` | `opreker resize-ext4 system.img --size-mb 4096` | Resize an Ext4 image. |
| `trim-raw` | `opreker trim-raw system.img --align 4096` | Trim trailing zero blocks from a raw image. |
| `simg2img` | `opreker simg2img super.img super.raw.img` | Sparse → raw image. |
| `img2simg` | `opreker img2simg super.raw.img super.sparse.img` | Raw → sparse image. |
| `split-sparse` | `opreker split-sparse super.img --chunk-mb 1024` | Split image into size-capped sparse chunks. |
| `sdat2img` | `opreker sdat2img system.transfer.list system.new.dat.br` | Block OTA → raw image. |
| `img2sdat` | `opreker img2sdat system.img --br --quality 6` | Raw/sparse image → block OTA. |
| `merge-super` | `opreker merge-super ./super_chunks -o super.img` | Merge split `super*.img` chunks. |
| `merge-qcom` | `opreker merge-qcom rawprogram0.xml super -o super.img` | Merge Qualcomm `rawprogram*.xml` chunks. |
| `pack-payload` | `opreker pack-payload ./partitions -o payload.bin` | Pack partition `.img` files into OTA `payload.bin`. |
| `unzip` | `opreker unzip firmware.zip -o ./extracted` | Extract `.zip`, `.tar`, `.tar.gz`, `.tar.md5`, `.7z`, `.ozip`. |

---

## Additional Guides

- [MCP Server Guide](MCP.md) — Agent-native `opreker mcp` setup, guardrails, and all 36 MCP tools.
- [Supported Formats](FORMATS.md) — Complete matrix of filesystems, boot/partition formats, and vendor containers.
- [Patching Guide](PATCHING.md) — `patch-fstab`, `patch-contexts`, `selinux-audit`, `te2cil`, `magisk-patch`, `ksu-patch`, `lk-patch`, `port-rom`.
- [Device Transport](DEVICE.md) — Pure-Rust `adb` and `fastboot` commands.

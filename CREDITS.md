# Credits & Acknowledgments

`opreker` is a pure-Rust Android firmware, filesystem, bootloader, and device CLI. Every format parser, builder, patcher, and workflow in this repository stands on the shoulders of the open-source Android ROM community, upstream specifications, and Rust ecosystem crates listed below.

All implementations in `opreker` are written from scratch in pure Rust, referencing these projects for on-disk format layouts, algorithms, heuristics, and feature design.

---

## ROM Kitchens, Dumpers & Toolkits

| Project | Author / Maintainer | License | Inspired / Referenced For |
| --- | --- | --- | --- |
| [MIO-KITCHEN-SOURCE](https://github.com/ColdWindScholar/MIO-KITCHEN-SOURCE) | ColdWindScholar | AGPL-3.0 | `patch-fstab` (AVB & encryption disabler), `selinux-audit`, `te2cil`, `trim-raw`, `merge-super`, `merge-qcom`, `magisk-patch` workflow, `port-rom`, Huawei `UPDATE.APP`, Nokia `.nb0`, Allwinner `IMAGEWTY`, GPT, OPPO/QCOM `splash.img`, LG `kdz`/`dz`, Spreadtrum `pac`, `romfs`, `amlogic`, `rockchip` |
| [RomTools](https://github.com/Danda420/RomTools) | Danda420 | GPL-3.0 | Cross-filesystem `convert` (`erofs`/`ext4`/`f2fs`), `patch-contexts`, `/bin/` SELinux context heuristics, `resize-ext4`, `split-sparse` |
| [gen_file-context](https://github.com/Danda420/gen_file-context) | Danda420 | GPL-3.0 | Partition-aware `file_contexts` auto-generation (`src/patch/selinux.rs`) |
| [gen_fs-config](https://github.com/Danda420/gen_fs-config) | Danda420 | GPL-3.0 | Partition-aware `fs_config` auto-generation (`src/patch/selinux.rs`) |
| `dumprs` | ardiandideyashidiq | GPL-3.0 | One-shot `dump` pipeline (`device_info.json`, `all_files.txt`), `boot/avb.txt`, `boot/ikconfig`, DTB-to-DTS rendering, `.new.dat.xz` and `.7z` support |
| [dumpyara](https://github.com/sebaubuntu-python/dumpyara) | sebaubuntu-python | GPL-3.0 | Firmware dump directory layout, partition extraction pipeline, and `build.prop` metadata conventions |
| [mysticgsi](https://github.com/MysticGSI/mysticgsi) | MysticGSI | — | `merge-oplus` (`my_*` partition merging), `detect-rom` (ColorOS/OxygenOS/RealmeUI/HyperOS/MIUI/OneUI/NothingOS/EMUI/ZUI/MyOS/Pixel), `clean-vendor` (prop & OPLUS XML feature cleaner), `hex-patch`, `elf-stub`, and `extract-apex` |
| [Transsion-vendor64_32-to-vendor64-only-fix](https://github.com/Azinumbawan/Transsion-vendor64_32-to-vendor64-only-fix) | Azinumbawan | — | `vendor-64bit` (`odm/build.prop` 64-bit-only ABI/zygote props, OMX VINTF/init stripping, MediaTek C2 `-64b` service update, `--triple-sim`), `sepolicy-permissive`, `adb-on-boot`, `merge-transsion`, and `repack --timestamp` |

---

## Bootloader, Root & Firmware Tools

| Project | Author / Maintainer | License | Inspired / Referenced For |
| --- | --- | --- | --- |
| [lkpatcher](https://github.com/R0rt1z2/lkpatcher) | R0rt1z2 | GPL-3.0 | Pure-Rust `lk-patch` (`src/patch/lk.rs`): MediaTek Little Kernel binary patches, security policy analyzer/patcher, and `cert2` override/wrap bypass |
| [liblk](https://github.com/R0rt1z2/liblk) | R0rt1z2 | GPL-3.0 | MediaTek `MKIMG` (`0x58881688`) header/extension parsing and partition layout in `lk-patch` and `logo.bin` |
| [Magisk](https://github.com/topjohnwu/Magisk) | topjohnwu | GPL-3.0 | `magisk-patch` (`src/patch/magisk.rs`): `.backup/.magisk` config format, `overlay.d/sbin/*.xz` injection, and kernel hex-patch patterns |
| [KernelSU](https://github.com/tiann/KernelSU) | tiann | GPL-3.0 | `ksu-patch` (`src/patch/kernelsu.rs`): LKM ramdisk patching (`ksuinit`, `kernelsu.ko`, `init.real`) and GKI KMI version detection (referenced from `userspace/ksud/src/boot_patch.rs`) |
| [Android_boot_image_editor](https://github.com/cfig/Android_boot_image_editor) | cfig | Apache-2.0 | Android `boot` / `vendor_boot` v0–v4, `vbmeta` / AVB, and `payload.bin` layout references |
| [sdat2img](https://github.com/xpirt/sdat2img) | xpirt | MIT | `sdat2img` (`src/formats/sdat.rs`): Android block OTA `transfer.list` + `*.new.dat(.br|.xz)` reconstruction |
| [img2sdat](https://github.com/xpirt/img2sdat) | xpirt | MIT | `img2sdat` (`src/formats/sdat.rs`): sparse image to block OTA `transfer.list` + `*.new.dat(.br)` packing |
| [oppo_decrypt](https://github.com/bkerler/oppo_decrypt) | bkerler | MIT | OPPO/OnePlus/Realme `.ofp` (Qualcomm & MediaTek) and `.ops` decryption schemes (`src/formats/ofp.rs`) |
| [oppo_ozip_decrypt](https://github.com/bkerler/oppo_ozip_decrypt) | bkerler | MIT | OPPO `.ozip` AES-128-ECB decryption layout and key schedule (`src/formats/ozip.rs`) |
| [aml-upgrade-package-extract](https://github.com/Portisch/aml-upgrade-package-extract) | Portisch | — | Amlogic v2 upgrade package header and item table layout (`src/formats/amlogic.rs`) |
| [rockchip-tool](https://github.com/liftoff-sr/rockchip-tool) | liftoff-sr | GPL-3.0 | Rockchip `RKAF` / `RSCE` resource and update image layout (`src/formats/rockchip.rs`) |

---

## Filesystem, Container & Protocol References

| Project / Specification | Maintainer | License | Inspired / Referenced For |
| --- | --- | --- | --- |
| **AOSP** (`mkbootimg`, `liblp`, `ext4_utils`, `avb`, `update_engine`, `adb`, `fastboot`) | Android Open Source Project | Apache-2.0 | Boot/vendor_boot v0–v4, DTBO v0/v1, Dynamic Partitions (`super` / LP), Android sparse (`0xED26FF3A`), AVB0/AVBf, `CrAU` v2 OTA `update_metadata.proto`, Fastboot USB protocol, and ADB protocol |
| [erofs-utils](https://github.com/erofs/erofs-utils) | Linux EROFS community | GPL-2.0 / Apache-2.0 | Pure-Rust EROFS reader and builder (`src/fs/erofs.rs`, `src/fs/erofs_build.rs`) |
| **f2fs-tools** (`Sys-AI-Foundation/f2fs-tools` / Linux F2FS) | Linux F2FS community | GPL-2.0 | Pure-Rust F2FS reader and builder (`src/fs/f2fs.rs`, `src/fs/f2fs_build.rs`) |
| [fs_toolkit-rs](https://github.com/WUNELEZI1/fs_toolkit-rs) | WUNELEZI1 | MIT | Pure-Rust Ext4 & F2FS writer architecture references (`src/fs/ext4_build.rs`, `src/fs/f2fs_build.rs`) |
| [ext4_rs](https://github.com/yuoo655/ext4_rs) | yuoo655 | MIT | Pure-Rust Ext4 extent tree, inode, and block group layout references (`src/fs/ext4.rs`, `src/fs/ext4_build.rs`) |
| [android-sparse-rs](https://github.com/DavidArsene/android-sparse-rs) | DavidArsene | MIT | Pure-Rust Android sparse image streaming and chunk encoding (`src/formats/sparse.rs`) |

---

## Pure-Rust Crates & Dependencies

`opreker` directly depends on the following Rust crates (see [`Cargo.toml`](Cargo.toml)):

### Agent-Native MCP Server
- [rmcp](https://github.com/modelcontextprotocol/rust-sdk) (MIT) — official Rust SDK for the Model Context Protocol (`opreker mcp` stdio server).
- `schemars`, `tokio` — JSON Schema generation for MCP tool parameters and async stdio transport runtime.

### Device & USB Transport
- [nusb](https://github.com/kevinmehall/nusb) (MIT OR Apache-2.0) — pure-Rust USB bulk transport for `fastboot` and USB device enumeration.
- [adb_client](https://github.com/cocool97/adb_client) (MIT) — pure-Rust ADB client for `adb` commands.

### Filesystems & FUSE
- [fuser](https://github.com/cberner/fuser) (MIT) — userspace FUSE mounting for `mount` / `umount`.
- [backhand](https://github.com/wcampbell0x2a/backhand) (MIT OR Apache-2.0) — pure-Rust SquashFS reading and extraction.

### Compression & Archives
- `brotli`, `bzip2`, `flate2`, `lz4_flex`, `lzma-rust2`, `zstd` — pure-Rust / native compression codecs for ramdisks, EROFS, OTA payloads, `sdat`, and vendor containers.
- `zip`, `tar`, `sevenz-rust2` — archive extraction (`.zip`, `.tar.md5`, `.tar.gz`, `.7z`).

### Cryptography & Hashing
- `blake3`, `sha2`, `md-5`, `crc32fast` — fast lossless-repack fingerprinting, OTA payload SHA-256 verification, and container checksums.
- `aes`, `ecb`, `cfb-mode` (RustCrypto) — pure-Rust decryption for `.ofp`, `.ops`, and `.ozip` firmware packages.

### Serialization, Protobuf, CLI & Concurrency
- `prost`, `prost-build`, `protox` — pure-Rust Protobuf compilation and decoding for Android `CrAU` v2 OTA `update_metadata.proto`.
- `serde`, `serde_json` — `baseline.json`, `device_info.json`, and structured metadata serialization.
- `clap`, `indicatif`, `tracing`, `tracing-subscriber`, `anyhow` — CLI parsing, progress bars, structured logging, and error handling.
- `rayon`, `memmap2`, `libc` — parallel extraction/hashing, memory-mapped I/O, and POSIX metadata helpers.

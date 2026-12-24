# Supported Formats & Filesystems

All format readers, extractors, and builders in `opreker` are implemented in **pure Rust** with zero runtime dependency on external tools (`mkfs.erofs`, `lpmake`, `simg2img`, `magiskboot`, `avbtool`, `dtc`).

---

## Filesystems

| Format | Inspect | Unpack | Repack / Build | Convert | Notes |
| --- | --- | --- | --- | --- | --- |
| **EROFS** | Yes | Yes | Yes | Yes | Pure-Rust reader & builder (`lz4`, `lz4hc`, `zstd`, uncompressed), preserves xattrs (`security.selinux`), hardlinks, special nodes, and supports FUSE CoW mounting. |
| **Ext4** | Yes | Yes | Yes | Yes | Pure-Rust reader (extent tree, inline symlinks, sparse blocks, xattrs) & builder + `resize-ext4`. |
| **F2FS** | Yes | Yes | Yes | Yes | Pure-Rust reader & builder. |
| **SquashFS** | Yes | Yes | — | — | Pure-Rust reader via `backhand`. |
| **RomFS** | Yes | Yes | — | — | Pure-Rust reader. |

---

## Android Partition & Boot Formats

| Format | Inspect | Unpack | Repack | Notes |
| --- | --- | --- | --- | --- |
| **`super.img` (LP)** | Yes | Yes | Yes | Dynamic partitions (raw or Android sparse). Unmodified partitions pass through byte-for-byte identically on repack. |
| **Android Sparse (`0xED26FF3A`)** | Yes | Yes | Yes | Streaming O(1) memory `simg2img`, `img2simg`, and `split-sparse`. |
| **`boot` / `recovery` / `vendor_boot` (v0–v4)** | Yes | Yes | Yes | Auto-extracts ramdisk cpio (`ramdisk/`), DTB/DTBO (`dtb/entry_*.dtb` + `.dts`), `boot/ikconfig`, and `boot/avb.txt` by default (`--no-deep` to skip). Auto-repacks ramdisk & DTBs. |
| **DTBO (v0 / v1)** | Yes | Yes | Yes | Extracts individual `.dtb` entries and renders `.dts`. |
| **AVB / `vbmeta`** | Yes | Yes | — | Parses AVB0 headers, AVBf footers, descriptors, and generates `avbtool info_image`-style `avb.txt`. |
| **OTA `payload.bin` (`CrAU` v2)** | Yes | Yes | Yes (`pack-payload`) | Parallel extraction with SHA-256 verification; pure-Rust `pack-payload` builder. |
| **Block OTA (`sdat`)** | — | Yes (`sdat2img`) | Yes (`img2sdat`) | Supports `transfer.list` + `*.new.dat`, `*.new.dat.br` (Brotli), and `*.new.dat.xz` (XZ). |
| **GPT** | Yes | Yes | — | GUID Partition Table inspection and partition extraction. |

---

## Vendor & OEM Firmware Containers

| Format | Inspect | Unpack | Repack | Notes |
| --- | --- | --- | --- | --- |
| **MediaTek `logo.bin`** | Yes | Yes | Yes | Flat `LOGO` and `MKIMG` (`0x58881688`), auto-detects resolutions/aspect ratios, zlib BGRA ↔ PNG/BMP, preserves trailing certs/trailers. |
| **OPPO / Qualcomm `splash.img`** | Yes | Yes | — | Splash image inspection & extraction. |
| **LG `.kdz` / `.dz`** | Yes | Yes | Yes | Streaming KDZ/DZ extraction and DZ/KDZ repack. |
| **Spreadtrum / Unisoc `.pac`** | Yes | Yes | — | PAC firmware container extraction. |
| **OPPO / OnePlus / Realme `.ofp` & `.ops`** | Yes | Yes | — | Pure-Rust Qualcomm & MediaTek OFP and OPS decryption & extraction. |
| **OPPO `.ozip`** | Yes | Yes | — | Pure-Rust AES-128-ECB decryption & extraction. |
| **Huawei `UPDATE.APP`** | Yes | Yes | — | Partition extraction from `UPDATE.APP`. |
| **Nokia `.nb0`** | Yes | Yes | — | `.nb0` firmware extraction. |
| **Allwinner `IMAGEWTY`** | Yes | Yes | — | `IMAGEWTY` firmware extraction. |
| **Amlogic v2** | Yes | Yes | — | Amlogic upgrade package extraction. |
| **Rockchip `RKAF` / `RSCE`** | Yes | Yes | — | Rockchip resource & update image extraction. |
| **Archives** | Yes | Yes | — | `.zip`, `.tar`, `.tar.gz`, `.tar.md5`, `.7z`. |

---

## Lossless Repack Invariant

When `opreker unpack --hash` extracts a `super.img`, partition image, `boot.img`, `dtbo.img`, or `logo.bin`, it records optional BLAKE3 proof baselines in `config/baseline.json` (and `config/.baseline.img` where needed). On `opreker repack --hash`, any partition or component whose files have not changed is passed through **byte-for-byte identically**, preserving original checksums and avoiding unnecessary re-compression. Without `--hash`, extraction and repacking skip content hashing, because ordinary editing workflows modify partitions anyway.

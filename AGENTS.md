# AGENTS.md (opreker)

## What this is
- Pure-Rust CLI (`Cargo.toml`, edition 2024, library `src/lib.rs` with thin `src/main.rs` (`opreker`), `default-run = "opreker"`) plus a standalone Tauri v2 desktop workbench (`gui/` + `gui/src-tauri/`) for Android firmware, filesystem, bootloader, debugging, and device handling (`inspect`, `unpack`, `repack`, `debloat`, `dump`, `mount`, `umount`, `status`, `project`, `convert`, `simg2img`/`img2simg`/`split-sparse`, `merge-super`/`merge-qcom`/`merge-oplus`, `sdat2img`/`img2sdat`, `pack-payload`, `resize-ext4`, `trim-raw`, `patch-fstab`, `patch-contexts`, `selinux-audit`, `te2cil`, `magisk-patch`, `ksu-patch`, `lk-patch`, `port-rom`, `clean-vendor`, `detect-rom`, `hex-patch`, `elf-stub`, `extract-apex`, `check-deps`, `triage-logcat`, `triage-pstore`, `inspect-dex`, `avb-make-vbmeta`, `avb-add-hash-footer`, `adb`, `fastboot`, `mcp`).
- Module layout:
  - `src/cli/` — CLI orchestration (`unpack.rs`, `dump.rs`, `debloat.rs`)
  - `src/core/` — `baseline.rs`, `format.rs`, `inspect.rs`, `repack.rs`, `mount.rs`, `overlay.rs`, `workspace.rs`
  - `src/debug/` — pure-Rust bootloop triage & inspection (`deps.rs`, `logcat.rs`, `pstore.rs`, `dex.rs`)
  - `src/device/` — pure-Rust device transport (`adb.rs` via `adb_client`, `fastboot.rs` via `nusb`)
  - `src/fs/` — pure-Rust filesystem readers/builders (`erofs`, `erofs_build`, `ext4`, `ext4_build`, `f2fs`, `f2fs_build`, `romfs`, `squashfs`)
  - `src/formats/` — container/firmware formats (`sparse`, `lp`, `boot`, `ramdisk`, `dtbo`, `avb`, `boot_artifacts`, `payload`, `sdat`, `merge`, `logo`, `splash`, `amlogic`, `rockchip`, `kdz`, `pac`, `ofp`, `ozip`, `vendor_fmt`, `archive`, `unzip`)
  - `src/mcp/` — agent-native MCP stdio server (`rmcp`, `schemars`, `tokio`, feature-gated via `mcp`, 53 tools)
  - `src/patch/` — ROM/bootloader patchers (`magisk`, `kernelsu`, `lk`, `fstab`, `selinux`, `port`, `vendor_port`, `binary`)
  - `src/util/` — shared primitives (`posix`, `temp::TempDir`, `zip_util`, `progress`)
  - `gui/` — Tauri v2 desktop workbench (Bun + Vite + React + TypeScript + Tailwind CSS v4 + shadcn/ui + Lucide icons, with standalone `gui/src-tauri/` Rust crate)
  - `packaging/arch/` — Arch Linux `PKGBUILD` (`pacman` package build)

## Commands
- CLI build/check: `cargo check` | `cargo build` | `cargo build --release`
- Format/lint: `rustfmt --edition 2024 <files>` | `cargo clippy --all-targets --all-features -D warnings`
- Tests: `cargo test` | `cargo test --release`
- GUI (Bun/Tauri): `cd gui && bun run build` | `cd gui && bun run tauri dev` | `cd gui/src-tauri && cargo check` | `cd gui && bun run package:arch`

## Runtime/tooling dependencies
- Core `unpack`/`repack`/`convert`/`patch`/`adb`/`fastboot` paths are **pure Rust** (no external `mkfs.erofs`, `lpmake`, `simg2img`, `magiskboot`, `avbtool`, `dtc`, `adb`, or `fastboot` binaries required at runtime).
- `mount` uses FUSE (`fuser`); `umount` shells out to `fusermount3`/`fusermount`.
- Integration test fixtures in `tests/lossless_repack.rs`, `tests/mount_repack.rs`, and `tests/ext4_format.rs` still invoke `mkfs.erofs`/`lpmake`/`mke2fs` to generate reference fixtures.

## Repo-specific invariants & conventions
- **Proof hashing is opt-in (`--hash`)**: normal `unpack`/`repack` skip content hashes; `--hash` records `config/baseline.json` + `.baseline.img` and enables hash-based lossless passthrough. Unchanged content must still pass through byte-identically when `--hash` is used. `baseline::sha256_file` / `*_sha256` fields use BLAKE3—keep serialized field names compatible.
- **Unified project workspace**: `opreker project` manages projects under `$OPREKER_PROJECTS_DIR` (or `$XDG_DATA_HOME/opreker/projects`) with `workspace.json` (`last_project`, `recent_projects`) and `<project>/{project.json, origin/, work/, out/, logs/}`. Each unpacked target inside `work/` keeps its native `config/baseline.json` layout so `repack` and `status --json` remain compatible with both CLI and GUI.
- **Boot/vendor_boot unpack**: auto-extracts ramdisk cpio (`ramdisk/`), DTB/DTBO (`dtb/entry_*.dtb` + `.dts`), `boot/ikconfig`, and `boot/avb.txt` by default (`--no-deep` to skip). `cpio_dir_fingerprint` tracks both manifest entries and newly added files.
- **Memory & temp-dir hygiene**: always use `crate::util::temp::TempDir` (RAII + atomic counter, never PID-only temp dirs) and O(1) streaming (`ImageSource::copy_range_to`, `BufWriter`) for multi-GB image operations.
- **Commits**: commit distinct features in sequence using a 5W1H commit message (`What / Why / Where / When / Who / How`).
- `--jobs` initializes the global Rayon pool once per process (do not pass `Some(n)` inside unit tests).
- `tmp/` and `target/` are gitignored; never commit local firmware artifacts.
- **MCP parity**: whenever adding, renaming, or updating any CLI feature or subcommand, always update `src/mcp/mod.rs` and `docs/MCP.md` in the same change so MCP tools stay in 1:1 parity with the CLI.
- Upstream references, specifications, and crate attributions are tracked in `CREDITS.md`; update it when adding features inspired by external repos.
- Feature guides live in `docs/` (`MCP.md`, `CLI.md`, `FORMATS.md`, `PATCHING.md`, `DEVICE.md`).

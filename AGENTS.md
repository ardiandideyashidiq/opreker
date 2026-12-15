# AGENTS.md (opreker)

## What this is
- Single-package Rust CLI (`Cargo.toml`, edition 2024) for Android image handling: `unpack`, `repack`, `mount`, `umount`, `status` (see `src/main.rs`).
- Core flow/modules: `src/lp.rs` (super/LP metadata), `src/sparse.rs` (mmap sparse/raw image reader), `src/erofs.rs` (EROFS read/extract), `src/baseline.rs` (lossless baseline/hash/fingerprint), `src/repack.rs` (mkfs.erofs + lpmake rebuild/passthrough), `src/mount.rs` + `src/overlay.rs` (FUSE mount with CoW delta sidecar).

## Commands
- Build/check: `cargo check` | `cargo build` | `cargo build --release`
- Run CLI: `cargo run -- <unpack|repack|mount|umount|status> ...` (binary name: `opreker`)
- Format/lint (no repo config beyond Cargo defaults): `cargo fmt` | `cargo clippy --all-targets --all-features -D warnings`
- Tests (integration, invoke built binary): `cargo test` (all) | `cargo test --test lossless_repack` | `cargo test --test mount_repack`
- Single test: `cargo test --test lossless_repack single_erofs_unpack_repack_lossless_and_detects_edits -- --nocapture`

## Runtime/tooling dependencies (not vendored)
- `repack`/rebuild needs external `mkfs.erofs` and `lpmake` on `PATH` (`src/repack.rs`); integration tests also require them.
- `mount` uses FUSE (`fuser` crate); `umount` shells out to `fusermount3`/`fusermount`. Mount defaults to daemonized mode; use `-f/--foreground` for debugging.
- CLI logging is `tracing` via `RUST_LOG` (default `info`).

## Repo-specific behavior / invariants
- Lossless repack is intentional: unchanged content must passthrough as identical bytes/SHA-256 when baseline/config match (`config/baseline.json`, `config/.baseline.img`, per-partition manifest/fs_config/file_contexts hashes). Do not break this path casually.
- `baseline::sha256_file`/`*_sha256` fields are BLAKE3-based hashes despite the name; keep semantics compatible with existing metadata (field names are serialized).
- Super-image unpack (`unpack` on LP/super) extracts partition `.img` files and `config/super_layout.json`; it does NOT unpack EROFS partition contents. To edit a partition from super: unpack partition image separately, edit, repack partition image, then repack super dir.
- Single-partition EROFS unpack extracts filesystem contents under `<out>/<partition>/` plus config (`*_manifest.json`, `*_fs_config`, `*_file_contexts`, baseline).
- Mount overlay state lives next to mountpoint as `.opreker_<mountpoint-name>/` (`state.json`, `meta.json`, `delta/`); `umount` keeps it, `umount --discard` removes it, `status` reads it. `repack <mountpoint>` works by detecting this state dir when unpack config is absent.
- `--jobs` sets the Rayon global thread pool; only one global pool init per process (CLI does this once per command).
- `tmp/` and `target/` may exist locally (both gitignored). Avoid committing local image artifacts/temp outputs.

# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Stack

Tauri v2 desktop app (Rust backend depending on `opreker` crate) + Bun + Vite + React + TypeScript + Tailwind CSS v4 + shadcn/ui + Lucide icons.

## Users

Android ROM modders, porters, firmware researchers, and device tinkerers who want an approachable, fast desktop GUI over `opreker`'s pure-Rust CLI capabilities—handling firmware images, patching, bootloop triage, and live ADB/Fastboot device operations in one place.

## Product Purpose

Provide an all-in-one Android firmware workbench desktop application that makes `opreker`'s firmware inspection, lossless unpack/repack, patching (Magisk, KernelSU, LK, fstab, SELinux, ROM porting), bootloop triage (logcat, pstore, ELF deps, DEX), and live ADB/Fastboot device management easy to use without memorizing CLI flags.

## Positioning

A single offline-first, zero-external-dependency pure-Rust Android firmware and device workbench—combining container/filesystem extraction, lossless byte-identical repacking, bootloader/ROM patching, bootloop diagnostics, and native ADB/Fastboot in one desktop app without requiring external `adb`, `fastboot`, `mkfs.erofs`, `lpmake`, `simg2img`, `magiskboot`, `avbtool`, or `dtc` binaries.

## Operating Context

- Desktop workstation (Linux-first, cross-platform via Tauri v2) working with local Android firmware images (`.img`, `.bin`, `.zip`, `.ozip`, `.ofp`, `.pac`, `.kdz`, `super.img`, `boot.img`, `vendor_boot.img`, `payload.bin`) and USB-connected Android devices in ADB or Fastboot mode.
- Users switch between drag-and-drop image workflows and keyboard-driven power-user shortcuts.
- Works completely offline with local files and local USB devices.

## Capabilities and Constraints

- **Multi-section workbench**: Workspace & Image Inspector, Unpack & Repack (with lossless passthrough integrity), Patching (Magisk/KSU/LK/fstab/SELinux/ROM port), Live Device (ADB & Fastboot), and Triage (logcat, pstore, ELF deps, DEX).
- **Real Rust backend**: Wired via Tauri v2 commands directly to the `opreker` library crate (`src/lib.rs`), keeping heavy I/O off the UI thread.
- **Offline-first & pure Rust**: No external runtime binaries required for core operations; no cloud dependencies or telemetry.
- **Easy to use + keyboard-friendly**: Clear drag-and-drop image handling paired with keyboard shortcuts for power users.
- **CLI & MCP parity preserved**: Adding the Tauri desktop app must not break existing `opreker`/`opr` CLI binaries or the `mcp` server feature.

## Brand Commitments

- **Name**: `opreker`
- **Iconography**: Lucide icons (`lucide-react`)
- **UI primitives**: Tailwind CSS v4 + shadcn/ui components

## Product Principles

1. **Zero external tooling friction**: Every core workflow runs directly on `opreker`'s pure-Rust engine offline.
2. **Safe by default, transparent about mutations**: Clearly distinguish read-only inspection from destructive or patching operations, and surface lossless-repack state cleanly.
3. **Approachable for newcomers, fast for power users**: Support drag-and-drop and guided forms alongside keyboard shortcuts and dense technical readouts.
4. **One workbench for the full modding loop**: Move seamlessly from inspecting/unpacking an image to patching, repacking, flashing via ADB/Fastboot, and triaging bootloops.

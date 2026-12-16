# ROM, Root, SELinux & Bootloader Patching

`opreker` includes pure-Rust patchers for Android ROMs, SELinux policies, root solutions, and MediaTek bootloaders.

---

## 1. Fstab Patching (`patch-fstab`)

Removes AVB verification (`avb`, `avb_keys`, `verify`, `avb=...`) and/or encryption (`fileencryption`, `forceencrypt`, `inlinecrypt`, `forcefdeorfbe`, `wrappedkey`, `encryptable`) flags from a single fstab file or recursively across an unpacked directory.

```bash
# Remove both AVB and encryption (default)
opreker patch-fstab ./vendor_unpacked

# Remove AVB only
opreker patch-fstab ./vendor_unpacked --avb

# Remove encryption only
opreker patch-fstab ./vendor_unpacked --encrypt
```

---

## 2. SELinux Contexts & FS Config (`patch-contexts`)

Auto-generates missing `file_contexts` and `fs_config` entries for newly added files in an unpacked partition directory (including `/bin/` executable context heuristics).

```bash
opreker patch-contexts ./system_unpacked --partition system
```

---

## 3. SELinux Audit & Policy Conversion (`selinux-audit`, `te2cil`)

Parse `audit.log` or `dmesg` AVC denials and generate SELinux allow rules, optionally appending directly to a `.cil` file:

```bash
opreker selinux-audit ./audit.log --out ./sepolicy_out --apply ./plat_sepolicy.cil
```

Convert `.te` rules to `.cil`:

```bash
opreker te2cil ./custom.te --out ./custom.cil
```

---

## 4. Magisk Boot Patching (`magisk-patch`)

Patches `boot.img` or `init_boot.img` in pure Rust (unpacks boot + ramdisk, injects `.backup/.magisk` and `overlay.d/sbin/*.xz`, applies kernel hex patches, and repacks):

```bash
opreker magisk-patch boot.img --apk Magisk-v28.apk --out boot_magisk.img
```

Options: `--arch <arm64|arm|x86_64|x86>`, `--no-64bit`, `--keep-verity`, `--keep-force-encrypt`, `--recovery-mode`.

---

## 5. KernelSU LKM Boot Patching (`ksu-patch`)

Patches `boot.img` or `init_boot.img` with KernelSU LKM (`ksuinit`, `kernelsu.ko`, `init.real`, automatic GKI KMI detection):

```bash
opreker ksu-patch init_boot.img --apk KernelSU.apk --out init_boot_ksu.img
# Or supply kmod/init explicitly:
opreker ksu-patch boot.img --kmod kernelsu.ko --init ksuinit --kmi android13-5.15
```

---

## 6. MediaTek LK Bootloader Patching (`lk-patch`)

Pure-Rust port of `R0rt1z2/lkpatcher` + `liblk` for MediaTek Little Kernel (`lk.img`) images:

```bash
# List MKIMG partitions inside lk.img
opreker lk-patch lk.img --list

# Analyze security policies
opreker lk-patch lk.img --analyze-policies

# Patch security policies + apply default binary patches + cert2 bypass
opreker lk-patch lk.img --patch-policies --cert-bypass override --out lk_patched.img

# Dry run without writing output
opreker lk-patch lk.img --dry-run
```

Supports `--dump <partition>`, `--category <name>`, `--exclude <name>`, `--patches <custom.json>`, and `--cert-bypass <override|wrap>`.

---

## 7. Automated ROM Porting (`port-rom`)

Port boot images (replace fstab from base, optionally enable ADB) and/or overlay system directories with `build.prop` synchronization:

```bash
opreker port-rom \
  --base-boot base/boot.img \
  --port-boot port/boot.img \
  --replace-fstab --enable-adb \
  --out boot_ported.img

opreker port-rom \
  --base-dir base/system \
  --port-dir port/system \
  --copy "etc/firmware,lib64/hw"
```

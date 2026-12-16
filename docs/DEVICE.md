# Pure-Rust Device Transport (`adb` & `fastboot`)

`opreker` communicates directly with Android devices without requiring external `adb` or `fastboot` binaries:

- **`fastboot`**: Pure-Rust USB bulk transport via [`nusb`](https://github.com/kevinmehall/nusb) (Android Fastboot USB class `0xFF / 0x42 / 0x03`).
- **`adb`**: Pure-Rust ADB client via [`adb_client`](https://github.com/cocool97/adb_client) supporting ADB server (`127.0.0.1:5037`), direct TCP/IP (`--tcp`), and USB device enumeration.

---

## Fastboot Commands

```bash
# List connected fastboot devices
opreker fastboot devices

# Query bootloader variables
opreker fastboot getvar all
opreker fastboot getvar current-slot

# Flash a partition (supports raw and sparse images)
opreker fastboot flash boot boot_patched.img
opreker fastboot --serial <SERIAL> flash super super_repacked.img

# Temporarily boot without flashing
opreker fastboot boot boot_test.img

# Erase a partition
opreker fastboot erase userdata

# Switch A/B slot
opreker fastboot set-active b

# OEM / Flashing / Raw commands
opreker fastboot oem device-info
opreker fastboot flashing get_unlock_ability
opreker fastboot raw "getvar:unlocked"

# Reboot
opreker fastboot reboot
opreker fastboot reboot bootloader
opreker fastboot reboot fastboot
opreker fastboot reboot recovery
```

---

## ADB Commands

```bash
# List connected ADB devices
opreker adb devices

# Run a shell command
opreker adb shell getprop ro.product.model
opreker adb --tcp 192.168.1.50:5555 shell uname -a

# Push / Pull files
opreker adb push ./file.txt /sdcard/file.txt
opreker adb pull /sdcard/audit.log ./audit.log

# Install an APK
opreker adb install ./app.apk

# Reboot
opreker adb reboot
opreker adb reboot bootloader
opreker adb reboot recovery
opreker adb reboot fastboot
opreker adb reboot sideload
```

---

## Linux USB Permissions (udev)

If `fastboot` reports permission denied on Linux, ensure your user is in the `plugdev` group and has Android udev rules installed (e.g., `android-udev-rules`), or run with appropriate USB permissions.

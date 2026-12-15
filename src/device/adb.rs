use adb_client::ADBDeviceExt;
use adb_client::server::ADBServer;
use adb_client::tcp::ADBTcpDevice;
use anyhow::{Context, Result, bail};
use nusb::MaybeFuture;
use std::fs::File;
use std::net::SocketAddrV4;
use std::path::Path;
use tracing::info;

const ADB_CLASS: u8 = 0xFF;
const ADB_SUBCLASS: u8 = 0x42;
const ADB_PROTOCOL: u8 = 0x01;

fn list_usb_adb_devices() -> Vec<(String, u16, u16)> {
    let mut out = Vec::new();
    let Ok(iter) = nusb::list_devices().wait() else {
        return out;
    };
    for dev in iter {
        let Ok(opened) = dev.open().wait() else {
            continue;
        };
        let Ok(cfg) = opened.active_configuration() else {
            continue;
        };
        let has_adb = cfg.interfaces().any(|iface| {
            iface.alt_settings().any(|alt| {
                alt.class() == ADB_CLASS
                    && alt.subclass() == ADB_SUBCLASS
                    && alt.protocol() == ADB_PROTOCOL
            })
        });
        if has_adb {
            let serial = dev.serial_number().unwrap_or("unknown").to_string();
            out.push((serial, dev.vendor_id(), dev.product_id()));
        }
    }
    out
}

fn open_adb_device(serial: Option<&str>, tcp: Option<&str>) -> Result<Box<dyn ADBDeviceExt>> {
    if let Some(addr_str) = tcp {
        let addr: SocketAddrV4 = addr_str
            .parse()
            .with_context(|| format!("invalid TCP address '{addr_str}' (expected ip:port)"))?;
        let dev = ADBTcpDevice::new(addr)
            .map_err(|e| anyhow::anyhow!("failed to connect ADB TCP {addr_str}: {e}"))?;
        return Ok(Box::new(dev));
    }
    let mut server = ADBServer::default();
    let dev = match serial {
        Some(s) => server
            .get_device_by_name(s)
            .map_err(|e| anyhow::anyhow!("failed to get ADB device '{s}': {e}"))?,
        None => server
            .get_device()
            .map_err(|e| anyhow::anyhow!("failed to get ADB device from server: {e}"))?,
    };
    Ok(Box::new(dev))
}

pub fn run_adb_devices() -> Result<()> {
    let mut found = false;
    let mut server = ADBServer::default();
    if let Ok(devs) = server.devices() {
        for d in devs {
            println!("{}\t{}", d.identifier, d.state);
            found = true;
        }
    }
    if !found {
        let usb_devs = list_usb_adb_devices();
        if usb_devs.is_empty() {
            println!("No ADB devices connected.");
        } else {
            for (serial, vid, pid) in usb_devs {
                println!("{serial}\tusb-adb (VID={vid:04x} PID={pid:04x})");
            }
        }
    }
    Ok(())
}

pub fn run_adb_shell(serial: Option<&str>, tcp: Option<&str>, cmd: &[String]) -> Result<()> {
    if cmd.is_empty() {
        bail!("provide a shell command to execute");
    }
    let dev = open_adb_device(serial, tcp)?;
    let joined = cmd.join(" ");
    let mut stdout = std::io::stdout();
    dev.shell_command(&joined, Some(&mut stdout), None)
        .map_err(|e| anyhow::anyhow!("adb shell failed: {e}"))?;
    Ok(())
}

pub fn run_adb_push(
    serial: Option<&str>,
    tcp: Option<&str>,
    local: &Path,
    remote: &str,
) -> Result<()> {
    let dev = open_adb_device(serial, tcp)?;
    let mut file =
        File::open(local).with_context(|| format!("failed to open {}", local.display()))?;
    dev.push(&mut file, remote)
        .map_err(|e| anyhow::anyhow!("adb push failed: {e}"))?;
    info!(local = %local.display(), remote, "adb.push.complete");
    Ok(())
}

pub fn run_adb_pull(
    serial: Option<&str>,
    tcp: Option<&str>,
    remote: &str,
    local: &Path,
) -> Result<()> {
    let dev = open_adb_device(serial, tcp)?;
    if let Some(parent) = local.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let mut file =
        File::create(local).with_context(|| format!("failed to create {}", local.display()))?;
    dev.pull(remote, &mut file)
        .map_err(|e| anyhow::anyhow!("adb pull failed: {e}"))?;
    info!(remote, local = %local.display(), "adb.pull.complete");
    Ok(())
}

pub fn run_adb_install(serial: Option<&str>, tcp: Option<&str>, apk: &Path) -> Result<()> {
    let dev = open_adb_device(serial, tcp)?;
    dev.install(&apk, None)
        .map_err(|e| anyhow::anyhow!("adb install failed: {e}"))?;
    info!(apk = %apk.display(), "adb.install.complete");
    Ok(())
}

pub fn run_adb_reboot(serial: Option<&str>, tcp: Option<&str>, target: Option<&str>) -> Result<()> {
    let dev = open_adb_device(serial, tcp)?;
    let rtype = match target {
        Some("bootloader") => adb_client::RebootType::Bootloader,
        Some("recovery") => adb_client::RebootType::Recovery,
        Some("fastboot") => adb_client::RebootType::Fastboot,
        Some("sideload") => adb_client::RebootType::Sideload,
        None | Some("system") => adb_client::RebootType::System,
        Some(other) => bail!("unsupported reboot target '{other}'"),
    };
    dev.reboot(rtype)
        .map_err(|e| anyhow::anyhow!("adb reboot failed: {e}"))?;
    info!(target = ?target, "adb.reboot.complete");
    Ok(())
}

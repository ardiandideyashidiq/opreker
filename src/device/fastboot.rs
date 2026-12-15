use anyhow::{Context, Result, bail};
use nusb::transfer::{Bulk, Direction, In, Out};
use nusb::{DeviceInfo, Interface, MaybeFuture};
use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::path::Path;
use tracing::info;

const FASTBOOT_CLASS: u8 = 0xFF;
const FASTBOOT_SUBCLASS: u8 = 0x42;
const FASTBOOT_PROTOCOL: u8 = 0x03;

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct FastbootDeviceInfo {
    pub serial: String,
    pub vendor_id: u16,
    pub product_id: u16,
    pub interface_num: u8,
    pub ep_in: u8,
    pub ep_out: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FastbootResponse {
    Okay(String),
    Fail(String),
    Info(String),
    Text(String),
    Data(u64),
}

pub fn parse_response_packet(packet: &[u8]) -> Result<FastbootResponse> {
    if packet.len() < 4 {
        bail!("fastboot response too short ({} bytes)", packet.len());
    }
    let prefix = &packet[..4];
    let body = String::from_utf8_lossy(&packet[4..])
        .trim_end_matches('\0')
        .to_string();
    match prefix {
        b"OKAY" => Ok(FastbootResponse::Okay(body)),
        b"FAIL" => Ok(FastbootResponse::Fail(body)),
        b"INFO" => Ok(FastbootResponse::Info(body)),
        b"TEXT" => Ok(FastbootResponse::Text(body)),
        b"DATA" => {
            let len = u64::from_str_radix(body.trim(), 16)
                .with_context(|| format!("invalid fastboot DATA length '{body}'"))?;
            Ok(FastbootResponse::Data(len))
        }
        other => bail!(
            "unexpected fastboot response prefix '{}'",
            String::from_utf8_lossy(other)
        ),
    }
}

fn find_fastboot_interface(dev: &DeviceInfo) -> Option<(u8, u8, u8)> {
    let opened = dev.open().wait().ok()?;
    let cfg = opened.active_configuration().ok()?;
    for iface in cfg.interfaces() {
        for alt in iface.alt_settings() {
            if alt.class() == FASTBOOT_CLASS
                && alt.subclass() == FASTBOOT_SUBCLASS
                && alt.protocol() == FASTBOOT_PROTOCOL
            {
                let mut ep_in = None;
                let mut ep_out = None;
                for ep in alt.endpoints() {
                    if ep.transfer_type() == nusb::descriptors::TransferType::Bulk {
                        match ep.direction() {
                            Direction::In => ep_in = Some(ep.address()),
                            Direction::Out => ep_out = Some(ep.address()),
                        }
                    }
                }
                if let (Some(i), Some(o)) = (ep_in, ep_out) {
                    return Some((iface.interface_number(), i, o));
                }
            }
        }
    }
    None
}

/// Lists all connected Android Fastboot USB devices using pure-Rust `nusb`.
pub fn list_fastboot_devices() -> Result<Vec<FastbootDeviceInfo>> {
    let mut out = Vec::new();
    for dev in nusb::list_devices().wait()? {
        if let Some((iface_num, ep_in, ep_out)) = find_fastboot_interface(&dev) {
            let serial = dev.serial_number().unwrap_or("unknown").to_string();
            out.push(FastbootDeviceInfo {
                serial,
                vendor_id: dev.vendor_id(),
                product_id: dev.product_id(),
                interface_num: iface_num,
                ep_in,
                ep_out,
            });
        }
    }
    Ok(out)
}

#[allow(dead_code)]
pub struct FastbootClient {
    _interface: Interface,
    writer: nusb::io::EndpointWrite<Bulk>,
    reader: nusb::io::EndpointRead<Bulk>,
    pub serial: String,
}

impl FastbootClient {
    pub fn open(serial_filter: Option<&str>) -> Result<Self> {
        for dev in nusb::list_devices().wait()? {
            let serial = dev.serial_number().unwrap_or("unknown").to_string();
            if let Some(want) = serial_filter
                && serial != want
            {
                continue;
            }
            if let Some((iface_num, ep_in, ep_out)) = find_fastboot_interface(&dev) {
                let opened = dev.open().wait().context("failed to open USB device")?;
                let interface = opened
                    .claim_interface(iface_num)
                    .wait()
                    .context("failed to claim fastboot USB interface")?;
                let writer = interface.endpoint::<Bulk, Out>(ep_out)?.writer(64 * 1024);
                let reader = interface.endpoint::<Bulk, In>(ep_in)?.reader(4096);
                return Ok(Self {
                    _interface: interface,
                    writer,
                    reader,
                    serial,
                });
            }
        }
        match serial_filter {
            Some(s) => bail!("no fastboot device found with serial '{s}'"),
            None => bail!("no fastboot device found"),
        }
    }

    pub fn send_command(&mut self, cmd: &str) -> Result<String> {
        self.writer.write_all(cmd.as_bytes())?;
        self.writer.flush()?;
        self.read_until_okay()
    }

    fn read_packet(&mut self) -> Result<FastbootResponse> {
        let mut buf = [0u8; 256];
        let n = self.reader.read(&mut buf)?;
        if n == 0 {
            bail!("fastboot USB device disconnected");
        }
        parse_response_packet(&buf[..n])
    }

    fn read_until_okay(&mut self) -> Result<String> {
        let mut info_lines = Vec::new();
        loop {
            match self.read_packet()? {
                FastbootResponse::Info(msg) => {
                    println!("(bootloader) {msg}");
                    info_lines.push(msg);
                }
                FastbootResponse::Text(msg) => {
                    print!("{msg}");
                }
                FastbootResponse::Okay(msg) => {
                    if msg.is_empty() && !info_lines.is_empty() {
                        return Ok(info_lines.join("\n"));
                    }
                    return Ok(msg);
                }
                FastbootResponse::Fail(msg) => bail!("fastboot FAIL: {msg}"),
                FastbootResponse::Data(len) => {
                    bail!("unexpected DATA({len}) response to non-download command")
                }
            }
        }
    }

    pub fn download_file(&mut self, path: &Path) -> Result<()> {
        let len = std::fs::metadata(path)
            .with_context(|| format!("failed to stat {}", path.display()))?
            .len();
        let cmd = format!("download:{len:08x}");
        self.writer.write_all(cmd.as_bytes())?;
        self.writer.flush()?;

        match self.read_packet()? {
            FastbootResponse::Data(expected) if expected == len => {}
            FastbootResponse::Fail(msg) => bail!("fastboot download refused: {msg}"),
            other => bail!("unexpected fastboot response to download: {other:?}"),
        }

        let mut reader = BufReader::with_capacity(
            1024 * 1024,
            File::open(path).with_context(|| format!("failed to open {}", path.display()))?,
        );
        let pb = crate::util::progress::new_bar(len, "fastboot");
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            self.writer.write_all(&buf[..n])?;
            pb.inc(n as u64);
        }
        self.writer.flush()?;
        pb.finish_and_clear();
        let _ = self.read_until_okay()?;
        Ok(())
    }

    pub fn flash(&mut self, partition: &str, image: &Path) -> Result<()> {
        info!(partition, image = %image.display(), "fastboot.flash.start");
        self.download_file(image)?;
        let resp = self.send_command(&format!("flash:{partition}"))?;
        info!(partition, response = %resp, "fastboot.flash.complete");
        Ok(())
    }

    pub fn boot(&mut self, image: &Path) -> Result<()> {
        self.download_file(image)?;
        let resp = self.send_command("boot")?;
        info!(response = %resp, "fastboot.boot.complete");
        Ok(())
    }
}

pub fn run_fastboot_devices() -> Result<()> {
    let devs = list_fastboot_devices()?;
    if devs.is_empty() {
        println!("No fastboot devices connected.");
    } else {
        for d in devs {
            println!(
                "{}\tfastboot (VID={:04x} PID={:04x})",
                d.serial, d.vendor_id, d.product_id
            );
        }
    }
    Ok(())
}

pub fn run_fastboot_getvar(serial: Option<&str>, var: &str) -> Result<()> {
    let mut client = FastbootClient::open(serial)?;
    let val = client.send_command(&format!("getvar:{var}"))?;
    println!("{var}: {val}");
    Ok(())
}

pub fn run_fastboot_flash(serial: Option<&str>, partition: &str, image: &Path) -> Result<()> {
    let mut client = FastbootClient::open(serial)?;
    client.flash(partition, image)
}

pub fn run_fastboot_erase(serial: Option<&str>, partition: &str) -> Result<()> {
    let mut client = FastbootClient::open(serial)?;
    let resp = client.send_command(&format!("erase:{partition}"))?;
    println!("Erased '{partition}': {resp}");
    Ok(())
}

pub fn run_fastboot_boot(serial: Option<&str>, image: &Path) -> Result<()> {
    let mut client = FastbootClient::open(serial)?;
    client.boot(image)
}

pub fn run_fastboot_reboot(serial: Option<&str>, target: Option<&str>) -> Result<()> {
    let mut client = FastbootClient::open(serial)?;
    let cmd = match target {
        Some("bootloader") => "reboot-bootloader".to_string(),
        Some("fastboot") => "reboot-fastboot".to_string(),
        Some("recovery") => "reboot-recovery".to_string(),
        Some(other) => format!("reboot-{other}"),
        None => "reboot".to_string(),
    };
    let resp = client.send_command(&cmd)?;
    println!("Reboot ({cmd}): {resp}");
    Ok(())
}

pub fn run_fastboot_raw(serial: Option<&str>, cmd: &str) -> Result<()> {
    let mut client = FastbootClient::open(serial)?;
    let resp = client.send_command(cmd)?;
    if !resp.is_empty() {
        println!("{resp}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fastboot_protocol_responses() {
        assert_eq!(
            parse_response_packet(b"OKAY0.4").unwrap(),
            FastbootResponse::Okay("0.4".to_string())
        );
        assert_eq!(
            parse_response_packet(b"FAILunknown command").unwrap(),
            FastbootResponse::Fail("unknown command".to_string())
        );
        assert_eq!(
            parse_response_packet(b"INFOproduct: test").unwrap(),
            FastbootResponse::Info("product: test".to_string())
        );
        assert_eq!(
            parse_response_packet(b"DATA00001000").unwrap(),
            FastbootResponse::Data(0x1000)
        );
    }
}

use anyhow::{Result, bail};
use flate2::read::GzDecoder;
use std::io::Read;

const IKCFG_ST: &[u8] = b"IKCFG_ST";
const IKCFG_ED: &[u8] = b"IKCFG_ED";
const FDT_MAGIC: u32 = 0xD00D_FEED;
const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_NOP: u32 = 4;
const FDT_END: u32 = 9;

/// Attempts to extract embedded kernel `.config` (`IKCFG_ST..IKCFG_ED`) from raw or compressed kernel bytes.
pub fn extract_ikconfig(kernel: &[u8]) -> Option<String> {
    if let Some(cfg) = scan_ikconfig_raw(kernel) {
        return Some(cfg);
    }
    // Try decompressing gzip/zstd/xz/lz4 embedded kernel streams.
    if let Some(pos) = kernel.windows(2).position(|w| w == [0x1F, 0x8B]) {
        let mut dec = GzDecoder::new(&kernel[pos..]);
        let mut out = Vec::new();
        if dec.read_to_end(&mut out).is_ok()
            && let Some(cfg) = scan_ikconfig_raw(&out)
        {
            return Some(cfg);
        }
    }
    if let Some(pos) = kernel
        .windows(4)
        .position(|w| w == [0x28, 0xB5, 0x2F, 0xFD])
        && let Ok(out) = zstd::stream::decode_all(&kernel[pos..])
        && let Some(cfg) = scan_ikconfig_raw(&out)
    {
        return Some(cfg);
    }
    None
}

fn scan_ikconfig_raw(data: &[u8]) -> Option<String> {
    let start = data.windows(IKCFG_ST.len()).position(|w| w == IKCFG_ST)?;
    let payload_start = start + IKCFG_ST.len();
    let rel_end = data[payload_start..]
        .windows(IKCFG_ED.len())
        .position(|w| w == IKCFG_ED)?;
    let gz_slice = &data[payload_start..payload_start + rel_end];
    let mut dec = GzDecoder::new(gz_slice);
    let mut text = String::new();
    dec.read_to_string(&mut text).ok()?;
    if text.is_empty() { None } else { Some(text) }
}

fn be_u32(b: &[u8], off: usize) -> Result<u32> {
    let s = b
        .get(off..off + 4)
        .ok_or_else(|| anyhow::anyhow!("FDT truncated at {off}"))?;
    Ok(u32::from_be_bytes(s.try_into().unwrap()))
}

fn read_cstr(b: &[u8], off: usize) -> Result<(&str, usize)> {
    let tail = b
        .get(off..)
        .ok_or_else(|| anyhow::anyhow!("FDT string out of bounds at {off}"))?;
    let end = tail.iter().position(|&x| x == 0).unwrap_or(tail.len());
    let s = std::str::from_utf8(&tail[..end]).unwrap_or("");
    Ok((s, off + end + 1))
}

fn format_prop_value(val: &[u8]) -> String {
    if val.is_empty() {
        return String::new();
    }
    // Printable NUL-terminated string(s)
    if val.last() == Some(&0)
        && val[..val.len() - 1]
            .iter()
            .all(|&b| b == 0 || (0x20..=0x7E).contains(&b))
    {
        let parts: Vec<String> = val[..val.len() - 1]
            .split(|&b| b == 0)
            .map(|s| format!("\"{}\"", String::from_utf8_lossy(s)))
            .collect();
        return format!(" = {}", parts.join(", "));
    }
    if val.len().is_multiple_of(4) {
        let cells: Vec<String> = val
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| format!("0x{:x}", u32::from_be_bytes(*c)))
            .collect();
        return format!(" = <{}>", cells.join(" "));
    }
    let hex: Vec<String> = val.iter().map(|b| format!("{b:02x}")).collect();
    format!(" = [{}]", hex.join(" "))
}

/// Decompiles a Flattened Device Tree (`.dtb`, magic `0xD00DFEED`) into readable `.dts` text.
pub fn fdt_to_dts(dtb: &[u8]) -> Result<String> {
    if dtb.len() < 40 || be_u32(dtb, 0)? != FDT_MAGIC {
        bail!("not a valid FDT/DTB blob");
    }
    let off_struct = be_u32(dtb, 8)? as usize;
    let off_strings = be_u32(dtb, 12)? as usize;
    let size_struct = be_u32(dtb, 36)? as usize;
    if off_struct + size_struct > dtb.len() || off_strings > dtb.len() {
        bail!("FDT sections exceed blob size");
    }

    let mut out = String::from("/dts-v1/;\n\n");
    let mut pos = off_struct;
    let end = off_struct + size_struct;
    let mut depth = 0usize;

    while pos + 4 <= end {
        let token = be_u32(dtb, pos)?;
        pos += 4;
        match token {
            FDT_BEGIN_NODE => {
                let (name, next) = read_cstr(dtb, pos)?;
                pos = (next + 3) & !3;
                let indent = "\t".repeat(depth);
                let display = if name.is_empty() { "/" } else { name };
                out.push_str(&format!("{indent}{display} {{\n"));
                depth += 1;
            }
            FDT_END_NODE => {
                depth = depth.saturating_sub(1);
                let indent = "\t".repeat(depth);
                out.push_str(&format!("{indent}}};\n"));
            }
            FDT_PROP => {
                let len = be_u32(dtb, pos)? as usize;
                let nameoff = be_u32(dtb, pos + 4)? as usize;
                pos += 8;
                let val_end = pos + len;
                if val_end > end {
                    break;
                }
                let val = &dtb[pos..val_end];
                pos = (val_end + 3) & !3;
                let (pname, _) = read_cstr(dtb, off_strings + nameoff)?;
                let indent = "\t".repeat(depth);
                out.push_str(&format!("{indent}{pname}{};\n", format_prop_value(val)));
            }
            FDT_NOP => {}
            FDT_END => break,
            _ => break,
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;

    #[test]
    fn extracts_ikconfig_from_kernel_bytes() {
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(b"CONFIG_ARM64=y\nCONFIG_KSU=y\n").unwrap();
        let gz = enc.finish().unwrap();

        let mut kernel = b"FAKE_KERNEL".to_vec();
        kernel.extend_from_slice(IKCFG_ST);
        kernel.extend_from_slice(&gz);
        kernel.extend_from_slice(IKCFG_ED);

        let cfg = extract_ikconfig(&kernel).unwrap();
        assert!(cfg.contains("CONFIG_ARM64=y"));
    }

    #[test]
    fn decompiles_minimal_fdt_to_dts() {
        let mut dt_struct = Vec::new();
        dt_struct.extend_from_slice(&FDT_BEGIN_NODE.to_be_bytes());
        dt_struct.extend_from_slice(&[0, 0, 0, 0]); // root ""
        dt_struct.extend_from_slice(&FDT_PROP.to_be_bytes());
        dt_struct.extend_from_slice(&6u32.to_be_bytes());
        dt_struct.extend_from_slice(&0u32.to_be_bytes());
        dt_struct.extend_from_slice(b"hello\0\0\0");
        dt_struct.extend_from_slice(&FDT_END_NODE.to_be_bytes());
        dt_struct.extend_from_slice(&FDT_END.to_be_bytes());

        let dt_strings = b"model\0";
        let off_struct = 40u32;
        let off_strings = off_struct + dt_struct.len() as u32;
        let total_size = off_strings + dt_strings.len() as u32;

        let mut dtb = vec![0u8; 40];
        dtb[0..4].copy_from_slice(&FDT_MAGIC.to_be_bytes());
        dtb[4..8].copy_from_slice(&total_size.to_be_bytes());
        dtb[8..12].copy_from_slice(&off_struct.to_be_bytes());
        dtb[12..16].copy_from_slice(&off_strings.to_be_bytes());
        dtb[32..36].copy_from_slice(&(dt_strings.len() as u32).to_be_bytes());
        dtb[36..40].copy_from_slice(&(dt_struct.len() as u32).to_be_bytes());
        dtb.extend_from_slice(&dt_struct);
        dtb.extend_from_slice(dt_strings);

        let dts = fdt_to_dts(&dtb).unwrap();
        assert!(dts.contains("/dts-v1/;"));
        assert!(dts.contains("model = \"hello\";"));
    }
}

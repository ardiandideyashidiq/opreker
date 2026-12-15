use crate::sparse::ImageSource;
use anyhow::{Result, bail};
use serde::Serialize;
use serde_json::Value;

pub const AVB_MAGIC: &[u8; 4] = b"AVB0";
pub const AVB_FOOTER_MAGIC: &[u8; 4] = b"AVBf";
const AVB_HEADER_SIZE: usize = 256;
const AVB_FOOTER_SIZE: usize = 64;

#[derive(Debug, Clone, Serialize)]
pub struct AvbDescriptorSummary {
    pub kind: String,
    pub partition_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hash_algorithm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rollback_index_location: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AvbFooterInfo {
    pub original_image_size: u64,
    pub vbmeta_offset: u64,
    pub vbmeta_size: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AvbInfo {
    pub format: String,
    pub libavb_version: String,
    pub algorithm: String,
    pub rollback_index: u64,
    pub rollback_index_location: u32,
    pub flags: u32,
    pub release_string: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub footer: Option<AvbFooterInfo>,
    pub descriptors: Vec<AvbDescriptorSummary>,
}

fn be_u32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes(b[off..off + 4].try_into().unwrap())
}

fn be_u64(b: &[u8], off: usize) -> u64 {
    u64::from_be_bytes(b[off..off + 8].try_into().unwrap())
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&x| x == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

fn hex_lower(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn algorithm_name(alg: u32) -> &'static str {
    match alg {
        0 => "NONE",
        1 => "SHA256_RSA2048",
        2 => "SHA256_RSA4096",
        3 => "SHA256_RSA8192",
        4 => "SHA512_RSA2048",
        5 => "SHA512_RSA4096",
        6 => "SHA512_RSA8192",
        _ => "UNKNOWN",
    }
}

fn parse_descriptors(buf: &[u8]) -> Vec<AvbDescriptorSummary> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 16 <= buf.len() {
        let tag = be_u64(buf, off);
        let num_bytes_following = be_u64(buf, off + 8) as usize;
        let body_start = off + 16;
        let body_end = body_start.saturating_add(num_bytes_following);
        if body_end > buf.len() {
            break;
        }
        let body = &buf[body_start..body_end];
        match tag {
            1 if body.len() >= 164 => {
                // HashtreeDescriptor
                let image_size = be_u64(body, 4);
                let hash_alg = cstr(&body[44..76]);
                let part_name_len = be_u32(body, 76) as usize;
                let salt_len = be_u32(body, 80) as usize;
                let digest_len = be_u32(body, 84) as usize;
                let name_off = 164;
                let name = if name_off + part_name_len <= body.len() {
                    String::from_utf8_lossy(&body[name_off..name_off + part_name_len]).into_owned()
                } else {
                    String::new()
                };
                let digest_off = name_off + part_name_len + salt_len;
                let digest = if digest_off + digest_len <= body.len() {
                    Some(hex_lower(&body[digest_off..digest_off + digest_len]))
                } else {
                    None
                };
                out.push(AvbDescriptorSummary {
                    kind: "hashtree".to_string(),
                    partition_name: name,
                    image_size: Some(image_size),
                    hash_algorithm: Some(hash_alg),
                    digest,
                    rollback_index_location: None,
                });
            }
            2 if body.len() >= 112 => {
                // HashDescriptor
                let image_size = be_u64(body, 0);
                let hash_alg = cstr(&body[8..40]);
                let part_name_len = be_u32(body, 40) as usize;
                let salt_len = be_u32(body, 44) as usize;
                let digest_len = be_u32(body, 48) as usize;
                let name_off = 112;
                let name = if name_off + part_name_len <= body.len() {
                    String::from_utf8_lossy(&body[name_off..name_off + part_name_len]).into_owned()
                } else {
                    String::new()
                };
                let digest_off = name_off + part_name_len + salt_len;
                let digest = if digest_off + digest_len <= body.len() {
                    Some(hex_lower(&body[digest_off..digest_off + digest_len]))
                } else {
                    None
                };
                out.push(AvbDescriptorSummary {
                    kind: "hash".to_string(),
                    partition_name: name,
                    image_size: Some(image_size),
                    hash_algorithm: Some(hash_alg),
                    digest,
                    rollback_index_location: None,
                });
            }
            4 if body.len() >= 76 => {
                // ChainPartitionDescriptor
                let rloc = be_u32(body, 0);
                let part_name_len = be_u32(body, 4) as usize;
                let name_off = 76;
                let name = if name_off + part_name_len <= body.len() {
                    String::from_utf8_lossy(&body[name_off..name_off + part_name_len]).into_owned()
                } else {
                    String::new()
                };
                out.push(AvbDescriptorSummary {
                    kind: "chain_partition".to_string(),
                    partition_name: name,
                    image_size: None,
                    hash_algorithm: None,
                    digest: None,
                    rollback_index_location: Some(rloc),
                });
            }
            _ => {}
        }
        off = body_end;
    }
    out
}

pub fn parse_vbmeta_at(
    src: &ImageSource,
    offset: u64,
    footer: Option<AvbFooterInfo>,
) -> Result<AvbInfo> {
    if offset + AVB_HEADER_SIZE as u64 > src.len() {
        bail!("AVB header out of bounds");
    }
    let mut hdr = [0u8; AVB_HEADER_SIZE];
    src.read_at(offset, &mut hdr)?;
    if &hdr[0..4] != AVB_MAGIC {
        bail!("invalid AVB0 magic");
    }
    let maj = be_u32(&hdr, 4);
    let min = be_u32(&hdr, 8);
    let auth_size = be_u64(&hdr, 12);
    let aux_size = be_u64(&hdr, 20);
    let alg = be_u32(&hdr, 28);
    let desc_off = be_u64(&hdr, 104);
    let desc_size = be_u64(&hdr, 112);
    let rollback_index = be_u64(&hdr, 120);
    let flags = be_u32(&hdr, 128);
    let rollback_index_location = be_u32(&hdr, 132);
    let release_string = cstr(&hdr[136..184]);

    let aux_start = offset + AVB_HEADER_SIZE as u64 + auth_size;
    let mut descriptors = Vec::new();
    if desc_size > 0
        && desc_off + desc_size <= aux_size
        && aux_start + desc_off + desc_size <= src.len()
    {
        let mut desc_buf = vec![0u8; desc_size as usize];
        src.read_at(aux_start + desc_off, &mut desc_buf)?;
        descriptors = parse_descriptors(&desc_buf);
    }

    Ok(AvbInfo {
        format: "vbmeta".to_string(),
        libavb_version: format!("{maj}.{min}"),
        algorithm: algorithm_name(alg).to_string(),
        rollback_index,
        rollback_index_location,
        flags,
        release_string,
        footer,
        descriptors,
    })
}

/// Checks for an `AVBf` footer at the end of `src` and parses the embedded `AVB0` vbmeta.
pub fn parse_avb_footer(src: &ImageSource) -> Option<AvbInfo> {
    if src.len() < AVB_FOOTER_SIZE as u64 {
        return None;
    }
    let mut foot = [0u8; AVB_FOOTER_SIZE];
    src.read_at(src.len() - AVB_FOOTER_SIZE as u64, &mut foot)
        .ok()?;
    if &foot[0..4] != AVB_FOOTER_MAGIC {
        return None;
    }
    let footer = AvbFooterInfo {
        original_image_size: be_u64(&foot, 12),
        vbmeta_offset: be_u64(&foot, 20),
        vbmeta_size: be_u64(&foot, 28),
    };
    parse_vbmeta_at(src, footer.vbmeta_offset, Some(footer)).ok()
}

pub fn format_avb_txt(info: &AvbInfo) -> String {
    let mut out = String::new();
    if let Some(f) = &info.footer {
        out.push_str(&format!(
            "Footer:\n  Original image size: {} bytes\n  VBMeta offset: {}\n  VBMeta size: {} bytes\n",
            f.original_image_size, f.vbmeta_offset, f.vbmeta_size
        ));
    }
    out.push_str(&format!(
        "Minimum libavb version: {}\nHeader Block: 256 bytes\nAlgorithm: {}\nRollback Index: {}\nRollback Index Location: {}\nFlags: {}\nRelease String: '{}'\nDescriptors:\n",
        info.libavb_version,
        info.algorithm,
        info.rollback_index,
        info.rollback_index_location,
        info.flags,
        info.release_string
    ));
    for d in &info.descriptors {
        out.push_str(&format!("  - [{}] partition={}", d.kind, d.partition_name));
        if let Some(sz) = d.image_size {
            out.push_str(&format!(" size={sz}"));
        }
        if let Some(alg) = &d.hash_algorithm {
            out.push_str(&format!(" alg={alg}"));
        }
        if let Some(dig) = &d.digest {
            out.push_str(&format!(" digest={dig}"));
        }
        if let Some(loc) = d.rollback_index_location {
            out.push_str(&format!(" rollback_loc={loc}"));
        }
        out.push('\n');
    }
    out
}

pub fn inspect_vbmeta(src: &ImageSource) -> Result<Value> {
    let info = parse_vbmeta_at(src, 0, None)?;
    Ok(serde_json::to_value(info)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, File};

    #[test]
    fn parses_vbmeta_header_and_avb_footer() {
        let work = crate::util::temp::TempDir::new("opreker_avb").unwrap();
        let mut img = vec![0u8; 4096];
        // Write AVB0 at offset 512
        img[512..516].copy_from_slice(AVB_MAGIC);
        img[516..520].copy_from_slice(&1u32.to_be_bytes());
        img[520..524].copy_from_slice(&2u32.to_be_bytes());
        img[540..544].copy_from_slice(&2u32.to_be_bytes()); // SHA256_RSA4096
        img[648..658].copy_from_slice(b"avbtool 1.");
        // Write AVBf footer at end
        let foff = 4096 - 64;
        img[foff..foff + 4].copy_from_slice(AVB_FOOTER_MAGIC);
        img[foff + 12..foff + 20].copy_from_slice(&512u64.to_be_bytes());
        img[foff + 20..foff + 28].copy_from_slice(&512u64.to_be_bytes());
        img[foff + 28..foff + 36].copy_from_slice(&256u64.to_be_bytes());

        let path = work.path().join("signed.img");
        fs::write(&path, &img).unwrap();
        let f = File::open(&path).unwrap();
        let src = ImageSource::open(&f).unwrap();
        let info = parse_avb_footer(&src).unwrap();
        assert_eq!(info.algorithm, "SHA256_RSA4096");
        assert_eq!(info.libavb_version, "1.2");
        assert!(format_avb_txt(&info).contains("SHA256_RSA4096"));
    }

    #[test]
    fn parses_hash_and_chain_descriptors() {
        let mut desc = Vec::new();
        // HashDescriptor (tag = 2)
        let mut hbody = vec![0u8; 112];
        hbody[0..8].copy_from_slice(&4096u64.to_be_bytes());
        hbody[8..14].copy_from_slice(b"sha256");
        hbody[40..44].copy_from_slice(&4u32.to_be_bytes()); // name_len = 4 ("boot")
        hbody[44..48].copy_from_slice(&0u32.to_be_bytes()); // salt_len = 0
        hbody[48..52].copy_from_slice(&2u32.to_be_bytes()); // digest_len = 2
        hbody.extend_from_slice(b"boot");
        hbody.extend_from_slice(&[0xDE, 0xAD]);
        desc.extend_from_slice(&2u64.to_be_bytes());
        desc.extend_from_slice(&(hbody.len() as u64).to_be_bytes());
        desc.extend_from_slice(&hbody);

        // ChainPartitionDescriptor (tag = 4)
        let mut cbody = vec![0u8; 76];
        cbody[0..4].copy_from_slice(&3u32.to_be_bytes()); // rollback_index_location
        cbody[4..8].copy_from_slice(&6u32.to_be_bytes()); // "vendor"
        cbody.extend_from_slice(b"vendor");
        desc.extend_from_slice(&4u64.to_be_bytes());
        desc.extend_from_slice(&(cbody.len() as u64).to_be_bytes());
        desc.extend_from_slice(&cbody);

        let parsed = parse_descriptors(&desc);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].kind, "hash");
        assert_eq!(parsed[0].partition_name, "boot");
        assert_eq!(parsed[0].digest.as_deref(), Some("dead"));
        assert_eq!(parsed[1].kind, "chain_partition");
        assert_eq!(parsed[1].partition_name, "vendor");
        assert_eq!(parsed[1].rollback_index_location, Some(3));
    }
}

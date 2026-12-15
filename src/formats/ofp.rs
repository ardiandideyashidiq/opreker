use crate::sparse::{ImageSource, read_u16_le, read_u32_le, read_u64_le};
use aes::Aes128;
use anyhow::{Context, Result, bail};
use cfb_mode::cipher::{AsyncStreamCipher, KeyIvInit};
use md5::{Digest, Md5};
use serde::Serialize;
use std::fs::{self, File};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;
use tracing::info;

const OFP_QC_MAGIC: u32 = 0x7CEF;
const OFP_MTK_HDR_LEN: usize = 0x6C;
const OFP_MTK_ENTRY_LEN: usize = 0x60;

const QC_KEY_TABLE: &[(&str, &str, &str)] = &[
    (
        "67657963787565E837D226B69A495D21",
        "F6C50203515A2CE7D8C3E1F938B7E94C",
        "42F2D5399137E2B2813CD8ECDF2F4D72",
    ),
    (
        "9E4F32639D21357D37D226B69A495D21",
        "A3D8D358E42F5A9E931DD3917D9A3218",
        "386935399137416B67416BECF22F519A",
    ),
    (
        "892D57E92A4D8A975E3C216B7C9DE189",
        "D26DF2D9913785B145D18C7219B89F26",
        "516989E4A1BFC78B365C6BC57D944391",
    ),
    (
        "27827963787265EF89D126B69A495A21",
        "82C50203285A2CE7D8C3E198383CE94C",
        "422DD5399181E223813CD8ECDF2E4D72",
    ),
    (
        "E11AA7BB558A436A8375FD15DDD4651F",
        "77DDF6A0696841F6B74782C097835169",
        "A739742384A44E8BA45207AD5C3700EA",
    ),
    (
        "3C2D518D9BF2E4279DC758CD535147C3",
        "87C74A29709AC1BF2382276C4E8DF232",
        "598D92E967265E9BCABE2469FE4A915E",
    ),
    (
        "8FB8FB261930260BE945B841AEFA9FD4",
        "E529E82B28F5A2F8831D860AE39E425D",
        "8A09DA60ED36F125D64709973372C1CF",
    ),
    (
        "E8AE288C0192C54BF10C5707E9C4705B",
        "D64FC385DCD52A3C9B5FBA8650F92EDA",
        "79051FD8D8B6297E2E4559E997F63B7F",
    ),
];

const MTK_KEY_TABLE: &[(&str, &str, &str)] = &[
    (
        "67657963787565E837D226B69A495D21",
        "F6C50203515A2CE7D8C3E1F938B7E94C",
        "42F2D5399137E2B2813CD8ECDF2F4D72",
    ),
    (
        "9E4F32639D21357D37D226B69A495D21",
        "A3D8D358E42F5A9E931DD3917D9A3218",
        "386935399137416B67416BECF22F519A",
    ),
    (
        "892D57E92A4D8A975E3C216B7C9DE189",
        "D26DF2D9913785B145D18C7219B89F26",
        "516989E4A1BFC78B365C6BC57D944391",
    ),
    (
        "27827963787265EF89D126B69A495A21",
        "82C50203285A2CE7D8C3E198383CE94C",
        "422DD5399181E223813CD8ECDF2E4D72",
    ),
    (
        "3C4A618D9BF2E4279DC758CD535147C3",
        "87B13D29709AC1BF2382276C4E8DF232",
        "59B7A8E967265E9BCABE2469FE4A915E",
    ),
    (
        "1C3288822BF824259DC852C1733127D3",
        "E7918D22799181CF2312176C9E2DF298",
        "3247F889A7B6DECBCA3E28693E4AAAFE",
    ),
    (
        "1E4F32239D65A57D37D2266D9A775D43",
        "A332D3C3E42F5A3E931DD991729A321D",
        "3F2A35399A373377674155ECF28FD19A",
    ),
    (
        "122D57E92A518AFF5E3C786B7C34E189",
        "DD6DF2D9543785674522717219989FB0",
        "12698965A132C76136CC88C5DD94EE91",
    ),
];

#[derive(Debug, Clone, Serialize)]
pub struct OfpFileEntry {
    pub name: String,
    pub start: u64,
    pub length: u64,
    pub enc_length: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct OfpMetadata {
    pub variant: String,
    pub pagesize: Option<u32>,
    pub project: Option<String>,
    pub cpu: Option<String>,
    pub entries: Vec<OfpFileEntry>,
}

fn unhex_16(s: &str) -> Result<[u8; 16]> {
    let b = s.as_bytes();
    if b.len() != 32 {
        bail!("invalid hex key length");
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        let hi = (b[i * 2] as char).to_digit(16).context("bad hex")? as u8;
        let lo = (b[i * 2 + 1] as char).to_digit(16).context("bad hex")? as u8;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn swap_nibbles(ch: u8) -> u8 {
    ((ch & 0x0F) << 4) | ((ch & 0xF0) >> 4)
}

fn mtk_shuffle(key: &[u8], buf: &mut [u8]) {
    for (i, b) in buf.iter_mut().enumerate() {
        let k = key[i % key.len()];
        let h = swap_nibbles(*b);
        *b = k ^ h;
    }
}

fn mtk_shuffle2(key: &[u8], buf: &mut [u8]) {
    for (i, b) in buf.iter_mut().enumerate() {
        let tmp = key[i % key.len()] ^ *b;
        *b = swap_nibbles(tmp);
    }
}

fn md5_hex16(data: &[u8]) -> [u8; 16] {
    let digest = Md5::digest(data);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 16];
    for i in 0..8 {
        out[i * 2] = HEX[(digest[i] >> 4) as usize];
        out[i * 2 + 1] = HEX[(digest[i] & 0x0F) as usize];
    }
    out
}

fn derive_qc_key_iv(mc_hex: &str, uk_hex: &str, iv_hex: &str) -> Result<([u8; 16], [u8; 16])> {
    let mc = unhex_16(mc_hex)?;
    let mut uk = unhex_16(uk_hex)?;
    let mut iv = unhex_16(iv_hex)?;
    for i in 0..16 {
        uk[i] = swap_nibbles(mc[i] ^ uk[i]);
        iv[i] = swap_nibbles(mc[i] ^ iv[i]);
    }
    Ok((md5_hex16(&uk), md5_hex16(&iv)))
}

fn derive_mtk_key_iv(obs_hex: &str, k_hex: &str, iv_hex: &str) -> Result<([u8; 16], [u8; 16])> {
    let obs = unhex_16(obs_hex)?;
    let mut k = unhex_16(k_hex)?;
    let mut iv = unhex_16(iv_hex)?;
    mtk_shuffle2(&obs, &mut k);
    mtk_shuffle2(&obs, &mut iv);
    Ok((md5_hex16(&k), md5_hex16(&iv)))
}

fn aes_cfb_decrypt(key: &[u8; 16], iv: &[u8; 16], data: &mut [u8]) -> Result<()> {
    let dec = cfb_mode::Decryptor::<Aes128>::new_from_slices(key, iv)
        .map_err(|e| anyhow::anyhow!("AES-CFB init failed: {e}"))?;
    dec.decrypt(data);
    Ok(())
}

fn find_qc_pagesize(src: &ImageSource) -> Option<u32> {
    for ps in [0x200u64, 0x1000u64] {
        if src.len() >= ps {
            let mut magic = [0u8; 4];
            if src.read_at(src.len() - ps + 0x10, &mut magic).is_ok()
                && read_u32_le(&magic, 0) == OFP_QC_MAGIC
            {
                return Some(ps as u32);
            }
        }
    }
    None
}

pub fn is_ofp_or_ops(src: &ImageSource) -> Option<&'static str> {
    if find_qc_pagesize(src).is_some() {
        // Distinguish OPS (settings.xml with custom key) vs QC OFP (ProFile.xml with AES-CFB)
        if try_qc_xml(src).is_ok() {
            return Some("ofp_qc");
        }
        return Some("ops");
    }
    if src.len() >= OFP_MTK_HDR_LEN as u64 && try_mtk_key(src).is_ok() {
        return Some("ofp_mtk");
    }
    None
}

fn try_qc_xml(src: &ImageSource) -> Result<(u32, [u8; 16], [u8; 16], String)> {
    let pagesize =
        find_qc_pagesize(src).ok_or_else(|| anyhow::anyhow!("missing 0x7CEF OFP footer"))?;
    let xml_footer = src.len() - pagesize as u64;
    let mut hdr = [0u8; 0x20];
    src.read_at(xml_footer, &mut hdr)?;
    let offset = read_u32_le(&hdr, 0x14) as u64 * pagesize as u64;
    let mut length = read_u32_le(&hdr, 0x18) as u64;
    if length < 200 {
        length = xml_footer.saturating_sub(offset).saturating_sub(0x57);
    }
    if offset + length > src.len() || length == 0 || length > 16 * 1024 * 1024 {
        bail!("invalid OFP QC XML bounds");
    }
    let mut enc = vec![0u8; length as usize];
    src.read_at(offset, &mut enc)?;

    for &(mc, uk, ivh) in QC_KEY_TABLE {
        let (key, iv) = derive_qc_key_iv(mc, uk, ivh)?;
        let mut dec = enc.clone();
        aes_cfb_decrypt(&key, &iv, &mut dec)?;
        if dec.windows(5).any(|w| w == b"<?xml") {
            let end = dec
                .iter()
                .rposition(|&b| b == b'>')
                .map(|i| i + 1)
                .unwrap_or(dec.len());
            let xml = String::from_utf8_lossy(&dec[..end]).into_owned();
            return Ok((pagesize, key, iv, xml));
        }
    }
    bail!("no matching OFP QC key found")
}

fn try_mtk_key(src: &ImageSource) -> Result<([u8; 16], [u8; 16])> {
    if src.len() < 16 {
        bail!("image too small");
    }
    let mut enc = [0u8; 16];
    src.read_at(0, &mut enc)?;
    for &(obs, k, ivh) in MTK_KEY_TABLE {
        let (key, iv) = derive_mtk_key_iv(obs, k, ivh)?;
        let mut dec = enc;
        aes_cfb_decrypt(&key, &iv, &mut dec)?;
        if dec.starts_with(b"MMM") {
            return Ok((key, iv));
        }
    }
    // Also check plaintext ASCII key fallback ("ab3f76d7989207f2", "2bf515b3a9737835")
    let key = *b"ab3f76d7989207f2";
    let iv = *b"2bf515b3a9737835";
    let mut dec = enc;
    aes_cfb_decrypt(&key, &iv, &mut dec)?;
    if dec.starts_with(b"MMM") {
        return Ok((key, iv));
    }
    bail!("no matching OFP MTK key found")
}

fn parse_mtk_ofp(src: &ImageSource) -> Result<(OfpMetadata, [u8; 16], [u8; 16])> {
    let (key, iv) = try_mtk_key(src)?;
    if src.len() < OFP_MTK_HDR_LEN as u64 {
        bail!("OFP MTK file too small");
    }
    let mut hdr = [0u8; OFP_MTK_HDR_LEN];
    src.read_at(src.len() - OFP_MTK_HDR_LEN as u64, &mut hdr)?;
    mtk_shuffle(b"geyixue", &mut hdr);

    let cstr = |s: &[u8]| {
        let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
        String::from_utf8_lossy(&s[..end]).into_owned()
    };
    let project = cstr(&hdr[0..46]);
    let cpu = cstr(&hdr[58..65]);
    let hdr2_entries = read_u16_le(&hdr, 70) as usize;
    let hdr2_len = hdr2_entries * OFP_MTK_ENTRY_LEN;
    if src.len() < (OFP_MTK_HDR_LEN + hdr2_len) as u64 {
        bail!("invalid OFP MTK header table size");
    }

    let mut hdr2 = vec![0u8; hdr2_len];
    src.read_at(src.len() - (OFP_MTK_HDR_LEN + hdr2_len) as u64, &mut hdr2)?;
    mtk_shuffle(b"geyixue", &mut hdr2);

    let mut entries = Vec::with_capacity(hdr2_entries);
    for i in 0..hdr2_entries {
        let e = &hdr2[i * OFP_MTK_ENTRY_LEN..(i + 1) * OFP_MTK_ENTRY_LEN];
        let start = read_u64_le(e, 32);
        let length = read_u64_le(e, 40);
        let enc_length = read_u64_le(e, 48);
        let fname = cstr(&e[56..88]);
        let name = if fname.is_empty() {
            cstr(&e[0..32])
        } else {
            fname
        };
        entries.push(OfpFileEntry {
            name,
            start,
            length,
            enc_length,
        });
    }

    Ok((
        OfpMetadata {
            variant: "ofp_mtk".to_string(),
            pagesize: None,
            project: Some(project),
            cpu: Some(cpu),
            entries,
        },
        key,
        iv,
    ))
}

fn extract_xml_attr<'a>(tag: &'a str, attr: &str) -> Option<&'a str> {
    let pat = format!("{attr}=\"");
    let idx = tag.find(&pat)?;
    let rest = &tag[idx + pat.len()..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

fn parse_qc_xml_entries(xml: &str, pagesize: u32) -> Vec<OfpFileEntry> {
    let mut entries = Vec::new();
    let ps = pagesize as u64;
    for chunk in xml.split('<') {
        if !(chunk.contains("FileNameInImage=") || chunk.contains("Path=")) {
            continue;
        }
        let name = extract_xml_attr(chunk, "Path")
            .or_else(|| extract_xml_attr(chunk, "filename"))
            .unwrap_or("")
            .to_string();
        if name.is_empty() {
            continue;
        }
        let start_sec = extract_xml_attr(chunk, "FileOffsetInImage")
            .or_else(|| extract_xml_attr(chunk, "FileOffsetInSrc"))
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let length = extract_xml_attr(chunk, "SizeInByteInImage")
            .or_else(|| extract_xml_attr(chunk, "SizeInByteInSrc"))
            .and_then(|s| s.parse::<u64>().ok())
            .or_else(|| {
                extract_xml_attr(chunk, "SizeInSectorInImage")
                    .and_then(|s| s.parse::<u64>().ok())
                    .map(|sec| sec * ps)
            })
            .unwrap_or(0);
        let enc_length = extract_xml_attr(chunk, "decryptsize")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(length.min(0x40000));
        if length > 0 {
            entries.push(OfpFileEntry {
                name,
                start: start_sec * ps,
                length,
                enc_length: enc_length.min(length),
            });
        }
    }
    entries
}

pub fn inspect_ofp(src: &ImageSource) -> Result<serde_json::Value> {
    if let Ok((pagesize, _, _, xml)) = try_qc_xml(src) {
        let entries = parse_qc_xml_entries(&xml, pagesize);
        return serde_json::to_value(OfpMetadata {
            variant: "ofp_qc".to_string(),
            pagesize: Some(pagesize),
            project: None,
            cpu: None,
            entries,
        })
        .map_err(Into::into);
    }
    let (meta, _, _) = parse_mtk_ofp(src)?;
    serde_json::to_value(meta).map_err(Into::into)
}

pub fn unpack_ofp(image_path: &Path, src: &ImageSource, out_dir: &Path) -> Result<()> {
    let config_dir = out_dir.join("config");
    fs::create_dir_all(&config_dir)?;

    let (meta, key, iv) = if let Ok((pagesize, key, iv, xml)) = try_qc_xml(src) {
        fs::write(out_dir.join("ProFile.xml"), xml.as_bytes())?;
        let entries = parse_qc_xml_entries(&xml, pagesize);
        (
            OfpMetadata {
                variant: "ofp_qc".to_string(),
                pagesize: Some(pagesize),
                project: None,
                cpu: None,
                entries,
            },
            key,
            iv,
        )
    } else {
        parse_mtk_ofp(src)?
    };

    fs::write(
        config_dir.join("ofp.json"),
        serde_json::to_vec_pretty(&meta)?,
    )?;
    let mut rf = File::open(image_path)?;
    let mut buf = vec![0u8; 2 * 1024 * 1024];

    for ent in &meta.entries {
        if ent.start + ent.length > src.len() {
            bail!("OFP entry '{}' exceeds image bounds", ent.name);
        }
        let safe_name = Path::new(&ent.name)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&ent.name);
        let mut wf = BufWriter::with_capacity(1024 * 1024, File::create(out_dir.join(safe_name))?);
        rf.seek(SeekFrom::Start(ent.start))?;
        let mut rem = ent.length;
        if ent.enc_length > 0 {
            let mut enc = vec![0u8; ent.enc_length as usize];
            rf.read_exact(&mut enc)?;
            aes_cfb_decrypt(&key, &iv, &mut enc)?;
            wf.write_all(&enc)?;
            rem -= ent.enc_length;
        }
        while rem > 0 {
            let take = rem.min(buf.len() as u64) as usize;
            rf.read_exact(&mut buf[..take])?;
            wf.write_all(&buf[..take])?;
            rem -= take as u64;
        }
        wf.flush()?;
    }

    info!(variant = %meta.variant, files = meta.entries.len(), out = %out_dir.display(), "ofp.unpacked");
    Ok(())
}

const OPS_IV: [u8; 16] = [
    0x9e, 0xe3, 0xb5, 0xd1, 0x9d, 0x04, 0xea, 0x5e, 0xab, 0xd5, 0x1d, 0x67, 0xaf, 0xcb, 0xaf, 0xd2,
];

const OPS_KEYS: &[[u8; 16]] = &[
    // mbox5 (guacamoles)
    [
        0x60, 0x8a, 0x3f, 0x2d, 0x68, 0x6b, 0xd4, 0x23, 0x51, 0x0c, 0xd0, 0x95, 0xbb, 0x40, 0xe9,
        0x76,
    ],
    // mbox6 (instantnoodlev)
    [
        0xAA, 0x69, 0x82, 0x9E, 0x5D, 0xDE, 0xB1, 0x3D, 0x30, 0xBB, 0x81, 0xA3, 0x46, 0x65, 0xa3,
        0xe1,
    ],
    // mbox4 (guacamolet)
    [
        0xC4, 0x5D, 0x05, 0x71, 0x99, 0xDD, 0xBB, 0xEE, 0x29, 0xA1, 0x6D, 0xC7, 0xAD, 0xBF, 0xA4,
        0x3F,
    ],
];

fn try_ops_xml(src: &ImageSource) -> Result<(u32, [u8; 16], String)> {
    let pagesize = find_qc_pagesize(src)
        .ok_or_else(|| anyhow::anyhow!("not an OPS image (missing 0x7CEF)"))?;
    let mut hdr = [0u8; 0x20];
    src.read_at(src.len() - pagesize as u64, &mut hdr)?;
    let xml_len = read_u32_le(&hdr, 0x18) as usize;
    if xml_len == 0 || xml_len > 16 * 1024 * 1024 {
        bail!("invalid OPS XML length {xml_len}");
    }
    let pad = (0x200 - (xml_len % 0x200)) % 0x200;
    let total = xml_len + pad;
    if src.len() < pagesize as u64 + total as u64 {
        bail!("OPS XML exceeds file size");
    }
    let xml_off = src.len() - pagesize as u64 - total as u64;
    let mut enc = vec![0u8; total];
    src.read_at(xml_off, &mut enc)?;

    for key in OPS_KEYS {
        let mut dec = enc.clone();
        aes_cfb_decrypt(key, &OPS_IV, &mut dec)?;
        if dec[..xml_len].windows(4).any(|w| w == b"xml ") {
            let xml = String::from_utf8_lossy(&dec[..xml_len]).into_owned();
            return Ok((pagesize, *key, xml));
        }
    }
    bail!("no matching OPS key found")
}

pub fn inspect_ops(src: &ImageSource) -> Result<serde_json::Value> {
    let pagesize = find_qc_pagesize(src)
        .ok_or_else(|| anyhow::anyhow!("not an OPS image (missing 0x7CEF)"))?;
    let mut hdr = [0u8; 0x20];
    src.read_at(src.len() - pagesize as u64, &mut hdr)?;
    let xml_len = read_u32_le(&hdr, 0x18);
    let entries = if let Ok((_, _, xml)) = try_ops_xml(src) {
        Some(parse_qc_xml_entries(&xml, pagesize))
    } else {
        None
    };
    serde_json::to_value(serde_json::json!({
        "variant": "ops",
        "pagesize": pagesize,
        "xml_length": xml_len,
        "entries": entries,
    }))
    .map_err(Into::into)
}

pub fn unpack_ops(image_path: &Path, src: &ImageSource, out_dir: &Path) -> Result<()> {
    let (pagesize, key, xml) = try_ops_xml(src)?;
    let config_dir = out_dir.join("config");
    fs::create_dir_all(&config_dir)?;
    fs::write(out_dir.join("settings.xml"), xml.as_bytes())?;

    let entries = parse_qc_xml_entries(&xml, pagesize);
    let meta = OfpMetadata {
        variant: "ops".to_string(),
        pagesize: Some(pagesize),
        project: None,
        cpu: None,
        entries: entries.clone(),
    };
    fs::write(
        config_dir.join("ops.json"),
        serde_json::to_vec_pretty(&meta)?,
    )?;

    let mut rf = File::open(image_path)?;
    for ent in &entries {
        if ent.start + ent.length > src.len() {
            bail!("OPS entry '{}' exceeds image bounds", ent.name);
        }
        let safe_name = Path::new(&ent.name)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&ent.name);
        rf.seek(SeekFrom::Start(ent.start))?;
        let mut data = vec![0u8; ent.length as usize];
        rf.read_exact(&mut data)?;
        aes_cfb_decrypt(&key, &OPS_IV, &mut data)?;
        fs::write(out_dir.join(safe_name), &data)?;
    }

    info!(files = entries.len(), out = %out_dir.display(), "ops.unpacked");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cfb_mode::cipher::KeyIvInit;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_work(prefix: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("{prefix}_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn ofp_mtk_inspect_and_unpack() {
        let work = temp_work("opreker_ofp_mtk_test");
        let (obs, k, ivh) = MTK_KEY_TABLE[0];
        let (key, iv) = derive_mtk_key_iv(obs, k, ivh).unwrap();

        let mut payload = b"MMM-OFP-MTK-BOOT-PAYLOAD".to_vec();
        let enc_len = 16usize;
        {
            let enc = cfb_mode::Encryptor::<Aes128>::new_from_slices(&key, &iv).unwrap();
            enc.encrypt(&mut payload[..enc_len]);
        }

        let mut hdr2 = vec![0u8; OFP_MTK_ENTRY_LEN];
        hdr2[0..4].copy_from_slice(b"boot");
        hdr2[32..40].copy_from_slice(&0u64.to_le_bytes());
        hdr2[40..48].copy_from_slice(&(payload.len() as u64).to_le_bytes());
        hdr2[48..56].copy_from_slice(&(enc_len as u64).to_le_bytes());
        hdr2[56..64].copy_from_slice(b"boot.img");
        mtk_shuffle2(b"geyixue", &mut hdr2);

        let mut hdr = vec![0u8; OFP_MTK_HDR_LEN];
        hdr[0..7].copy_from_slice(b"PROJ123");
        hdr[58..64].copy_from_slice(b"MT6765");
        hdr[70..72].copy_from_slice(&1u16.to_le_bytes());
        mtk_shuffle2(b"geyixue", &mut hdr);

        let mut ofp = Vec::new();
        ofp.extend_from_slice(&payload);
        ofp.extend_from_slice(&hdr2);
        ofp.extend_from_slice(&hdr);

        let ofp_path = work.join("test_mtk.ofp");
        fs::write(&ofp_path, &ofp).unwrap();
        let f = File::open(&ofp_path).unwrap();
        let src = ImageSource::open(&f).unwrap();

        let info = inspect_ofp(&src).unwrap();
        assert_eq!(info["variant"], "ofp_mtk");
        assert_eq!(info["project"], "PROJ123");

        let out = work.join("out");
        unpack_ofp(&ofp_path, &src, &out).unwrap();
        assert_eq!(
            fs::read(out.join("boot.img")).unwrap(),
            b"MMM-OFP-MTK-BOOT-PAYLOAD"
        );
        let _ = fs::remove_dir_all(&work);
    }
}

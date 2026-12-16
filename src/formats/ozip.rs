use crate::sparse::ImageSource;
use aes::Aes128;
use anyhow::{Context, Result, bail};
use ecb::cipher::{BlockDecryptMut, KeyInit, generic_array::GenericArray};
use serde::Serialize;
use std::fs::{self, File};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;
use tracing::info;

pub const OZIP_MAGIC: &[u8; 12] = b"OPPOENCRYPT!";
const OZIP_PAYLOAD_OFFSET: u64 = 0x1050;

const OZIP_KEYS: &[&str] = &[
    "D6EECF0AE5ACD4E0E9FE522DE7CE381E",
    "D6ECCF0AE5ACD4E0E92E522DE7C1381E",
    "D6DCCF0AD5ACD4E0292E522DB7C1381E",
    "D7DCCE1AD4AFDCE2393E5161CBDC4321",
    "D7DBCE2AD4ADDCE1393E5521CBDC4321",
    "D7DBCE1AD4AFDCE1393E5121CBDC4321",
    "D4D2CD61D4AFDCE13B5E01221BD14D20",
    "261CC7131D7C1481294E532DB752381E",
    "1CA21E12271335AE33AB81B2A7B14622",
    "D4D2CE11D4AFDCE13B3E0121CBD14D20",
    "1C4C1EA3A12531AE491B21BB31613C11",
    "1C4C1EA3A12531AE4A1B21BB31C13C21",
    "1C4A11A3A12513AE441B23BB31513121",
    "1C4A11A3A12589AE441A23BB31517733",
    "1C4A11A3A22513AE541B53BB31513121",
    "2442CE821A4F352E33AE81B22BC1462E",
    "14C2CD6214CFDC2733AE81B22BC1462C",
    "1E38C1B72D522E29E0D4ACD50ACFDCD6",
    "12341EAAC4C123CE193556A1BBCC232D",
    "2143DCCB21513E39E1DCAFD41ACEDBD7",
    "2D23CCBBA1563519CE23C1C4AA1E3412",
    "172B3E14E46F3CE13E2B5121CBDC4321",
    "ACAA1E12A71431CE4A1B21BBA1C1C6A2",
    "ACAC1E13A72531AE4A1B22BB31C1CC22",
    "1C4411A3A12533AE441B21BB31613C11",
    "1C4416A8A42717AE441523B336513121",
    "55EEAA33112133AE441B23BB31513121",
    "ACAC1E13A12531AE4A1B21BB31C13C21",
    "ACAC1E13A72431AE4A1B22BBA1C1C6A2",
    "12CAC11211AAC3AEA2658690122C1E81",
    "1CA21E12271435AE331B81BBA7C14612",
    "D1DACF24351CE428A9CE32ED87323216",
    "A1CC75115CAECB890E4A563CA1AC67C8",
    "2132321EA2CA86621A11241ABA512722",
    "22A21E821743E5EE33AE81B227B1462E",
];

#[derive(Debug, Clone, Serialize)]
pub struct OzipMetadata {
    pub decrypted_size: u64,
    pub key_matched: bool,
    pub inner_magic: Option<String>,
}

fn hex_to_16(hex: &str) -> Result<[u8; 16]> {
    let b = hex.as_bytes();
    if b.len() != 32 {
        bail!("invalid AES-128 key hex length");
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        let hi = (b[i * 2] as char).to_digit(16).context("bad hex")? as u8;
        let lo = (b[i * 2 + 1] as char).to_digit(16).context("bad hex")? as u8;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn decrypt_ecb_blocks(key: &[u8; 16], data: &mut [u8]) -> Result<()> {
    let mut dec = ecb::Decryptor::<Aes128>::new_from_slice(key)
        .map_err(|e| anyhow::anyhow!("AES key init failed: {e}"))?;
    for chunk in data.as_chunks_mut::<16>().0 {
        let block = GenericArray::from_mut_slice(chunk);
        dec.decrypt_block_mut(block);
    }
    Ok(())
}

fn find_ozip_key(sample: &[u8]) -> Option<([u8; 16], String)> {
    if sample.len() < 16 {
        return None;
    }
    for key_hex in OZIP_KEYS {
        let Ok(key) = hex_to_16(key_hex) else {
            continue;
        };
        let mut blk = [0u8; 16];
        blk.copy_from_slice(&sample[..16]);
        if decrypt_ecb_blocks(&key, &mut blk).is_ok()
            && (blk.starts_with(b"PK\x03\x04")
                || blk.starts_with(b"AVB0")
                || blk.starts_with(b"ANDR"))
        {
            let magic = String::from_utf8_lossy(&blk[..4]).into_owned();
            return Some((key, magic));
        }
    }
    None
}

fn parse_ozip_dsize(src: &ImageSource) -> Result<u64> {
    if src.len() < OZIP_PAYLOAD_OFFSET + 16 {
        bail!("image too small to be an OZIP file");
    }
    let mut head = [0u8; 0x20];
    src.read_at(0, &mut head)?;
    if &head[..12] != OZIP_MAGIC {
        bail!("not an OZIP image: missing OPPOENCRYPT! magic");
    }
    let end = head[0x10..0x20].iter().position(|&b| b == 0).unwrap_or(16);
    let s = std::str::from_utf8(&head[0x10..0x10 + end]).context("invalid OZIP size header")?;
    s.trim().parse::<u64>().context("invalid OZIP size integer")
}

pub fn inspect_ozip(src: &ImageSource) -> Result<serde_json::Value> {
    let decrypted_size = parse_ozip_dsize(src)?;
    let mut sample = [0u8; 16];
    src.read_at(OZIP_PAYLOAD_OFFSET, &mut sample)?;
    let matched = find_ozip_key(&sample);
    serde_json::to_value(OzipMetadata {
        decrypted_size,
        key_matched: matched.is_some(),
        inner_magic: matched.map(|(_, m)| m),
    })
    .map_err(Into::into)
}

pub fn unpack_ozip(image_path: &Path, src: &ImageSource, out_dir: &Path) -> Result<()> {
    let mut dsize = parse_ozip_dsize(src)?;
    let mut sample = [0u8; 16];
    src.read_at(OZIP_PAYLOAD_OFFSET, &mut sample)?;
    let (key, inner_magic) =
        find_ozip_key(&sample).ok_or_else(|| anyhow::anyhow!("unknown OZIP encryption key"))?;

    fs::create_dir_all(out_dir)?;
    let dec_zip = out_dir.join("decrypted.zip");
    let mut rf = File::open(image_path)?;
    rf.seek(SeekFrom::Start(OZIP_PAYLOAD_OFFSET))?;
    let mut wf = BufWriter::with_capacity(4 * 1024 * 1024, File::create(&dec_zip)?);

    let mut buf = vec![0u8; 1024 * 1024];
    while dsize > 0 {
        let to_read = (dsize as usize).min(buf.len());
        let aligned = to_read.div_ceil(16) * 16;
        let n = rf.read(&mut buf[..aligned])?;
        if n == 0 {
            break;
        }
        let dec_len = n - (n % 16);
        if dec_len > 0 {
            decrypt_ecb_blocks(&key, &mut buf[..dec_len])?;
        }
        let write_len = n.min(dsize as usize);
        wf.write_all(&buf[..write_len])?;
        dsize -= write_len as u64;
    }
    wf.flush()?;

    if inner_magic.starts_with("PK") {
        let extract_dir = out_dir.join("extracted");
        crate::unzip::run_unzip(&dec_zip, Some(&extract_dir), None, false)?;
    }
    info!(out = %out_dir.display(), inner = %inner_magic, "ozip.unpacked");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ecb::cipher::BlockEncryptMut;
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
    fn ozip_decrypt_roundtrip() {
        let work = temp_work("opreker_ozip_test");
        let zip_path = work.join("inner.zip");
        {
            let mut zw = zip::ZipWriter::new(File::create(&zip_path).unwrap());
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("hello.txt", opts).unwrap();
            zw.write_all(b"ozip-decrypted-ok").unwrap();
            zw.finish().unwrap();
        }
        let plain = fs::read(&zip_path).unwrap();
        let dsize = plain.len();
        let mut padded = plain.clone();
        while !padded.len().is_multiple_of(16) {
            padded.push(0);
        }

        let key = hex_to_16(OZIP_KEYS[0]).unwrap();
        let mut enc = ecb::Encryptor::<Aes128>::new_from_slice(&key).unwrap();
        for chunk in padded.as_chunks_mut::<16>().0 {
            enc.encrypt_block_mut(GenericArray::from_mut_slice(chunk));
        }

        let mut ozip = vec![0u8; OZIP_PAYLOAD_OFFSET as usize + padded.len()];
        ozip[0..12].copy_from_slice(OZIP_MAGIC);
        let dstr = dsize.to_string();
        ozip[0x10..0x10 + dstr.len()].copy_from_slice(dstr.as_bytes());
        ozip[OZIP_PAYLOAD_OFFSET as usize..].copy_from_slice(&padded);

        let ozip_path = work.join("test.ozip");
        fs::write(&ozip_path, &ozip).unwrap();
        let f = File::open(&ozip_path).unwrap();
        let src = ImageSource::open(&f).unwrap();

        let out = work.join("out");
        unpack_ozip(&ozip_path, &src, &out).unwrap();
        assert_eq!(
            fs::read(out.join("extracted/hello.txt")).unwrap(),
            b"ozip-decrypted-ok"
        );
        let _ = fs::remove_dir_all(&work);
    }
}

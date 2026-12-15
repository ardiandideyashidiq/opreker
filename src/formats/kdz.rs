use crate::sparse::{ImageSource, read_u32_le, read_u64_le};
use anyhow::{Context, Result, bail};
use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;
use tracing::info;

pub const KDZ_MAGIC_V0: &[u8; 8] = b"\x28\x05\x00\x00\x34\x31\x25\x80";
pub const KDZ_MAGIC_V1: &[u8; 8] = b"\x18\x05\x00\x00\x32\x79\x44\x50";
pub const KDZ_MAGIC_V2: &[u8; 8] = b"\x28\x05\x00\x00\x24\x38\x22\x25";
pub const DZ_MAGIC: &[u8; 4] = b"\x32\x96\x18\x74";
const DZ_CHUNK_MAGIC: &[u8; 4] = b"\x30\x12\x95\x78";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KdzEntryInfo {
    pub name: String,
    pub length: u64,
    pub offset: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KdzMetadata {
    pub version: u8,
    pub entries: Vec<KdzEntryInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DzChunkInfo {
    pub slice_name: String,
    pub chunk_name: String,
    pub target_size: u32,
    pub data_size: u32,
    pub target_addr: u32,
    pub payload_offset: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DzMetadata {
    pub device: String,
    pub version: String,
    pub chunk_count: u32,
    pub chunks: Vec<DzChunkInfo>,
}

fn cstr(slice: &[u8]) -> String {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).into_owned()
}

pub fn is_kdz_magic(head: &[u8]) -> Option<u8> {
    if head.len() < 8 {
        return None;
    }
    if &head[..8] == KDZ_MAGIC_V0 {
        Some(0)
    } else if &head[..8] == KDZ_MAGIC_V1 {
        Some(1)
    } else if &head[..8] == KDZ_MAGIC_V2 {
        Some(2)
    } else {
        None
    }
}

fn parse_kdz(src: &ImageSource) -> Result<KdzMetadata> {
    let mut head = [0u8; 8];
    src.read_at(0, &mut head)?;
    let version = is_kdz_magic(&head).ok_or_else(|| anyhow::anyhow!("not an LG KDZ image"))?;

    let mut entries = Vec::new();
    let mut pos = 8u64;
    let mut last = false;
    let mut item_buf = [0u8; 272];

    loop {
        if pos + 272 > src.len() {
            bail!("truncated KDZ entry header at {pos}");
        }
        src.read_at(pos, &mut item_buf)?;
        pos += 272;
        let name = cstr(&item_buf[..256]);
        let length = read_u64_le(&item_buf, 256);
        let offset = read_u64_le(&item_buf, 264);
        entries.push(KdzEntryInfo {
            name,
            length,
            offset,
        });

        if last || pos >= src.len() {
            break;
        }
        let mut next = [0u8; 1];
        src.read_at(pos, &mut next)?;
        if next[0] == 0x03 {
            last = true;
            pos += 1;
        } else if next[0] == 0x00 {
            break;
        }
    }

    Ok(KdzMetadata { version, entries })
}

pub fn inspect_kdz(src: &ImageSource) -> Result<serde_json::Value> {
    serde_json::to_value(parse_kdz(src)?).context("failed to serialize KDZ metadata")
}

pub fn unpack_kdz(image_path: &Path, src: &ImageSource, out_dir: &Path) -> Result<()> {
    let meta = parse_kdz(src)?;
    let config_dir = out_dir.join("config");
    fs::create_dir_all(&config_dir)?;
    fs::write(
        config_dir.join("kdz.json"),
        serde_json::to_vec_pretty(&meta)?,
    )?;

    let mut file = File::open(image_path)?;
    let mut buf = vec![0u8; 4 * 1024 * 1024];
    for ent in &meta.entries {
        if ent.offset + ent.length > src.len() {
            bail!("KDZ entry '{}' exceeds image bounds", ent.name);
        }
        let fname = Path::new(&ent.name)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&ent.name);
        file.seek(SeekFrom::Start(ent.offset))?;
        let mut w = BufWriter::with_capacity(1024 * 1024, File::create(out_dir.join(fname))?);
        let mut rem = ent.length;
        while rem > 0 {
            let take = rem.min(buf.len() as u64) as usize;
            file.read_exact(&mut buf[..take])?;
            w.write_all(&buf[..take])?;
            rem -= take as u64;
        }
        w.flush()?;
    }
    info!(entries = meta.entries.len(), out = %out_dir.display(), "kdz.unpacked");
    Ok(())
}

fn parse_dz(src: &ImageSource) -> Result<DzMetadata> {
    if src.len() < 512 {
        bail!("image too small to be an LG DZ file");
    }
    let mut hdr = [0u8; 512];
    src.read_at(0, &mut hdr)?;
    if &hdr[..4] != DZ_MAGIC {
        bail!("not an LG DZ image: missing magic");
    }
    let device = cstr(&hdr[16..48]);
    let version = cstr(&hdr[48..192]);
    let chunk_count = read_u32_le(&hdr, 192);

    let mut chunks = Vec::with_capacity(chunk_count as usize);
    let mut pos = 512u64;
    let mut chdr = [0u8; 512];
    for i in 0..chunk_count {
        if pos + 512 > src.len() {
            bail!("truncated DZ chunk header {i} at {pos}");
        }
        src.read_at(pos, &mut chdr)?;
        if &chdr[..4] != DZ_CHUNK_MAGIC {
            bail!("invalid DZ chunk magic at index {i}");
        }
        let slice_name = cstr(&chdr[4..36]);
        let chunk_name = cstr(&chdr[36..100]);
        let target_size = read_u32_le(&chdr, 100);
        let data_size = read_u32_le(&chdr, 104);
        let target_addr = read_u32_le(&chdr, 124);
        let payload_offset = pos + 512;
        if payload_offset + data_size as u64 > src.len() {
            bail!("DZ chunk {i} payload exceeds file bounds");
        }
        chunks.push(DzChunkInfo {
            slice_name,
            chunk_name,
            target_size,
            data_size,
            target_addr,
            payload_offset,
        });
        pos = payload_offset + data_size as u64;
    }

    Ok(DzMetadata {
        device,
        version,
        chunk_count,
        chunks,
    })
}

pub fn inspect_dz(src: &ImageSource) -> Result<serde_json::Value> {
    serde_json::to_value(parse_dz(src)?).context("failed to serialize DZ metadata")
}

pub fn unpack_dz(image_path: &Path, src: &ImageSource, out_dir: &Path) -> Result<()> {
    let meta = parse_dz(src)?;
    let config_dir = out_dir.join("config");
    fs::create_dir_all(&config_dir)?;
    fs::write(
        config_dir.join("dz.json"),
        serde_json::to_vec_pretty(&meta)?,
    )?;

    let mut file = File::open(image_path)?;
    let mut slice_files: HashMap<String, File> = HashMap::new();
    let mut comp_buf = Vec::new();
    let mut decomp_buf = Vec::new();

    for ch in &meta.chunks {
        file.seek(SeekFrom::Start(ch.payload_offset))?;
        comp_buf.resize(ch.data_size as usize, 0);
        file.read_exact(&mut comp_buf)?;
        decomp_buf.clear();
        let mut dec = ZlibDecoder::new(&comp_buf[..]);
        dec.read_to_end(&mut decomp_buf)
            .with_context(|| format!("failed to decompress DZ chunk {}", ch.chunk_name))?;

        let safe_slice = ch.slice_name.replace(['/', '\\'], "_");
        let out_f = match slice_files.get_mut(&safe_slice) {
            Some(f) => f,
            None => {
                let f = File::create(out_dir.join(format!("{safe_slice}.img")))?;
                slice_files.insert(safe_slice.clone(), f);
                slice_files.get_mut(&safe_slice).unwrap()
            }
        };
        out_f.write_all(&decomp_buf)?;
    }

    info!(
        device = %meta.device,
        slices = slice_files.len(),
        chunks = meta.chunk_count,
        out = %out_dir.display(),
        "dz.unpacked"
    );
    Ok(())
}

pub fn repack_kdz(unpacked_dir: &Path, out_path: &Path) -> Result<()> {
    let meta: KdzMetadata =
        serde_json::from_slice(&fs::read(unpacked_dir.join("config").join("kdz.json"))?)?;
    let magic = match meta.version {
        0 => KDZ_MAGIC_V0,
        1 => KDZ_MAGIC_V1,
        2 => KDZ_MAGIC_V2,
        other => bail!("unsupported KDZ version {other}"),
    };
    let mut entry_paths_and_sizes = Vec::with_capacity(meta.entries.len());
    for entry in &meta.entries {
        let safe_name = entry.name.replace(['/', '\\'], "_");
        let path = unpacked_dir.join(&safe_name);
        let len = fs::metadata(&path)
            .with_context(|| format!("missing KDZ entry {safe_name}"))?
            .len();
        entry_paths_and_sizes.push((path, len));
    }
    let header_len = 8 + meta.entries.len() * 272 + 1;
    let mut cur_off = header_len as u64;
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut w = BufWriter::with_capacity(4 * 1024 * 1024, File::create(out_path)?);
    w.write_all(magic)?;
    for (entry, &(_, len)) in meta.entries.iter().zip(entry_paths_and_sizes.iter()) {
        let mut hdr = [0u8; 272];
        let nb = entry.name.as_bytes();
        let nlen = nb.len().min(256);
        hdr[..nlen].copy_from_slice(&nb[..nlen]);
        hdr[256..264].copy_from_slice(&len.to_le_bytes());
        hdr[264..272].copy_from_slice(&cur_off.to_le_bytes());
        w.write_all(&hdr)?;
        cur_off += len;
    }
    w.write_all(&[0u8])?;
    for (path, _) in &entry_paths_and_sizes {
        let mut f = File::open(path)?;
        std::io::copy(&mut f, &mut w)?;
    }
    w.flush()?;
    info!(out = %out_path.display(), entries = meta.entries.len(), "kdz.repacked");
    Ok(())
}

pub fn repack_dz(unpacked_dir: &Path, out_path: &Path) -> Result<()> {
    use std::io::BufReader;

    let meta: DzMetadata =
        serde_json::from_slice(&fs::read(unpacked_dir.join("config").join("dz.json"))?)?;
    let mut slice_readers: HashMap<String, BufReader<File>> = HashMap::new();
    for ch in &meta.chunks {
        let safe_slice = ch.slice_name.replace(['/', '\\'], "_");
        if let std::collections::hash_map::Entry::Vacant(e) = slice_readers.entry(safe_slice) {
            let f = File::open(unpacked_dir.join(format!("{}.img", e.key())))
                .with_context(|| format!("missing DZ slice {}.img", e.key()))?;
            e.insert(BufReader::with_capacity(256 * 1024, f));
        }
    }

    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut w = BufWriter::with_capacity(4 * 1024 * 1024, File::create(out_path)?);
    let mut hdr = [0u8; 512];
    hdr[0..4].copy_from_slice(DZ_MAGIC);
    let dev_b = meta.device.as_bytes();
    hdr[16..16 + dev_b.len().min(32)].copy_from_slice(&dev_b[..dev_b.len().min(32)]);
    let ver_b = meta.version.as_bytes();
    hdr[48..48 + ver_b.len().min(144)].copy_from_slice(&ver_b[..ver_b.len().min(144)]);
    hdr[192..196].copy_from_slice(&(meta.chunks.len() as u32).to_le_bytes());
    w.write_all(&hdr)?;

    let mut raw_buf = Vec::new();
    for ch in &meta.chunks {
        let safe_slice = ch.slice_name.replace(['/', '\\'], "_");
        let reader = slice_readers.get_mut(&safe_slice).unwrap();
        let want = ch.target_size as usize;
        raw_buf.clear();
        raw_buf.reserve(want);
        reader.take(want as u64).read_to_end(&mut raw_buf)?;

        let mut enc = ZlibEncoder::new(Vec::with_capacity(raw_buf.len()), Compression::default());
        enc.write_all(&raw_buf)?;
        let comp = enc.finish()?;

        let mut chdr = [0u8; 512];
        chdr[0..4].copy_from_slice(DZ_CHUNK_MAGIC);
        let sb = ch.slice_name.as_bytes();
        chdr[4..4 + sb.len().min(32)].copy_from_slice(&sb[..sb.len().min(32)]);
        let cb = ch.chunk_name.as_bytes();
        chdr[36..36 + cb.len().min(64)].copy_from_slice(&cb[..cb.len().min(64)]);
        chdr[100..104].copy_from_slice(&(raw_buf.len() as u32).to_le_bytes());
        chdr[104..108].copy_from_slice(&(comp.len() as u32).to_le_bytes());
        chdr[124..128].copy_from_slice(&ch.target_addr.to_le_bytes());
        w.write_all(&chdr)?;
        w.write_all(&comp)?;
    }
    w.flush()?;
    info!(out = %out_path.display(), chunks = meta.chunks.len(), "dz.repacked");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::ZlibEncoder;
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
    fn kdz_and_dz_inspect_and_unpack() {
        let work = temp_work("opreker_kdz_test");

        // 1. Build DZ
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(b"ANDROID!-dz-boot").unwrap();
        let comp = enc.finish().unwrap();

        let mut dz = vec![0u8; 512 + 512 + comp.len()];
        dz[0..4].copy_from_slice(DZ_MAGIC);
        dz[16..23].copy_from_slice(b"LG-H870");
        dz[192..196].copy_from_slice(&1u32.to_le_bytes());

        dz[512..516].copy_from_slice(DZ_CHUNK_MAGIC);
        dz[516..520].copy_from_slice(b"boot");
        dz[548..554].copy_from_slice(b"boot_a");
        dz[612..616].copy_from_slice(&16u32.to_le_bytes());
        dz[616..620].copy_from_slice(&(comp.len() as u32).to_le_bytes());
        dz[1024..].copy_from_slice(&comp);

        let dz_path = work.join("test.dz");
        fs::write(&dz_path, &dz).unwrap();
        let f_dz = File::open(&dz_path).unwrap();
        let s_dz = ImageSource::open(&f_dz).unwrap();
        let out_dz = work.join("out_dz");
        unpack_dz(&dz_path, &s_dz, &out_dz).unwrap();
        assert_eq!(
            fs::read(out_dz.join("boot.img")).unwrap(),
            b"ANDROID!-dz-boot"
        );

        // 2. Wrap DZ inside KDZ
        let hdr_len = 8 + 272 + 1;
        let mut kdz = vec![0u8; hdr_len + dz.len()];
        kdz[0..8].copy_from_slice(KDZ_MAGIC_V0);
        kdz[8..15].copy_from_slice(b"test.dz");
        kdz[8 + 256..8 + 264].copy_from_slice(&(dz.len() as u64).to_le_bytes());
        kdz[8 + 264..8 + 272].copy_from_slice(&(hdr_len as u64).to_le_bytes());
        kdz[8 + 272] = 0x00;
        kdz[hdr_len..].copy_from_slice(&dz);

        let kdz_path = work.join("test.kdz");
        fs::write(&kdz_path, &kdz).unwrap();
        let f_kdz = File::open(&kdz_path).unwrap();
        let s_kdz = ImageSource::open(&f_kdz).unwrap();
        let out_kdz = work.join("out_kdz");
        unpack_kdz(&kdz_path, &s_kdz, &out_kdz).unwrap();
        assert_eq!(fs::read(out_kdz.join("test.dz")).unwrap(), dz);

        let repacked_dz = work.join("repacked.dz");
        repack_dz(&out_dz, &repacked_dz).unwrap();
        let f_rdz = File::open(&repacked_dz).unwrap();
        let s_rdz = ImageSource::open(&f_rdz).unwrap();
        let verify_dz = work.join("verify_dz");
        unpack_dz(&repacked_dz, &s_rdz, &verify_dz).unwrap();
        assert_eq!(
            fs::read(verify_dz.join("boot.img")).unwrap(),
            b"ANDROID!-dz-boot"
        );

        let repacked_kdz = work.join("repacked.kdz");
        repack_kdz(&out_kdz, &repacked_kdz).unwrap();
        assert_eq!(fs::read(&repacked_kdz).unwrap(), kdz);

        let _ = fs::remove_dir_all(&work);
    }
}

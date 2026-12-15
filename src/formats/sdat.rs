use crate::sparse::ImageSource;
use anyhow::{Context, Result, anyhow, bail};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use tracing::info;

const BLOCK_SIZE: u64 = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
enum TransferCmd {
    New(Vec<(u64, u64)>),
    Zero(Vec<(u64, u64)>),
    Erase(Vec<(u64, u64)>),
}

fn parse_rangeset(spec: &str) -> Result<Vec<(u64, u64)>> {
    let nums: Vec<u64> = spec
        .split(',')
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.parse::<u64>()
                .with_context(|| format!("invalid rangeset integer '{s}'"))
        })
        .collect::<Result<Vec<_>>>()?;
    if nums.is_empty() {
        return Ok(Vec::new());
    }
    let count = nums[0] as usize;
    if nums.len() != count + 1 || !count.is_multiple_of(2) {
        bail!("invalid rangeset '{spec}'");
    }
    let mut ranges = Vec::with_capacity(count / 2);
    for pair in nums[1..].chunks_exact(2) {
        if pair[1] < pair[0] {
            bail!("invalid range {}..{} in '{spec}'", pair[0], pair[1]);
        }
        ranges.push((pair[0], pair[1]));
    }
    Ok(ranges)
}

fn format_rangeset(ranges: &[(u64, u64)]) -> String {
    let mut parts = Vec::with_capacity(1 + ranges.len() * 2);
    parts.push((ranges.len() * 2).to_string());
    for (s, e) in ranges {
        parts.push(s.to_string());
        parts.push(e.to_string());
    }
    parts.join(",")
}

fn parse_transfer_list(text: &str) -> Result<(u32, u64, Vec<TransferCmd>)> {
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.len() < 2 {
        bail!("transfer.list too short");
    }
    let version = lines[0]
        .parse::<u32>()
        .with_context(|| format!("invalid transfer.list version '{}'", lines[0]))?;
    let total_blocks = lines[1]
        .parse::<u64>()
        .with_context(|| format!("invalid total_blocks '{}'", lines[1]))?;

    let mut idx = 2usize;
    if version >= 2 {
        if lines.len() < 4 {
            bail!("transfer.list v{version} missing stash header lines");
        }
        idx = 4;
    }

    let mut cmds = Vec::new();
    for &line in &lines[idx..] {
        let Some((cmd, rest)) = line.split_once(' ') else {
            continue;
        };
        let ranges = parse_rangeset(rest.trim())?;
        match cmd {
            "new" => cmds.push(TransferCmd::New(ranges)),
            "zero" => cmds.push(TransferCmd::Zero(ranges)),
            "erase" => cmds.push(TransferCmd::Erase(ranges)),
            _ => {}
        }
    }
    Ok((version, total_blocks, cmds))
}

fn copy_exact_blocks<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    mut bytes: u64,
    buf: &mut [u8],
) -> Result<()> {
    while bytes > 0 {
        let n = (bytes as usize).min(buf.len());
        reader.read_exact(&mut buf[..n])?;
        writer.write_all(&buf[..n])?;
        bytes -= n as u64;
    }
    Ok(())
}

/// Converts Android OTA `<part>.transfer.list` + `<part>.new.dat[.br]` into a raw `<part>.img`.
pub fn run_sdat2img(
    transfer_list: &Path,
    new_dat: &Path,
    out_opt: Option<&Path>,
) -> Result<PathBuf> {
    let tl_text = fs::read_to_string(transfer_list)
        .with_context(|| format!("failed to read {}", transfer_list.display()))?;
    let (version, total_blocks, cmds) = parse_transfer_list(&tl_text)?;

    let max_end_block = cmds
        .iter()
        .flat_map(|c| match c {
            TransferCmd::New(r) | TransferCmd::Zero(r) | TransferCmd::Erase(r) => r.iter(),
        })
        .map(|&(_, end)| end)
        .max()
        .unwrap_or(0)
        .max(total_blocks);

    let out_path = match out_opt {
        Some(p) => p.to_path_buf(),
        None => {
            let stem = transfer_list
                .file_name()
                .and_then(|s| s.to_str())
                .and_then(|s| s.strip_suffix(".transfer.list"))
                .unwrap_or("system");
            transfer_list
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(format!("{stem}.img"))
        }
    };
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let mut out_file = File::create(&out_path)
        .with_context(|| format!("failed to create {}", out_path.display()))?;
    out_file.set_len(max_end_block * BLOCK_SIZE)?;

    let ext = new_dat
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let is_br = ext == "br";
    let is_xz = ext == "xz";

    let dat_file =
        File::open(new_dat).with_context(|| format!("failed to open {}", new_dat.display()))?;
    let mut reader: Box<dyn Read> = if is_br {
        Box::new(brotli::Decompressor::new(
            BufReader::with_capacity(256 * 1024, dat_file),
            256 * 1024,
        ))
    } else if is_xz {
        Box::new(lzma_rust2::XzReader::new(
            BufReader::with_capacity(256 * 1024, dat_file),
            true,
        ))
    } else {
        Box::new(BufReader::with_capacity(256 * 1024, dat_file))
    };

    let mut written_blocks = 0u64;
    let mut copy_buf = vec![0u8; 256 * 1024];
    for cmd in &cmds {
        if let TransferCmd::New(ranges) = cmd {
            for &(start, end) in ranges {
                let blocks = end - start;
                out_file.seek(SeekFrom::Start(start * BLOCK_SIZE))?;
                copy_exact_blocks(
                    &mut reader,
                    &mut out_file,
                    blocks * BLOCK_SIZE,
                    &mut copy_buf,
                )?;
                written_blocks += blocks;
            }
        }
    }
    out_file.flush()?;
    info!(
        version,
        total_blocks,
        written_blocks,
        br = is_br,
        out = %out_path.display(),
        "sdat2img.complete"
    );
    Ok(out_path)
}

/// Converts a raw (or sparse) `.img` into `<prefix>.transfer.list`, `<prefix>.new.dat[.br]`,
/// and `<prefix>.patch.dat` (Android OTA v4 block image format).
pub fn run_img2sdat(
    image: &Path,
    out_dir_opt: Option<&Path>,
    prefix_opt: Option<&str>,
    compress_br: bool,
    quality: u32,
) -> Result<(PathBuf, PathBuf)> {
    let file = File::open(image).with_context(|| format!("failed to open {}", image.display()))?;
    let src = ImageSource::open(&file)?;
    let total_size = src.len();
    if !total_size.is_multiple_of(BLOCK_SIZE) {
        bail!("image size ({total_size}) is not a multiple of {BLOCK_SIZE}-byte block size");
    }
    let total_blocks = total_size / BLOCK_SIZE;

    let prefix = prefix_opt
        .map(ToString::to_string)
        .or_else(|| {
            image
                .file_stem()
                .and_then(|s| s.to_str())
                .map(ToString::to_string)
        })
        .ok_or_else(|| anyhow!("cannot determine output prefix for {}", image.display()))?;
    let out_dir = out_dir_opt.map(Path::to_path_buf).unwrap_or_else(|| {
        image
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf()
    });
    fs::create_dir_all(&out_dir)?;

    let tl_path = out_dir.join(format!("{prefix}.transfer.list"));
    let dat_path = out_dir.join(if compress_br {
        format!("{prefix}.new.dat.br")
    } else {
        format!("{prefix}.new.dat")
    });
    let patch_path = out_dir.join(format!("{prefix}.patch.dat"));
    fs::write(&patch_path, b"")?;

    let dat_file = File::create(&dat_path)?;
    let mut dat_writer: Box<dyn Write> = if compress_br {
        Box::new(brotli::CompressorWriter::new(
            BufWriter::with_capacity(256 * 1024, dat_file),
            256 * 1024,
            quality.min(11),
            22,
        ))
    } else {
        Box::new(BufWriter::with_capacity(256 * 1024, dat_file))
    };

    let mut new_ranges: Vec<(u64, u64)> = Vec::new();
    let mut zero_ranges: Vec<(u64, u64)> = Vec::new();
    let mut block_buf = [0u8; BLOCK_SIZE as usize];

    for blk in 0..total_blocks {
        src.read_at(blk * BLOCK_SIZE, &mut block_buf)?;
        if block_buf.iter().all(|&b| b == 0) {
            if let Some(last) = zero_ranges.last_mut()
                && last.1 == blk
            {
                last.1 = blk + 1;
            } else {
                zero_ranges.push((blk, blk + 1));
            }
        } else {
            dat_writer.write_all(&block_buf)?;
            if let Some(last) = new_ranges.last_mut()
                && last.1 == blk
            {
                last.1 = blk + 1;
            } else {
                new_ranges.push((blk, blk + 1));
            }
        }
    }
    dat_writer.flush()?;
    drop(dat_writer);

    let mut tl = format!("4\n{total_blocks}\n0\n0\n");
    if !zero_ranges.is_empty() {
        tl.push_str(&format!("erase {}\n", format_rangeset(&zero_ranges)));
    }
    if !new_ranges.is_empty() {
        tl.push_str(&format!("new {}\n", format_rangeset(&new_ranges)));
    }
    if !zero_ranges.is_empty() {
        tl.push_str(&format!("zero {}\n", format_rangeset(&zero_ranges)));
    }
    fs::write(&tl_path, tl)?;

    info!(
        total_blocks,
        br = compress_br,
        transfer_list = %tl_path.display(),
        new_dat = %dat_path.display(),
        "img2sdat.complete"
    );
    Ok((tl_path, dat_path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn img2sdat_and_sdat2img_brotli_roundtrip() {
        let work = std::env::temp_dir().join(format!("opreker_sdat_{}", std::process::id()));
        let _ = fs::remove_dir_all(&work);
        fs::create_dir_all(&work).unwrap();

        let src_img = work.join("system.img");
        let mut data = vec![0u8; (BLOCK_SIZE * 4) as usize];
        data[0..4096].fill(0x11);
        data[8192..12288].fill(0x22);
        fs::write(&src_img, &data).unwrap();

        let (tl, dat_br) = run_img2sdat(&src_img, Some(&work), Some("part"), true, 4).unwrap();
        assert!(dat_br.exists());
        let restored = work.join("restored.img");
        run_sdat2img(&tl, &dat_br, Some(&restored)).unwrap();
        assert_eq!(fs::read(&restored).unwrap(), data);

        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn sdat2img_decompresses_xz_and_raw_dat() {
        let work = crate::util::temp::TempDir::new("opreker_sdat_xz").unwrap();
        let src_img = work.path().join("vendor.img");
        let mut data = vec![0u8; (BLOCK_SIZE * 2) as usize];
        data[0..4096].fill(0xAB);
        fs::write(&src_img, &data).unwrap();

        let (tl, dat_raw) =
            run_img2sdat(&src_img, Some(work.path()), Some("vendor"), false, 0).unwrap();
        let raw_bytes = fs::read(&dat_raw).unwrap();
        let dat_xz = work.path().join("vendor.new.dat.xz");
        let mut xz_out = Vec::new();
        {
            let mut enc =
                lzma_rust2::XzWriter::new(&mut xz_out, lzma_rust2::XzOptions::with_preset(1))
                    .unwrap();
            enc.write_all(&raw_bytes).unwrap();
            enc.finish().unwrap();
        }
        fs::write(&dat_xz, xz_out).unwrap();

        let out_xz = work.path().join("from_xz.img");
        run_sdat2img(&tl, &dat_xz, Some(&out_xz)).unwrap();
        assert_eq!(fs::read(&out_xz).unwrap(), data);
    }
}

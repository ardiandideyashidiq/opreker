use crate::sparse::ImageSource;
use anyhow::{Context, Result, anyhow, bail};
use std::cmp::Ordering;
use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use tracing::info;

#[derive(Debug, Clone, serde::Serialize)]
pub struct MergeReport {
    pub segments_merged: usize,
    pub output_path: PathBuf,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum NatToken {
    Num(u64),
    Text(String),
}

fn natural_sort_key(s: &str) -> Vec<NatToken> {
    let mut tokens = Vec::new();
    let mut chars = s.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_ascii_digit() {
            let mut num = String::new();
            while let Some(&d) = chars.peek() {
                if d.is_ascii_digit() {
                    num.push(d);
                    chars.next();
                } else {
                    break;
                }
            }
            tokens.push(NatToken::Num(num.parse::<u64>().unwrap_or(0)));
        } else {
            let mut text = String::new();
            while let Some(&t) = chars.peek() {
                if !t.is_ascii_digit() {
                    text.push(t.to_ascii_lowercase());
                    chars.next();
                } else {
                    break;
                }
            }
            tokens.push(NatToken::Text(text));
        }
    }
    tokens
}

fn cmp_natural(a: &str, b: &str) -> Ordering {
    let ka = natural_sort_key(a);
    let kb = natural_sort_key(b);
    for (ta, tb) in ka.iter().zip(kb.iter()) {
        let ord = match (ta, tb) {
            (NatToken::Num(na), NatToken::Num(nb)) => na.cmp(nb),
            (NatToken::Text(sa), NatToken::Text(sb)) => sa.cmp(sb),
            (NatToken::Num(_), NatToken::Text(_)) => Ordering::Less,
            (NatToken::Text(_), NatToken::Num(_)) => Ordering::Greater,
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    ka.len().cmp(&kb.len())
}

fn split_segment_name(name: &str) -> Option<(&str, &str)> {
    let (stem, digits) = name.rsplit_once('.')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let lower = stem.to_ascii_lowercase();
    for suffix in ["_sparsechunk", "sparse_chunk", ".chunk", ".img"] {
        if lower.ends_with(suffix) {
            let prefix = &stem[..stem.len() - suffix.len()];
            return Some((prefix, digits));
        }
    }
    None
}

fn write_zeros<W: Write>(writer: &mut W, mut bytes: u64) -> Result<()> {
    static ZEROS: [u8; 65536] = [0u8; 65536];
    while bytes > 0 {
        let n = (bytes as usize).min(ZEROS.len());
        writer.write_all(&ZEROS[..n])?;
        bytes -= n as u64;
    }
    Ok(())
}

fn stream_image_source<W: Write>(path: &Path, writer: &mut W) -> Result<u64> {
    let mut file =
        File::open(path).with_context(|| format!("failed to open segment {}", path.display()))?;
    let src = ImageSource::open(&file)?;
    if src.is_sparse() {
        let total = src.len();
        src.copy_range_to(0, total, writer)?;
        Ok(total)
    } else {
        Ok(io::copy(&mut file, writer)?)
    }
}

/// Merges split super/sparsechunk segments (`super.img.0`, `super_sparsechunk.0`, etc.)
/// into a single raw image in pure Rust.
pub fn run_merge_super(
    target: &Path,
    out_opt: Option<&Path>,
    delete_sources: bool,
) -> Result<MergeReport> {
    let (search_dir, required_prefix) = if target.is_file() {
        let file_name = target
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| anyhow!("invalid segment path {}", target.display()))?;
        let prefix = split_segment_name(file_name)
            .map(|(p, _)| p.to_string())
            .ok_or_else(|| {
                anyhow!(
                    "file '{}' does not match *_sparsechunk.N / *.img.N / *.chunk.N",
                    file_name
                )
            })?;
        let parent = target.parent().unwrap_or_else(|| Path::new("."));
        (parent.to_path_buf(), Some(prefix))
    } else if target.is_dir() {
        (target.to_path_buf(), None)
    } else {
        bail!("target does not exist: {}", target.display());
    };

    let mut segments: Vec<(String, PathBuf)> = Vec::new();
    for entry in fs::read_dir(&search_dir)
        .with_context(|| format!("failed to read directory {}", search_dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some((prefix, _)) = split_segment_name(name) else {
            continue;
        };
        if let Some(req) = &required_prefix
            && prefix != req
        {
            continue;
        }
        segments.push((name.to_string(), path));
    }

    if segments.is_empty() {
        bail!("no split image segments found in {}", search_dir.display());
    }
    segments.sort_by(|(a, _), (b, _)| cmp_natural(a, b));

    let default_name = split_segment_name(&segments[0].0)
        .map(|(prefix, _)| {
            let clean = prefix.trim_end_matches('_');
            if clean.is_empty() {
                "super.img".to_string()
            } else {
                format!("{clean}.img")
            }
        })
        .unwrap_or_else(|| "super.img".to_string());

    let out_path = match out_opt {
        Some(p) if p.is_dir() => p.join(&default_name),
        Some(p) => p.to_path_buf(),
        None => search_dir.join(&default_name),
    };
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let tmp_out = out_path.with_extension("img.merging");
    let mut writer = BufWriter::with_capacity(
        4 * 1024 * 1024,
        File::create(&tmp_out)
            .with_context(|| format!("failed to create {}", tmp_out.display()))?,
    );

    let mut total_bytes = 0u64;
    let pb = crate::util::progress::new_bar(segments.len() as u64, "merge-super");
    for (name, path) in &segments {
        pb.set_message(name.clone());
        let written = stream_image_source(path, &mut writer)?;
        total_bytes += written;
        pb.inc(1);
        info!(segment = %name, bytes = written, "merge_super.segment");
    }
    pb.finish_and_clear();
    writer.flush()?;
    drop(writer);
    fs::rename(&tmp_out, &out_path)?;

    if delete_sources {
        for (_, path) in &segments {
            if *path != out_path {
                fs::remove_file(path)
                    .with_context(|| format!("failed to remove segment {}", path.display()))?;
            }
        }
    }

    let report = MergeReport {
        segments_merged: segments.len(),
        output_path: out_path,
        total_bytes,
    };
    info!(
        segments = report.segments_merged,
        total_bytes = report.total_bytes,
        out = %report.output_path.display(),
        "merge_super.complete"
    );
    Ok(report)
}

#[derive(Debug, Clone)]
struct RawProgramEntry {
    filename: String,
    file_sector_offset: u64,
    start_sector: u64,
    num_partition_sectors: u64,
    sector_size: u64,
}

fn parse_xml_attr(tag: &str, key: &str) -> Option<String> {
    let mut rest = tag;
    while let Some(pos) = rest.find(key) {
        let before_ok = pos == 0
            || rest.as_bytes()[pos - 1].is_ascii_whitespace()
            || rest.as_bytes()[pos - 1] == b'<';
        let after = &rest[pos + key.len()..];
        if before_ok {
            let after_ws = after.trim_start();
            if let Some(val_start) = after_ws.strip_prefix('=') {
                let val_start = val_start.trim_start();
                if let Some(quote) = val_start.chars().next()
                    && (quote == '"' || quote == '\'')
                {
                    let inner = &val_start[1..];
                    if let Some(end) = inner.find(quote) {
                        return Some(inner[..end].to_string());
                    }
                }
            }
        }
        rest = &rest[pos + key.len()..];
    }
    None
}

fn parse_rawprogram_entries(xml_text: &str) -> Vec<RawProgramEntry> {
    let mut entries = Vec::new();
    let mut rest = xml_text;
    while let Some(start) = rest.find("<program") {
        let tag_tail = &rest[start..];
        let Some(end) = tag_tail.find('>') else {
            break;
        };
        let tag = &tag_tail[..=end];
        rest = &tag_tail[end + 1..];

        let Some(filename) = parse_xml_attr(tag, "filename") else {
            continue;
        };
        if filename.is_empty() {
            continue;
        }
        let file_sector_offset = parse_xml_attr(tag, "file_sector_offset")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let start_sector = parse_xml_attr(tag, "start_sector")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let num_partition_sectors = parse_xml_attr(tag, "num_partition_sectors")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let sector_size = parse_xml_attr(tag, "SECTOR_SIZE_IN_BYTES")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(512);

        entries.push(RawProgramEntry {
            filename,
            file_sector_offset,
            start_sector,
            num_partition_sectors,
            sector_size,
        });
    }
    entries
}

fn qcom_part_index(filename: &str, partition: &str) -> Option<u64> {
    let prefix = format!("{partition}_");
    let rest = filename.strip_prefix(&prefix)?;
    let num_str = rest.split('.').next()?;
    num_str.parse::<u64>().ok()
}

fn detect_ext4_total_sectors(path: &Path, sector_size: u64) -> Result<Option<u64>> {
    let file = File::open(path)?;
    let src = ImageSource::open(&file)?;
    if src.len() < 2048 {
        return Ok(None);
    }
    let mut hdr = [0u8; 2048];
    src.read_at(0, &mut hdr)?;
    let magic = u16::from_le_bytes([hdr[1080], hdr[1081]]);
    if magic != 0xEF53 {
        return Ok(None);
    }
    let total_blocks = u32::from_le_bytes(hdr[1028..1032].try_into().unwrap()) as u64;
    let log_block_size = u32::from_le_bytes(hdr[1048..1052].try_into().unwrap());
    let block_size = 1024u64.checked_shl(log_block_size).unwrap_or(4096);
    let total_size = total_blocks.saturating_mul(block_size);
    Ok(Some(total_size / sector_size.max(1)))
}

/// Merges Qualcomm split partition images (`<partition>_1.img`, `<partition>_2.img`, ...)
/// referenced by a `rawprogram*.xml` file into `<partition>.img`.
pub fn run_merge_qcom(
    xml_path: &Path,
    partition: &str,
    out_opt: Option<&Path>,
) -> Result<MergeReport> {
    let xml_text = fs::read_to_string(xml_path)
        .with_context(|| format!("failed to read {}", xml_path.display()))?;
    let base_dir = xml_path.parent().unwrap_or_else(|| Path::new("."));

    let mut matched: Vec<(u64, usize, RawProgramEntry)> = parse_rawprogram_entries(&xml_text)
        .into_iter()
        .enumerate()
        .filter_map(|(idx, e)| {
            let part_idx = qcom_part_index(&e.filename, partition)?;
            Some((part_idx, idx, e))
        })
        .collect();

    if matched.is_empty() {
        bail!(
            "no matching '{partition}_*.img' entries found in {}",
            xml_path.display()
        );
    }
    matched.sort_by_key(|(part_idx, idx, _)| (*part_idx, *idx));

    let out_path = match out_opt {
        Some(p) if p.is_dir() => p.join(format!("{partition}.img")),
        Some(p) => p.to_path_buf(),
        None => base_dir.join(format!("{partition}.img")),
    };
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let tmp_out = out_path.with_extension("img.merging");
    let mut writer = BufWriter::with_capacity(
        4 * 1024 * 1024,
        File::create(&tmp_out)
            .with_context(|| format!("failed to create {}", tmp_out.display()))?,
    );

    let mut cur_pos_sector = 0u64;
    let mut base_sector = 0u64;
    let mut sector_size = 512u64;
    let mut ext4_total_sectors: Option<u64> = None;
    let mut total_bytes = 0u64;

    for (i, (_, _, entry)) in matched.iter().enumerate() {
        let part_path = base_dir.join(&entry.filename);
        if !part_path.is_file() {
            bail!("missing Qualcomm part file {}", part_path.display());
        }
        if i == 0 {
            base_sector = entry.start_sector;
            sector_size = entry.sector_size.max(1);
            ext4_total_sectors = detect_ext4_total_sectors(&part_path, sector_size)?;
        }

        let gap_sectors = if cur_pos_sector > 0 && cur_pos_sector < entry.start_sector {
            entry.start_sector - cur_pos_sector
        } else {
            0
        };
        let fill_sectors = gap_sectors + entry.file_sector_offset;
        if fill_sectors > 0 {
            let fill_bytes = fill_sectors * sector_size;
            write_zeros(&mut writer, fill_bytes)?;
            total_bytes += fill_bytes;
        }

        let written = stream_image_source(&part_path, &mut writer)?;
        total_bytes += written;
        cur_pos_sector = entry.start_sector + entry.num_partition_sectors;
        info!(file = %entry.filename, bytes = written, "merge_qcom.part");
    }

    if let Some(total_sectors) = ext4_total_sectors {
        let expected_end = base_sector.saturating_add(total_sectors);
        if expected_end > cur_pos_sector {
            let tail_bytes = (expected_end - cur_pos_sector) * sector_size;
            write_zeros(&mut writer, tail_bytes)?;
            total_bytes += tail_bytes;
        }
    }

    writer.flush()?;
    drop(writer);
    fs::rename(&tmp_out, &out_path)?;

    let report = MergeReport {
        segments_merged: matched.len(),
        output_path: out_path,
        total_bytes,
    };
    info!(
        parts = report.segments_merged,
        total_bytes = report.total_bytes,
        out = %report.output_path.display(),
        "merge_qcom.complete"
    );
    Ok(report)
}

/// Trims trailing zero bytes from a raw image file in place, optionally aligning up to `align`.
pub fn run_trim_raw(image: &Path, align: u64) -> Result<(u64, u64)> {
    use std::io::{Read, Seek, SeekFrom};

    let mut file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(image)
        .with_context(|| format!("failed to open {} for trimming", image.display()))?;
    let orig_size = file.metadata()?.len();
    let mut pos = orig_size;
    let mut buf = vec![0u8; 1024 * 1024];

    while pos > 0 {
        let chunk_len = (pos as usize).min(buf.len());
        let start = pos - chunk_len as u64;
        file.seek(SeekFrom::Start(start))?;
        file.read_exact(&mut buf[..chunk_len])?;
        if let Some(last_nz) = buf[..chunk_len].iter().rposition(|&b| b != 0) {
            pos = start + last_nz as u64 + 1;
            break;
        }
        pos = start;
    }

    let align = align.max(1);
    let new_size = if pos == 0 {
        0
    } else {
        pos.div_ceil(align).saturating_mul(align).min(orig_size)
    };
    if new_size < orig_size {
        file.set_len(new_size)?;
    }
    info!(
        image = %image.display(),
        orig_size,
        new_size,
        saved = orig_size.saturating_sub(new_size),
        "trim_raw.complete"
    );
    Ok((orig_size, new_size))
}

const TRANSSION_PARTITIONS: &[&str] = &[
    "tr_carrier",
    "tr_company",
    "tr_mi",
    "tr_preload",
    "tr_product",
    "tr_region",
    "tr_theme",
];

#[derive(Debug, Clone, serde::Serialize)]
pub struct MergeTranssionReport {
    pub target: PathBuf,
    pub merged_partitions: Vec<String>,
    pub files_copied: usize,
    pub imports_added: usize,
    pub fs_config_merged: usize,
    pub file_contexts_merged: usize,
}

fn copy_tree_recursive(src: &Path, dst: &Path) -> Result<usize> {
    fs::create_dir_all(dst)?;
    let mut copied = 0usize;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let path = entry.path();
        let target = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            let link_target = fs::read_link(&path)?;
            let _ = fs::remove_file(&target);
            #[cfg(unix)]
            std::os::unix::fs::symlink(&link_target, &target)?;
            copied += 1;
        } else if meta.is_dir() {
            copied += copy_tree_recursive(&path, &target)?;
        } else if meta.is_file() {
            fs::copy(&path, &target)?;
            copied += 1;
        }
    }
    Ok(copied)
}

fn append_unique_line(file_path: &Path, line: &str) -> Result<bool> {
    let existing = if file_path.is_file() {
        fs::read_to_string(file_path)?
    } else {
        String::new()
    };
    if existing.lines().any(|l| l.trim() == line.trim()) {
        return Ok(false);
    }
    if let Some(parent) = file_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut out = existing;
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(line);
    out.push('\n');
    fs::write(file_path, out)?;
    Ok(true)
}

fn merge_config_lines(
    src_files: &[PathBuf],
    dst_file: &Path,
    part: &str,
    is_file_contexts: bool,
) -> Result<usize> {
    let mut existing_lines: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut out = if dst_file.is_file() {
        let s = fs::read_to_string(dst_file)?;
        for l in s.lines() {
            let t = l.trim();
            if !t.is_empty() {
                existing_lines.insert(t.to_string());
            }
        }
        s
    } else {
        String::new()
    };
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }

    let mut added = 0usize;
    for src in src_files {
        if !src.is_file() {
            continue;
        }
        let content = fs::read_to_string(src)?;
        for raw in content.lines() {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let normalized = if is_file_contexts {
                if trimmed.starts_with(&format!("/{part}/"))
                    || trimmed == format!("/{part}")
                    || !trimmed.starts_with('/')
                {
                    trimmed.to_string()
                } else {
                    format!("/{part}{trimmed}")
                }
            } else if trimmed.starts_with(&format!("{part}/")) || trimmed.starts_with('/') {
                trimmed.to_string()
            } else {
                format!("{part}/{trimmed}")
            };

            if existing_lines.insert(normalized.clone()) {
                out.push_str(&normalized);
                out.push('\n');
                added += 1;
            }
        }
    }

    if added > 0 {
        if let Some(parent) = dst_file.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(dst_file, out)?;
    }
    Ok(added)
}

/// Merge Transsion `tr_*` partitions (`tr_carrier`, `tr_company`, `tr_mi`, `tr_preload`,
/// `tr_product`, `tr_region`, `tr_theme`) into `system/`, append `import /tr_<name>/etc/build.prop`
/// to `system/system/build.prop` (or `system/build.prop`), and merge `fs_config` / `file_contexts`.
pub fn merge_transsion(dir: &Path) -> Result<MergeTranssionReport> {
    if !dir.is_dir() {
        bail!("target {} is not a directory", dir.display());
    }
    let system_dir = dir.join("system");
    fs::create_dir_all(&system_dir)?;

    let build_prop_target = if system_dir.join("system").join("build.prop").is_file()
        || system_dir.join("system").is_dir()
    {
        system_dir.join("system").join("build.prop")
    } else {
        system_dir.join("build.prop")
    };

    let config_dir = dir.join("config");
    let dst_fs_config = config_dir.join("system_fs_config");
    let dst_file_contexts = config_dir.join("system_file_contexts");

    let mut merged_partitions = Vec::new();
    let mut files_copied = 0usize;
    let mut imports_added = 0usize;
    let mut fs_config_merged = 0usize;
    let mut file_contexts_merged = 0usize;

    for &part in TRANSSION_PARTITIONS {
        let candidate = dir.join(part);
        let src_part = if candidate.join(part).is_dir() {
            candidate.join(part)
        } else if candidate.is_dir() {
            candidate
        } else {
            continue;
        };

        let dst_part = system_dir.join(part);
        let copied = copy_tree_recursive(&src_part, &dst_part)?;
        files_copied += copied;

        let import_line = format!("import /{part}/etc/build.prop");
        if append_unique_line(&build_prop_target, &import_line)? {
            imports_added += 1;
        }

        fs_config_merged += merge_config_lines(
            &[
                config_dir.join(format!("{part}_fs_config")),
                src_part.join("fs_config"),
            ],
            &dst_fs_config,
            part,
            false,
        )?;
        file_contexts_merged += merge_config_lines(
            &[
                config_dir.join(format!("{part}_file_contexts")),
                src_part.join("file_contexts"),
            ],
            &dst_file_contexts,
            part,
            true,
        )?;

        info!(
            partition = part,
            files_copied = copied,
            "merge_transsion.partition.done"
        );
        merged_partitions.push(part.to_string());
    }

    if merged_partitions.is_empty() {
        bail!(
            "no Transsion tr_* partition directories found under {}",
            dir.display()
        );
    }

    Ok(MergeTranssionReport {
        target: system_dir,
        merged_partitions,
        files_copied,
        imports_added,
        fs_config_merged,
        file_contexts_merged,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn natural_sort_orders_numeric_suffixes_correctly() {
        let mut names = vec!["super.img.10", "super.img.2", "super.img.0", "super.img.1"];
        names.sort_by(|a, b| cmp_natural(a, b));
        assert_eq!(
            names,
            vec!["super.img.0", "super.img.1", "super.img.2", "super.img.10"]
        );
    }

    #[test]
    fn merge_super_combines_split_raw_segments() {
        let work = std::env::temp_dir().join(format!("opreker_merge_super_{}", std::process::id()));
        let _ = fs::remove_dir_all(&work);
        fs::create_dir_all(&work).unwrap();
        fs::write(work.join("super.img.0"), b"HELLO_").unwrap();
        fs::write(work.join("super.img.1"), b"SUPER_").unwrap();
        fs::write(work.join("super.img.2"), b"WORLD").unwrap();

        let report = run_merge_super(&work, None, true).unwrap();
        assert_eq!(report.segments_merged, 3);
        assert_eq!(fs::read(&report.output_path).unwrap(), b"HELLO_SUPER_WORLD");
        assert!(!work.join("super.img.0").exists());

        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn merge_qcom_fills_sector_gaps_from_rawprogram_xml() {
        let work = std::env::temp_dir().join(format!("opreker_merge_qcom_{}", std::process::id()));
        let _ = fs::remove_dir_all(&work);
        fs::create_dir_all(&work).unwrap();

        let xml = r#"<?xml version="1.0" ?>
<data>
  <program SECTOR_SIZE_IN_BYTES="512" file_sector_offset="0" filename="userdata_1.img" num_partition_sectors="1" start_sector="100" />
  <program SECTOR_SIZE_IN_BYTES="512" file_sector_offset="0" filename="userdata_2.img" num_partition_sectors="1" start_sector="102" />
</data>"#;
        fs::write(work.join("rawprogram0.xml"), xml).unwrap();
        fs::write(work.join("userdata_1.img"), vec![0xAAu8; 512]).unwrap();
        fs::write(work.join("userdata_2.img"), vec![0xBBu8; 512]).unwrap();

        let report = run_merge_qcom(&work.join("rawprogram0.xml"), "userdata", None).unwrap();
        assert_eq!(report.segments_merged, 2);
        let merged = fs::read(&report.output_path).unwrap();
        assert_eq!(merged.len(), 1536);
        assert!(merged[..512].iter().all(|&b| b == 0xAA));
        assert!(merged[512..1024].iter().all(|&b| b == 0x00));
        assert!(merged[1024..1536].iter().all(|&b| b == 0xBB));

        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn trim_raw_removes_trailing_zeros_with_alignment() {
        let work = std::env::temp_dir().join(format!("opreker_trim_{}", std::process::id()));
        let _ = fs::remove_dir_all(&work);
        fs::create_dir_all(&work).unwrap();
        let img = work.join("test.img");
        let mut data = vec![0x5Au8; 5000];
        data.resize(16384, 0);
        fs::write(&img, data).unwrap();

        let (orig, trimmed) = run_trim_raw(&img, 4096).unwrap();
        assert_eq!(orig, 16384);
        assert_eq!(trimmed, 8192);
        assert_eq!(fs::metadata(&img).unwrap().len(), 8192);

        let (orig2, trimmed2) = run_trim_raw(&img, 1).unwrap();
        assert_eq!(orig2, 8192);
        assert_eq!(trimmed2, 5000);

        let _ = fs::remove_dir_all(&work);
    }
}

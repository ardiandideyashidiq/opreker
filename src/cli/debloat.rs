use crate::erofs::ErofsVolume;
use crate::erofs_build::{ErofsBuildEntry, ErofsPayload, build_erofs_image};
use crate::format::ImageKind;
use crate::lp::PartitionReader;
use crate::sparse::ImageSource;
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;
use tracing::info;

const S_IFMT: u16 = 0o170000;
const S_IFREG: u16 = 0o100000;

fn normalize_remove_path(raw: &str) -> Result<String> {
    let path = raw.trim().trim_matches('/');
    if path.is_empty() || path == "." {
        bail!("cannot remove the filesystem root");
    }
    if path
        .split('/')
        .any(|part| part == ".." || part == "." || part.is_empty())
    {
        bail!("invalid removal path '{raw}'");
    }
    Ok(path.to_string())
}

fn parse_size(raw: &str) -> Result<u64> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        bail!("target size cannot be empty");
    }
    let (num_str, unit) = if let Some(v) = trimmed.strip_suffix("tib") {
        (v, 1024u64.pow(4))
    } else if let Some(v) = trimmed.strip_suffix("tb") {
        (v, 1024u64.pow(4))
    } else if let Some(v) = trimmed.strip_suffix('t') {
        (v, 1024u64.pow(4))
    } else if let Some(v) = trimmed.strip_suffix("gib") {
        (v, 1024u64.pow(3))
    } else if let Some(v) = trimmed.strip_suffix("gb") {
        (v, 1024u64.pow(3))
    } else if let Some(v) = trimmed.strip_suffix('g') {
        (v, 1024u64.pow(3))
    } else if let Some(v) = trimmed.strip_suffix("mib") {
        (v, 1024u64.pow(2))
    } else if let Some(v) = trimmed.strip_suffix("mb") {
        (v, 1024u64.pow(2))
    } else if let Some(v) = trimmed.strip_suffix('m') {
        (v, 1024u64.pow(2))
    } else if let Some(v) = trimmed.strip_suffix("kib") {
        (v, 1024u64)
    } else if let Some(v) = trimmed.strip_suffix("kb") {
        (v, 1024u64)
    } else if let Some(v) = trimmed.strip_suffix('k') {
        (v, 1024u64)
    } else if let Some(v) = trimmed.strip_suffix('b') {
        (v, 1u64)
    } else {
        (trimmed.as_str(), 1u64)
    };
    let value: f64 = num_str
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid target size '{raw}'"))?;
    if !value.is_finite() || value <= 0.0 {
        bail!("target size must be positive: '{raw}'");
    }
    let bytes = (value * unit as f64).round();
    if bytes >= u64::MAX as f64 {
        bail!("target size is too large: '{raw}'");
    }
    Ok(bytes as u64)
}

fn is_apk_path(path: &str) -> bool {
    path.to_ascii_lowercase().ends_with(".apk")
}

struct ApkChoice {
    path: String,
    size: u64,
    selected: bool,
}

struct RawTerminal {
    original: libc::termios,
}

impl RawTerminal {
    fn enter() -> Result<Self> {
        let mut original = unsafe { std::mem::zeroed::<libc::termios>() };
        let rc = unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut original) };
        if rc != 0 {
            bail!("failed to read terminal settings");
        }
        let mut raw = original;
        unsafe { libc::cfmakeraw(&mut raw) };
        let rc = unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &raw) };
        if rc != 0 {
            bail!("failed to enter raw terminal mode");
        }
        let mut out = std::io::stdout();
        let _ = out.write_all(b"\x1b[?1049h\x1b[?25l");
        let _ = out.flush();
        Ok(Self { original })
    }
}

impl Drop for RawTerminal {
    fn drop(&mut self) {
        let mut out = std::io::stdout();
        let _ = out.write_all(b"\x1b[?25h\x1b[?1049l");
        let _ = out.flush();
        unsafe {
            libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &self.original);
        }
    }
}

enum Key {
    Up,
    Down,
    PageUp,
    PageDown,
    Home,
    End,
    Toggle,
    Done,
    Cancel,
}

fn poll_stdin(timeout_ms: i32) -> bool {
    let mut fds = libc::pollfd {
        fd: libc::STDIN_FILENO,
        events: libc::POLLIN,
        revents: 0,
    };
    unsafe { libc::poll(&mut fds, 1, timeout_ms) > 0 }
}

fn read_stdin_byte() -> Result<u8> {
    let mut byte = 0u8;
    let n = unsafe { libc::read(libc::STDIN_FILENO, (&raw mut byte).cast(), 1) };
    if n == 1 {
        Ok(byte)
    } else {
        bail!("failed to read keyboard input");
    }
}

fn read_key() -> Result<Key> {
    let b = read_stdin_byte()?;
    Ok(match b {
        b'k' => Key::Up,
        b'j' => Key::Down,
        b' ' => Key::Toggle,
        b'\r' | b'\n' | b'd' | b'D' => Key::Done,
        b'q' | b'Q' | 3 => Key::Cancel,
        0x1b => {
            if !poll_stdin(30) {
                Key::Cancel
            } else if read_stdin_byte()? == b'[' && poll_stdin(30) {
                match read_stdin_byte()? {
                    b'A' => Key::Up,
                    b'B' => Key::Down,
                    b'H' => Key::Home,
                    b'F' => Key::End,
                    b'5' => {
                        if poll_stdin(30) {
                            let _ = read_stdin_byte()?;
                        }
                        Key::PageUp
                    }
                    b'6' => {
                        if poll_stdin(30) {
                            let _ = read_stdin_byte()?;
                        }
                        Key::PageDown
                    }
                    _ => Key::Up,
                }
            } else {
                Key::Cancel
            }
        }
        _ => Key::Up,
    })
}

fn terminal_size() -> (usize, usize) {
    let mut ws = unsafe { std::mem::zeroed::<libc::winsize>() };
    let rc = unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) };
    if rc == 0 && ws.ws_row > 0 && ws.ws_col > 0 {
        (ws.ws_col as usize, ws.ws_row as usize)
    } else {
        (80, 24)
    }
}

fn progress_bar(selected: u64, target: u64, width: usize) -> String {
    let ratio = if target == 0 {
        1.0
    } else {
        (selected as f64 / target as f64).min(1.0)
    };
    let filled = ((ratio * width as f64).round() as usize).min(width);
    format!("[{}{}]", "#".repeat(filled), "-".repeat(width - filled))
}

fn interactive_select_apks(
    image: &Path,
    manifests: &[crate::erofs::FileManifestEntry],
    target_bytes: u64,
) -> Result<Option<Vec<String>>> {
    if unsafe { libc::isatty(libc::STDIN_FILENO) == 0 || libc::isatty(libc::STDOUT_FILENO) == 0 } {
        bail!("--target-size requires an interactive terminal (TTY)");
    }
    let mut choices: Vec<ApkChoice> = manifests
        .iter()
        .filter(|m| (m.mode & S_IFMT) == S_IFREG && is_apk_path(&m.path))
        .map(|m| ApkChoice {
            path: m.path.clone(),
            size: m.size,
            selected: false,
        })
        .collect();
    if choices.is_empty() {
        bail!("no APK files found in {}", image.display());
    }
    choices.sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.path.cmp(&b.path)));

    let _terminal = RawTerminal::enter()?;
    let mut cursor = 0usize;
    let mut scroll = 0usize;
    let mut selected_bytes = 0u64;
    let mut selected_count = 0usize;
    let mut message = String::from("Select APKs to remove, then press Enter.");

    loop {
        let (cols, rows) = terminal_size();
        let fixed_lines = 7usize;
        let page = rows.saturating_sub(fixed_lines).max(3).min(choices.len());
        if cursor < scroll {
            scroll = cursor;
        } else if cursor >= scroll + page {
            scroll = cursor + 1 - page;
        }
        if scroll + page > choices.len() {
            scroll = choices.len().saturating_sub(page);
        }

        let mut frame = String::with_capacity(rows * cols.min(160));
        frame.push_str("\x1b[H\x1b[2J");
        frame.push_str(&format!(
            "Debloat  {}    Target: {}\r\n",
            image.display(),
            format_bytes(target_bytes)
        ));
        let status = if selected_bytes >= target_bytes {
            "\x1b[32mTARGET REACHED\x1b[0m"
        } else {
            "target not reached"
        };
        frame.push_str(&format!(
            "Selected: {} ({} APK)  {}  {}\r\n",
            format_bytes(selected_bytes),
            selected_count,
            progress_bar(selected_bytes, target_bytes, 24),
            status
        ));
        frame.push_str(
            "------------------------------------------------------------------------\r\n",
        );
        let end = (scroll + page).min(choices.len());
        for (idx, choice) in choices.iter().enumerate().take(end).skip(scroll) {
            let mark = if choice.selected { "[x]" } else { "[ ]" };
            let cursor_mark = if idx == cursor { ">" } else { " " };
            let prefix = format!(
                "{} {} {:>10}  ",
                cursor_mark,
                mark,
                format_bytes(choice.size)
            );
            let reserved = prefix.chars().count() + 1;
            let max_path = cols.saturating_sub(reserved).max(8);
            let path = if choice.path.chars().count() > max_path {
                let tail: String = choice
                    .path
                    .chars()
                    .rev()
                    .take(max_path.saturating_sub(1))
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect();
                format!("…{tail}")
            } else {
                choice.path.clone()
            };
            if idx == cursor {
                frame.push_str("\x1b[7m");
            }
            frame.push_str(&format!("{prefix}{path}"));
            if idx == cursor {
                frame.push_str("\x1b[0m");
            }
            frame.push_str("\r\n");
        }
        for _ in end..(scroll + page) {
            frame.push_str("\r\n");
        }
        frame.push_str(
            "------------------------------------------------------------------------\r\n",
        );
        frame.push_str(&format!("{message}\r\n"));
        frame.push_str("↑/↓ move  PgUp/PgDn page  Space toggle  Enter done  q cancel\r\n");
        let mut out = std::io::stdout();
        out.write_all(frame.as_bytes())?;
        out.flush()?;

        match read_key()? {
            Key::Up => {
                cursor = cursor.saturating_sub(1);
                message = "Select APKs to remove, then press Enter.".into();
            }
            Key::Down => {
                cursor = (cursor + 1).min(choices.len() - 1);
                message = "Select APKs to remove, then press Enter.".into();
            }
            Key::PageUp => {
                cursor = cursor.saturating_sub(page);
                message = "Select APKs to remove, then press Enter.".into();
            }
            Key::PageDown => {
                cursor = (cursor + page).min(choices.len() - 1);
                message = "Select APKs to remove, then press Enter.".into();
            }
            Key::Home => {
                cursor = 0;
                message = "Select APKs to remove, then press Enter.".into();
            }
            Key::End => {
                cursor = choices.len() - 1;
                message = "Select APKs to remove, then press Enter.".into();
            }
            Key::Toggle => {
                let choice = &mut choices[cursor];
                if choice.selected {
                    choice.selected = false;
                    selected_bytes = selected_bytes.saturating_sub(choice.size);
                    selected_count -= 1;
                } else {
                    choice.selected = true;
                    selected_bytes += choice.size;
                    selected_count += 1;
                }
                if selected_bytes >= target_bytes {
                    message = format!(
                        "Target reached ({} selected). Press Enter to create output.",
                        format_bytes(selected_bytes)
                    );
                } else {
                    message = format!(
                        "{} more needed. Select APKs, then press Enter.",
                        format_bytes(target_bytes - selected_bytes)
                    );
                }
            }
            Key::Done => {
                if selected_count == 0 {
                    message = "Select at least one APK with Space first.".into();
                    continue;
                }
                return Ok(Some(
                    choices
                        .into_iter()
                        .filter(|c| c.selected)
                        .map(|c| c.path)
                        .collect(),
                ));
            }
            Key::Cancel => return Ok(None),
        }
    }
}

/// Debloat a raw EROFS image by removing selected paths and rebuilding directory
/// metadata while copying retained payload blocks verbatim (no full unpack and
/// no decompression/recompression of retained files).
#[allow(clippy::too_many_arguments)]
pub fn debloat_erofs_image(
    image: &Path,
    out_opt: Option<&Path>,
    remove: &[String],
    dry_run: bool,
    list: bool,
    top: usize,
    target_size: Option<&str>,
    dump: &[String],
) -> Result<Value> {
    let t0 = Instant::now();
    let file = File::open(image).with_context(|| format!("failed to open {}", image.display()))?;
    let src = ImageSource::open(&file)?;
    let kind = crate::format::detect_kind(&src)?;
    if kind != ImageKind::Erofs {
        bail!(
            "debloat expects an EROFS image, got {} for {}",
            kind.as_str(),
            image.display()
        );
    }
    let reader = PartitionReader::from_whole_image(&src);
    let vol = ErofsVolume::open(&reader)?;
    let manifests = vol.scan_manifests()?;

    if list {
        let mut files: Vec<_> = manifests
            .iter()
            .filter(|m| (m.mode & S_IFMT) == S_IFREG)
            .map(|m| (m.size, m.path.clone()))
            .collect();
        files.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        let limit = top.max(1);
        files.truncate(limit);
        let total: u64 = manifests
            .iter()
            .filter(|m| (m.mode & S_IFMT) == S_IFREG)
            .map(|m| m.size)
            .sum();
        return Ok(json!({
            "mode": "list",
            "image": image.display().to_string(),
            "entries": manifests.len(),
            "total_file_bytes": total,
            "largest": files.into_iter().map(|(size, path)| json!({"path": path, "size": size})).collect::<Vec<_>>(),
        }));
    }

    if !dump.is_empty() {
        if !remove.is_empty() || target_size.is_some() {
            bail!("--dump cannot be combined with --remove or --target-size");
        }
        let patterns: Vec<String> = dump
            .iter()
            .flat_map(|raw| raw.split(','))
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(|part| part.trim_matches('/').to_string())
            .filter(|part| !part.is_empty())
            .collect();
        if patterns.is_empty() {
            bail!("no paths given to --dump");
        }
        let mut selected: Vec<&crate::erofs::FileManifestEntry> = Vec::new();
        for pattern in &patterns {
            let mut matched = 0usize;
            for manifest in &manifests {
                let ftype = manifest.mode & S_IFMT;
                if ftype != S_IFREG {
                    continue;
                }
                if manifest.path == *pattern || manifest.path.starts_with(&format!("{pattern}/")) {
                    matched += 1;
                    if !selected.iter().any(|m| m.path == manifest.path) {
                        selected.push(manifest);
                    }
                }
            }
            if matched == 0 {
                bail!("path not found (or not a regular file/directory): {pattern}");
            }
        }
        let single_exact_file =
            patterns.len() == 1 && selected.len() == 1 && selected[0].path == patterns[0];
        let mut jobs: Vec<(&crate::erofs::FileManifestEntry, PathBuf)> =
            Vec::with_capacity(selected.len());
        if single_exact_file {
            let target = match out_opt {
                Some(path) if path.is_dir() => {
                    path.join(Path::new(&selected[0].path).file_name().unwrap_or_default())
                }
                Some(path) => path.to_path_buf(),
                None => PathBuf::from(Path::new(&selected[0].path).file_name().unwrap_or_default()),
            };
            jobs.push((selected[0], target));
        } else {
            let root = out_opt.unwrap_or_else(|| Path::new("."));
            for manifest in selected {
                let target = root.join(&manifest.path);
                jobs.push((manifest, target));
            }
        }
        if !dry_run {
            for (manifest, target) in &jobs {
                if target.exists() {
                    let a = fs::canonicalize(image)?;
                    let b = fs::canonicalize(target)?;
                    if a == b {
                        bail!(
                            "dump target must differ from input image: {}",
                            image.display()
                        );
                    }
                }
                let size = vol.extract_file_by_nid(manifest.nid, target)?;
                info!(
                    image = %image.display(),
                    path = %manifest.path,
                    out = %target.display(),
                    size_bytes = size,
                    "debloat.dump"
                );
            }
        }
        let total_bytes: u64 = jobs.iter().map(|(m, _)| m.size).sum();
        return Ok(json!({
            "mode": if dry_run { "dump_dry_run" } else { "dump" },
            "image": image.display().to_string(),
            "files": jobs.iter().map(|(m, target)| json!({
                "path": m.path,
                "out": target.display().to_string(),
                "size": m.size,
            })).collect::<Vec<_>>(),
            "total_bytes": total_bytes,
        }));
    }

    let mut remove_input = remove.to_vec();
    if let Some(raw_target) = target_size {
        let target_bytes = parse_size(raw_target)?;
        match interactive_select_apks(image, &manifests, target_bytes)? {
            Some(selected) => remove_input.extend(selected),
            None => return Ok(json!({ "mode": "cancelled" })),
        }
    }
    if remove_input.is_empty() {
        bail!("no paths to remove; pass --remove <PATH>, --target-size <SIZE>, or use --list");
    }
    let mut remove_paths = Vec::with_capacity(remove_input.len());
    for raw in &remove_input {
        for part in raw.split(',') {
            let part = part.trim();
            if !part.is_empty() {
                remove_paths.push(normalize_remove_path(part)?);
            }
        }
    }
    if remove_paths.is_empty() {
        bail!("no valid paths to remove");
    }

    let mut matched = vec![false; remove_paths.len()];
    let mut kept = Vec::with_capacity(manifests.len());
    let mut removed_paths = HashSet::new();
    let mut removed_files = 0usize;
    let mut removed_dirs = 0usize;
    let mut removed_bytes = 0u64;

    for manifest in manifests {
        let path = manifest.path.as_str();
        let matched_remove = if path.is_empty() {
            None
        } else {
            remove_paths.iter().enumerate().find_map(|(index, prefix)| {
                (path == prefix || path.starts_with(&format!("{prefix}/"))).then_some(index)
            })
        };
        if let Some(index) = matched_remove {
            matched[index] = true;
            removed_paths.insert(manifest.path.clone());
            let ftype = manifest.mode & S_IFMT;
            if ftype == S_IFREG {
                removed_files += 1;
                removed_bytes += manifest.size;
            } else if ftype == 0o040000 {
                removed_dirs += 1;
            }
            continue;
        }
        kept.push(manifest);
    }

    for (index, was_matched) in matched.iter().enumerate() {
        if !was_matched {
            bail!("path not found in image: {}", remove_paths[index]);
        }
    }

    // If the original hardlink target was removed, promote the first surviving
    // link to a real file and repoint subsequent surviving links to it.
    let mut promoted: HashMap<u64, String> = HashMap::new();
    for entry in &mut kept {
        if let Some(target) = entry.hardlink_target.clone()
            && removed_paths.contains(&target)
        {
            if let Some(new_target) = promoted.get(&entry.nid) {
                entry.hardlink_target = Some(new_target.clone());
            } else {
                entry.hardlink_target = None;
                promoted.insert(entry.nid, entry.path.clone());
            }
        }
    }

    let part_name = image
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("partition");
    let old_size = src.len();
    let out_path: PathBuf = match out_opt {
        Some(path) => path.to_path_buf(),
        None => image
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(format!("{part_name}_debloat.img")),
    };
    if !dry_run && out_path.exists() {
        let a = fs::canonicalize(image)?;
        let b = fs::canonicalize(&out_path)?;
        if a == b {
            bail!(
                "output path must differ from input image: {}",
                image.display()
            );
        }
    }

    if dry_run {
        return Ok(json!({
            "mode": "dry_run",
            "image": image.display().to_string(),
            "out": out_path.display().to_string(),
            "entries_before": kept.len() + removed_paths.len(),
            "entries_after": kept.len(),
            "removed_files": removed_files,            "removed_dirs": removed_dirs,
            "removed_bytes": removed_bytes,
        }));
    }

    let entries_after = kept.len();
    let entries: Vec<ErofsBuildEntry> = kept
        .into_iter()
        .map(|manifest| {
            let ftype = manifest.mode & S_IFMT;
            let payload = if ftype == S_IFREG && manifest.hardlink_target.is_none() {
                ErofsPayload::VolumeRawNid(manifest.nid)
            } else {
                ErofsPayload::None
            };
            ErofsBuildEntry { manifest, payload }
        })
        .collect();

    build_erofs_image(part_name, entries, Some(&vol), &out_path, "lz4")?;
    let new_size = fs::metadata(&out_path)?.len();
    let saved = old_size.saturating_sub(new_size);
    info!(
        image = %image.display(),
        out = %out_path.display(),
        removed_files,
        removed_dirs,
        removed_bytes,
        old_size,
        new_size,
        saved_bytes = saved,
        elapsed_ms = t0.elapsed().as_millis(),
        "debloat.complete"
    );
    Ok(json!({
        "mode": "debloat",
        "image": image.display().to_string(),
        "out": out_path.display().to_string(),
        "entries_after": entries_after,
        "removed_files": removed_files,
        "removed_dirs": removed_dirs,
        "removed_bytes": removed_bytes,
        "old_size": old_size,
        "new_size": new_size,
        "saved_bytes": saved,
    }))
}

#[allow(clippy::too_many_arguments)]
pub fn run_debloat(
    image: &Path,
    out_opt: Option<&Path>,
    remove: &[String],
    dry_run: bool,
    list: bool,
    top: usize,
    target_size: Option<&str>,
    dump: &[String],
) -> Result<()> {
    let result = debloat_erofs_image(
        image,
        out_opt,
        remove,
        dry_run,
        list,
        top,
        target_size,
        dump,
    )?;
    if list {
        if let Some(entries) = result.get("largest").and_then(Value::as_array) {
            for entry in entries {
                let size = entry.get("size").and_then(Value::as_u64).unwrap_or(0);
                let path = entry.get("path").and_then(Value::as_str).unwrap_or("");
                println!("{:>10}  {}", format_bytes(size), path);
            }
        }
        return Ok(());
    }
    let mode = result.get("mode").and_then(Value::as_str).unwrap_or("");
    if mode == "cancelled" {
        println!("debloat cancelled");
        return Ok(());
    }
    if mode == "dump" || mode == "dump_dry_run" {
        if let Some(files) = result.get("files").and_then(Value::as_array) {
            for file in files {
                let path = file.get("path").and_then(Value::as_str).unwrap_or("");
                let out = file.get("out").and_then(Value::as_str).unwrap_or("");
                let size = file.get("size").and_then(Value::as_u64).unwrap_or(0);
                if mode == "dump" {
                    println!("dumped {path} -> {out} ({})", format_bytes(size));
                } else {
                    println!("would dump {path} -> {out} ({})", format_bytes(size));
                }
            }
        }
        return Ok(());
    }
    let removed_files = result
        .get("removed_files")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let removed_bytes = result
        .get("removed_bytes")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if mode == "dry_run" {
        println!(
            "would remove {} file(s), {} (logical)",
            removed_files,
            format_bytes(removed_bytes)
        );
    } else {
        let old_size = result.get("old_size").and_then(Value::as_u64).unwrap_or(0);
        let new_size = result.get("new_size").and_then(Value::as_u64).unwrap_or(0);
        let out = result.get("out").and_then(Value::as_str).unwrap_or("");
        println!(
            "debloated {out}: {} -> {} (saved {}), removed {} file(s), {} logical",
            format_bytes(old_size),
            format_bytes(new_size),
            format_bytes(old_size.saturating_sub(new_size)),
            removed_files,
            format_bytes(removed_bytes)
        );
    }
    Ok(())
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::erofs::FileManifestEntry;
    use crate::erofs_build::ErofsBuildEntry;
    use crate::util::temp::TempDir;

    fn manifest(path: &str, mode: u16, size: u64) -> FileManifestEntry {
        FileManifestEntry {
            path: path.into(),
            nid: 0,
            mode,
            uid: 0,
            gid: 1000,
            size,
            mtime: 1_700_000_000,
            mtime_nsec: 0,
            rdev: None,
            symlink_target: None,
            hardlink_target: None,
            selinux_context: None,
            capabilities_hex: None,
            xattrs: Vec::new(),
        }
    }

    #[test]
    fn debloat_removes_paths_and_preserves_raw_compressed_payloads() {
        let work = TempDir::new("opreker_debloat").unwrap();
        let input = work.path().join("product.img");
        let keep = vec![b'A'; 256 * 1024];
        let mut drop_data = vec![0u8; 256 * 1024];
        let mut x = 0x1234_5678u32;
        for b in &mut drop_data {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            *b = (x & 0xFF) as u8;
        }
        let mut keep_meta = manifest("app/keep.bin", S_IFREG | 0o644, keep.len() as u64);
        keep_meta.xattrs.push(crate::erofs::XattrEntry {
            name: "security.selinux".into(),
            value_hex: String::new(),
            raw_value: b"u:object_r:system_file:s0\0".to_vec(),
        });
        let mut link_meta = manifest("app/link.bin", S_IFREG | 0o644, 0);
        link_meta.hardlink_target = Some("app/keep.bin".into());

        let entries = vec![
            ErofsBuildEntry {
                manifest: manifest("", 0o040755, 0),
                payload: ErofsPayload::None,
            },
            ErofsBuildEntry {
                manifest: manifest("app", 0o040755, 0),
                payload: ErofsPayload::None,
            },
            ErofsBuildEntry {
                manifest: keep_meta,
                payload: ErofsPayload::Bytes(keep.clone()),
            },
            ErofsBuildEntry {
                manifest: manifest("app/drop.bin", S_IFREG | 0o644, drop_data.len() as u64),
                payload: ErofsPayload::Bytes(drop_data),
            },
            ErofsBuildEntry {
                manifest: link_meta,
                payload: ErofsPayload::None,
            },
        ];
        build_erofs_image("product", entries, None, &input, "lz4").unwrap();

        let out = work.path().join("product_debloat.img");
        let report = debloat_erofs_image(
            &input,
            Some(&out),
            &["app/drop.bin".to_string()],
            false,
            false,
            10,
            None,
            &[],
        )
        .unwrap();
        assert_eq!(report["removed_files"], 1);
        assert!(out.is_file());
        assert!(fs::metadata(&out).unwrap().len() < fs::metadata(&input).unwrap().len());

        let in_file = File::open(&input).unwrap();
        let in_src = ImageSource::open(&in_file).unwrap();
        let in_reader = PartitionReader::from_whole_image(&in_src);
        let in_vol = ErofsVolume::open(&in_reader).unwrap();
        let in_manifests = in_vol.scan_manifests().unwrap();
        let in_keep = in_manifests
            .iter()
            .find(|m| m.path == "app/keep.bin")
            .unwrap();
        assert_eq!(
            in_vol.read_file_by_nid(in_keep.nid).unwrap(),
            keep,
            "input fixture should be compressed"
        );
        let mut in_raw = Vec::new();
        let mut next = 1u32;
        let in_copied = in_vol
            .copy_raw_regular_file(in_keep.nid, &mut in_raw, &mut next, 64)
            .unwrap();
        assert_eq!(in_copied.datalayout, 1);
        assert!(!in_raw.is_empty() && in_raw.len() % 4096 == 0);

        let out_file = File::open(&out).unwrap();
        let out_src = ImageSource::open(&out_file).unwrap();
        let out_reader = PartitionReader::from_whole_image(&out_src);
        let out_vol = ErofsVolume::open(&out_reader).unwrap();
        let out_manifests = out_vol.scan_manifests().unwrap();
        assert!(!out_manifests.iter().any(|m| m.path == "app/drop.bin"));
        let out_keep = out_manifests
            .iter()
            .find(|m| m.path == "app/keep.bin")
            .unwrap();
        assert_eq!(out_vol.read_file_by_nid(out_keep.nid).unwrap(), keep);
        assert!(
            out_keep
                .xattrs
                .iter()
                .any(|x| x.name == "security.selinux"
                    && x.raw_value == b"u:object_r:system_file:s0\0")
        );
        let out_link = out_manifests
            .iter()
            .find(|m| m.path == "app/link.bin")
            .unwrap();
        assert_eq!(out_link.hardlink_target.as_deref(), Some("app/keep.bin"));

        let mut out_raw = Vec::new();
        let mut next = 1u32;
        let out_copied = out_vol
            .copy_raw_regular_file(out_keep.nid, &mut out_raw, &mut next, 64)
            .unwrap();
        assert_eq!(out_copied.datalayout, 1);
        assert_eq!(
            out_raw, in_raw,
            "retained compressed pclusters must be verbatim"
        );

        let dry = debloat_erofs_image(
            &input,
            None,
            &["app".to_string()],
            true,
            false,
            10,
            None,
            &[],
        )
        .unwrap();
        assert_eq!(dry["removed_files"], 3);
        assert!(
            debloat_erofs_image(
                &input,
                None,
                &["missing".to_string()],
                true,
                false,
                10,
                None,
                &[]
            )
            .is_err()
        );
        let dumped = work.path().join("dumped.bin");
        debloat_erofs_image(
            &input,
            Some(&dumped),
            &[],
            false,
            false,
            10,
            None,
            &["app/keep.bin".to_string()],
        )
        .unwrap();
        assert_eq!(fs::read(&dumped).unwrap(), keep);
        let dump_dir = work.path().join("dump_dir");
        debloat_erofs_image(
            &input,
            Some(&dump_dir),
            &[],
            false,
            false,
            10,
            None,
            &["app".to_string()],
        )
        .unwrap();
        assert_eq!(fs::read(dump_dir.join("app/keep.bin")).unwrap(), keep);
        assert!(dump_dir.join("app/drop.bin").is_file());
        assert!(
            debloat_erofs_image(
                &input,
                None,
                &[],
                false,
                false,
                10,
                None,
                &["missing.apk".to_string()]
            )
            .is_err()
        );
        assert_eq!(parse_size("1g").unwrap(), 1024 * 1024 * 1024);
        assert_eq!(parse_size("1.5G").unwrap(), 1536 * 1024 * 1024);
        assert_eq!(parse_size("512m").unwrap(), 512 * 1024 * 1024);
        assert_eq!(parse_size("4096").unwrap(), 4096);
        assert!(parse_size("0").is_err());
        assert!(parse_size("abc").is_err());
    }
}

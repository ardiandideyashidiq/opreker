use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::BufWriter;
use std::path::{Component, Path, PathBuf};

pub const WHITEOUT_PREFIX: &str = ".wh.";
pub const OPAQUE_MARKER: &str = ".wh..wh..opq";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MountState {
    pub version: u32,
    pub image_path: PathBuf,
    pub image_size: u64,
    pub image_is_sparse: bool,
    pub is_super: bool,
    pub partitions: Vec<String>,
    pub mountpoint: PathBuf,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AttrOverride {
    pub mode: Option<u16>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub xattrs: HashMap<String, String>,
    #[serde(default, skip_serializing_if = "HashSet::is_empty")]
    pub removed_xattrs: HashSet<String>,
}

/// Returns Android-standard default `(uid, gid)` for newly created files:
/// `(0, 2000)` (`root:shell`) for `bin/` and `xbin/` paths, `(0, 0)` otherwise.
pub fn default_android_owner(rel: &str) -> (u32, u32) {
    if rel.starts_with("bin/")
        || rel.starts_with("xbin/")
        || rel.contains("/bin/")
        || rel.contains("/xbin/")
    {
        (0, 2000)
    } else {
        (0, 0)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DeltaMetadata {
    pub overrides: HashMap<String, AttrOverride>,
}

impl DeltaMetadata {
    pub fn load(state_dir: &Path) -> Result<Self> {
        let path = state_dir.join("meta.json");
        if !path.exists() {
            return Ok(Self::default());
        }
        let bytes = fs::read(&path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        serde_json::from_slice(&bytes)
            .with_context(|| format!("failed to parse {}", path.display()))
    }

    pub fn save(&self, state_dir: &Path) -> Result<()> {
        let path = state_dir.join("meta.json");
        let tmp = state_dir.join("meta.json.tmp");
        let f = BufWriter::new(File::create(&tmp)?);
        serde_json::to_writer_pretty(f, self)?;
        fs::rename(&tmp, &path)?;
        Ok(())
    }

    pub fn key(part: &str, rel: &str) -> String {
        if rel.is_empty() {
            part.to_string()
        } else {
            format!("{part}/{rel}")
        }
    }

    pub fn remove_subtree(&mut self, part: &str, rel: &str) {
        let prefix = Self::key(part, rel);
        let slash_prefix = format!("{prefix}/");
        self.overrides
            .retain(|k, _| k != &prefix && !k.starts_with(&slash_prefix));
    }
}

/// Computes the hidden sibling state directory for a mountpoint:
/// `/path/to/mnt` -> `/path/to/.opreker_mnt`.
pub fn state_dir_for_mount(mountpoint: &Path) -> PathBuf {
    let abs = if mountpoint.is_absolute() {
        mountpoint.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(mountpoint)
    };
    let clean = normalize_path(&abs);
    let name = clean
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("mnt");
    let parent = clean.parent().unwrap_or_else(|| Path::new("."));
    parent.join(format!(".opreker_{name}"))
}

fn normalize_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            c => out.push(c.as_os_str()),
        }
    }
    out
}

pub fn load_mount_state(state_dir: &Path) -> Result<MountState> {
    let path = state_dir.join("state.json");
    let bytes = fs::read(&path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    serde_json::from_slice(&bytes)
        .with_context(|| format!("failed to parse {}", path.display()))
}

pub fn save_mount_state(state_dir: &Path, state: &MountState) -> Result<()> {
    fs::create_dir_all(state_dir)?;
    let path = state_dir.join("state.json");
    let tmp = state_dir.join("state.json.tmp");
    let f = BufWriter::new(File::create(&tmp)?);
    serde_json::to_writer_pretty(f, state)?;
    fs::rename(&tmp, &path)?;
    Ok(())
}

pub fn delta_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("delta")
}

pub fn delta_part_dir(state_dir: &Path, part: &str) -> PathBuf {
    delta_dir(state_dir).join(part)
}

#[inline]
pub fn is_whiteout_name(name: &str) -> bool {
    name.starts_with(WHITEOUT_PREFIX)
}

pub fn whiteout_path(part_delta: &Path, rel: &str) -> Option<PathBuf> {
    let p = Path::new(rel);
    let name = p.file_name()?.to_str()?;
    let parent = p.parent().unwrap_or_else(|| Path::new(""));
    let wh_name = format!("{WHITEOUT_PREFIX}{name}");
    if parent.as_os_str().is_empty() {
        Some(part_delta.join(wh_name))
    } else {
        Some(part_delta.join(parent).join(wh_name))
    }
}

pub fn opaque_path(part_delta: &Path, rel: &str) -> PathBuf {
    if rel.is_empty() {
        part_delta.join(OPAQUE_MARKER)
    } else {
        part_delta.join(rel).join(OPAQUE_MARKER)
    }
}

pub fn has_whiteout(part_delta: &Path, rel: &str) -> bool {
    whiteout_path(part_delta, rel).is_some_and(|p| p.symlink_metadata().is_ok())
}

pub fn is_opaque_dir(part_delta: &Path, rel: &str) -> bool {
    opaque_path(part_delta, rel).symlink_metadata().is_ok()
}

/// Checks whether `rel` is hidden by a whiteout or an opaque ancestor in `part_delta`
/// (assuming `rel` itself does not exist in `part_delta`).
pub fn is_hidden_in_backing(part_delta: &Path, rel: &str) -> bool {
    if rel.is_empty() {
        return false;
    }
    if has_whiteout(part_delta, rel) {
        return true;
    }
    // Walk ancestors: if any ancestor is opaque, and this path isn't in delta, it's hidden.
    // Also if any ancestor has a whiteout, it's hidden.
    let mut cur = Path::new(rel);
    while let Some(parent) = cur.parent() {
        let parent_str = parent.to_string_lossy();
        if !parent_str.is_empty() {
            if has_whiteout(part_delta, &parent_str) {
                return true;
            }
            if is_opaque_dir(part_delta, &parent_str) {
                return true;
            }
        } else if is_opaque_dir(part_delta, "") {
            return true;
        }
        cur = parent;
    }
    false
}

/// Returns the set of partition names that have any delta changes (files, whiteouts, or attr overrides).
pub fn modified_partitions(state_dir: &Path, partitions: &[String]) -> Result<HashSet<String>> {
    let mut modified = HashSet::new();
    let ddir = delta_dir(state_dir);
    for part in partitions {
        let pdir = ddir.join(part);
        if pdir.is_dir() && dir_has_any_entry(&pdir)? {
            modified.insert(part.clone());
        }
    }
    let meta = DeltaMetadata::load(state_dir)?;
    for k in meta.overrides.keys() {
        let part = k.split('/').next().unwrap_or(k);
        modified.insert(part.to_string());
    }
    Ok(modified)
}

fn dir_has_any_entry(dir: &Path) -> Result<bool> {
    let mut it = fs::read_dir(dir)?;
    Ok(it.next().is_some())
}

/// Counts delta changes (added/modified files, whiteouts, attr overrides) for status reporting.
pub fn summarize_delta(state_dir: &Path, partitions: &[String]) -> Result<Vec<(String, usize, usize)>> {
    let meta = DeltaMetadata::load(state_dir)?;
    let ddir = delta_dir(state_dir);
    let mut out = Vec::new();
    for part in partitions {
        let pdir = ddir.join(part);
        let mut writes = 0usize;
        let mut deletes = 0usize;
        if pdir.is_dir() {
            count_delta_entries(&pdir, &mut writes, &mut deletes)?;
        }
        let meta_count = meta
            .overrides
            .keys()
            .filter(|k| *k == part || k.starts_with(&format!("{part}/")))
            .count();
        writes += meta_count;
        if writes > 0 || deletes > 0 {
            out.push((part.clone(), writes, deletes));
        }
    }
    Ok(out)
}

fn count_delta_entries(dir: &Path, writes: &mut usize, deletes: &mut usize) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == OPAQUE_MARKER {
            continue;
        }
        if is_whiteout_name(&name_str) {
            *deletes += 1;
            continue;
        }
        let path = entry.path();
        let md = fs::symlink_metadata(&path)?;
        if md.is_dir() {
            count_delta_entries(&path, writes, deletes)?;
        } else {
            *writes += 1;
        }
    }
    Ok(())
}

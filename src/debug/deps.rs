use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize)]
pub struct MissingDep {
    pub binary: String,
    pub missing: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DepsReport {
    pub root: PathBuf,
    pub elf_files_scanned: usize,
    pub libraries_indexed: usize,
    pub broken_binaries: Vec<MissingDep>,
}

fn read_u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(b[off..off + 2].try_into().unwrap())
}
fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}
fn read_u64_le(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

/// Parses `DT_NEEDED` shared library names from a little-endian ELF64 binary.
pub fn parse_elf64_dt_needed(elf: &[u8]) -> Option<Vec<String>> {
    if elf.len() < 64 || &elf[0..4] != b"\x7fELF" || elf[4] != 2 || elf[5] != 1 {
        return None;
    }
    let e_phoff = read_u64_le(elf, 32) as usize;
    let e_phentsize = read_u16_le(elf, 54) as usize;
    let e_phnum = read_u16_le(elf, 56) as usize;

    let mut loads: Vec<(u64, u64, u64)> = Vec::new();
    let mut dyn_range: Option<(usize, usize)> = None;

    for i in 0..e_phnum {
        let off = e_phoff.checked_add(i * e_phentsize)?;
        if off + 56 > elf.len() {
            break;
        }
        let p_type = read_u32_le(elf, off);
        let p_offset = read_u64_le(elf, off + 8);
        let p_vaddr = read_u64_le(elf, off + 16);
        let p_filesz = read_u64_le(elf, off + 32);
        if p_type == 1 {
            loads.push((p_vaddr, p_filesz, p_offset));
        } else if p_type == 2 {
            dyn_range = Some((p_offset as usize, p_filesz as usize));
        }
    }

    let (dyn_off, dyn_sz) = dyn_range?;
    if dyn_off.checked_add(dyn_sz)? > elf.len() {
        return None;
    }

    let vaddr_to_off = |vaddr: u64| -> Option<usize> {
        for &(va, sz, foff) in &loads {
            if vaddr >= va && vaddr < va.saturating_add(sz) {
                return Some((foff + (vaddr - va)) as usize);
            }
        }
        None
    };

    let mut strtab_vaddr: Option<u64> = None;
    let mut strsz: Option<usize> = None;
    let mut needed_offsets: Vec<usize> = Vec::new();

    let mut pos = dyn_off;
    while pos + 16 <= dyn_off + dyn_sz {
        let d_tag = read_u64_le(elf, pos);
        let d_val = read_u64_le(elf, pos + 8);
        match d_tag {
            0 => break,                               // DT_NULL
            1 => needed_offsets.push(d_val as usize), // DT_NEEDED
            5 => strtab_vaddr = Some(d_val),          // DT_STRTAB
            10 => strsz = Some(d_val as usize),       // DT_STRSZ
            _ => {}
        }
        pos += 16;
    }

    let strtab_off = vaddr_to_off(strtab_vaddr?)?;
    let strtab_end = strsz
        .and_then(|s| strtab_off.checked_add(s))
        .unwrap_or(elf.len())
        .min(elf.len());
    if strtab_off >= strtab_end {
        return None;
    }
    let strtab = &elf[strtab_off..strtab_end];

    let mut out = Vec::new();
    for noff in needed_offsets {
        if noff < strtab.len() {
            let end = strtab[noff..]
                .iter()
                .position(|&b| b == 0)
                .map(|p| noff + p)
                .unwrap_or(strtab.len());
            if let Ok(s) = std::str::from_utf8(&strtab[noff..end])
                && !s.is_empty()
            {
                out.push(s.to_string());
            }
        }
    }
    Some(out)
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(dir).with_context(|| format!("failed to read {}", dir.display()))? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.is_dir() {
            collect_files(&path, out)?;
        } else if meta.is_file() || meta.file_type().is_symlink() {
            out.push(path);
        }
    }
    Ok(())
}

/// Scans an unpacked ROM/partition directory for ELF64 binaries and reports missing `DT_NEEDED` libraries.
pub fn run_check_deps(root: &Path, extra_lib_dirs: &[PathBuf]) -> Result<DepsReport> {
    if !root.is_dir() {
        bail!("{} is not a directory", root.display());
    }
    let mut all_files = Vec::new();
    collect_files(root, &mut all_files)?;
    for extra in extra_lib_dirs {
        collect_files(extra, &mut all_files)?;
    }

    let mut available_libs: BTreeSet<String> = BTreeSet::new();
    for p in &all_files {
        if let Some(name) = p.file_name().and_then(|n| n.to_str())
            && (name.ends_with(".so") || name.contains(".so."))
        {
            available_libs.insert(name.to_string());
        }
    }

    let mut elf_files_scanned = 0usize;
    let mut broken_map: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for p in &all_files {
        let Ok(meta) = fs::symlink_metadata(p) else {
            continue;
        };
        if !meta.is_file() || meta.len() < 64 {
            continue;
        }
        // Only scan binaries under root (not extra_lib_dirs)
        let Ok(rel) = p.strip_prefix(root) else {
            continue;
        };
        let Ok(bytes) = fs::read(p) else {
            continue;
        };
        let Some(needed) = parse_elf64_dt_needed(&bytes) else {
            continue;
        };
        elf_files_scanned += 1;
        let missing: Vec<String> = needed
            .into_iter()
            .filter(|lib| !available_libs.contains(lib))
            .collect();
        if !missing.is_empty() {
            broken_map.insert(rel.display().to_string(), missing);
        }
    }

    let broken_binaries = broken_map
        .into_iter()
        .map(|(binary, missing)| MissingDep { binary, missing })
        .collect();

    Ok(DepsReport {
        root: root.to_path_buf(),
        elf_files_scanned,
        libraries_indexed: available_libs.len(),
        broken_binaries,
    })
}

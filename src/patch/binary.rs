use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use tracing::info;

#[derive(Debug, Clone, Serialize)]
pub struct HexPatchReport {
    pub path: PathBuf,
    pub replacements: usize,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ElfStubReport {
    pub path: PathBuf,
    pub symbol: String,
    pub file_offset: u64,
    pub stub_kind: String,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApexExtractReport {
    pub apex: PathBuf,
    pub payload_img: PathBuf,
    pub unpacked_dir: Option<PathBuf>,
}

fn decode_hex_str(s: &str) -> Result<Vec<u8>> {
    let cleaned: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if !cleaned.len().is_multiple_of(2) {
        bail!("hex string must have even length");
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    for &[h, l] in cleaned.as_bytes().as_chunks::<2>().0 {
        let hi = (h as char)
            .to_digit(16)
            .ok_or_else(|| anyhow::anyhow!("invalid hex char '{}'", h as char))?;
        let lo = (l as char)
            .to_digit(16)
            .ok_or_else(|| anyhow::anyhow!("invalid hex char '{}'", l as char))?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

/// Replaces occurrences of `pattern_hex` with `replace_hex` in `path`.
pub fn run_hex_patch(
    path: &Path,
    pattern_hex: &str,
    replace_hex: &str,
    replace_all: bool,
    dry_run: bool,
) -> Result<HexPatchReport> {
    let pat = decode_hex_str(pattern_hex)?;
    let rep = decode_hex_str(replace_hex)?;
    if pat.is_empty() {
        bail!("hex pattern must not be empty");
    }
    if pat.len() != rep.len() {
        bail!(
            "pattern length ({}) must equal replacement length ({})",
            pat.len(),
            rep.len()
        );
    }

    let mut data = fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
    let mut count = 0usize;
    let mut pos = 0usize;
    while pos + pat.len() <= data.len() {
        if &data[pos..pos + pat.len()] == pat.as_slice() {
            if !dry_run {
                data[pos..pos + pat.len()].copy_from_slice(&rep);
            }
            count += 1;
            if !replace_all {
                break;
            }
            pos += pat.len();
        } else {
            pos += 1;
        }
    }
    if count == 0 {
        bail!("hex pattern not found in {}", path.display());
    }
    if !dry_run {
        fs::write(path, &data).with_context(|| format!("failed to write {}", path.display()))?;
    }
    info!(
        path = %path.display(),
        replacements = count,
        dry_run,
        "hex_patch.done"
    );
    Ok(HexPatchReport {
        path: path.to_path_buf(),
        replacements: count,
        dry_run,
    })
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

/// Finds an ELF64 symbol's file offset by scanning `.dynsym`/`.symtab` and mapping `st_value`
/// through `PT_LOAD` program headers.
fn find_elf64_symbol_offset(elf: &[u8], symbol_query: &str) -> Result<(String, u64)> {
    if elf.len() < 64 || &elf[0..4] != b"\x7fELF" {
        bail!("not an ELF binary");
    }
    if elf[4] != 2 || elf[5] != 1 {
        bail!("only little-endian ELF64 binaries are supported");
    }

    let e_phoff = read_u64_le(elf, 32) as usize;
    let e_shoff = read_u64_le(elf, 40) as usize;
    let e_phentsize = read_u16_le(elf, 54) as usize;
    let e_phnum = read_u16_le(elf, 56) as usize;
    let e_shentsize = read_u16_le(elf, 58) as usize;
    let e_shnum = read_u16_le(elf, 60) as usize;

    // Collect PT_LOAD segments (p_type == 1) for vaddr -> file_offset translation
    let mut loads: Vec<(u64, u64, u64)> = Vec::new();
    for i in 0..e_phnum {
        let off = e_phoff + i * e_phentsize;
        if off + 56 > elf.len() {
            break;
        }
        let p_type = read_u32_le(elf, off);
        if p_type == 1 {
            let p_offset = read_u64_le(elf, off + 8);
            let p_vaddr = read_u64_le(elf, off + 16);
            let p_filesz = read_u64_le(elf, off + 32);
            loads.push((p_vaddr, p_filesz, p_offset));
        }
    }

    let vaddr_to_off = |vaddr: u64| -> Option<u64> {
        for &(va, sz, foff) in &loads {
            if vaddr >= va && vaddr < va.saturating_add(sz) {
                return Some(foff + (vaddr - va));
            }
        }
        None
    };

    // Scan SHT_SYMTAB (2) and SHT_DYNSYM (11)
    for i in 0..e_shnum {
        let sh = e_shoff + i * e_shentsize;
        if sh + 64 > elf.len() {
            break;
        }
        let sh_type = read_u32_le(elf, sh + 4);
        if sh_type != 2 && sh_type != 11 {
            continue;
        }
        let sh_offset = read_u64_le(elf, sh + 24) as usize;
        let sh_size = read_u64_le(elf, sh + 32) as usize;
        let sh_link = read_u32_le(elf, sh + 40) as usize;
        let sh_entsize = (read_u64_le(elf, sh + 56) as usize).max(24);
        if sh_link >= e_shnum {
            continue;
        }
        let str_sh = e_shoff + sh_link * e_shentsize;
        if str_sh + 64 > elf.len() {
            continue;
        }
        let str_off = read_u64_le(elf, str_sh + 24) as usize;
        let str_size = read_u64_le(elf, str_sh + 32) as usize;
        if str_off + str_size > elf.len() || sh_offset + sh_size > elf.len() {
            continue;
        }
        let strtab = &elf[str_off..str_off + str_size];

        let mut pos = sh_offset;
        while pos + 24 <= sh_offset + sh_size {
            let st_name = read_u32_le(elf, pos) as usize;
            let st_value = read_u64_le(elf, pos + 8);
            if st_value != 0 && st_name < strtab.len() {
                let end = strtab[st_name..]
                    .iter()
                    .position(|&b| b == 0)
                    .map(|p| st_name + p)
                    .unwrap_or(strtab.len());
                if let Ok(name) = std::str::from_utf8(&strtab[st_name..end])
                    && (name == symbol_query || name.contains(symbol_query))
                    && let Some(foff) = vaddr_to_off(st_value)
                {
                    return Ok((name.to_string(), foff));
                }
            }
            pos += sh_entsize;
        }
    }

    bail!("symbol '{symbol_query}' not found in ELF64 symbol tables")
}

/// Stubs an ARM64 ELF64 function symbol with `ret`, `ret0` (`mov w0, #0; ret`), or `ret1` (`mov w0, #1; ret`).
pub fn run_elf_stub(
    path: &Path,
    symbol: &str,
    stub_kind: &str,
    dry_run: bool,
) -> Result<ElfStubReport> {
    let patch_bytes: &[u8] = match stub_kind {
        "ret" | "void" => &[0xc0, 0x03, 0x5f, 0xd6],
        "ret0" | "false" | "0" => &[0x00, 0x00, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6],
        "ret1" | "true" | "1" => &[0x20, 0x00, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6],
        other => bail!("unsupported stub kind '{other}' (expected: ret, ret0, ret1)"),
    };

    let mut data = fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
    let (matched_sym, foff) = find_elf64_symbol_offset(&data, symbol)?;
    let off = foff as usize;
    if off + patch_bytes.len() > data.len() {
        bail!("symbol offset 0x{foff:x} out of bounds");
    }
    if !dry_run {
        data[off..off + patch_bytes.len()].copy_from_slice(patch_bytes);
        fs::write(path, &data)?;
    }
    info!(
        path = %path.display(),
        symbol = %matched_sym,
        offset = format!("0x{foff:x}"),
        stub = stub_kind,
        dry_run,
        "elf_stub.done"
    );
    Ok(ElfStubReport {
        path: path.to_path_buf(),
        symbol: matched_sym,
        file_offset: foff,
        stub_kind: stub_kind.to_string(),
        dry_run,
    })
}

/// Extracts `apex_payload.img` from an Android `.apex` package and optionally unpacks its filesystem.
pub fn run_extract_apex(
    apex_path: &Path,
    out_dir: Option<&Path>,
    unpack_fs: bool,
) -> Result<ApexExtractReport> {
    let out = match out_dir {
        Some(p) => p.to_path_buf(),
        None => {
            let stem = apex_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("apex");
            apex_path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(format!("{stem}_apex"))
        }
    };
    fs::create_dir_all(&out)?;

    let file =
        File::open(apex_path).with_context(|| format!("failed to open {}", apex_path.display()))?;
    let mut zip = zip::ZipArchive::new(file)?;
    let mut entry = zip
        .by_name("apex_payload.img")
        .context("apex_payload.img not found inside .apex archive")?;
    let payload_img = out.join("apex_payload.img");
    let mut buf = Vec::new();
    entry.read_to_end(&mut buf)?;
    fs::write(&payload_img, &buf)?;

    let unpacked_dir = if unpack_fs {
        let fs_dir = out.join("payload");
        crate::cli::unpack::run_unpack(&payload_img, Some(&fs_dir), false, None, None, true, true)?;
        Some(fs_dir)
    } else {
        None
    };

    info!(
        apex = %apex_path.display(),
        payload = %payload_img.display(),
        unpacked = ?unpacked_dir,
        "apex.extract.done"
    );

    Ok(ApexExtractReport {
        apex: apex_path.to_path_buf(),
        payload_img,
        unpacked_dir,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::temp::TempDir;

    #[test]
    fn hex_patch_replaces_exact_pattern() {
        let td = TempDir::new("hex_patch").unwrap();
        let p = td.path().join("bin");
        fs::write(&p, [0x01, 0x02, 0xaa, 0xbb, 0x03]).unwrap();
        let r = run_hex_patch(&p, "aabb", "ccdd", false, false).unwrap();
        assert_eq!(r.replacements, 1);
        assert_eq!(fs::read(&p).unwrap(), vec![0x01, 0x02, 0xcc, 0xdd, 0x03]);
    }
}

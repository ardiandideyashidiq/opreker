use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;
use tracing::info;

pub const MKIMG_MAGIC: u32 = 0x5888_1688;
const HEADER_SIZE: usize = 512;
const IMAGE_HASH_ALIGNMENT: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertBypassMode {
    Override,
    Wrap,
}

impl CertBypassMode {
    pub fn parse(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "override" => Ok(Self::Override),
            "wrap" => Ok(Self::Wrap),
            other => bail!("invalid cert-bypass mode '{other}' (expected override or wrap)"),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct LkPartitionInfo {
    pub name: String,
    pub data_size: u64,
    pub memory_address: u64,
    pub mode: u32,
    pub alignment: u32,
    pub is_extended: bool,
    pub has_cert2: bool,
}

#[derive(Debug, Clone)]
pub struct LkPartition {
    pub header: Vec<u8>,
    pub data: Vec<u8>,
    pub name: String,
    pub memory_address: u64,
    pub mode: u32,
    pub alignment: u32,
    pub is_extended: bool,
}

impl LkPartition {
    pub fn parse_at(buf: &[u8], offset: usize) -> Result<(Self, usize)> {
        if offset + HEADER_SIZE > buf.len() {
            bail!("truncated MKIMG header at 0x{offset:x}");
        }
        let header = buf[offset..offset + HEADER_SIZE].to_vec();
        let magic = u32::from_le_bytes(header[0..4].try_into().unwrap());
        if magic != MKIMG_MAGIC {
            bail!("invalid MKIMG magic 0x{magic:08x} at 0x{offset:x}");
        }
        let dsize_lo = u32::from_le_bytes(header[4..8].try_into().unwrap()) as u64;
        let raw_name = &header[8..40];
        let name_end = raw_name.iter().position(|&b| b == 0).unwrap_or(32);
        let name = String::from_utf8_lossy(&raw_name[..name_end]).into_owned();
        let maddr_lo = u32::from_le_bytes(header[40..44].try_into().unwrap()) as u64;
        let mode = u32::from_le_bytes(header[44..48].try_into().unwrap());
        let ext_magic = u32::from_le_bytes(header[48..52].try_into().unwrap());
        let is_extended = ext_magic == MKIMG_MAGIC;

        let (hdr_len, dsize, maddr, alignment) = if is_extended {
            let hdr_size = u32::from_le_bytes(header[52..56].try_into().unwrap()) as usize;
            let align = u32::from_le_bytes(header[68..72].try_into().unwrap()).max(16);
            let dsize_hi = u32::from_le_bytes(header[72..76].try_into().unwrap()) as u64;
            let maddr_hi = u32::from_le_bytes(header[76..80].try_into().unwrap()) as u64;
            (
                hdr_size.max(HEADER_SIZE),
                (dsize_hi << 32) | dsize_lo,
                (maddr_hi << 32) | maddr_lo,
                align,
            )
        } else {
            (HEADER_SIZE, dsize_lo, maddr_lo, 16)
        };

        let data_start = offset + hdr_len;
        let data_end = data_start + dsize as usize;
        if data_end > buf.len() {
            bail!(
                "partition '{name}' data ({data_start}..{data_end}) exceeds image size {}",
                buf.len()
            );
        }
        let data = buf[data_start..data_end].to_vec();
        let align = alignment as usize;
        let next_offset = (data_end + align - 1) & !(align - 1);

        Ok((
            Self {
                header: buf[offset..offset + hdr_len].to_vec(),
                data,
                name,
                memory_address: maddr,
                mode,
                alignment,
                is_extended,
            },
            next_offset,
        ))
    }

    pub fn sync_header_sizes(&mut self) {
        let sz = self.data.len() as u64;
        self.header[4..8].copy_from_slice(&(sz as u32).to_le_bytes());
        if self.is_extended && self.header.len() >= 76 {
            self.header[72..76].copy_from_slice(&((sz >> 32) as u32).to_le_bytes());
        }
    }

    pub fn compute_hashes(&self) -> (Vec<u8>, Vec<u8>) {
        let mut hdr = self.header.clone();
        let sz = self.data.len() as u64;
        hdr[4..8].copy_from_slice(&(sz as u32).to_le_bytes());
        if self.is_extended && hdr.len() >= 76 {
            hdr[72..76].copy_from_slice(&((sz >> 32) as u32).to_le_bytes());
        }
        let header_hash = Sha256::digest(&hdr).to_vec();

        let pad = (IMAGE_HASH_ALIGNMENT - (self.data.len() % IMAGE_HASH_ALIGNMENT))
            % IMAGE_HASH_ALIGNMENT;
        let mut h = Sha256::new();
        h.update(&self.data);
        if pad > 0 {
            h.update(vec![0u8; pad]);
        }
        (header_hash, h.finalize().to_vec())
    }
}

#[derive(Debug, Clone)]
pub struct LkImage {
    pub partitions: Vec<LkPartition>,
}

impl LkImage {
    pub fn parse(buf: &[u8]) -> Result<Self> {
        let mut partitions = Vec::new();
        let mut off = 0usize;
        while off + HEADER_SIZE <= buf.len() {
            if u32::from_le_bytes(buf[off..off + 4].try_into().unwrap()) != MKIMG_MAGIC {
                break;
            }
            let (part, next_off) = LkPartition::parse_at(buf, off)?;
            let is_end = part.is_extended
                && part.header.len() >= 68
                && u32::from_le_bytes(part.header[64..68].try_into().unwrap()) != 0;
            partitions.push(part);
            if next_off <= off || is_end {
                break;
            }
            off = next_off;
        }
        if partitions.is_empty() {
            bail!("no MKIMG partitions found");
        }
        Ok(Self { partitions })
    }

    #[allow(clippy::wrong_self_convention)]
    pub fn to_bytes(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        let count = self.partitions.len();
        for (i, part) in self.partitions.iter_mut().enumerate() {
            part.sync_header_sizes();
            if part.is_extended && part.header.len() >= 68 {
                let end_flag: u32 = if i + 1 == count { 1 } else { 0 };
                part.header[64..68].copy_from_slice(&end_flag.to_le_bytes());
            }
            out.extend_from_slice(&part.header);
            out.extend_from_slice(&part.data);
            let align = part.alignment.max(16) as usize;
            let rem = out.len() % align;
            if rem != 0 {
                out.resize(out.len() + (align - rem), 0);
            }
        }
        out
    }

    pub fn partition_infos(&self) -> Vec<LkPartitionInfo> {
        self.partitions
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let is_cert = p.name == "cert1"
                    || p.name == "cert2"
                    || p.name.ends_with("-cert1")
                    || p.name.ends_with("-cert2");
                let has_cert2 = if is_cert {
                    false
                } else {
                    let c2_name = format!("{}-cert2", p.name);
                    self.partitions.iter().any(|q| q.name == c2_name)
                        || (i + 2 < self.partitions.len() && self.partitions[i + 2].name == "cert2")
                        || (i + 1 < self.partitions.len() && self.partitions[i + 1].name == "cert2")
                };
                LkPartitionInfo {
                    name: p.name.clone(),
                    data_size: p.data.len() as u64,
                    memory_address: p.memory_address,
                    mode: p.mode,
                    alignment: p.alignment,
                    is_extended: p.is_extended,
                    has_cert2,
                }
            })
            .collect()
    }
}

// ── Binary Patch Engine ──────────────────────────────────────────────────────

pub fn default_patches() -> BTreeMap<String, Vec<(Vec<u8>, Vec<u8>)>> {
    let mut map = BTreeMap::new();
    map.insert(
        "fastboot".to_string(),
        vec![
            (
                hex_decode("2de9f04fadf5ac5d").unwrap(),
                hex_decode("00207047").unwrap(),
            ),
            (
                hex_decode("f0b5adf5925d").unwrap(),
                hex_decode("00207047").unwrap(),
            ),
        ],
    );
    map.insert(
        "dm_verity".to_string(),
        vec![
            (
                hex_decode("30b583b002ab0022").unwrap(),
                hex_decode("00207047").unwrap(),
            ),
            (
                hex_decode("022800d0704738b53224e0f7").unwrap(),
                hex_decode("00207047").unwrap(),
            ),
        ],
    );
    map.insert(
        "orange_state".to_string(),
        vec![
            (
                hex_decode("08b50a4b7b441b681b68022b").unwrap(),
                hex_decode("00207047").unwrap(),
            ),
            (
                hex_decode("08b50e4b7b441b681b68022b").unwrap(),
                hex_decode("00207047").unwrap(),
            ),
        ],
    );
    map.insert(
        "red_state".to_string(),
        vec![(
            hex_decode("f0b5002489b0").unwrap(),
            hex_decode("00207047").unwrap(),
        )],
    );
    map
}

fn hex_decode(s: &str) -> Result<Vec<u8>> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if !clean.len().is_multiple_of(2) {
        bail!("odd hex length '{s}'");
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for i in (0..clean.len()).step_by(2) {
        let byte = u8::from_str_radix(&clean[i..i + 2], 16)
            .with_context(|| format!("invalid hex '{s}'"))?;
        out.push(byte);
    }
    Ok(out)
}

#[derive(Debug, Deserialize)]
struct PatchFile {
    #[serde(default = "default_mode")]
    mode: String,
    #[serde(flatten)]
    categories: BTreeMap<String, BTreeMap<String, String>>,
}

fn default_mode() -> String {
    "update".to_string()
}

pub fn load_patches(
    patches_json: Option<&Path>,
) -> Result<BTreeMap<String, Vec<(Vec<u8>, Vec<u8>)>>> {
    let mut base = default_patches();
    let Some(path) = patches_json else {
        return Ok(base);
    };
    let pf: PatchFile = serde_json::from_slice(
        &fs::read(path).with_context(|| format!("failed to read {}", path.display()))?,
    )?;
    if pf.mode.eq_ignore_ascii_case("replace") {
        base.clear();
    }
    for (cat, rules) in pf.categories {
        let entry = base.entry(cat).or_default();
        for (needle_hex, patch_hex) in rules {
            entry.push((hex_decode(&needle_hex)?, hex_decode(&patch_hex)?));
        }
    }
    Ok(base)
}

// ── Security Policy Analyzer & Patcher ───────────────────────────────────────

#[derive(Debug, Clone, Serialize)]
pub struct SecurityPolicy {
    pub name: String,
    pub nosbc_lock: i8,
    pub nosbc_unlock: i8,
    pub sbc_lock: i8,
    pub sbc_unlock: i8,
}

#[derive(Debug, Clone, Serialize)]
pub struct PolicyAnalysis {
    pub load_address: String,
    pub address_mask: String,
    pub policy_table_found: bool,
    pub policy_table_offset: Option<String>,
    pub policies: Vec<SecurityPolicy>,
}

const POLICY_STRUCT_SIZE: usize = 28; // <I IIII bbbb I
const LOCK_STATE_PATTERN: [u8; 8] = [0x7b, 0x44, 0x1b, 0x68, 0xdb, 0x68, 0x23, 0x60];
const LOCK_STATE_REPLACEMENT: [u8; 2] = [0x04, 0x23];

fn find_default_policy_offsets(data: &[u8]) -> HashSet<usize> {
    let mut set = HashSet::new();
    let needle = b"default\0";
    let mut pos = 0;
    while let Some(idx) = data[pos..].windows(needle.len()).position(|w| w == needle) {
        set.insert(pos + idx);
        pos += idx + 1;
    }
    set
}

fn find_policy_table_offset(part: &LkPartition) -> Option<usize> {
    let load_addr = part.memory_address as u32;
    let mask: u32 = if load_addr == 0xFFFF_FFFF {
        0x000F_FFFF
    } else {
        0xFFFF_FFFF
    };
    let candidates = find_default_policy_offsets(&part.data);
    if candidates.is_empty() || part.data.len() < POLICY_STRUCT_SIZE {
        return None;
    }
    for i in (0..part.data.len().saturating_sub(4)).step_by(4) {
        let ptr = u32::from_le_bytes(part.data[i..i + 4].try_into().unwrap());
        let off = (ptr.wrapping_sub(load_addr) & mask) as usize;
        if candidates.contains(&off) && i >= 4 {
            let pos = i - 4;
            if pos + POLICY_STRUCT_SIZE <= part.data.len() {
                let swid = u32::from_le_bytes(part.data[pos..pos + 4].try_into().unwrap());
                let p2 = u32::from_le_bytes(part.data[pos + 8..pos + 12].try_into().unwrap());
                let p3 = u32::from_le_bytes(part.data[pos + 12..pos + 16].try_into().unwrap());
                if swid == 0 && p2 == 0 && p3 == 0 {
                    return Some(pos);
                }
            }
        }
    }
    None
}

pub fn analyze_lk_policies(part: &LkPartition) -> PolicyAnalysis {
    let load_addr = part.memory_address as u32;
    let mask: u32 = if load_addr == 0xFFFF_FFFF {
        0x000F_FFFF
    } else {
        0xFFFF_FFFF
    };
    let table_off = find_policy_table_offset(part);
    let mut policies = Vec::new();
    if let Some(mut pos) = table_off {
        while pos + POLICY_STRUCT_SIZE <= part.data.len() {
            let p1 = u32::from_le_bytes(part.data[pos + 4..pos + 8].try_into().unwrap());
            if p1 == 0 {
                break;
            }
            let name_off = (p1.wrapping_sub(load_addr) & mask) as usize;
            if name_off >= part.data.len() {
                break;
            }
            let slice = &part.data[name_off..(name_off + 128).min(part.data.len())];
            let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
            let Ok(name) = std::str::from_utf8(&slice[..end]) else {
                break;
            };
            if name == "NULL" {
                break;
            }
            policies.push(SecurityPolicy {
                name: name.to_string(),
                nosbc_lock: part.data[pos + 20] as i8,
                nosbc_unlock: part.data[pos + 21] as i8,
                sbc_lock: part.data[pos + 22] as i8,
                sbc_unlock: part.data[pos + 23] as i8,
            });
            pos += POLICY_STRUCT_SIZE;
        }
    }
    PolicyAnalysis {
        load_address: format!("0x{load_addr:08x}"),
        address_mask: format!("0x{mask:08x}"),
        policy_table_found: !policies.is_empty(),
        policy_table_offset: table_off.map(|o| format!("0x{o:x}")),
        policies,
    }
}

pub fn patch_lk_policies(part: &mut LkPartition) -> bool {
    let mut patched = false;
    if let Some(mut pos) = find_policy_table_offset(part) {
        while pos + POLICY_STRUCT_SIZE <= part.data.len() {
            let p1 = u32::from_le_bytes(part.data[pos + 4..pos + 8].try_into().unwrap());
            if p1 == 0 {
                break;
            }
            part.data[pos + 20..pos + 24].fill(0);
            pos += POLICY_STRUCT_SIZE;
            patched = true;
        }
    }
    let matches: Vec<usize> = part
        .data
        .windows(LOCK_STATE_PATTERN.len())
        .enumerate()
        .filter_map(|(i, w)| (w == LOCK_STATE_PATTERN).then_some(i))
        .collect();
    if matches.len() == 1 {
        let patch_pos = matches[0] + 4;
        part.data[patch_pos..patch_pos + 2].copy_from_slice(&LOCK_STATE_REPLACEMENT);
        patched = true;
    }
    patched
}

// ── Minimal ASN.1 DER Helpers for MediaTek cert2 Bypass ──────────────────────

fn parse_der_tlv(buf: &[u8], off: usize) -> Result<(u8, usize, usize, usize)> {
    if off >= buf.len() {
        bail!("truncated DER TLV at {off}");
    }
    let tag = buf[off];
    if off + 1 >= buf.len() {
        bail!("truncated DER length at {off}");
    }
    let len_b = buf[off + 1];
    let (content_off, content_len) = if len_b < 0x80 {
        (off + 2, len_b as usize)
    } else {
        let num_octets = (len_b & 0x7F) as usize;
        if num_octets == 0 || num_octets > 4 || off + 2 + num_octets > buf.len() {
            bail!("invalid DER long length at {off}");
        }
        let mut len = 0usize;
        for &b in &buf[off + 2..off + 2 + num_octets] {
            len = (len << 8) | (b as usize);
        }
        (off + 2 + num_octets, len)
    };
    let end = content_off + content_len;
    if end > buf.len() {
        bail!("DER TLV exceeds buffer bounds");
    }
    Ok((tag, off, content_off, end))
}

fn encode_der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + content.len());
    out.push(tag);
    if content.len() < 0x80 {
        out.push(content.len() as u8);
    } else {
        let bytes = content.len().to_be_bytes();
        let first_nz = bytes
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(bytes.len() - 1);
        let octets = &bytes[first_nz..];
        out.push(0x80 | (octets.len() as u8));
        out.extend_from_slice(octets);
    }
    out.extend_from_slice(content);
    out
}

fn encode_der_bitstring(octets: &[u8]) -> Vec<u8> {
    let mut content = Vec::with_capacity(1 + octets.len());
    content.push(0x00); // 0 unused bits
    content.extend_from_slice(octets);
    encode_der_tlv(0x03, &content)
}

/// Parses MediaTek cert2 outer SEQUENCE -> inner SEQUENCE[0] children TLV ranges.
fn parse_cert2_inner_children(cert2: &[u8]) -> Result<Vec<(u8, usize, usize, usize)>> {
    let (outer_tag, _, outer_c, outer_e) = parse_der_tlv(cert2, 0)?;
    if outer_tag != 0x30 || outer_e != cert2.len() {
        bail!("cert2 outer element is not a single SEQUENCE");
    }
    let (inner_tag, _, inner_c, inner_e) = parse_der_tlv(cert2, outer_c)?;
    if inner_tag != 0x30 {
        bail!("cert2 inner[0] is not a SEQUENCE");
    }
    let mut children = Vec::new();
    let mut pos = inner_c;
    while pos < inner_e {
        let tlv = parse_der_tlv(cert2, pos)?;
        pos = tlv.3;
        children.push(tlv);
    }
    if children.len() <= 14 {
        bail!(
            "cert2 inner sequence has {} elements (expected > 14)",
            children.len()
        );
    }
    Ok(children)
}

pub fn build_bypass_cert2(
    original_cert2: &[u8],
    header_hash: &[u8],
    image_hash: &[u8],
    mode: CertBypassMode,
) -> Result<Vec<u8>> {
    let children = parse_cert2_inner_children(original_cert2)?;
    let image_oid_raw = &original_cert2[children[9].1..children[9].3];
    let header_oid_raw = &original_cert2[children[13].1..children[13].3];

    match mode {
        CertBypassMode::Override => {
            let mut inner = Vec::new();
            inner.extend_from_slice(header_oid_raw);
            inner.extend_from_slice(&encode_der_bitstring(header_hash));
            inner.extend_from_slice(image_oid_raw);
            inner.extend_from_slice(&encode_der_bitstring(image_hash));
            let mut out = encode_der_tlv(0xA0, &inner);
            out.extend_from_slice(original_cert2);
            Ok(out)
        }
        CertBypassMode::Wrap => {
            let verified_copy = encode_der_bitstring(original_cert2);
            // Rebuild inner[0] with updated BIT STRINGs at 10 and 14.
            let mut inner_content = Vec::new();
            for (idx, &(_, s, _, e)) in children.iter().enumerate() {
                if idx == 10 {
                    inner_content.extend_from_slice(&encode_der_bitstring(image_hash));
                } else if idx == 14 {
                    inner_content.extend_from_slice(&encode_der_bitstring(header_hash));
                } else {
                    inner_content.extend_from_slice(&original_cert2[s..e]);
                }
            }
            let new_inner = encode_der_tlv(0x30, &inner_content);
            let (_, _, outer_c, outer_e) = parse_der_tlv(original_cert2, 0)?;
            let (_, _, _, first_e) = parse_der_tlv(original_cert2, outer_c)?;
            let mut outer_content = new_inner;
            outer_content.extend_from_slice(&original_cert2[first_e..outer_e]);
            let forged_copy = encode_der_tlv(0x30, &outer_content);

            let mut out = verified_copy;
            out.extend_from_slice(&forged_copy);
            Ok(out)
        }
    }
}

pub fn apply_cert_bypass(img: &mut LkImage, mode: CertBypassMode) -> Result<Vec<String>> {
    let mut signed = Vec::new();
    let count = img.partitions.len();
    for i in 0..count {
        let pname = &img.partitions[i].name;
        if pname == "cert1"
            || pname == "cert2"
            || pname.ends_with("-cert1")
            || pname.ends_with("-cert2")
        {
            continue;
        }
        let c2_name = format!("{pname}-cert2");
        let c2_idx = img
            .partitions
            .iter()
            .position(|p| p.name == c2_name)
            .or_else(|| {
                if i + 2 < count && img.partitions[i + 2].name == "cert2" {
                    Some(i + 2)
                } else if i + 1 < count && img.partitions[i + 1].name == "cert2" {
                    Some(i + 1)
                } else {
                    None
                }
            });
        let Some(c2_i) = c2_idx else {
            continue;
        };
        let (hdr_hash, img_hash) = img.partitions[i].compute_hashes();
        let orig_cert2 = img.partitions[c2_i].data.clone();
        if let Ok(children) = parse_cert2_inner_children(&orig_cert2) {
            let emb_img = &orig_cert2[children[10].2 + 1..children[10].3];
            let emb_hdr = &orig_cert2[children[14].2 + 1..children[14].3];
            if emb_img == img_hash.as_slice() && emb_hdr == hdr_hash.as_slice() {
                continue;
            }
            let forged = build_bypass_cert2(&orig_cert2, &hdr_hash, &img_hash, mode)?;
            img.partitions[c2_i].data = forged;
            signed.push(img.partitions[i].name.clone());
        }
    }
    Ok(signed)
}

// ── Top-level CLI Entrypoint ─────────────────────────────────────────────────

#[derive(Debug, Default)]
pub struct LkPatchOptions {
    pub out: Option<std::path::PathBuf>,
    pub list: bool,
    pub dump: Option<String>,
    pub analyze_policies: bool,
    pub patch_policies: bool,
    pub cert_bypass: Option<CertBypassMode>,
    pub categories: Vec<String>,
    pub exclude: Vec<String>,
    pub patches_json: Option<std::path::PathBuf>,
    pub dry_run: bool,
}

pub fn run_lk_patch(image_path: &Path, opts: &LkPatchOptions) -> Result<()> {
    let raw =
        fs::read(image_path).with_context(|| format!("failed to read {}", image_path.display()))?;
    let mut img = LkImage::parse(&raw)?;

    if opts.list {
        for info in img.partition_infos() {
            println!(
                "{:<16} size={:<10} addr=0x{:08x} ext={} cert2={}",
                info.name, info.data_size, info.memory_address, info.is_extended, info.has_cert2
            );
        }
        return Ok(());
    }

    if let Some(ref dump_name) = opts.dump {
        let part = img
            .partitions
            .iter()
            .find(|p| p.name == *dump_name)
            .ok_or_else(|| anyhow!("partition '{dump_name}' not found"))?;
        let out_file = opts
            .out
            .clone()
            .unwrap_or_else(|| Path::new(".").join(format!("{dump_name}.bin")));
        fs::write(&out_file, &part.data)?;
        info!(partition = %dump_name, out = %out_file.display(), bytes = part.data.len(), "lk.dump.complete");
        return Ok(());
    }

    if opts.analyze_policies {
        let lk_part = img
            .partitions
            .iter()
            .find(|p| p.name == "lk")
            .ok_or_else(|| anyhow!("no 'lk' partition found"))?;
        let analysis = analyze_lk_policies(lk_part);
        println!("{}", serde_json::to_string_pretty(&analysis)?);
        return Ok(());
    }

    let patches = load_patches(opts.patches_json.as_deref())?;
    let mut binary_hits = 0usize;
    let mut policy_patched = false;

    for part in &mut img.partitions {
        if part.name.ends_with("-cert1")
            || part.name.ends_with("-cert2")
            || part.name == "cert1"
            || part.name == "cert2"
        {
            continue;
        }
        for (cat, rules) in &patches {
            if opts.exclude.contains(cat) {
                continue;
            }
            if !opts.categories.is_empty() && !opts.categories.contains(cat) {
                continue;
            }
            for (needle, repl) in rules {
                if repl.len() > needle.len() || needle.is_empty() {
                    continue;
                }
                let mut pos = 0usize;
                while let Some(idx) = part.data[pos..]
                    .windows(needle.len())
                    .position(|w| w == needle.as_slice())
                {
                    let at = pos + idx;
                    part.data[at..at + repl.len()].copy_from_slice(repl);
                    binary_hits += 1;
                    info!(partition = %part.name, category = %cat, offset = format_args!("0x{at:x}"), "lk.patch.applied");
                    pos = at + needle.len();
                }
            }
        }
        if opts.patch_policies && part.name == "lk" && patch_lk_policies(part) {
            policy_patched = true;
            info!(partition = "lk", "lk.policies.patched");
        }
    }

    let resigned = if let Some(mode) = opts.cert_bypass {
        apply_cert_bypass(&mut img, mode)?
    } else {
        Vec::new()
    };

    if opts.dry_run {
        info!(
            binary_hits,
            policy_patched,
            resigned = ?resigned,
            "lk.patch.dry_run"
        );
        return Ok(());
    }

    let out_path = opts.out.clone().unwrap_or_else(|| {
        let stem = image_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("lk");
        image_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(format!("{stem}_patched.img"))
    });
    let out_bytes = img.to_bytes();
    fs::write(&out_path, out_bytes)?;
    info!(
        out = %out_path.display(),
        binary_hits,
        policy_patched,
        resigned = ?resigned,
        "lk.patch.complete"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lk_image_parse_patch_and_rebuild_roundtrip() {
        let mut hdr = [0u8; 512];
        hdr[0..4].copy_from_slice(&MKIMG_MAGIC.to_le_bytes());
        let mut data = vec![0u8; 32];
        let needle = hex_decode("f0b5002489b0").unwrap();
        data[4..4 + needle.len()].copy_from_slice(&needle);
        hdr[4..8].copy_from_slice(&(data.len() as u32).to_le_bytes());
        hdr[8..10].copy_from_slice(b"lk");
        hdr[48..52].copy_from_slice(&MKIMG_MAGIC.to_le_bytes());
        hdr[52..56].copy_from_slice(&512u32.to_le_bytes());
        hdr[64..68].copy_from_slice(&1u32.to_le_bytes());
        hdr[68..72].copy_from_slice(&16u32.to_le_bytes());

        let mut raw = Vec::new();
        raw.extend_from_slice(&hdr);
        raw.extend_from_slice(&data);

        let work = std::env::temp_dir().join(format!("opreker_lk_{}", std::process::id()));
        let _ = fs::remove_dir_all(&work);
        fs::create_dir_all(&work).unwrap();
        let in_path = work.join("lk.img");
        let out_path = work.join("lk_patched.img");
        fs::write(&in_path, &raw).unwrap();

        run_lk_patch(
            &in_path,
            &LkPatchOptions {
                out: Some(out_path.clone()),
                ..Default::default()
            },
        )
        .unwrap();

        let patched_raw = fs::read(&out_path).unwrap();
        let parsed = LkImage::parse(&patched_raw).unwrap();
        assert_eq!(parsed.partitions[0].name, "lk");
        assert_eq!(&parsed.partitions[0].data[4..8], &[0x00, 0x20, 0x70, 0x47]);

        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn cert2_bypass_override_and_wrap_succeed() {
        // Construct a minimal DER cert2 SEQUENCE { SEQUENCE { [0..14] } }
        let oid = [
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        ];
        let dummy_hash = encode_der_bitstring(&[0xAAu8; 32]);
        let mut inner = Vec::new();
        for i in 0..15 {
            if i == 9 || i == 13 {
                inner.extend_from_slice(&oid);
            } else {
                inner.extend_from_slice(&dummy_hash);
            }
        }
        let cert2 = encode_der_tlv(0x30, &encode_der_tlv(0x30, &inner));
        let hdr_h = [0x11u8; 32];
        let img_h = [0x22u8; 32];

        let ov = build_bypass_cert2(&cert2, &hdr_h, &img_h, CertBypassMode::Override).unwrap();
        assert_eq!(ov[0], 0xA0);
        let (_, _, _, ov_tlv_end) = parse_der_tlv(&ov, 0).unwrap();
        assert_eq!(&ov[ov_tlv_end..], cert2.as_slice());
        assert!(ov[..ov_tlv_end].windows(32).any(|w| w == hdr_h));
        assert!(ov[..ov_tlv_end].windows(32).any(|w| w == img_h));

        let wr = build_bypass_cert2(&cert2, &hdr_h, &img_h, CertBypassMode::Wrap).unwrap();
        assert_eq!(wr[0], 0x03);
        let (_, _, _, wr_first_end) = parse_der_tlv(&wr, 0).unwrap();
        let forged = &wr[wr_first_end..];
        let children = parse_cert2_inner_children(forged).unwrap();
        assert_eq!(&forged[children[10].2 + 1..children[10].3], &img_h);
        assert_eq!(&forged[children[14].2 + 1..children[14].3], &hdr_h);
    }
}

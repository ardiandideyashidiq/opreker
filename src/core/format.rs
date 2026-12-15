use crate::lp::parse_lp_metadata;
use crate::sparse::{ImageSource, read_u16_le, read_u32_le};
use anyhow::Result;
use serde::Serialize;

pub const PAYLOAD_MAGIC: &[u8; 4] = b"CrAU";
pub const BOOT_MAGIC: &[u8; 8] = b"ANDROID!";
pub const VENDOR_BOOT_MAGIC: &[u8; 8] = b"VNDRBOOT";
pub const EROFS_SUPER_OFFSET: u64 = 1024;
pub const EROFS_SUPER_MAGIC: u32 = 0xE0F5_E1E2;
pub const EXT4_MAGIC_OFFSET: u64 = 1024 + 0x38;
pub const EXT4_SUPER_MAGIC: u16 = 0xEF53;
pub const F2FS_SUPER_OFFSET: u64 = 1024;
pub const F2FS_SUPER_MAGIC: u32 = 0xF2F5_2010;
pub const PAC_MAGIC_OFFSET: u64 = 2116;
pub const PAC_MAGIC: u32 = 0xFFFA_FFFA;
pub const DTBO_MAGIC: u32 = 0xD7B7_AB1E;
pub const MTK_PART_MAGIC: u32 = 0x5888_1688;
pub const AML_RES_MAGIC: &[u8; 8] = b"AML_RES!";
pub const RSCE_MAGIC: &[u8; 4] = b"RSCE";
pub const ROMFS_MAGIC: &[u8; 8] = b"-rom1fs-";
pub const ZIP_MAGIC: &[u8; 4] = b"PK\x03\x04";
pub const SEVENZ_MAGIC: &[u8; 6] = b"7z\xBC\xAF\x27\x1C";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageKind {
    Sparse,
    Super,
    Erofs,
    Ext4,
    F2fs,
    Boot,
    VendorBoot,
    Vbmeta,
    Dtbo,
    Logo,
    Amlogic,
    Rockchip,
    Romfs,
    Squashfs,
    Splash,
    Payload,
    Zip,
    SevenZ,
    Tar,
    TarGz,
    Pac,
    Kdz,
    Dz,
    Ozip,
    Ofp,
    Ops,
    UpdateApp,
    Allwinner,
    Nb0,
    Gpt,
    Raw,
}

impl ImageKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sparse => "sparse",
            Self::Super => "super",
            Self::Erofs => "erofs",
            Self::Ext4 => "ext4",
            Self::F2fs => "f2fs",
            Self::Boot => "boot",
            Self::VendorBoot => "vendor_boot",
            Self::Vbmeta => "vbmeta",
            Self::Dtbo => "dtbo",
            Self::Logo => "logo",
            Self::Amlogic => "amlogic",
            Self::Rockchip => "rockchip",
            Self::Romfs => "romfs",
            Self::Squashfs => "squashfs",
            Self::Splash => "splash",
            Self::Payload => "payload",
            Self::Zip => "zip",
            Self::SevenZ => "7z",
            Self::Tar => "tar",
            Self::TarGz => "tar_gz",
            Self::Pac => "pac",
            Self::Kdz => "kdz",
            Self::Dz => "dz",
            Self::Ozip => "ozip",
            Self::Ofp => "ofp",
            Self::Ops => "ops",
            Self::UpdateApp => "update_app",
            Self::Allwinner => "allwinner",
            Self::Nb0 => "nb0",
            Self::Gpt => "gpt",
            Self::Raw => "raw",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ProbeResult {
    pub kind: ImageKind,
    pub size: u64,
    pub is_sparse: bool,
    pub sparse_chunks: usize,
}

fn read_magic(src: &ImageSource, offset: u64, len: usize) -> Result<Vec<u8>> {
    if offset >= src.len() {
        return Ok(Vec::new());
    }
    let avail = (src.len() - offset).min(len as u64) as usize;
    let mut buf = vec![0u8; avail];
    src.read_at(offset, &mut buf)?;
    Ok(buf)
}

fn magic_starts_with(buf: &[u8], magic: &[u8]) -> bool {
    buf.len() >= magic.len() && &buf[..magic.len()] == magic
}

/// Probes an opened raw/sparse image source without extracting it.
pub fn detect_source(src: &ImageSource) -> Result<ProbeResult> {
    let kind = detect_kind(src)?;
    Ok(ProbeResult {
        kind,
        size: src.len(),
        is_sparse: src.is_sparse(),
        sparse_chunks: src.chunk_count(),
    })
}

pub fn detect_kind(src: &ImageSource) -> Result<ImageKind> {
    let head = read_magic(src, 0, 16)?;
    if magic_starts_with(&head, PAYLOAD_MAGIC) {
        return Ok(ImageKind::Payload);
    }
    if magic_starts_with(&head, BOOT_MAGIC) {
        return Ok(ImageKind::Boot);
    }
    if magic_starts_with(&head, VENDOR_BOOT_MAGIC) {
        return Ok(ImageKind::VendorBoot);
    }
    if magic_starts_with(&head, crate::avb::AVB_MAGIC) {
        return Ok(ImageKind::Vbmeta);
    }
    if magic_starts_with(&head, ROMFS_MAGIC) {
        return Ok(ImageKind::Romfs);
    }
    if magic_starts_with(&head, crate::squashfs::SQUASHFS_MAGIC) {
        return Ok(ImageKind::Squashfs);
    }
    if crate::splash::is_splash_source(src).is_some() {
        return Ok(ImageKind::Splash);
    }
    if magic_starts_with(&head, RSCE_MAGIC) {
        return Ok(ImageKind::Rockchip);
    }
    if crate::kdz::is_kdz_magic(&head).is_some() {
        return Ok(ImageKind::Kdz);
    }
    if magic_starts_with(&head, crate::kdz::DZ_MAGIC) {
        return Ok(ImageKind::Dz);
    }
    if magic_starts_with(&head, crate::vendor_fmt::UPDATE_APP_MAGIC) {
        return Ok(ImageKind::UpdateApp);
    }
    if magic_starts_with(&head, crate::vendor_fmt::IMAGEWTY_MAGIC) {
        return Ok(ImageKind::Allwinner);
    }
    if magic_starts_with(&head, crate::ozip::OZIP_MAGIC) {
        return Ok(ImageKind::Ozip);
    }
    if magic_starts_with(&head, ZIP_MAGIC) {
        return Ok(ImageKind::Zip);
    }
    if magic_starts_with(&head, SEVENZ_MAGIC) {
        return Ok(ImageKind::SevenZ);
    }
    if crate::archive::is_gzip_tar(src) {
        return Ok(ImageKind::TarGz);
    }
    if head.len() >= 4 && read_u32_le(&head, 0) == DTBO_MAGIC {
        return Ok(ImageKind::Dtbo);
    }
    if head.len() >= 4 && read_u32_le(&head, 0) == MTK_PART_MAGIC {
        return Ok(ImageKind::Logo);
    }
    if head.len() >= 16 && &head[8..16] == AML_RES_MAGIC {
        return Ok(ImageKind::Amlogic);
    }
    if head.len() >= 12 && head[8..12].eq_ignore_ascii_case(b"LOGO") {
        return Ok(ImageKind::Logo);
    }
    let ext4_head = read_magic(src, EXT4_MAGIC_OFFSET, 2)?;
    if ext4_head.len() >= 2 && read_u16_le(&ext4_head, 0) == EXT4_SUPER_MAGIC {
        return Ok(ImageKind::Ext4);
    }
    let erofs_head = read_magic(src, EROFS_SUPER_OFFSET, 4)?;
    if erofs_head.len() >= 4 && read_u32_le(&erofs_head, 0) == EROFS_SUPER_MAGIC {
        return Ok(ImageKind::Erofs);
    }
    let f2fs_head = read_magic(src, F2FS_SUPER_OFFSET, 4)?;
    if f2fs_head.len() >= 4 && read_u32_le(&f2fs_head, 0) == F2FS_SUPER_MAGIC {
        return Ok(ImageKind::F2fs);
    }
    if parse_lp_metadata(src).is_ok() {
        return Ok(ImageKind::Super);
    }
    if let Some(kind) = crate::ofp::is_ofp_or_ops(src) {
        return Ok(if kind == "ops" {
            ImageKind::Ops
        } else {
            ImageKind::Ofp
        });
    }
    let tar_head = read_magic(src, 0, 512)?;
    if crate::archive::is_tar_header(&tar_head) {
        return Ok(ImageKind::Tar);
    }
    let pac_head = read_magic(src, PAC_MAGIC_OFFSET, 4)?;
    if pac_head.len() >= 4 && read_u32_le(&pac_head, 0) == PAC_MAGIC {
        return Ok(ImageKind::Pac);
    }
    if crate::vendor_fmt::is_gpt_source(src) {
        return Ok(ImageKind::Gpt);
    }
    if crate::vendor_fmt::is_nb0_source(src) {
        return Ok(ImageKind::Nb0);
    }
    if src.is_sparse() {
        return Ok(ImageKind::Sparse);
    }
    Ok(ImageKind::Raw)
}

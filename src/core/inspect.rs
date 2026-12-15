use crate::format::{ImageKind, detect_source};
use crate::lp::parse_lp_metadata;
use crate::sparse::ImageSource;
use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::fs::File;
use std::path::Path;

#[derive(Debug, Serialize)]
struct ImageInfo {
    #[serde(flatten)]
    probe: crate::format::ProbeResult,
    details: Option<Value>,
}

pub fn inspect_image_json(image: &Path) -> Result<Value> {
    let info = build_image_info(image)?;
    serde_json::to_value(&info).context("failed to serialize inspect result")
}

fn build_image_info(image: &Path) -> Result<ImageInfo> {
    let file = File::open(image).with_context(|| format!("failed to open {}", image.display()))?;
    let src = ImageSource::open(&file)?;
    let probe = detect_source(&src)?;
    let details = match probe.kind {
        ImageKind::Super => Some(
            serde_json::to_value(parse_lp_metadata(&src)?)
                .context("failed to serialize super metadata")?,
        ),
        ImageKind::Payload => Some(crate::payload::inspect_payload(&src)?),
        ImageKind::Boot => Some(crate::boot::inspect_boot(&src, "boot")?),
        ImageKind::VendorBoot => Some(crate::boot::inspect_boot(&src, "vendor_boot")?),
        ImageKind::Vbmeta => Some(crate::avb::inspect_vbmeta(&src)?),
        ImageKind::Dtbo => Some(crate::dtbo::inspect_dtbo(&src)?),
        ImageKind::Ext4 => Some(crate::ext4::inspect_ext4(&src)?),
        ImageKind::F2fs => Some(crate::f2fs::inspect_f2fs(&src)?),
        ImageKind::Zip => Some(crate::archive::inspect_zip(image)?),
        ImageKind::Tar => Some(crate::archive::inspect_tar(image, false)?),
        ImageKind::TarGz => Some(crate::archive::inspect_tar(image, true)?),
        ImageKind::Pac => Some(crate::pac::inspect_pac(&src)?),
        ImageKind::Kdz => Some(crate::kdz::inspect_kdz(&src)?),
        ImageKind::Dz => Some(crate::kdz::inspect_dz(&src)?),
        ImageKind::Ozip => Some(crate::ozip::inspect_ozip(&src)?),
        ImageKind::Ofp => Some(crate::ofp::inspect_ofp(&src)?),
        ImageKind::Ops => Some(crate::ofp::inspect_ops(&src)?),
        ImageKind::Logo => Some(crate::logo::inspect_logo(&src)?),
        ImageKind::Amlogic => Some(crate::amlogic::inspect_amlogic(&src)?),
        ImageKind::Rockchip => Some(crate::rockchip::inspect_rockchip(&src)?),
        ImageKind::Romfs => Some(crate::romfs::inspect_romfs(&src)?),
        ImageKind::Squashfs => Some(crate::squashfs::inspect_squashfs(image, &src)?),
        ImageKind::Splash => Some(crate::splash::inspect_splash(&src)?),
        ImageKind::UpdateApp => Some(crate::vendor_fmt::inspect_update_app(&src)?),
        ImageKind::Allwinner => Some(crate::vendor_fmt::inspect_allwinner(&src)?),
        ImageKind::Nb0 => Some(crate::vendor_fmt::inspect_nb0(&src)?),
        ImageKind::Gpt => Some(crate::vendor_fmt::inspect_gpt(&src)?),
        _ => None,
    };
    Ok(ImageInfo { probe, details })
}

pub fn run_inspect(image: &Path, json: bool) -> Result<()> {
    let info = build_image_info(image)?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&info).context("failed to serialize inspect result")?
        );
    } else {
        println!("path: {}", image.display());
        println!("kind: {}", info.probe.kind.as_str());
        println!("size: {} bytes", info.probe.size);
        println!("sparse: {}", info.probe.is_sparse);
        if info.probe.sparse_chunks > 0 {
            println!("sparse_chunks: {}", info.probe.sparse_chunks);
        }
        if let Some(details) = &info.details
            && let Some(obj) = details.as_object()
        {
            if let Some(parts) = obj.get("partitions").and_then(Value::as_array) {
                println!("partitions: {}", parts.len());
                for part in parts {
                    if let (Some(name), Some(size)) = (
                        part.get("name").and_then(Value::as_str),
                        part.get("size_bytes").and_then(Value::as_u64),
                    ) {
                        println!("  - {name}: {size} bytes");
                    }
                }
            }
        }
    }
    Ok(())
}

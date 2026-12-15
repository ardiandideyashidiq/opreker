use crate::erofs::{ErofsInode, ErofsVolume};
use crate::lp::{PartitionReader, parse_lp_metadata};
use crate::overlay::{
    AttrOverride, DeltaMetadata, MountState, WHITEOUT_PREFIX, default_android_owner,
    delta_part_dir, has_whiteout, is_hidden_in_backing, is_opaque_dir, is_whiteout_name,
    load_mount_state, opaque_path, save_mount_state, state_dir_for_mount, summarize_delta,
    whiteout_path,
};
use crate::sparse::ImageSource;
use anyhow::{Context, Result, bail};
use fuser::{
    AccessFlags, BsdFileFlags, Config, Errno, FileAttr, FileHandle, FileType, Filesystem,
    Generation, INodeNo, KernelConfig, MountOption, OpenFlags, Owner, RenameFlags, ReplyAttr,
    ReplyCreate, ReplyData, ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyOpen, ReplyWrite,
    ReplyXattr, Request, Session, TimeOrNow,
};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tracing::info;

const TTL: Duration = Duration::from_secs(1);
const S_IFMT: u16 = 0o170000;
const S_IFSOCK: u16 = 0o140000;
const S_IFLNK: u16 = 0o120000;
const S_IFBLK: u16 = 0o060000;
const S_IFDIR: u16 = 0o040000;
const S_IFCHR: u16 = 0o020000;
const S_IFIFO: u16 = 0o010000;

enum BackingPart {
    Erofs {
        name: String,
        _reader: Box<PartitionReader<'static>>,
        volume: ErofsVolume<'static>,
        dir_cache: RwLock<HashMap<String, u64>>,
    },
    RawBlob {
        name: String,
        size: u64,
        reader: Box<PartitionReader<'static>>,
    },
}

// Safety: ImageSource is Sync + Send (mmap + File), PartitionReader and ErofsVolume only hold &ImageSource and read-only metadata.
unsafe impl Send for BackingPart {}
unsafe impl Sync for BackingPart {}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum VNodeKey {
    SuperRoot,
    PartEntry { part_idx: usize, rel: String },
    RawBlob { part_idx: usize },
}

struct InodeTable {
    next_ino: u64,
    key_to_ino: HashMap<VNodeKey, u64>,
    ino_to_key: HashMap<u64, VNodeKey>,
}

impl InodeTable {
    fn new(root_key: VNodeKey) -> Self {
        let mut key_to_ino = HashMap::new();
        let mut ino_to_key = HashMap::new();
        key_to_ino.insert(root_key.clone(), 1);
        ino_to_key.insert(1, root_key);
        Self {
            next_ino: 2,
            key_to_ino,
            ino_to_key,
        }
    }

    fn get_or_insert(&mut self, key: VNodeKey) -> u64 {
        if let Some(&ino) = self.key_to_ino.get(&key) {
            return ino;
        }
        let ino = self.next_ino;
        self.next_ino += 1;
        self.key_to_ino.insert(key.clone(), ino);
        self.ino_to_key.insert(ino, key);
        ino
    }

    fn get_key(&self, ino: u64) -> Option<VNodeKey> {
        self.ino_to_key.get(&ino).cloned()
    }
}

#[derive(Clone)]
enum OpenHandle {
    ErofsFile {
        part_idx: usize,
        nid: u64,
        cached: Arc<OnceLock<Arc<Vec<u8>>>>,
    },
    RawBlob(usize),
    DeltaFile(Arc<File>),
}

thread_local! {
    static READ_SCRATCH: RefCell<Vec<u8>> = RefCell::new(Vec::with_capacity(128 * 1024));
}

pub struct OprekerFs {
    _file: Box<File>,
    _src: Box<ImageSource>,
    is_super: bool,
    read_only: bool,
    state_dir: PathBuf,
    parts: Vec<BackingPart>,
    inodes: RwLock<InodeTable>,
    delta_meta: RwLock<DeltaMetadata>,
    next_fh: AtomicU64,
    open_files: Mutex<HashMap<u64, OpenHandle>>,
    host_uid: u32,
    host_gid: u32,
}

impl OprekerFs {
    pub fn open(image_path: &Path, state_dir: &Path, read_only: bool) -> Result<Self> {
        let file = Box::new(
            File::open(image_path)
                .with_context(|| format!("failed to open {}", image_path.display()))?,
        );
        let file_ref: &'static File = unsafe { &*(file.as_ref() as *const File) };
        let src = Box::new(ImageSource::open(file_ref)?);
        let src_ref: &'static ImageSource = unsafe { &*(src.as_ref() as *const ImageSource) };

        let mut parts = Vec::new();
        let is_super = if let Ok(lp_meta) = parse_lp_metadata(src_ref) {
            for part in lp_meta.partitions.iter().filter(|p| p.size_bytes > 0) {
                let reader = Box::new(PartitionReader::from_partition(src_ref, part));
                let reader_ref: &'static PartitionReader<'static> =
                    unsafe { &*(reader.as_ref() as *const PartitionReader<'static>) };
                if let Ok(volume) = ErofsVolume::open(reader_ref) {
                    let mut dir_cache = HashMap::new();
                    dir_cache.insert(String::new(), volume.sb.root_nid);
                    parts.push(BackingPart::Erofs {
                        name: part.name.clone(),
                        _reader: reader,
                        volume,
                        dir_cache: RwLock::new(dir_cache),
                    });
                } else {
                    parts.push(BackingPart::RawBlob {
                        name: part.name.clone(),
                        size: part.size_bytes,
                        reader,
                    });
                }
            }
            true
        } else {
            let part_name = image_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("partition")
                .to_string();
            let reader = Box::new(PartitionReader::from_whole_image(src_ref));
            let reader_ref: &'static PartitionReader<'static> =
                unsafe { &*(reader.as_ref() as *const PartitionReader<'static>) };
            let volume = ErofsVolume::open(reader_ref)
                .context("image is neither an Android super image nor a valid EROFS image")?;
            let mut dir_cache = HashMap::new();
            dir_cache.insert(String::new(), volume.sb.root_nid);
            parts.push(BackingPart::Erofs {
                name: part_name,
                _reader: reader,
                volume,
                dir_cache: RwLock::new(dir_cache),
            });
            false
        };

        let root_key = if is_super {
            VNodeKey::SuperRoot
        } else {
            VNodeKey::PartEntry {
                part_idx: 0,
                rel: String::new(),
            }
        };
        let delta_meta = if state_dir.exists() {
            DeltaMetadata::load(state_dir)?
        } else {
            DeltaMetadata::default()
        };

        let host_uid = unsafe { libc::geteuid() };
        let host_gid = unsafe { libc::getegid() };

        Ok(Self {
            _file: file,
            _src: src,
            is_super,
            read_only,
            state_dir: state_dir.to_path_buf(),
            parts,
            inodes: RwLock::new(InodeTable::new(root_key)),
            delta_meta: RwLock::new(delta_meta),
            next_fh: AtomicU64::new(1),
            open_files: Mutex::new(HashMap::new()),
            host_uid,
            host_gid,
        })
    }

    fn part_name(&self, idx: usize) -> &str {
        match &self.parts[idx] {
            BackingPart::Erofs { name, .. } | BackingPart::RawBlob { name, .. } => name,
        }
    }

    fn part_delta_root(&self, part_idx: usize) -> PathBuf {
        delta_part_dir(&self.state_dir, self.part_name(part_idx))
    }

    fn resolve_erofs_nid(&self, part_idx: usize, rel: &str) -> Option<u64> {
        let BackingPart::Erofs {
            volume, dir_cache, ..
        } = &self.parts[part_idx]
        else {
            return None;
        };

        if let Some(&nid) = dir_cache.read().unwrap().get(rel) {
            return Some(nid);
        }

        let mut cur_nid = volume.sb.root_nid;
        let mut cur_rel = String::new();
        let mut parent_rel = String::new();
        for comp in rel.split('/').filter(|s| !s.is_empty()) {
            parent_rel.clear();
            parent_rel.push_str(&cur_rel);
            if !cur_rel.is_empty() {
                cur_rel.push('/');
            }
            cur_rel.push_str(comp);
            if let Some(&cached) = dir_cache.read().unwrap().get(&cur_rel) {
                cur_nid = cached;
                continue;
            }
            let entries = volume.read_dir_by_nid(cur_nid).ok()?;
            let mut found = None;
            {
                let mut cache = dir_cache.write().unwrap();
                for (name, nid, _ft) in entries {
                    if name == comp {
                        found = Some(nid);
                    }
                    let entry_rel = if parent_rel.is_empty() {
                        name
                    } else {
                        let mut s = String::with_capacity(parent_rel.len() + 1 + name.len());
                        s.push_str(&parent_rel);
                        s.push('/');
                        s.push_str(&name);
                        s
                    };
                    cache.insert(entry_rel, nid);
                }
            }
            cur_nid = found?;
        }
        Some(cur_nid)
    }

    fn erofs_inode_to_attr(
        &self,
        ino: u64,
        part_idx: usize,
        rel: &str,
        inode: &ErofsInode,
    ) -> FileAttr {
        let ftype = inode.mode & S_IFMT;
        let kind = match ftype {
            S_IFDIR => FileType::Directory,
            S_IFLNK => FileType::Symlink,
            S_IFCHR => FileType::CharDevice,
            S_IFBLK => FileType::BlockDevice,
            S_IFIFO => FileType::NamedPipe,
            S_IFSOCK => FileType::Socket,
            _ => FileType::RegularFile,
        };
        let mut perm = inode.mode & 0o7777;
        let mut uid = inode.uid;
        let mut gid = inode.gid;
        let key = DeltaMetadata::key(self.part_name(part_idx), rel);
        if let Some(ov) = self.delta_meta.read().unwrap().overrides.get(&key) {
            if let Some(m) = ov.mode {
                perm = m & 0o7777;
            }
            if let Some(u) = ov.uid {
                uid = u;
            }
            if let Some(g) = ov.gid {
                gid = g;
            }
        }
        let mtime = UNIX_EPOCH + Duration::new(inode.mtime, inode.mtime_nsec);
        FileAttr {
            ino: INodeNo(ino),
            size: inode.size,
            blocks: inode.size.div_ceil(512),
            atime: mtime,
            mtime,
            ctime: mtime,
            crtime: mtime,
            kind,
            perm,
            nlink: inode.nlink.max(1),
            uid,
            gid,
            rdev: match ftype {
                S_IFCHR | S_IFBLK => inode.u_raw,
                _ => 0,
            },
            blksize: 4096,
            flags: 0,
        }
    }

    fn delta_meta_to_attr(
        &self,
        ino: u64,
        part_idx: usize,
        rel: &str,
        md: &fs::Metadata,
    ) -> FileAttr {
        let ft = md.file_type();
        let kind = if ft.is_dir() {
            FileType::Directory
        } else if ft.is_symlink() {
            FileType::Symlink
        } else {
            FileType::RegularFile
        };
        let mut perm = (md.mode() as u16) & 0o7777;
        let mut uid = md.uid();
        let mut gid = md.gid();
        let key = DeltaMetadata::key(self.part_name(part_idx), rel);
        if let Some(ov) = self.delta_meta.read().unwrap().overrides.get(&key) {
            if let Some(m) = ov.mode {
                perm = m & 0o7777;
            }
            if let Some(u) = ov.uid {
                uid = u;
            }
            if let Some(g) = ov.gid {
                gid = g;
            }
        }
        let mtime =
            UNIX_EPOCH + Duration::new(md.mtime().max(0) as u64, md.mtime_nsec().max(0) as u32);
        FileAttr {
            ino: INodeNo(ino),
            size: md.len(),
            blocks: md.len().div_ceil(512),
            atime: mtime,
            mtime,
            ctime: mtime,
            crtime: mtime,
            kind,
            perm,
            nlink: md.nlink().max(1) as u32,
            uid,
            gid,
            rdev: 0,
            blksize: 4096,
            flags: 0,
        }
    }

    fn getattr_key(&self, ino: u64, key: &VNodeKey) -> Result<FileAttr, Errno> {
        match key {
            VNodeKey::SuperRoot => Ok(FileAttr {
                ino: INodeNo(ino),
                size: 0,
                blocks: 0,
                atime: UNIX_EPOCH,
                mtime: UNIX_EPOCH,
                ctime: UNIX_EPOCH,
                crtime: UNIX_EPOCH,
                kind: FileType::Directory,
                perm: 0o755,
                nlink: 2 + self.parts.len() as u32,
                uid: self.host_uid,
                gid: self.host_gid,
                rdev: 0,
                blksize: 4096,
                flags: 0,
            }),
            VNodeKey::RawBlob { part_idx } => {
                let BackingPart::RawBlob { size, .. } = &self.parts[*part_idx] else {
                    return Err(Errno::ENOENT);
                };
                Ok(FileAttr {
                    ino: INodeNo(ino),
                    size: *size,
                    blocks: size.div_ceil(512),
                    atime: UNIX_EPOCH,
                    mtime: UNIX_EPOCH,
                    ctime: UNIX_EPOCH,
                    crtime: UNIX_EPOCH,
                    kind: FileType::RegularFile,
                    perm: 0o444,
                    nlink: 1,
                    uid: self.host_uid,
                    gid: self.host_gid,
                    rdev: 0,
                    blksize: 4096,
                    flags: 0,
                })
            }
            VNodeKey::PartEntry { part_idx, rel } => {
                let part_delta = self.part_delta_root(*part_idx);
                let delta_path = if rel.is_empty() {
                    part_delta.clone()
                } else {
                    part_delta.join(rel)
                };
                if let Ok(md) = fs::symlink_metadata(&delta_path) {
                    if !rel.is_empty() && has_whiteout(&part_delta, rel) {
                        return Err(Errno::ENOENT);
                    }
                    return Ok(self.delta_meta_to_attr(ino, *part_idx, rel, &md));
                }
                if is_hidden_in_backing(&part_delta, rel) {
                    return Err(Errno::ENOENT);
                }
                let BackingPart::Erofs { volume, .. } = &self.parts[*part_idx] else {
                    return Err(Errno::ENOENT);
                };
                let nid = self
                    .resolve_erofs_nid(*part_idx, rel)
                    .ok_or(Errno::ENOENT)?;
                let inode = volume.read_inode_by_nid(nid).map_err(|_| Errno::EIO)?;
                Ok(self.erofs_inode_to_attr(ino, *part_idx, rel, &inode))
            }
        }
    }

    fn ensure_delta_parent(&self, part_idx: usize, rel: &str) -> Result<PathBuf, Errno> {
        let part_delta = self.part_delta_root(part_idx);
        let target = if rel.is_empty() {
            part_delta.clone()
        } else {
            part_delta.join(rel)
        };
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|_| Errno::EIO)?;
        }
        Ok(target)
    }

    /// Ensures `(part_idx, rel)` exists in `delta/` (copy-up from EROFS if needed).
    fn copy_up(
        &self,
        part_idx: usize,
        rel: &str,
        truncate_to_zero: bool,
    ) -> Result<PathBuf, Errno> {
        let part_delta = self.part_delta_root(part_idx);
        let delta_path = if rel.is_empty() {
            part_delta.clone()
        } else {
            part_delta.join(rel)
        };
        if delta_path.symlink_metadata().is_ok() {
            return Ok(delta_path);
        }

        // Remove any stale whiteout for this path.
        if !rel.is_empty()
            && let Some(wh) = whiteout_path(&part_delta, rel)
        {
            let _ = fs::remove_file(wh);
        }

        let BackingPart::Erofs { volume, .. } = &self.parts[part_idx] else {
            return Err(Errno::EROFS);
        };
        let nid = self.resolve_erofs_nid(part_idx, rel).ok_or(Errno::ENOENT)?;
        let inode = volume.read_inode_by_nid(nid).map_err(|_| Errno::EIO)?;

        if let Some(parent) = delta_path.parent() {
            fs::create_dir_all(parent).map_err(|_| Errno::EIO)?;
        }

        let ftype = inode.mode & S_IFMT;
        match ftype {
            S_IFDIR => {
                fs::create_dir_all(&delta_path).map_err(|_| Errno::EIO)?;
            }
            S_IFLNK => {
                let bytes = volume.read_file_by_nid(nid).map_err(|_| Errno::EIO)?;
                let target = String::from_utf8_lossy(&bytes).into_owned();
                std::os::unix::fs::symlink(&target, &delta_path).map_err(|_| Errno::EIO)?;
            }
            _ => {
                let mut f = OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .mode(((inode.mode & 0o7777) as u32) | 0o600)
                    .open(&delta_path)
                    .map_err(|_| Errno::EIO)?;
                if !truncate_to_zero && inode.size > 0 {
                    let bytes = volume.read_file_by_nid(nid).map_err(|_| Errno::EIO)?;
                    f.write_all(&bytes).map_err(|_| Errno::EIO)?;
                }
                // Preserve original mode/uid/gid in delta_meta if not already overridden.
                let key = DeltaMetadata::key(self.part_name(part_idx), rel);
                let mut meta = self.delta_meta.write().unwrap();
                meta.overrides.entry(key).or_insert(AttrOverride {
                    mode: Some(inode.mode & 0o7777),
                    uid: Some(inode.uid),
                    gid: Some(inode.gid),
                    ..Default::default()
                });
                let _ = meta.save(&self.state_dir);
            }
        }
        Ok(delta_path)
    }

    fn copy_up_dir_recursive(
        &self,
        part_idx: usize,
        src_rel: &str,
        dst_rel: &str,
    ) -> Result<(), Errno> {
        let dst_path = self.ensure_delta_parent(part_idx, dst_rel)?;
        fs::create_dir_all(&dst_path).map_err(|_| Errno::EIO)?;
        // Mark destination opaque so any old backing entries at dst_rel don't leak through.
        let part_delta = self.part_delta_root(part_idx);
        let opq = opaque_path(&part_delta, dst_rel);
        let _ = File::create(opq);

        let entries = self.list_merged_dir(part_idx, src_rel)?;
        for (name, is_dir) in entries {
            let s_child = if src_rel.is_empty() {
                name.clone()
            } else {
                format!("{src_rel}/{name}")
            };
            let d_child = if dst_rel.is_empty() {
                name
            } else {
                format!("{dst_rel}/{name}")
            };
            if is_dir {
                self.copy_up_dir_recursive(part_idx, &s_child, &d_child)?;
            } else {
                let s_delta = part_delta.join(&s_child);
                let d_delta = part_delta.join(&d_child);
                if let Some(p) = d_delta.parent() {
                    fs::create_dir_all(p).map_err(|_| Errno::EIO)?;
                }
                if let Ok(md) = fs::symlink_metadata(&s_delta) {
                    if md.is_symlink() {
                        let tgt = fs::read_link(&s_delta).map_err(|_| Errno::EIO)?;
                        std::os::unix::fs::symlink(tgt, &d_delta).map_err(|_| Errno::EIO)?;
                    } else {
                        fs::copy(&s_delta, &d_delta).map_err(|_| Errno::EIO)?;
                    }
                } else {
                    let BackingPart::Erofs { volume, .. } = &self.parts[part_idx] else {
                        return Err(Errno::EIO);
                    };
                    let nid = self
                        .resolve_erofs_nid(part_idx, &s_child)
                        .ok_or(Errno::ENOENT)?;
                    let inode = volume.read_inode_by_nid(nid).map_err(|_| Errno::EIO)?;
                    if (inode.mode & S_IFMT) == S_IFLNK {
                        let bytes = volume.read_file_by_nid(nid).map_err(|_| Errno::EIO)?;
                        let tgt = String::from_utf8_lossy(&bytes).into_owned();
                        std::os::unix::fs::symlink(tgt, &d_delta).map_err(|_| Errno::EIO)?;
                    } else {
                        let bytes = volume.read_file_by_nid(nid).map_err(|_| Errno::EIO)?;
                        fs::write(&d_delta, &bytes).map_err(|_| Errno::EIO)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn effective_xattrs(&self, part_idx: usize, rel: &str) -> BTreeMap<String, Vec<u8>> {
        let mut map = BTreeMap::new();
        let part_delta = self.part_delta_root(part_idx);
        if !is_hidden_in_backing(&part_delta, rel)
            && let BackingPart::Erofs { volume, .. } = &self.parts[part_idx]
            && let Some(nid) = self.resolve_erofs_nid(part_idx, rel)
            && let Ok(xattrs) = volume.read_xattrs_by_nid(nid)
        {
            for x in xattrs {
                map.insert(x.name, x.raw_value);
            }
        }
        let mkey = DeltaMetadata::key(self.part_name(part_idx), rel);
        if let Some(ov) = self.delta_meta.read().unwrap().overrides.get(&mkey) {
            for rem in &ov.removed_xattrs {
                map.remove(rem);
            }
            for (k, hex_v) in &ov.xattrs {
                if let Some(raw) = decode_hex_opt(hex_v) {
                    map.insert(k.clone(), raw);
                }
            }
        }
        map
    }

    /// Lists merged directory entries `(name, is_dir)` for `(part_idx, rel)`.
    fn list_merged_dir(&self, part_idx: usize, rel: &str) -> Result<Vec<(String, bool)>, Errno> {
        let part_delta = self.part_delta_root(part_idx);
        let delta_dir_path = if rel.is_empty() {
            part_delta.clone()
        } else {
            part_delta.join(rel)
        };

        let mut merged: BTreeMap<String, bool> = BTreeMap::new();
        let opaque = is_opaque_dir(&part_delta, rel);

        if !opaque
            && !is_hidden_in_backing(&part_delta, rel)
            && let BackingPart::Erofs {
                volume, dir_cache, ..
            } = &self.parts[part_idx]
            && let Some(nid) = self.resolve_erofs_nid(part_idx, rel)
            && let Ok(entries) = volume.read_dir_by_nid(nid)
        {
            let mut cache = dir_cache.write().unwrap();
            for (name, child_nid, ft) in entries {
                let child_rel = if rel.is_empty() {
                    name.clone()
                } else {
                    format!("{rel}/{name}")
                };
                cache.insert(child_rel.clone(), child_nid);
                if has_whiteout(&part_delta, &child_rel) {
                    continue;
                }
                let is_dir = ft == 2
                    || volume
                        .read_inode_by_nid(child_nid)
                        .is_ok_and(|i| (i.mode & S_IFMT) == S_IFDIR);
                merged.insert(name, is_dir);
            }
        }

        if delta_dir_path.is_dir() {
            let rd = fs::read_dir(&delta_dir_path).map_err(|_| Errno::EIO)?;
            for entry in rd {
                let entry = entry.map_err(|_| Errno::EIO)?;
                let name = entry.file_name().to_string_lossy().into_owned();
                if is_whiteout_name(&name) {
                    if let Some(target) = name.strip_prefix(WHITEOUT_PREFIX) {
                        merged.remove(target);
                    }
                    continue;
                }
                let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
                merged.insert(name, is_dir);
            }
        }

        Ok(merged.into_iter().collect())
    }
}

impl Filesystem for OprekerFs {
    fn init(&mut self, _req: &Request, _config: &mut KernelConfig) -> std::io::Result<()> {
        Ok(())
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        let Some(key) = self.inodes.read().unwrap().get_key(ino.0) else {
            reply.error(Errno::ENOENT);
            return;
        };
        match self.getattr_key(ino.0, &key) {
            Ok(attr) => reply.attr(&TTL, &attr),
            Err(e) => reply.error(e),
        }
    }

    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let Some(name_str) = name.to_str() else {
            reply.error(Errno::ENOENT);
            return;
        };
        if is_whiteout_name(name_str) {
            reply.error(Errno::ENOENT);
            return;
        }
        let Some(parent_key) = self.inodes.read().unwrap().get_key(parent.0) else {
            reply.error(Errno::ENOENT);
            return;
        };

        let child_key = match parent_key {
            VNodeKey::SuperRoot => {
                let mut found = None;
                for (idx, p) in self.parts.iter().enumerate() {
                    match p {
                        BackingPart::Erofs { name: pname, .. } if pname == name_str => {
                            found = Some(VNodeKey::PartEntry {
                                part_idx: idx,
                                rel: String::new(),
                            });
                            break;
                        }
                        BackingPart::RawBlob { name: pname, .. }
                            if format!("{pname}.img") == name_str =>
                        {
                            found = Some(VNodeKey::RawBlob { part_idx: idx });
                            break;
                        }
                        _ => {}
                    }
                }
                match found {
                    Some(k) => k,
                    None => {
                        reply.error(Errno::ENOENT);
                        return;
                    }
                }
            }
            VNodeKey::PartEntry { part_idx, rel } => {
                let child_rel = if rel.is_empty() {
                    name_str.to_string()
                } else {
                    format!("{rel}/{name_str}")
                };
                VNodeKey::PartEntry {
                    part_idx,
                    rel: child_rel,
                }
            }
            VNodeKey::RawBlob { .. } => {
                reply.error(Errno::ENOTDIR);
                return;
            }
        };

        match self.getattr_key(0, &child_key) {
            Ok(mut attr) => {
                let child_ino = self.inodes.write().unwrap().get_or_insert(child_key);
                attr.ino = INodeNo(child_ino);
                reply.entry(&TTL, &attr, Generation(0));
            }
            Err(e) => reply.error(e),
        }
    }

    fn readdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        let Some(key) = self.inodes.read().unwrap().get_key(ino.0) else {
            reply.error(Errno::ENOENT);
            return;
        };

        let mut items: Vec<(u64, FileType, String)> = Vec::new();
        items.push((ino.0, FileType::Directory, ".".to_string()));
        items.push((ino.0, FileType::Directory, "..".to_string()));

        match key {
            VNodeKey::SuperRoot => {
                let mut inodes = self.inodes.write().unwrap();
                for (idx, p) in self.parts.iter().enumerate() {
                    let (name, ckey, ft) = match p {
                        BackingPart::Erofs { name, .. } => (
                            name.clone(),
                            VNodeKey::PartEntry {
                                part_idx: idx,
                                rel: String::new(),
                            },
                            FileType::Directory,
                        ),
                        BackingPart::RawBlob { name, .. } => (
                            format!("{name}.img"),
                            VNodeKey::RawBlob { part_idx: idx },
                            FileType::RegularFile,
                        ),
                    };
                    let cino = inodes.get_or_insert(ckey);
                    items.push((cino, ft, name));
                }
            }
            VNodeKey::PartEntry { part_idx, rel } => {
                let entries = match self.list_merged_dir(part_idx, &rel) {
                    Ok(v) => v,
                    Err(e) => {
                        reply.error(e);
                        return;
                    }
                };
                let mut inodes = self.inodes.write().unwrap();
                for (name, is_dir) in entries {
                    let child_rel = if rel.is_empty() {
                        name.clone()
                    } else {
                        format!("{rel}/{name}")
                    };
                    let cino = inodes.get_or_insert(VNodeKey::PartEntry {
                        part_idx,
                        rel: child_rel,
                    });
                    let ft = if is_dir {
                        FileType::Directory
                    } else {
                        FileType::RegularFile
                    };
                    items.push((cino, ft, name));
                }
            }
            VNodeKey::RawBlob { .. } => {
                reply.error(Errno::ENOTDIR);
                return;
            }
        }

        for (i, (cino, ft, name)) in items.into_iter().enumerate().skip(offset as usize) {
            if reply.add(INodeNo(cino), (i + 1) as u64, ft, name) {
                break;
            }
        }
        reply.ok();
    }

    fn readlink(&self, _req: &Request, ino: INodeNo, reply: ReplyData) {
        let Some(VNodeKey::PartEntry { part_idx, rel }) =
            self.inodes.read().unwrap().get_key(ino.0)
        else {
            reply.error(Errno::EINVAL);
            return;
        };
        let delta_path = self.part_delta_root(part_idx).join(&rel);
        if let Ok(tgt) = fs::read_link(&delta_path) {
            reply.data(tgt.as_os_str().as_encoded_bytes());
            return;
        }
        let BackingPart::Erofs { volume, .. } = &self.parts[part_idx] else {
            reply.error(Errno::EINVAL);
            return;
        };
        let Some(nid) = self.resolve_erofs_nid(part_idx, &rel) else {
            reply.error(Errno::ENOENT);
            return;
        };
        match volume.read_file_by_nid(nid) {
            Ok(bytes) => reply.data(&bytes),
            Err(_) => reply.error(Errno::EIO),
        }
    }

    fn open(
        &self,
        _req: &Request,
        ino: INodeNo,
        flags: OpenFlags,
        _direct_io: bool,
        reply: ReplyOpen,
    ) {
        let acc = flags.acc_mode();
        let wants_write =
            acc != fuser::OpenAccMode::O_RDONLY || flags.0 & (libc::O_TRUNC | libc::O_APPEND) != 0;

        if wants_write && self.read_only {
            reply.error(Errno::EROFS);
            return;
        }

        let Some(key) = self.inodes.read().unwrap().get_key(ino.0) else {
            reply.error(Errno::ENOENT);
            return;
        };

        let handle = match key {
            VNodeKey::RawBlob { part_idx } => {
                if wants_write {
                    reply.error(Errno::EROFS);
                    return;
                }
                OpenHandle::RawBlob(part_idx)
            }
            VNodeKey::PartEntry { part_idx, rel } => {
                let delta_path = self.part_delta_root(part_idx).join(&rel);
                if wants_write {
                    let trunc = (flags.0 & libc::O_TRUNC) != 0;
                    let dpath = match self.copy_up(part_idx, &rel, trunc) {
                        Ok(p) => p,
                        Err(e) => {
                            reply.error(e);
                            return;
                        }
                    };
                    let mut opts = OpenOptions::new();
                    opts.read(true).write(true);
                    if trunc {
                        opts.truncate(true);
                    }
                    if (flags.0 & libc::O_APPEND) != 0 {
                        opts.append(true);
                    }
                    match opts.open(&dpath) {
                        Ok(f) => OpenHandle::DeltaFile(Arc::new(f)),
                        Err(_) => {
                            reply.error(Errno::EIO);
                            return;
                        }
                    }
                } else if delta_path.is_file() {
                    match File::open(&delta_path) {
                        Ok(f) => OpenHandle::DeltaFile(Arc::new(f)),
                        Err(_) => {
                            reply.error(Errno::EIO);
                            return;
                        }
                    }
                } else {
                    let BackingPart::Erofs { .. } = &self.parts[part_idx] else {
                        reply.error(Errno::ENOENT);
                        return;
                    };
                    let Some(nid) = self.resolve_erofs_nid(part_idx, &rel) else {
                        reply.error(Errno::ENOENT);
                        return;
                    };
                    OpenHandle::ErofsFile {
                        part_idx,
                        nid,
                        cached: Arc::new(OnceLock::new()),
                    }
                }
            }
            VNodeKey::SuperRoot => {
                reply.error(Errno::EISDIR);
                return;
            }
        };

        let fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
        self.open_files.lock().unwrap().insert(fh, handle);
        reply.opened(FileHandle(fh), fuser::FopenFlags::empty());
    }

    fn read(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<fuser::LockOwner>,
        reply: ReplyData,
    ) {
        let handle = {
            let guard = self.open_files.lock().unwrap();
            let Some(h) = guard.get(&fh.0) else {
                reply.error(Errno::EBADF);
                return;
            };
            h.clone()
        };
        match handle {
            OpenHandle::ErofsFile {
                part_idx,
                nid,
                cached,
            } => {
                let buf = if let Some(b) = cached.get() {
                    b
                } else {
                    let BackingPart::Erofs { volume, .. } = &self.parts[part_idx] else {
                        reply.error(Errno::EIO);
                        return;
                    };
                    match volume.read_file_by_nid(nid) {
                        Ok(bytes) => cached.get_or_init(|| Arc::new(bytes)),
                        Err(_) => {
                            reply.error(Errno::EIO);
                            return;
                        }
                    }
                };
                let start = (offset as usize).min(buf.len());
                let end = start.saturating_add(size as usize).min(buf.len());
                reply.data(&buf[start..end]);
            }
            OpenHandle::RawBlob(part_idx) => {
                let BackingPart::RawBlob {
                    reader,
                    size: total,
                    ..
                } = &self.parts[part_idx]
                else {
                    reply.error(Errno::EIO);
                    return;
                };
                if offset >= *total {
                    reply.data(&[]);
                    return;
                }
                let take = (size as u64).min(*total - offset) as usize;
                READ_SCRATCH.with(|cell| {
                    let mut buf = cell.borrow_mut();
                    if buf.len() < take {
                        buf.resize(take, 0);
                    }
                    if reader.read_at(offset, &mut buf[..take]).is_err() {
                        reply.error(Errno::EIO);
                        return;
                    }
                    reply.data(&buf[..take]);
                });
            }
            OpenHandle::DeltaFile(f) => {
                let take = size as usize;
                READ_SCRATCH.with(|cell| {
                    let mut buf = cell.borrow_mut();
                    if buf.len() < take {
                        buf.resize(take, 0);
                    }
                    match f.read_at(&mut buf[..take], offset) {
                        Ok(n) => reply.data(&buf[..n]),
                        Err(_) => reply.error(Errno::EIO),
                    }
                });
            }
        }
    }

    fn write(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        data: &[u8],
        _write_flags: fuser::WriteFlags,
        _flags: OpenFlags,
        _lock_owner: Option<fuser::LockOwner>,
        reply: ReplyWrite,
    ) {
        if self.read_only {
            reply.error(Errno::EROFS);
            return;
        }
        let f = {
            let guard = self.open_files.lock().unwrap();
            let Some(OpenHandle::DeltaFile(f)) = guard.get(&fh.0) else {
                reply.error(Errno::EBADF);
                return;
            };
            Arc::clone(f)
        };
        match f.write_at(data, offset) {
            Ok(n) => reply.written(n as u32),
            Err(_) => reply.error(Errno::EIO),
        }
    }

    fn release(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _flags: OpenFlags,
        _lock_owner: Option<fuser::LockOwner>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        self.open_files.lock().unwrap().remove(&fh.0);
        reply.ok();
    }

    fn create(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        _umask: u32,
        _flags: i32,
        _direct_io: bool,
        _owner: Owner,
        reply: ReplyCreate,
    ) {
        if self.read_only {
            reply.error(Errno::EROFS);
            return;
        }
        let Some(name_str) = name.to_str() else {
            reply.error(Errno::EINVAL);
            return;
        };
        if is_whiteout_name(name_str) {
            reply.error(Errno::EINVAL);
            return;
        }
        let Some(VNodeKey::PartEntry { part_idx, rel }) =
            self.inodes.read().unwrap().get_key(parent.0)
        else {
            reply.error(Errno::EROFS);
            return;
        };
        let child_rel = if rel.is_empty() {
            name_str.to_string()
        } else {
            format!("{rel}/{name_str}")
        };
        let part_delta = self.part_delta_root(part_idx);
        if let Some(wh) = whiteout_path(&part_delta, &child_rel) {
            let _ = fs::remove_file(wh);
        }
        let Ok(dpath) = self.ensure_delta_parent(part_idx, &child_rel) else {
            reply.error(Errno::EIO);
            return;
        };
        let perm = (mode & 0o7777) as u16;
        let Ok(file) = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .mode((perm as u32) | 0o600)
            .open(&dpath)
        else {
            reply.error(Errno::EIO);
            return;
        };

        {
            let (def_uid, def_gid) = default_android_owner(&child_rel);
            let key = DeltaMetadata::key(self.part_name(part_idx), &child_rel);
            let mut meta = self.delta_meta.write().unwrap();
            meta.overrides.insert(
                key,
                AttrOverride {
                    mode: Some(perm),
                    uid: Some(def_uid),
                    gid: Some(def_gid),
                    ..Default::default()
                },
            );
            let _ = meta.save(&self.state_dir);
        }

        let child_key = VNodeKey::PartEntry {
            part_idx,
            rel: child_rel,
        };
        let child_ino = self
            .inodes
            .write()
            .unwrap()
            .get_or_insert(child_key.clone());
        let fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
        self.open_files
            .lock()
            .unwrap()
            .insert(fh, OpenHandle::DeltaFile(Arc::new(file)));
        match self.getattr_key(child_ino, &child_key) {
            Ok(attr) => reply.created(
                &TTL,
                &attr,
                Generation(0),
                FileHandle(fh),
                fuser::FopenFlags::empty(),
            ),
            Err(e) => reply.error(e),
        }
    }

    fn mkdir(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        _umask: u32,
        _owner: Owner,
        reply: ReplyEntry,
    ) {
        if self.read_only {
            reply.error(Errno::EROFS);
            return;
        }
        let Some(name_str) = name.to_str() else {
            reply.error(Errno::EINVAL);
            return;
        };
        if is_whiteout_name(name_str) {
            reply.error(Errno::EINVAL);
            return;
        }
        let Some(VNodeKey::PartEntry { part_idx, rel }) =
            self.inodes.read().unwrap().get_key(parent.0)
        else {
            reply.error(Errno::EROFS);
            return;
        };
        let child_rel = if rel.is_empty() {
            name_str.to_string()
        } else {
            format!("{rel}/{name_str}")
        };
        let part_delta = self.part_delta_root(part_idx);
        let had_wh = has_whiteout(&part_delta, &child_rel);
        if let Some(wh) = whiteout_path(&part_delta, &child_rel) {
            let _ = fs::remove_file(wh);
        }
        let Ok(dpath) = self.ensure_delta_parent(part_idx, &child_rel) else {
            reply.error(Errno::EIO);
            return;
        };
        if fs::create_dir_all(&dpath).is_err() {
            reply.error(Errno::EIO);
            return;
        }
        if had_wh {
            let _ = File::create(opaque_path(&part_delta, &child_rel));
        }
        let perm = (mode & 0o7777) as u16;
        let _ = fs::set_permissions(&dpath, fs::Permissions::from_mode((perm as u32) | 0o700));
        {
            let (def_uid, def_gid) = default_android_owner(&child_rel);
            let key = DeltaMetadata::key(self.part_name(part_idx), &child_rel);
            let mut meta = self.delta_meta.write().unwrap();
            meta.overrides.insert(
                key,
                AttrOverride {
                    mode: Some(perm),
                    uid: Some(def_uid),
                    gid: Some(def_gid),
                    ..Default::default()
                },
            );
            let _ = meta.save(&self.state_dir);
        }
        let child_key = VNodeKey::PartEntry {
            part_idx,
            rel: child_rel,
        };
        match self.getattr_key(0, &child_key) {
            Ok(mut attr) => {
                let child_ino = self.inodes.write().unwrap().get_or_insert(child_key);
                attr.ino = INodeNo(child_ino);
                reply.entry(&TTL, &attr, Generation(0));
            }
            Err(e) => reply.error(e),
        }
    }

    fn symlink(
        &self,
        _req: &Request,
        parent: INodeNo,
        link_name: &OsStr,
        target: &Path,
        _owner: Owner,
        reply: ReplyEntry,
    ) {
        if self.read_only {
            reply.error(Errno::EROFS);
            return;
        }
        let Some(name_str) = link_name.to_str() else {
            reply.error(Errno::EINVAL);
            return;
        };
        let Some(VNodeKey::PartEntry { part_idx, rel }) =
            self.inodes.read().unwrap().get_key(parent.0)
        else {
            reply.error(Errno::EROFS);
            return;
        };
        let child_rel = if rel.is_empty() {
            name_str.to_string()
        } else {
            format!("{rel}/{name_str}")
        };
        let part_delta = self.part_delta_root(part_idx);
        if let Some(wh) = whiteout_path(&part_delta, &child_rel) {
            let _ = fs::remove_file(wh);
        }
        let Ok(dpath) = self.ensure_delta_parent(part_idx, &child_rel) else {
            reply.error(Errno::EIO);
            return;
        };
        if std::os::unix::fs::symlink(target, &dpath).is_err() {
            reply.error(Errno::EIO);
            return;
        }
        {
            let (def_uid, def_gid) = default_android_owner(&child_rel);
            let key = DeltaMetadata::key(self.part_name(part_idx), &child_rel);
            let mut meta = self.delta_meta.write().unwrap();
            meta.overrides.insert(
                key,
                AttrOverride {
                    mode: Some(0o777),
                    uid: Some(def_uid),
                    gid: Some(def_gid),
                    ..Default::default()
                },
            );
            let _ = meta.save(&self.state_dir);
        }
        let child_key = VNodeKey::PartEntry {
            part_idx,
            rel: child_rel,
        };
        match self.getattr_key(0, &child_key) {
            Ok(mut attr) => {
                let child_ino = self.inodes.write().unwrap().get_or_insert(child_key);
                attr.ino = INodeNo(child_ino);
                reply.entry(&TTL, &attr, Generation(0));
            }
            Err(e) => reply.error(e),
        }
    }

    fn unlink(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        if self.read_only {
            reply.error(Errno::EROFS);
            return;
        }
        let Some(name_str) = name.to_str() else {
            reply.error(Errno::EINVAL);
            return;
        };
        let Some(VNodeKey::PartEntry { part_idx, rel }) =
            self.inodes.read().unwrap().get_key(parent.0)
        else {
            reply.error(Errno::EROFS);
            return;
        };
        let child_rel = if rel.is_empty() {
            name_str.to_string()
        } else {
            format!("{rel}/{name_str}")
        };
        let part_delta = self.part_delta_root(part_idx);
        let dpath = part_delta.join(&child_rel);
        if dpath.symlink_metadata().is_ok() {
            let _ = fs::remove_file(&dpath);
        }
        if self.resolve_erofs_nid(part_idx, &child_rel).is_some()
            && !is_hidden_in_backing(&part_delta, &child_rel)
            && let Some(wh) = whiteout_path(&part_delta, &child_rel)
        {
            if let Some(p) = wh.parent() {
                let _ = fs::create_dir_all(p);
            }
            let _ = File::create(wh);
        }
        let mut meta = self.delta_meta.write().unwrap();
        meta.remove_subtree(self.part_name(part_idx), &child_rel);
        let _ = meta.save(&self.state_dir);
        reply.ok();
    }

    fn rmdir(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        if self.read_only {
            reply.error(Errno::EROFS);
            return;
        }
        let Some(name_str) = name.to_str() else {
            reply.error(Errno::EINVAL);
            return;
        };
        let Some(VNodeKey::PartEntry { part_idx, rel }) =
            self.inodes.read().unwrap().get_key(parent.0)
        else {
            reply.error(Errno::EROFS);
            return;
        };
        let child_rel = if rel.is_empty() {
            name_str.to_string()
        } else {
            format!("{rel}/{name_str}")
        };
        match self.list_merged_dir(part_idx, &child_rel) {
            Ok(entries) if !entries.is_empty() => {
                reply.error(Errno::ENOTEMPTY);
                return;
            }
            Err(e) => {
                reply.error(e);
                return;
            }
            _ => {}
        }
        let part_delta = self.part_delta_root(part_idx);
        let dpath = part_delta.join(&child_rel);
        if dpath.is_dir() {
            let _ = fs::remove_dir_all(&dpath);
        }
        if self.resolve_erofs_nid(part_idx, &child_rel).is_some()
            && !is_hidden_in_backing(&part_delta, &child_rel)
            && let Some(wh) = whiteout_path(&part_delta, &child_rel)
        {
            if let Some(p) = wh.parent() {
                let _ = fs::create_dir_all(p);
            }
            let _ = File::create(wh);
        }
        let mut meta = self.delta_meta.write().unwrap();
        meta.remove_subtree(self.part_name(part_idx), &child_rel);
        let _ = meta.save(&self.state_dir);
        reply.ok();
    }

    fn rename(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        newparent: INodeNo,
        newname: &OsStr,
        _flags: RenameFlags,
        _owner: Option<Owner>,
        reply: ReplyEmpty,
    ) {
        if self.read_only {
            reply.error(Errno::EROFS);
            return;
        }
        let (Some(old_name), Some(new_name)) = (name.to_str(), newname.to_str()) else {
            reply.error(Errno::EINVAL);
            return;
        };
        let inodes = self.inodes.read().unwrap();
        let (
            Some(VNodeKey::PartEntry {
                part_idx: p1,
                rel: r1,
            }),
            Some(VNodeKey::PartEntry {
                part_idx: p2,
                rel: r2,
            }),
        ) = (inodes.get_key(parent.0), inodes.get_key(newparent.0))
        else {
            reply.error(Errno::EXDEV);
            return;
        };
        drop(inodes);
        if p1 != p2 {
            reply.error(Errno::EXDEV);
            return;
        }
        let old_rel = if r1.is_empty() {
            old_name.to_string()
        } else {
            format!("{r1}/{old_name}")
        };
        let new_rel = if r2.is_empty() {
            new_name.to_string()
        } else {
            format!("{r2}/{new_name}")
        };
        let part_delta = self.part_delta_root(p1);
        let old_key = VNodeKey::PartEntry {
            part_idx: p1,
            rel: old_rel.clone(),
        };
        let Ok(attr) = self.getattr_key(0, &old_key) else {
            reply.error(Errno::ENOENT);
            return;
        };

        if attr.kind == FileType::Directory {
            if let Err(e) = self.copy_up_dir_recursive(p1, &old_rel, &new_rel) {
                reply.error(e);
                return;
            }
            let old_d = part_delta.join(&old_rel);
            if old_d.is_dir() {
                let _ = fs::remove_dir_all(&old_d);
            }
        } else {
            let Ok(old_d) = self.copy_up(p1, &old_rel, false) else {
                reply.error(Errno::EIO);
                return;
            };
            let Ok(new_d) = self.ensure_delta_parent(p1, &new_rel) else {
                reply.error(Errno::EIO);
                return;
            };
            if let Some(wh) = whiteout_path(&part_delta, &new_rel) {
                let _ = fs::remove_file(wh);
            }
            if fs::rename(&old_d, &new_d).is_err() {
                reply.error(Errno::EIO);
                return;
            }
        }

        if self.resolve_erofs_nid(p1, &old_rel).is_some()
            && !is_hidden_in_backing(&part_delta, &old_rel)
            && let Some(wh) = whiteout_path(&part_delta, &old_rel)
        {
            if let Some(p) = wh.parent() {
                let _ = fs::create_dir_all(p);
            }
            let _ = File::create(wh);
        }

        {
            let mut meta = self.delta_meta.write().unwrap();
            let old_k = DeltaMetadata::key(self.part_name(p1), &old_rel);
            let new_k = DeltaMetadata::key(self.part_name(p1), &new_rel);
            if let Some(ov) = meta.overrides.remove(&old_k) {
                meta.overrides.insert(new_k, ov);
            }
            let _ = meta.save(&self.state_dir);
        }

        reply.ok();
    }

    fn setattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        _atime: Option<TimeOrNow>,
        _mtime: Option<TimeOrNow>,
        _ctime: Option<SystemTime>,
        _fh: Option<FileHandle>,
        _crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        _flags: Option<BsdFileFlags>,
        _kill_suid_gid: bool,
        reply: ReplyAttr,
    ) {
        if self.read_only {
            reply.error(Errno::EROFS);
            return;
        }
        let Some(key) = self.inodes.read().unwrap().get_key(ino.0) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let VNodeKey::PartEntry { part_idx, rel } = &key else {
            reply.error(Errno::EROFS);
            return;
        };
        if let Some(sz) = size {
            let Ok(dpath) = self.copy_up(*part_idx, rel, sz == 0) else {
                reply.error(Errno::EIO);
                return;
            };
            if let Ok(f) = OpenOptions::new().write(true).open(&dpath) {
                let _ = f.set_len(sz);
            }
        }
        if mode.is_some() || uid.is_some() || gid.is_some() {
            let mkey = DeltaMetadata::key(self.part_name(*part_idx), rel);
            let mut meta = self.delta_meta.write().unwrap();
            let entry = meta.overrides.entry(mkey).or_default();
            if let Some(m) = mode {
                entry.mode = Some((m & 0o7777) as u16);
            }
            if let Some(u) = uid {
                entry.uid = Some(u);
            }
            if let Some(g) = gid {
                entry.gid = Some(g);
            }
            let _ = meta.save(&self.state_dir);
        }
        match self.getattr_key(ino.0, &key) {
            Ok(attr) => reply.attr(&TTL, &attr),
            Err(e) => reply.error(e),
        }
    }

    fn getxattr(&self, _req: &Request, ino: INodeNo, name: &OsStr, size: u32, reply: ReplyXattr) {
        let Some(name_str) = name.to_str() else {
            reply.error(Errno::ENODATA);
            return;
        };
        let Some(VNodeKey::PartEntry { part_idx, rel }) =
            self.inodes.read().unwrap().get_key(ino.0)
        else {
            reply.error(Errno::ENODATA);
            return;
        };
        let xattrs = self.effective_xattrs(part_idx, &rel);
        let Some(val) = xattrs.get(name_str) else {
            reply.error(Errno::ENODATA);
            return;
        };
        if size == 0 {
            reply.size(val.len() as u32);
        } else if (size as usize) < val.len() {
            reply.error(Errno::ERANGE);
        } else {
            reply.data(val);
        }
    }

    fn listxattr(&self, _req: &Request, ino: INodeNo, size: u32, reply: ReplyXattr) {
        let Some(VNodeKey::PartEntry { part_idx, rel }) =
            self.inodes.read().unwrap().get_key(ino.0)
        else {
            reply.size(0);
            return;
        };
        let xattrs = self.effective_xattrs(part_idx, &rel);
        let mut raw = Vec::new();
        for name in xattrs.keys() {
            raw.extend_from_slice(name.as_bytes());
            raw.push(0);
        }
        if size == 0 {
            reply.size(raw.len() as u32);
        } else if (size as usize) < raw.len() {
            reply.error(Errno::ERANGE);
        } else {
            reply.data(&raw);
        }
    }

    fn setxattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        name: &OsStr,
        value: &[u8],
        _flags: i32,
        _position: u32,
        reply: ReplyEmpty,
    ) {
        if self.read_only {
            reply.error(Errno::EROFS);
            return;
        }
        let Some(name_str) = name.to_str() else {
            reply.error(Errno::EINVAL);
            return;
        };
        let Some(VNodeKey::PartEntry { part_idx, rel }) =
            self.inodes.read().unwrap().get_key(ino.0)
        else {
            reply.error(Errno::EROFS);
            return;
        };
        let mkey = DeltaMetadata::key(self.part_name(part_idx), &rel);
        let target_name = if name_str == "user.opreker.selinux" {
            "security.selinux"
        } else {
            name_str
        };
        let mut raw = value.to_vec();
        if target_name == "security.selinux" && !raw.ends_with(&[0]) {
            raw.push(0);
        }
        let hex_val: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        {
            let mut meta = self.delta_meta.write().unwrap();
            let entry = meta.overrides.entry(mkey).or_default();
            entry.removed_xattrs.remove(target_name);
            entry.xattrs.insert(target_name.to_string(), hex_val);
            let _ = meta.save(&self.state_dir);
        }
        reply.ok();
    }

    fn removexattr(&self, _req: &Request, ino: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        if self.read_only {
            reply.error(Errno::EROFS);
            return;
        }
        let Some(name_str) = name.to_str() else {
            reply.error(Errno::EINVAL);
            return;
        };
        let Some(VNodeKey::PartEntry { part_idx, rel }) =
            self.inodes.read().unwrap().get_key(ino.0)
        else {
            reply.error(Errno::EROFS);
            return;
        };
        let mkey = DeltaMetadata::key(self.part_name(part_idx), &rel);
        {
            let mut meta = self.delta_meta.write().unwrap();
            let entry = meta.overrides.entry(mkey).or_default();
            entry.xattrs.remove(name_str);
            entry.removed_xattrs.insert(name_str.to_string());
            let _ = meta.save(&self.state_dir);
        }
        reply.ok();
    }

    fn access(&self, _req: &Request, _ino: INodeNo, _mask: AccessFlags, reply: ReplyEmpty) {
        reply.ok();
    }
}

pub fn run_mount(
    image_path: &Path,
    mountpoint_opt: Option<&Path>,
    read_only: bool,
    foreground: bool,
    ready_file: Option<&Path>,
) -> Result<()> {
    let t0 = Instant::now();
    let abs_image = fs::canonicalize(image_path)
        .with_context(|| format!("failed to resolve {}", image_path.display()))?;
    let mountpoint = match mountpoint_opt {
        Some(p) => p.to_path_buf(),
        None => {
            let stem = abs_image
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("image");
            abs_image
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(format!("{stem}_mnt"))
        }
    };
    fs::create_dir_all(&mountpoint)
        .with_context(|| format!("failed to create mountpoint {}", mountpoint.display()))?;
    let abs_mount = fs::canonicalize(&mountpoint)?;
    let state_dir = state_dir_for_mount(&abs_mount);

    if !foreground {
        let ready_tmp = state_dir.join(".ready");
        fs::create_dir_all(&state_dir)?;
        let _ = fs::remove_file(&ready_tmp);

        let exe = std::env::current_exe()?;
        let mut cmd = Command::new(exe);
        cmd.arg("mount")
            .arg(&abs_image)
            .arg(&abs_mount)
            .arg("--foreground")
            .arg("--ready-file")
            .arg(&ready_tmp);
        if read_only {
            cmd.arg("--ro");
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = cmd.spawn().context("failed to spawn mount daemon")?;

        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if ready_tmp.exists() {
                let msg = fs::read_to_string(&ready_tmp).unwrap_or_default();
                let _ = fs::remove_file(&ready_tmp);
                if msg.starts_with("OK") {
                    info!(
                        image = %abs_image.display(),
                        mountpoint = %abs_mount.display(),
                        read_only,
                        elapsed_ms = t0.elapsed().as_millis(),
                        "mount.ready"
                    );
                    return Ok(());
                }
                bail!("mount daemon failed: {}", msg.trim());
            }
            if let Some(status) = child.try_wait()? {
                bail!("mount daemon exited prematurely with {status}");
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                bail!(
                    "timed out waiting for FUSE mount at {}",
                    abs_mount.display()
                );
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    let fs_impl = OprekerFs::open(&abs_image, &state_dir, read_only)?;
    let part_names: Vec<String> = fs_impl
        .parts
        .iter()
        .map(|p| match p {
            BackingPart::Erofs { name, .. } | BackingPart::RawBlob { name, .. } => name.clone(),
        })
        .collect();
    let img_meta = fs::metadata(&abs_image)?;
    let state = MountState {
        version: 1,
        image_path: abs_image.clone(),
        image_size: img_meta.len(),
        image_is_sparse: fs_impl._src.is_sparse(),
        is_super: fs_impl.is_super,
        partitions: part_names,
        mountpoint: abs_mount.clone(),
    };
    save_mount_state(&state_dir, &state)?;

    let mut cfg = Config::default();
    cfg.mount_options
        .push(MountOption::FSName("opreker".to_string()));
    if read_only {
        cfg.mount_options.push(MountOption::RO);
    }

    let write_ready_atomic = |rf: &Path, msg: &str| {
        let tmp = rf.with_extension("part");
        if fs::write(&tmp, msg).is_ok() {
            let _ = fs::rename(&tmp, rf);
        }
    };

    let session = match Session::new(fs_impl, &abs_mount, &cfg) {
        Ok(s) => s,
        Err(e) => {
            if let Some(rf) = ready_file {
                write_ready_atomic(rf, &format!("ERR: {e}\n"));
            }
            return Err(e.into());
        }
    };

    if let Some(rf) = ready_file {
        write_ready_atomic(rf, "OK\n");
    }

    info!(
        image = %abs_image.display(),
        mountpoint = %abs_mount.display(),
        read_only,
        elapsed_ms = t0.elapsed().as_millis(),
        "mount.active"
    );
    session.run()?;
    Ok(())
}

pub fn run_umount(mountpoint: &Path, discard: bool) -> Result<()> {
    let mut unmounted = false;
    for bin in ["fusermount3", "fusermount"] {
        if let Ok(st) = Command::new(bin).arg("-u").arg(mountpoint).status()
            && st.success()
        {
            unmounted = true;
            break;
        }
    }
    if !unmounted {
        let st = Command::new("umount").arg(mountpoint).status();
        if !st.map(|s| s.success()).unwrap_or(false) {
            bail!("failed to unmount {}", mountpoint.display());
        }
    }

    let state_dir = state_dir_for_mount(mountpoint);
    if discard && state_dir.exists() {
        fs::remove_dir_all(&state_dir)?;
        info!(mountpoint = %mountpoint.display(), "umount.discarded_delta");
    } else {
        info!(mountpoint = %mountpoint.display(), state = %state_dir.display(), "umount.complete");
    }
    Ok(())
}

pub fn run_status(mountpoint: &Path) -> Result<()> {
    let state_dir = state_dir_for_mount(mountpoint);
    if !state_dir.join("state.json").exists() {
        bail!("no opreker mount state found for {}", mountpoint.display());
    }
    let state = load_mount_state(&state_dir)?;
    let summary = summarize_delta(&state_dir, &state.partitions)?;
    println!("Image:      {}", state.image_path.display());
    println!("Mountpoint: {}", state.mountpoint.display());
    println!(
        "Type:       {}",
        if state.is_super {
            "super.img"
        } else {
            "single EROFS"
        }
    );
    if summary.is_empty() {
        println!("Changes:    none (clean)");
    } else {
        println!("Modified partitions:");
        for (part, writes, deletes) in summary {
            println!("  - {part}: {writes} added/modified, {deletes} deleted");
        }
    }
    Ok(())
}

fn decode_hex_opt(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hex = std::str::from_utf8(&bytes[i..i + 2]).ok()?;
        out.push(u8::from_str_radix(hex, 16).ok()?);
    }
    Some(out)
}

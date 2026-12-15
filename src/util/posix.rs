#![allow(dead_code)]

pub const S_IFMT: u16 = 0o170000;
pub const S_IFSOCK: u16 = 0o140000;
pub const S_IFLNK: u16 = 0o120000;
pub const S_IFREG: u16 = 0o100000;
pub const S_IFBLK: u16 = 0o060000;
pub const S_IFDIR: u16 = 0o040000;
pub const S_IFCHR: u16 = 0o020000;
pub const S_IFIFO: u16 = 0o010000;

#[inline]
pub const fn is_dir(mode: u16) -> bool {
    (mode & S_IFMT) == S_IFDIR
}

#[inline]
pub const fn is_reg(mode: u16) -> bool {
    (mode & S_IFMT) == S_IFREG
}

#[inline]
pub const fn is_symlink(mode: u16) -> bool {
    (mode & S_IFMT) == S_IFLNK
}

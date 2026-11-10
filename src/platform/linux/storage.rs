//! Storage classification on Linux: filesystem type via `fstatfs`, device
//! media via `/sys/dev/block/<major>:<minor>`.

use std::collections::HashMap;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rustix::fs::Statx;

use crate::storage::{classify, FsNature, Media, StorageInfo};

fn fs_kind(magic: i64) -> (&'static str, FsNature) {
    match magic as u32 {
        0xEF53 => ("ext2/3/4", FsNature::InPlace),
        0x5846_5342 => ("xfs", FsNature::InPlace),
        0x3153_464a => ("jfs", FsNature::InPlace),
        0x5265_4973 => ("reiserfs", FsNature::InPlace),
        0x4d44 => ("vfat", FsNature::InPlace),
        0x2011_BAB0 => ("exfat", FsNature::InPlace),
        0x7366_746e => ("ntfs3", FsNature::InPlace),
        0x9123_683E => ("btrfs", FsNature::CopyOnWrite),
        0x2FC1_2FC1 => ("zfs", FsNature::CopyOnWrite),
        0xCA45_1A4E => ("bcachefs", FsNature::CopyOnWrite),
        0xF2F5_2010 => ("f2fs (log-structured)", FsNature::CopyOnWrite),
        0x3434 => ("nilfs2", FsNature::CopyOnWrite),
        0x0102_1994 => ("tmpfs", FsNature::Memory),
        0x8584_58f6 => ("ramfs", FsNature::Memory),
        0x794c_7630 => ("overlayfs", FsNature::Indirect),
        0x6969 => ("nfs", FsNature::Indirect),
        0xFE53_4D42 => ("smb2", FsNature::Indirect),
        0xFF53_4D42 => ("cifs", FsNature::Indirect),
        0x6573_5546 => ("fuse", FsNature::Indirect),
        0x0102_1997 => ("9p", FsNature::Indirect),
        0xf15f => ("ecryptfs", FsNature::Indirect),
        _ => ("unknown fs", FsNature::Unknown),
    }
}

/// Rotational flag of a block device and its name.
fn media(major: u32, minor: u32) -> (Media, String) {
    if major == 0 {
        return (Media::Unknown, String::new());
    }
    let link = PathBuf::from(format!("/sys/dev/block/{major}:{minor}"));
    let Ok(mut dev) = std::fs::canonicalize(&link) else {
        return (Media::Unknown, String::new());
    };
    if dev.join("partition").exists() {
        dev.pop();
    }
    let name = dev
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if name.starts_with("loop") {
        return (Media::Unknown, format!("loop device ({name})"));
    }
    (rotational(&dev), name)
}

fn rotational(dev: &Path) -> Media {
    // Device mapper / md: decide by the underlying devices.
    if let Ok(slaves) = std::fs::read_dir(dev.join("slaves")) {
        let media: Vec<Media> = slaves
            .flatten()
            .filter_map(|s| std::fs::canonicalize(s.path()).ok())
            .map(|p| {
                let p = if p.join("partition").exists() {
                    p.parent().map(Path::to_path_buf).unwrap_or(p)
                } else {
                    p
                };
                rotational(&p)
            })
            .collect();
        if !media.is_empty() {
            return if media.iter().all(|m| *m == Media::Hdd) {
                Media::Hdd
            } else if media.contains(&Media::Ssd) {
                Media::Ssd
            } else {
                Media::Unknown
            };
        }
    }
    match std::fs::read_to_string(dev.join("queue/rotational")).map(|s| s.trim().to_string()) {
        Ok(s) if s == "1" => Media::Hdd,
        Ok(s) if s == "0" => Media::Ssd,
        _ => Media::Unknown,
    }
}

/// Mount id → index into the plan's storage table.
#[derive(Default)]
pub struct StorageCache {
    inner: Mutex<(HashMap<u64, usize>, Vec<StorageInfo>)>,
}

impl StorageCache {
    /// `fd` is an open fd on the mount, `stx` its statx.
    pub fn index<Fd: AsFd>(&self, fd: Fd, stx: &Statx) -> usize {
        let mnt = stx.stx_mnt_id;
        if let Ok(g) = self.inner.lock() {
            if let Some(i) = g.0.get(&mnt) {
                return *i;
            }
        }
        let info = match rustix::fs::fstatfs(fd) {
            Ok(sfs) => {
                #[allow(clippy::unnecessary_cast)] // f_type is not i64 on every target
                let (fs_name, nature) = fs_kind(sfs.f_type as i64);
                let (m, dev) = media(stx.stx_dev_major, stx.stx_dev_minor);
                let desc = match m {
                    Media::Hdd => format!("HDD ({dev})"),
                    Media::Ssd => format!("SSD ({dev})"),
                    Media::Unknown if !dev.is_empty() => dev,
                    Media::Unknown => String::new(),
                };
                classify(fs_name, nature, m, &desc)
            }
            Err(_) => StorageInfo::unknown("unknown"),
        };
        let mut g = self.inner.lock().expect("storage cache poisoned");
        if let Some(i) = g.0.get(&mnt) {
            return *i;
        }
        let i = g.1.len();
        g.1.push(info);
        g.0.insert(mnt, i);
        i
    }

    pub fn into_vec(self) -> Vec<StorageInfo> {
        self.inner.into_inner().map(|g| g.1).unwrap_or_default()
    }
}

//! How much overwriting helps on a given filesystem / device (design §3.4,
//! decision 9). Detection is platform-specific; the classes are shared.

use serde::Serialize;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum StorageClass {
    /// HDD with an in-place filesystem: overwriting reaches the old blocks.
    Effective,
    /// SSD/NVMe, or storage we could not identify: old copies may survive.
    BestEffort,
    /// Copy-on-write, compressing or snapshotting filesystems: the overwrite
    /// lands in new blocks; the old ones are untouched.
    Ineffective,
}

impl StorageClass {
    pub fn label(self) -> &'static str {
        match self {
            StorageClass::Effective => "effective",
            StorageClass::BestEffort => "best-effort",
            StorageClass::Ineffective => "ineffective",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct StorageInfo {
    pub class: StorageClass,
    /// e.g. "ext4 on HDD (sda)".
    pub description: String,
    /// Why overwriting is not fully effective, and what helps instead.
    pub note: Option<String>,
}

impl StorageInfo {
    pub fn unknown(description: impl Into<String>) -> Self {
        StorageInfo {
            class: StorageClass::BestEffort,
            description: description.into(),
            note: Some("storage type unknown: overwriting may not reach all old copies".into()),
        }
    }
}

/// Rotational state of the device below a filesystem.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Media {
    Hdd,
    Ssd,
    Unknown,
}

/// Filesystem properties relevant for overwriting.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FsNature {
    /// Writes go to the same blocks (ext2/3/4, XFS, NTFS, FAT, …).
    InPlace,
    /// btrfs, ZFS, bcachefs, APFS, ReFS.
    CopyOnWrite,
    /// tmpfs/ramfs: lives in RAM (and possibly swap).
    Memory,
    /// NFS, SMB, FUSE, overlay, …: depends on what is behind it.
    Indirect,
    Unknown,
}

/// The decision table of design §3.4.
pub fn classify(fs_name: &str, nature: FsNature, media: Media, media_desc: &str) -> StorageInfo {
    let description = if media_desc.is_empty() {
        fs_name.to_string()
    } else {
        format!("{fs_name} on {media_desc}")
    };
    match nature {
        FsNature::CopyOnWrite => StorageInfo {
            class: StorageClass::Ineffective,
            description,
            note: Some(format!(
                "{fs_name} is copy-on-write: overwrites go to new blocks and snapshots keep old data; \
                 use encryption, delete snapshots"
            )),
        },
        FsNature::Memory => StorageInfo {
            class: StorageClass::BestEffort,
            description,
            note: Some("in-memory filesystem: data may also be in swap".into()),
        },
        FsNature::Indirect => StorageInfo {
            class: StorageClass::BestEffort,
            description,
            note: Some(format!("{fs_name}: the real storage behind it is unknown")),
        },
        FsNature::Unknown => StorageInfo::unknown(description),
        FsNature::InPlace => match media {
            Media::Hdd => StorageInfo {
                class: StorageClass::Effective,
                description,
                note: None,
            },
            Media::Ssd => StorageInfo {
                class: StorageClass::BestEffort,
                description,
                note: Some(
                    "SSD: wear levelling may keep old copies; for full erasure use encryption, \
                     `nvme sanitize` or ATA Secure Erase"
                        .into(),
                ),
            },
            Media::Unknown => StorageInfo::unknown(description),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hdd_in_place_is_effective() {
        assert_eq!(
            classify("ext4", FsNature::InPlace, Media::Hdd, "HDD").class,
            StorageClass::Effective
        );
    }

    #[test]
    fn ssd_is_best_effort_and_cow_is_ineffective_regardless_of_media() {
        assert_eq!(
            classify("ext4", FsNature::InPlace, Media::Ssd, "SSD").class,
            StorageClass::BestEffort
        );
        assert_eq!(
            classify("btrfs", FsNature::CopyOnWrite, Media::Hdd, "HDD").class,
            StorageClass::Ineffective
        );
    }

    #[test]
    fn unknown_media_is_best_effort_with_note() {
        let i = classify("xfs", FsNature::InPlace, Media::Unknown, "");
        assert_eq!(i.class, StorageClass::BestEffort);
        assert!(i.note.is_some());
    }
}

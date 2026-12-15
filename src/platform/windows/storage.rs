//! Storage classification on Windows: filesystem name per volume and the
//! seek-penalty property of the device (WMI `MediaType` is not used: it
//! reports SSDs as "Fixed hard disk media").

use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::Mutex;

use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetVolumeInformationByHandleW, GetVolumePathNameW, OPEN_EXISTING,
};
use windows_sys::Win32::System::Ioctl::{
    PropertyStandardQuery, StorageDeviceSeekPenaltyProperty, DEVICE_SEEK_PENALTY_DESCRIPTOR,
    IOCTL_STORAGE_QUERY_PROPERTY, STORAGE_PROPERTY_QUERY,
};
use windows_sys::Win32::System::IO::DeviceIoControl;

use super::sys::{self, Handle, SHARE_ALL};
use crate::storage::{classify, FsNature, Media, StorageClass, StorageInfo};

fn fs_name(h: &Handle) -> Option<String> {
    let mut name = [0u16; 64];
    let ok = unsafe {
        GetVolumeInformationByHandleW(
            h.0,
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            null_mut(),
            name.as_mut_ptr(),
            name.len() as u32,
        )
    };
    if ok == 0 {
        return None;
    }
    let len = name.iter().position(|c| *c == 0).unwrap_or(name.len());
    Some(String::from_utf16_lossy(&name[..len]))
}

/// `\\.\C:` for the volume containing `path`, then ask for the seek penalty.
fn media(path: &Path) -> Media {
    let mut p = sys::wide(path.as_os_str());
    p.push(0);
    let mut vol = vec![0u16; 1024];
    if unsafe { GetVolumePathNameW(p.as_ptr(), vol.as_mut_ptr(), vol.len() as u32) } == 0 {
        return Media::Unknown;
    }
    let len = vol.iter().position(|c| *c == 0).unwrap_or(0);
    let mut root = String::from_utf16_lossy(&vol[..len]);
    root = root
        .trim_start_matches(r"\\?\")
        .trim_end_matches('\\')
        .to_string();
    if root.len() != 2 || !root.ends_with(':') {
        return Media::Unknown; // mounted folders, UNC: unknown
    }
    let dev: Vec<u16> = format!(r"\\.\{root}").encode_utf16().chain([0]).collect();
    let h = unsafe {
        CreateFileW(
            dev.as_ptr(),
            0,
            SHARE_ALL,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Media::Unknown;
    }
    let h = Handle(h);
    let mut q: STORAGE_PROPERTY_QUERY = unsafe { zeroed() };
    q.PropertyId = StorageDeviceSeekPenaltyProperty;
    q.QueryType = PropertyStandardQuery;
    let mut d: DEVICE_SEEK_PENALTY_DESCRIPTOR = unsafe { zeroed() };
    let mut bytes = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            h.0,
            IOCTL_STORAGE_QUERY_PROPERTY,
            &q as *const _ as *const c_void,
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            &mut d as *mut _ as *mut c_void,
            size_of::<DEVICE_SEEK_PENALTY_DESCRIPTOR>() as u32,
            &mut bytes,
            null_mut(),
        )
    };
    if ok == 0 || bytes < size_of::<DEVICE_SEEK_PENALTY_DESCRIPTOR>() as u32 {
        Media::Unknown
    } else if d.IncursSeekPenalty != 0 {
        Media::Hdd
    } else {
        Media::Ssd
    }
}

/// Volume serial → storage index; NTFS-compressed files get their own
/// "ineffective" entry.
type Table = (HashMap<(u64, bool), usize>, Vec<StorageInfo>);

#[derive(Default)]
pub struct StorageCache {
    inner: Mutex<Table>,
}

impl StorageCache {
    pub fn index(&self, h: &Handle, volume: u64, path_hint: &Path, compressed: bool) -> usize {
        if let Ok(g) = self.inner.lock() {
            if let Some(i) = g.0.get(&(volume, compressed)) {
                return *i;
            }
        }
        let name = fs_name(h).unwrap_or_else(|| "unknown fs".into());
        let nature = match name.to_ascii_uppercase().as_str() {
            "NTFS" | "FAT" | "FAT32" | "EXFAT" => FsNature::InPlace,
            "REFS" => FsNature::CopyOnWrite,
            _ => FsNature::Unknown,
        };
        let m = media(path_hint);
        let desc = match m {
            Media::Hdd => "HDD",
            Media::Ssd => "SSD",
            Media::Unknown => "",
        };
        let mut info = classify(&name, nature, m, desc);
        if compressed {
            info = StorageInfo {
                class: StorageClass::Ineffective,
                description: format!("{} (compressed file)", info.description),
                note: Some(
                    "NTFS compression: overwrites are compressed and land in new clusters".into(),
                ),
                delete_note: info.delete_note,
            };
        } else if nature == FsNature::InPlace {
            if let Some(n) = info.note.as_mut() {
                n.push_str("; Volume Shadow Copies may hold old versions");
            } else {
                info.note =
                    Some("Volume Shadow Copies / restore points may hold old versions".into());
            }
        }
        let mut g = self.inner.lock().expect("storage cache poisoned");
        if let Some(i) = g.0.get(&(volume, compressed)) {
            return *i;
        }
        let i = g.1.len();
        g.1.push(info);
        g.0.insert((volume, compressed), i);
        i
    }

    pub fn into_vec(self) -> Vec<StorageInfo> {
        self.inner.into_inner().map(|g| g.1).unwrap_or_default()
    }
}

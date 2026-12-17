//! Drives: which one a path is on, its serial number and file system, and
//! finding a drive again when it comes back under another letter.
//!
//! A USB drive gets the next free letter wherever it's plugged in, so a
//! vault on it is at `E:\Taxes.lockbox` one day and `F:\Taxes.lockbox` the
//! next. The vault list keeps the drive's volume serial number beside the
//! path, which stays the same until the drive is formatted, and the tray
//! looks for it again when a drive arrives.

use std::path::{Component, Path, PathBuf};

/// What Windows says about the drive a path is on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeInfo {
    /// The drive's root, like `E:\`.
    pub root: PathBuf,
    /// The volume serial number (set when the drive was formatted).
    pub serial: u32,
    /// The file system: `NTFS`, `exFAT`, `FAT32`, ...
    pub file_system: String,
}

impl VolumeInfo {
    /// The largest file the drive can hold, if it has a limit worth
    /// checking: FAT and FAT32 stop one byte short of 4 GiB.
    pub fn max_file_size(&self) -> Option<u64> {
        let fs = self.file_system.to_ascii_uppercase();
        (fs == "FAT32" || fs == "FAT").then_some(u64::from(u32::MAX))
    }
}

/// The drive `path` is on, if Windows can say (never on other systems).
pub fn info(path: &Path) -> Option<VolumeInfo> {
    #[cfg(windows)]
    {
        win::info(path)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        None
    }
}

/// The root of each connected drive, `A:\` to `Z:\` (none on other
/// systems). Drives with nothing in them, like an empty card reader, are
/// left out.
pub fn connected_roots() -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        win::connected_roots()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

/// Whether the drive at `root` is a removable one (a USB stick or a memory
/// card). USB hard disks and SSDs usually say they're fixed drives.
pub fn is_removable(root: &Path) -> bool {
    #[cfg(windows)]
    {
        win::is_removable(root)
    }
    #[cfg(not(windows))]
    {
        let _ = root;
        false
    }
}

/// The drive part of a path written as Windows writes them (`E:\` for
/// `E:\Taxes.lockbox`), worked out from the text alone, so it works for a
/// drive that isn't connected. `None` on other systems.
pub fn root_of(path: &Path) -> Option<PathBuf> {
    let mut components = path.components();
    match (components.next(), components.next()) {
        (Some(Component::Prefix(p)), Some(Component::RootDir)) => {
            let mut root = PathBuf::from(p.as_os_str());
            root.push(Component::RootDir.as_os_str());
            Some(root)
        }
        _ => None,
    }
}

/// The root of each drive in `mask`, the unit mask Windows sends when
/// drives arrive (bit 0 is `A:`).
pub fn roots_from_mask(mask: u32) -> Vec<PathBuf> {
    (0..26u8)
        .filter(|i| mask & (1 << i) != 0)
        .map(|i| PathBuf::from(format!("{}:\\", char::from(b'A' + i))))
        .collect()
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod win {
    use std::os::windows::ffi::OsStringExt;
    use std::path::{Path, PathBuf};

    use windows_sys::Win32::Storage::FileSystem::{
        GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW, GetVolumePathNameW,
    };
    use windows_sys::Win32::System::Diagnostics::Debug::{
        SEM_FAILCRITICALERRORS, SetThreadErrorMode,
    };

    use super::VolumeInfo;
    use crate::fsutil::wide_path;

    /// `DRIVE_REMOVABLE` from `GetDriveTypeW`.
    const DRIVE_REMOVABLE: u32 = 2;

    /// Runs `f` with Windows' "insert a disk" error boxes turned off for
    /// this thread, so asking about an empty card reader just fails.
    fn quietly<T>(f: impl FnOnce() -> T) -> T {
        let mut old = 0;
        // SAFETY: plain calls that only change this thread's error mode.
        unsafe { SetThreadErrorMode(SEM_FAILCRITICALERRORS, &mut old) };
        let out = f();
        // SAFETY: as above.
        unsafe { SetThreadErrorMode(old, std::ptr::null_mut()) };
        out
    }

    fn from_wide(buf: &[u16]) -> String {
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        std::ffi::OsString::from_wide(&buf[..end])
            .to_string_lossy()
            .into_owned()
    }

    pub fn info(path: &Path) -> Option<VolumeInfo> {
        quietly(|| {
            let wide = wide_path(path);
            let mut root = vec![0u16; 1024];
            // SAFETY: `wide` is null-terminated; `root` holds its length.
            let ok =
                unsafe { GetVolumePathNameW(wide.as_ptr(), root.as_mut_ptr(), root.len() as u32) };
            if ok == 0 {
                return None;
            }
            let root = from_wide(&root);
            let (serial, file_system) = serial_and_fs(&root)?;
            Some(VolumeInfo {
                root: PathBuf::from(root),
                serial,
                file_system,
            })
        })
    }

    fn serial_and_fs(root: &str) -> Option<(u32, String)> {
        let wide: Vec<u16> = root.encode_utf16().chain([0]).collect();
        let mut serial = 0u32;
        let mut fs = [0u16; 64];
        // SAFETY: `wide` is null-terminated and `fs` holds 64 characters;
        // the buffers we don't want are null with size 0.
        let ok = unsafe {
            GetVolumeInformationW(
                wide.as_ptr(),
                std::ptr::null_mut(),
                0,
                &mut serial,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                fs.as_mut_ptr(),
                fs.len() as u32,
            )
        };
        (ok != 0).then(|| (serial, from_wide(&fs)))
    }

    pub fn connected_roots() -> Vec<PathBuf> {
        // SAFETY: no arguments.
        let mask = unsafe { GetLogicalDrives() };
        quietly(|| {
            super::roots_from_mask(mask)
                .into_iter()
                .filter(|root| serial_and_fs(&root.to_string_lossy()).is_some())
                .collect()
        })
    }

    pub fn is_removable(root: &Path) -> bool {
        let wide: Vec<u16> = root.to_string_lossy().encode_utf16().chain([0]).collect();
        // SAFETY: `wide` is null-terminated.
        unsafe { GetDriveTypeW(wide.as_ptr()) == DRIVE_REMOVABLE }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drive_letters_from_the_unit_mask() {
        assert_eq!(
            roots_from_mask(0b10001),
            vec![PathBuf::from("A:\\"), PathBuf::from("E:\\")]
        );
        assert!(roots_from_mask(0).is_empty());
    }

    #[test]
    fn fat32_has_a_4_gib_limit() {
        let mut v = VolumeInfo {
            root: PathBuf::from("E:\\"),
            serial: 1,
            file_system: "FAT32".into(),
        };
        assert_eq!(v.max_file_size(), Some(4 * 1024 * 1024 * 1024 - 1));
        v.file_system = "exFAT".into();
        assert_eq!(v.max_file_size(), None);
        v.file_system = "NTFS".into();
        assert_eq!(v.max_file_size(), None);
    }

    #[cfg(windows)]
    #[test]
    fn roots_from_windows_paths() {
        assert_eq!(
            root_of(Path::new(r"E:\Backup\Taxes.lockbox")),
            Some(PathBuf::from(r"E:\"))
        );
        assert_eq!(root_of(Path::new(r"Taxes.lockbox")), None);
        let info = info(Path::new(r"C:\Windows")).unwrap();
        assert_eq!(info.root, PathBuf::from(r"C:\"));
    }

    #[cfg(not(windows))]
    #[test]
    fn no_drives_elsewhere() {
        assert_eq!(root_of(Path::new("/tmp/Taxes.lockbox")), None);
        assert!(info(Path::new("/tmp")).is_none());
    }
}

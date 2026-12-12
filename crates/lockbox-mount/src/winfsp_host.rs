//! The WinFsp file system: answers Windows' requests from a [`ReadOnlyFs`].
//!
//! Read-only: the volume is marked read-only, so Windows refuses every
//! change before it reaches us, and only the calls needed to browse and
//! read are implemented.
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::sync::{Arc, Mutex, Once};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Result, anyhow, bail};
use winfsp::filesystem::{
    DirBuffer, DirInfo, DirMarker, FileInfo, FileSecurity, FileSystemContext, OpenFileInfo,
    VolumeInfo, WideNameInfo,
};
use winfsp::host::{FileSystemHost, FineGuard, VolumeParams};
use winfsp::{FspError, U16CStr};

use crate::fs::{FsError, Node, OpenFile, ReadOnlyFs};
use crate::win;

const STATUS_END_OF_FILE: i32 = 0xC000_0011_u32 as i32;
const STATUS_INVALID_DEVICE_REQUEST: i32 = 0xC000_0010_u32 as i32;
const STATUS_OBJECT_NAME_NOT_FOUND: i32 = 0xC000_0034_u32 as i32;
const STATUS_OBJECT_PATH_NOT_FOUND: i32 = 0xC000_003A_u32 as i32;
const STATUS_FILE_IS_A_DIRECTORY: i32 = 0xC000_00BA_u32 as i32;
const STATUS_FILE_CORRUPT_ERROR: i32 = 0xC000_0102_u32 as i32;
const STATUS_NOT_A_DIRECTORY: i32 = 0xC000_0103_u32 as i32;

const FILE_ATTRIBUTE_READONLY: u32 = 0x1;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_ATTRIBUTE_NOT_CONTENT_INDEXED: u32 = 0x2000;

const FILE_DIRECTORY_FILE: u32 = 0x1;
const FILE_NON_DIRECTORY_FILE: u32 = 0x40;

/// 100-nanosecond intervals between 1601-01-01 and 1970-01-01.
const FILETIME_UNIX_EPOCH: u64 = 116_444_736_000_000_000;

fn status(code: i32) -> FspError {
    FspError::NTSTATUS(code)
}

fn to_fsp(e: FsError) -> FspError {
    match e {
        FsError::NotFound => status(STATUS_OBJECT_NAME_NOT_FOUND),
        FsError::PathNotFound => status(STATUS_OBJECT_PATH_NOT_FOUND),
        FsError::NotADirectory => status(STATUS_NOT_A_DIRECTORY),
        FsError::IsADirectory => status(STATUS_FILE_IS_A_DIRECTORY),
        FsError::Damaged(_) => status(STATUS_FILE_CORRUPT_ERROR),
        FsError::Io(e) => e.into(),
    }
}

/// A Windows FILETIME for `t`.
fn filetime(t: SystemTime) -> u64 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => FILETIME_UNIX_EPOCH + d.as_secs() * 10_000_000 + u64::from(d.subsec_nanos()) / 100,
        Err(_) => FILETIME_UNIX_EPOCH,
    }
}

/// Every entry is read-only and not indexed: the mount is read-only, and
/// Windows Search must not keep a plain copy of what's in the vault.
fn attributes(node: &Node) -> u32 {
    let kind = if node.is_dir() {
        FILE_ATTRIBUTE_DIRECTORY
    } else {
        0
    };
    kind | FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED
}

fn fill_info(node: &Node, info: &mut FileInfo) {
    let time = filetime(node.modified);
    info.file_attributes = attributes(node);
    info.reparse_tag = 0;
    info.file_size = node.size;
    info.allocation_size = node.size.div_ceil(4096) * 4096;
    info.creation_time = time;
    info.last_access_time = time;
    info.last_write_time = time;
    info.change_time = time;
    info.index_number = 0;
    info.hard_links = 0;
    info.ea_size = 0;
}

/// An open file or folder.
pub struct Handle {
    node: Node,
    /// A folder's listing, filled on the first read of the folder.
    dir: DirBuffer,
    /// A file's reader, opened on the first read (so looking at a file's
    /// properties doesn't need its contents).
    file: Mutex<Option<Arc<OpenFile>>>,
}

pub struct LockboxFs {
    fs: ReadOnlyFs,
    security: Vec<u8>,
}

impl LockboxFs {
    fn path(name: &U16CStr) -> String {
        name.to_string_lossy()
    }

    fn security_into(&self, buffer: Option<&mut [c_void]>) {
        if let Some(buffer) = buffer
            && buffer.len() >= self.security.len()
        {
            // SAFETY: `buffer` is writable for its length, which is at least
            // the descriptor's; the two don't overlap.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    self.security.as_ptr(),
                    buffer.as_mut_ptr().cast::<u8>(),
                    self.security.len(),
                );
            }
        }
    }

    fn reader(&self, handle: &Handle) -> Result<Arc<OpenFile>, FspError> {
        let mut slot = handle.file.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(reader) = slot.as_ref() {
            return Ok(reader.clone());
        }
        let reader = Arc::new(self.fs.open(&handle.node).map_err(to_fsp)?);
        *slot = Some(reader.clone());
        Ok(reader)
    }
}

impl FileSystemContext for LockboxFs {
    type FileContext = Handle;

    fn get_security_by_name(
        &self,
        file_name: &U16CStr,
        security_descriptor: Option<&mut [c_void]>,
        _reparse_point_resolver: impl FnOnce(&U16CStr) -> Option<FileSecurity>,
    ) -> winfsp::Result<FileSecurity> {
        let node = self.fs.lookup(&Self::path(file_name)).map_err(to_fsp)?;
        self.security_into(security_descriptor);
        Ok(FileSecurity {
            reparse: false,
            sz_security_descriptor: self.security.len() as u64,
            attributes: attributes(&node),
        })
    }

    fn open(
        &self,
        file_name: &U16CStr,
        create_options: u32,
        _granted_access: u32,
        file_info: &mut OpenFileInfo,
    ) -> winfsp::Result<Handle> {
        let node = self.fs.lookup(&Self::path(file_name)).map_err(to_fsp)?;
        if create_options & FILE_DIRECTORY_FILE != 0 && !node.is_dir() {
            return Err(status(STATUS_NOT_A_DIRECTORY));
        }
        if create_options & FILE_NON_DIRECTORY_FILE != 0 && node.is_dir() {
            return Err(status(STATUS_FILE_IS_A_DIRECTORY));
        }
        fill_info(&node, file_info.as_mut());
        Ok(Handle {
            node,
            dir: DirBuffer::new(),
            file: Mutex::new(None),
        })
    }

    fn close(&self, _context: Handle) {}

    fn get_file_info(&self, context: &Handle, file_info: &mut FileInfo) -> winfsp::Result<()> {
        fill_info(&context.node, file_info);
        Ok(())
    }

    fn get_security(
        &self,
        _context: &Handle,
        security_descriptor: Option<&mut [c_void]>,
    ) -> winfsp::Result<u64> {
        self.security_into(security_descriptor);
        Ok(self.security.len() as u64)
    }

    fn read_directory(
        &self,
        context: &Handle,
        _pattern: Option<&U16CStr>,
        marker: DirMarker,
        buffer: &mut [u8],
    ) -> winfsp::Result<u32> {
        if !context.node.is_dir() {
            return Err(status(STATUS_NOT_A_DIRECTORY));
        }
        // `acquire` gives a lock only when the buffer needs filling: on the
        // first read, or when the listing starts over.
        if let Ok(lock) = context.dir.acquire(marker.is_none(), None) {
            let listing = self.fs.list(&context.node).map_err(to_fsp)?;
            let mut info: DirInfo = DirInfo::new();
            // The top folder has no name and no "." or ".." entries.
            if !context.node.name.is_empty() {
                for dots in [".", ".."] {
                    info.reset();
                    fill_info(&context.node, info.file_info_mut());
                    info.set_name(dots)?;
                    lock.write(&mut info)?;
                }
            }
            for node in listing.iter() {
                info.reset();
                // A name over 255 UTF-16 units can't be listed; NTFS
                // couldn't hold it either.
                if info.set_name(&node.name).is_err() {
                    continue;
                }
                fill_info(node, info.file_info_mut());
                lock.write(&mut info)?;
            }
        }
        Ok(context.dir.read(marker, buffer))
    }

    fn read(&self, context: &Handle, buffer: &mut [u8], offset: u64) -> winfsp::Result<u32> {
        if context.node.is_dir() {
            return Err(status(STATUS_INVALID_DEVICE_REQUEST));
        }
        if offset >= context.node.size {
            return Err(status(STATUS_END_OF_FILE));
        }
        let reader = self.reader(context)?;
        let n = reader.read_at(offset, buffer).map_err(to_fsp)?;
        Ok(n as u32)
    }

    fn get_volume_info(&self, out_volume_info: &mut VolumeInfo) -> winfsp::Result<()> {
        // A read-only volume has nothing free; its size isn't meaningful.
        out_volume_info.total_size = 0;
        out_volume_info.free_size = 0;
        out_volume_info.set_volume_label("Lockbox");
        Ok(())
    }
}

/// A mounted vault. Dropping it unmounts.
pub struct Mount {
    host: FileSystemHost<LockboxFs>,
    mount_point: String,
}

static LOADED: Once = Once::new();

fn init_winfsp() -> Result<()> {
    let mut result = Ok(());
    LOADED.call_once(|| {
        result = win::load_winfsp().and_then(|()| {
            winfsp::winfsp_init()
                .map(|_| ())
                .map_err(|e| anyhow!("WinFsp didn't start: {e:?}"))
        });
    });
    result
}

impl Mount {
    /// Mounts `fs` read-only on drive `drive` (for example `'Z'`), or on
    /// the highest free letter.
    pub fn new(fs: ReadOnlyFs, drive: Option<char>) -> Result<Self> {
        init_winfsp()?;
        let letter = match drive {
            Some(d) => {
                let d = d.to_ascii_uppercase();
                if win::drive_in_use(d) {
                    bail!("drive {d}: is already in use; choose another with --drive");
                }
                d
            }
            None => win::free_drive_letter()
                .ok_or_else(|| anyhow!("no drive letter from D: to Z: is free"))?,
        };
        let mount_point = format!("{letter}:");

        let id = fs.vault_id();
        let mut params = VolumeParams::new();
        params
            .filesystem_name("Lockbox")
            .sector_size(4096)
            .sectors_per_allocation_unit(1)
            .max_component_length(255)
            .volume_creation_time(filetime(SystemTime::now()))
            .volume_serial_number(u32::from_le_bytes([id[0], id[1], id[2], id[3]]))
            .file_info_timeout(1000)
            .case_sensitive_search(false)
            .case_preserved_names(true)
            .unicode_on_disk(true)
            .persistent_acls(true)
            .read_only_volume(true)
            .post_cleanup_when_modified_only(true);

        let context = LockboxFs {
            fs,
            security: win::user_only_security_descriptor()?,
        };
        let mut host = FileSystemHost::<LockboxFs, FineGuard>::new(params, context)
            .map_err(|e| anyhow!("WinFsp couldn't create the drive: {e}"))?;
        host.mount(&mount_point)
            .map_err(|e| anyhow!("WinFsp couldn't mount {mount_point}: {e}"))?;
        if let Err(e) = host.start() {
            host.unmount();
            bail!("WinFsp couldn't start serving {mount_point}: {e}");
        }
        Ok(Self { host, mount_point })
    }

    /// Where the vault is mounted, like `Z:`.
    pub fn mount_point(&self) -> &str {
        &self.mount_point
    }
}

impl Drop for Mount {
    fn drop(&mut self) {
        // Remove the drive first so nothing new opens, then stop serving.
        self.host.unmount();
        self.host.stop();
    }
}

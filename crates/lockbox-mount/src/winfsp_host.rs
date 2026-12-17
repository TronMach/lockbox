//! The WinFsp file system: answers Windows' requests from a [`VaultFs`].
//!
//! Each Windows handle gets a [`Handle`] on the entry's shared
//! [`FileState`]. Changes are saved when the program closes a handle it
//! wrote through (WinFsp's cleanup), on a flush, at the last close, and
//! when the drive closes. Deleting happens at the cleanup WinFsp marks for
//! it, after `set_delete` checked a folder is empty.
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::sync::{Arc, Once};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Result, anyhow, bail};
use winfsp::filesystem::{
    DirBuffer, DirInfo, DirMarker, FileInfo, FileSecurity, FileSystemContext, OpenFileInfo,
    VolumeInfo, WideNameInfo,
};
use winfsp::host::{FileSystemHost, FineGuard, VolumeParams};
use winfsp::{FspError, U16CStr};

use lockbox_vault::vault::Kind;
use winfsp::filesystem::ModificationDescriptor;

use crate::MountAt;
use crate::fs::{FileState, FsError, Node, VaultFs};
use crate::trace::trace;
use crate::win;

const STATUS_END_OF_FILE: i32 = 0xC000_0011_u32 as i32;
const STATUS_INVALID_DEVICE_REQUEST: i32 = 0xC000_0010_u32 as i32;
const STATUS_OBJECT_NAME_NOT_FOUND: i32 = 0xC000_0034_u32 as i32;
const STATUS_OBJECT_PATH_NOT_FOUND: i32 = 0xC000_003A_u32 as i32;
const STATUS_FILE_IS_A_DIRECTORY: i32 = 0xC000_00BA_u32 as i32;
const STATUS_FILE_CORRUPT_ERROR: i32 = 0xC000_0102_u32 as i32;
const STATUS_NOT_A_DIRECTORY: i32 = 0xC000_0103_u32 as i32;
const STATUS_ACCESS_DENIED: i32 = 0xC000_0022_u32 as i32;
const STATUS_OBJECT_NAME_INVALID: i32 = 0xC000_0033_u32 as i32;
const STATUS_OBJECT_NAME_COLLISION: i32 = 0xC000_0035_u32 as i32;
const STATUS_DIRECTORY_NOT_EMPTY: i32 = 0xC000_0101_u32 as i32;
const STATUS_FILE_DELETED: i32 = 0xC000_0123_u32 as i32;

/// WinFsp's cleanup flag: delete the file now.
const CLEANUP_DELETE: u32 = 0x01;

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_ATTRIBUTE_ARCHIVE: u32 = 0x20;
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
        FsError::Exists => status(STATUS_OBJECT_NAME_COLLISION),
        FsError::NotEmpty => status(STATUS_DIRECTORY_NOT_EMPTY),
        FsError::InvalidName => status(STATUS_OBJECT_NAME_INVALID),
        FsError::Denied => status(STATUS_ACCESS_DENIED),
        FsError::Deleted => status(STATUS_FILE_DELETED),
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

/// Every entry is kept out of Windows Search's index, which would
/// otherwise keep a plain copy of what's in the vault.
fn attributes(node: &Node) -> u32 {
    let kind = if node.is_dir() {
        FILE_ATTRIBUTE_DIRECTORY
    } else {
        FILE_ATTRIBUTE_ARCHIVE
    };
    kind | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED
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
    info.index_number = node.index_number();
    info.hard_links = 0;
    info.ea_size = 0;
}

/// A SystemTime from a Windows FILETIME.
fn from_filetime(t: u64) -> SystemTime {
    let since = t.saturating_sub(FILETIME_UNIX_EPOCH);
    UNIX_EPOCH
        + std::time::Duration::from_secs(since / 10_000_000)
        + std::time::Duration::from_nanos((since % 10_000_000) * 100)
}

/// An open file or folder.
pub struct Handle {
    state: Arc<FileState>,
    /// A folder's listing, filled on the first read of the folder.
    dir: DirBuffer,
}

pub struct LockboxFs {
    fs: Arc<VaultFs>,
    security: Vec<u8>,
}

impl LockboxFs {
    /// A handle's file for the trace: its name and which open file it is.
    fn who(h: &Handle) -> String {
        format!("{:?} [{:p}]", h.state.node().name, Arc::as_ptr(&h.state))
    }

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

    /// Tells Windows the entry's full name in the case the vault keeps,
    /// whatever case the program typed. Without it Windows reports names
    /// in upper case (a file's full path, change notifications).
    fn set_stored_name(&self, file_name: &U16CStr, info: &mut OpenFileInfo) {
        let Ok(stored) = self.fs.stored_path(&Self::path(file_name)) else {
            return;
        };
        let wide: Vec<u16> = stored.encode_utf16().collect();
        if wide.len() * 2 <= usize::from(info.normalized_name_size()) {
            info.set_normalized_name(&wide, None);
        }
    }

    fn handle(&self, state: Arc<FileState>, info: &mut FileInfo) -> Handle {
        fill_info(&state.node(), info);
        Handle {
            state,
            dir: DirBuffer::new(),
        }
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
        let state = self
            .fs
            .open_handle(&Self::path(file_name))
            .map_err(to_fsp)?;
        let is_dir = state.node().is_dir();
        let refused = if create_options & FILE_DIRECTORY_FILE != 0 && !is_dir {
            Some(STATUS_NOT_A_DIRECTORY)
        } else if create_options & FILE_NON_DIRECTORY_FILE != 0 && is_dir {
            Some(STATUS_FILE_IS_A_DIRECTORY)
        } else {
            None
        };
        if let Some(code) = refused {
            self.fs.close(&state);
            return Err(status(code));
        }
        self.set_stored_name(file_name, file_info);
        let handle = self.handle(state, file_info.as_mut());
        trace!("open {}", Self::who(&handle));
        Ok(handle)
    }

    fn create(
        &self,
        file_name: &U16CStr,
        create_options: u32,
        _granted_access: u32,
        _file_attributes: u32,
        _security_descriptor: Option<&[c_void]>,
        _allocation_size: u64,
        _extra_buffer: Option<&[u8]>,
        _extra_buffer_is_reparse_point: bool,
        file_info: &mut OpenFileInfo,
    ) -> winfsp::Result<Handle> {
        let kind = if create_options & FILE_DIRECTORY_FILE != 0 {
            Kind::Folder
        } else {
            Kind::File
        };
        let state = self
            .fs
            .create(&Self::path(file_name), kind)
            .map_err(to_fsp)?;
        self.set_stored_name(file_name, file_info);
        let handle = self.handle(state, file_info.as_mut());
        trace!("create {}", Self::who(&handle));
        Ok(handle)
    }

    fn overwrite(
        &self,
        context: &Handle,
        _file_attributes: u32,
        _replace_file_attributes: bool,
        _allocation_size: u64,
        _extra_buffer: Option<&[u8]>,
        file_info: &mut FileInfo,
    ) -> winfsp::Result<()> {
        trace!("overwrite {}", Self::who(context));
        self.fs.set_size(&context.state, 0).map_err(to_fsp)?;
        fill_info(&context.state.node(), file_info);
        Ok(())
    }

    fn cleanup(&self, context: &Handle, _file_name: Option<&U16CStr>, flags: u32) {
        trace!("cleanup {} flags {flags:#x}", Self::who(context));
        if flags & CLEANUP_DELETE != 0 {
            if let Err(e) = self.fs.delete(&context.state) {
                self.fs.report_problem(&format!(
                    "{:?} couldn't be deleted: {e}",
                    context.state.node().name
                ));
            }
        } else {
            // The program closed the file: save what it wrote.
            self.fs.save_quietly(&context.state);
        }
    }

    fn close(&self, context: Handle) {
        trace!("close {}", Self::who(&context));
        self.fs.close(&context.state);
    }

    fn flush(&self, context: Option<&Handle>, file_info: &mut FileInfo) -> winfsp::Result<()> {
        match context {
            Some(handle) => {
                trace!("flush {}", Self::who(handle));
                self.fs.flush(&handle.state).map_err(to_fsp)?;
                fill_info(&handle.state.node(), file_info);
            }
            None => self.fs.flush_all(),
        }
        Ok(())
    }

    fn get_file_info(&self, context: &Handle, file_info: &mut FileInfo) -> winfsp::Result<()> {
        fill_info(&context.state.node(), file_info);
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

    fn set_security(
        &self,
        _context: &Handle,
        _security_information: u32,
        _modification_descriptor: ModificationDescriptor,
    ) -> winfsp::Result<()> {
        // Every entry has the same permissions (only that user and SYSTEM);
        // changes aren't kept.
        Ok(())
    }

    fn read_directory(
        &self,
        context: &Handle,
        _pattern: Option<&U16CStr>,
        marker: DirMarker,
        buffer: &mut [u8],
    ) -> winfsp::Result<u32> {
        let node = context.state.node();
        if !node.is_dir() {
            return Err(status(STATUS_NOT_A_DIRECTORY));
        }
        // `acquire` gives a lock only when the buffer needs filling: on the
        // first read, or when the listing starts over.
        if let Ok(lock) = context.dir.acquire(marker.is_none(), None) {
            let listing = self.fs.list(&node).map_err(to_fsp)?;
            let mut info: DirInfo = DirInfo::new();
            // The top folder has no name and no "." or ".." entries.
            if !node.name.is_empty() {
                for dots in [".", ".."] {
                    info.reset();
                    fill_info(&node, info.file_info_mut());
                    info.set_name(dots)?;
                    lock.write(&mut info)?;
                }
            }
            for child in listing.iter() {
                info.reset();
                // A name over 255 UTF-16 units can't be listed; NTFS
                // couldn't hold it either.
                if info.set_name(&child.name).is_err() {
                    continue;
                }
                fill_info(child, info.file_info_mut());
                lock.write(&mut info)?;
            }
        }
        Ok(context.dir.read(marker, buffer))
    }

    fn read(&self, context: &Handle, buffer: &mut [u8], offset: u64) -> winfsp::Result<u32> {
        let node = context.state.node();
        if node.is_dir() {
            return Err(status(STATUS_INVALID_DEVICE_REQUEST));
        }
        if offset >= node.size {
            return Err(status(STATUS_END_OF_FILE));
        }
        let n = self
            .fs
            .read(&context.state, offset, buffer)
            .map_err(to_fsp)?;
        Ok(n as u32)
    }

    fn write(
        &self,
        context: &Handle,
        buffer: &[u8],
        offset: u64,
        write_to_eof: bool,
        constrained_io: bool,
        file_info: &mut FileInfo,
    ) -> winfsp::Result<u32> {
        let at = (!write_to_eof).then_some(offset);
        trace!(
            "write {} at {at:?} {} bytes{}",
            Self::who(context),
            buffer.len(),
            if constrained_io { " (paging)" } else { "" }
        );
        let n = self
            .fs
            .write(&context.state, at, buffer, constrained_io)
            .map_err(to_fsp)?;
        fill_info(&context.state.node(), file_info);
        Ok(n as u32)
    }

    fn set_file_size(
        &self,
        context: &Handle,
        new_size: u64,
        set_allocation_size: bool,
        file_info: &mut FileInfo,
    ) -> winfsp::Result<()> {
        trace!(
            "set size {} to {new_size}{}",
            Self::who(context),
            if set_allocation_size {
                " (allocation)"
            } else {
                ""
            }
        );
        // Space isn't reserved ahead; a smaller allocation cuts the file.
        if !set_allocation_size || new_size < context.state.node().size {
            self.fs.set_size(&context.state, new_size).map_err(to_fsp)?;
        }
        fill_info(&context.state.node(), file_info);
        Ok(())
    }

    fn set_basic_info(
        &self,
        context: &Handle,
        _file_attributes: u32,
        _creation_time: u64,
        _last_access_time: u64,
        last_write_time: u64,
        _last_change_time: u64,
        file_info: &mut FileInfo,
    ) -> winfsp::Result<()> {
        // Only the modified time is kept (as the vault file's own time);
        // attributes such as read-only and hidden aren't stored.
        if last_write_time != 0 {
            self.fs
                .set_modified(&context.state, from_filetime(last_write_time))
                .map_err(to_fsp)?;
        }
        fill_info(&context.state.node(), file_info);
        Ok(())
    }

    fn set_delete(
        &self,
        context: &Handle,
        _file_name: &U16CStr,
        delete_file: bool,
    ) -> winfsp::Result<()> {
        if delete_file {
            self.fs.can_delete(&context.state).map_err(to_fsp)?;
        }
        Ok(())
    }

    fn rename(
        &self,
        context: &Handle,
        _file_name: &U16CStr,
        new_file_name: &U16CStr,
        replace_if_exists: bool,
    ) -> winfsp::Result<()> {
        let result = self.fs.rename(
            &context.state,
            &Self::path(new_file_name),
            replace_if_exists,
        );
        trace!(
            "rename {} to {:?}: {:?}",
            Self::who(context),
            Self::path(new_file_name),
            result.as_ref().map_err(|e| e.to_string())
        );
        result.map_err(to_fsp)
    }

    fn get_volume_info(&self, out_volume_info: &mut VolumeInfo) -> winfsp::Result<()> {
        // The vault's own disk.
        let (total, free) = win::disk_space(&self.fs.vault_root()).unwrap_or((0, 0));
        out_volume_info.total_size = total;
        out_volume_info.free_size = free;
        out_volume_info.set_volume_label("Lockbox");
        Ok(())
    }
}

/// A mounted vault. Dropping it unmounts, then saves anything unsaved.
pub struct Mount {
    host: FileSystemHost<LockboxFs>,
    fs: Arc<VaultFs>,
    mount_point: String,
    /// The drive letter's claim, held while mounted (dropped after the
    /// host, which unmounts).
    _claim: Option<win::DriveClaim>,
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
    /// Mounts `fs` where `at` says: a drive letter (or the highest free
    /// one), or a folder path that doesn't exist yet (a stale mount point
    /// left there by a crash is removed first).
    pub fn new(fs: VaultFs, at: MountAt) -> Result<Self> {
        init_winfsp()?;
        let mut claim = None;
        let mount_point = match at {
            MountAt::Drive(Some(d)) => {
                let d = d.to_ascii_uppercase();
                if win::drive_in_use(d) {
                    bail!("drive {d}: is already in use; choose another with --drive");
                }
                claim = Some(win::claim_drive(d).ok_or_else(|| {
                    anyhow!(
                        "drive {d}: is being used by another vault; choose another with --drive"
                    )
                })?);
                format!("{d}:")
            }
            MountAt::Drive(None) => {
                let (letter, held) = win::claim_free_drive()
                    .ok_or_else(|| anyhow!("no drive letter from D: to Z: is free"))?;
                claim = Some(held);
                format!("{letter}:")
            }
            MountAt::Folder(path) => {
                win::prepare_folder_mount_point(&path)?;
                if mount_manager_trial() == Some("mkdir") {
                    std::fs::create_dir(&path)?;
                }
                path.to_str()
                    .ok_or_else(|| anyhow!("the folder's path isn't valid Unicode"))?
                    .to_string()
            }
        };
        // A trial for milestone 7 (see docs/STATUS.md): with
        // LOCKBOX_MOUNT_MANAGER set, mount through Windows' Mount Manager
        // (WinFsp's "\\.\" form, which needs administrator rights), so
        // programs that ask Windows for a file's full path get one.
        let winfsp_point = if mount_manager_trial().is_some() {
            format!("\\\\.\\{mount_point}")
        } else {
            mount_point.clone()
        };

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
            .post_cleanup_when_modified_only(true)
            // Windows keeps what programs write in its cache and hands it
            // over later; this makes it hand everything over before a
            // closed file is saved, so a file is saved by the time the
            // program's close returns (a kill right after can't lose it).
            .flush_and_purge_on_cleanup(true);

        let fs = Arc::new(fs);
        let context = LockboxFs {
            fs: fs.clone(),
            security: win::user_only_security_descriptor()?,
        };
        let mut host = FileSystemHost::<LockboxFs, FineGuard>::new(params, context)
            .map_err(|e| anyhow!("WinFsp couldn't create the drive: {e}"))?;
        host.mount(&winfsp_point)
            .map_err(|e| anyhow!("WinFsp couldn't mount {winfsp_point}: {e}"))?;
        if let Err(e) = host.start() {
            host.unmount();
            bail!("WinFsp couldn't start serving {mount_point}: {e}");
        }
        Ok(Self {
            host,
            fs,
            mount_point,
            _claim: claim,
        })
    }

    /// Where the vault is mounted, like `Z:` or a folder path.
    pub fn mount_point(&self) -> &str {
        &self.mount_point
    }
}

/// The value of LOCKBOX_MOUNT_MANAGER, if set (a trial, not a setting).
fn mount_manager_trial() -> Option<&'static str> {
    static VALUE: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    VALUE
        .get_or_init(|| std::env::var("LOCKBOX_MOUNT_MANAGER").ok())
        .as_deref()
}

impl Drop for Mount {
    fn drop(&mut self) {
        // Remove the drive first so nothing new opens, then stop serving,
        // then save whatever programs left unsaved.
        self.host.unmount();
        self.host.stop();
        self.fs.save_before_closing();
    }
}

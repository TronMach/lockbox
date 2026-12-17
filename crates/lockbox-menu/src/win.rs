//! The COM class: `IExplorerCommand` for the menu item, an `IClassFactory`
//! that makes it, and the DLL's exports.

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicPtr, Ordering};

use windows::Win32::Foundation::{
    CLASS_E_CLASSNOTAVAILABLE, CLASS_E_NOAGGREGATION, E_FAIL, E_NOTIMPL, E_POINTER, HINSTANCE,
    S_FALSE,
};
use windows::Win32::System::Com::{CoTaskMemFree, IBindCtx, IClassFactory, IClassFactory_Impl};
use windows::Win32::System::LibraryLoader::GetModuleFileNameW;
use windows::Win32::System::SystemServices::DLL_PROCESS_ATTACH;
use windows::Win32::UI::Shell::{
    ECF_DEFAULT, ECS_ENABLED, ECS_HIDDEN, IEnumExplorerCommand, IExplorerCommand,
    IExplorerCommand_Impl, IShellItemArray, SHStrDupW, SIGDN_FILESYSPATH,
};
use windows_core::{BOOL, GUID, HRESULT, IUnknown, Interface, PWSTR, Ref, Result, implement};

use crate::{Choice, choose, command};

/// This DLL, recorded when it's loaded, to find the programs beside it.
static MODULE: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());

fn clsid() -> GUID {
    GUID::from_u128(crate::CLSID)
}

/// The folder this DLL is in: Lockbox's install folder.
fn install_dir() -> Option<PathBuf> {
    let module = HINSTANCE(MODULE.load(Ordering::Relaxed));
    let mut buf = vec![0u16; 32_768];
    let len = unsafe { GetModuleFileNameW(Some(module.into()), &mut buf) } as usize;
    if len == 0 || len >= buf.len() {
        return None;
    }
    let path = PathBuf::from(std::ffi::OsString::from_wide(&buf[..len]));
    path.parent().map(Path::to_path_buf)
}

/// The selected items' file-system paths.
fn paths(items: &IShellItemArray) -> Vec<Option<PathBuf>> {
    let count = unsafe { items.GetCount() }.unwrap_or(0);
    // More than one hides the command; no need to read them all.
    (0..count.min(2))
        .map(|i| {
            let item = unsafe { items.GetItemAt(i) }.ok()?;
            let name = unsafe { item.GetDisplayName(SIGDN_FILESYSPATH) }.ok()?;
            let path = unsafe { name.to_string() }.ok();
            unsafe { CoTaskMemFree(Some(name.0 as *const c_void)) };
            path.map(PathBuf::from)
        })
        .collect()
}

fn selection(items: Ref<'_, IShellItemArray>) -> Option<Choice> {
    let items = items.as_ref()?;
    choose(&paths(items), |p| p.is_dir())
}

#[implement(IExplorerCommand)]
struct Command;

impl IExplorerCommand_Impl for Command_Impl {
    fn GetTitle(&self, items: Ref<'_, IShellItemArray>) -> Result<PWSTR> {
        let title = selection(items).map_or(crate::LOCK_TITLE, |c| c.title());
        let wide: Vec<u16> = title.encode_utf16().chain(Some(0)).collect();
        unsafe { SHStrDupW(windows_core::PCWSTR(wide.as_ptr())) }
    }

    fn GetIcon(&self, _items: Ref<'_, IShellItemArray>) -> Result<PWSTR> {
        // No icon, like the classic verbs.
        Err(E_NOTIMPL.into())
    }

    fn GetToolTip(&self, _items: Ref<'_, IShellItemArray>) -> Result<PWSTR> {
        Err(E_NOTIMPL.into())
    }

    fn GetCanonicalName(&self) -> Result<GUID> {
        Ok(clsid())
    }

    fn GetState(&self, items: Ref<'_, IShellItemArray>, _slow_ok: BOOL) -> Result<u32> {
        Ok(match selection(items) {
            Some(_) => ECS_ENABLED.0 as u32,
            None => ECS_HIDDEN.0 as u32,
        })
    }

    fn Invoke(&self, items: Ref<'_, IShellItemArray>, _ctx: Ref<'_, IBindCtx>) -> Result<()> {
        let choice = selection(items).ok_or_else(|| windows_core::Error::from(E_FAIL))?;
        let dir = install_dir().ok_or_else(|| windows_core::Error::from(E_FAIL))?;
        let (program, args) = command(&choice, &dir);
        // Started as Explorer starts the classic verbs: lockbox.exe opens
        // its own console window, which closes when it's done.
        std::process::Command::new(program)
            .args(args)
            .current_dir(&dir)
            .spawn()
            .map(drop)
            .map_err(|_| E_FAIL.into())
    }

    fn GetFlags(&self) -> Result<u32> {
        Ok(ECF_DEFAULT.0 as u32)
    }

    fn EnumSubCommands(&self) -> Result<IEnumExplorerCommand> {
        Err(E_NOTIMPL.into())
    }
}

#[implement(IClassFactory)]
struct Factory;

impl IClassFactory_Impl for Factory_Impl {
    fn CreateInstance(
        &self,
        outer: Ref<'_, IUnknown>,
        iid: *const GUID,
        object: *mut *mut c_void,
    ) -> Result<()> {
        if object.is_null() {
            return Err(E_POINTER.into());
        }
        unsafe { *object = std::ptr::null_mut() };
        if !outer.is_null() {
            return Err(CLASS_E_NOAGGREGATION.into());
        }
        let command: IExplorerCommand = Command.into();
        unsafe { command.query(iid, object) }.ok()
    }

    fn LockServer(&self, _lock: BOOL) -> Result<()> {
        Ok(())
    }
}

/// Records this DLL's handle.
#[unsafe(no_mangle)]
pub extern "system" fn DllMain(module: HINSTANCE, reason: u32, _reserved: *mut c_void) -> BOOL {
    if reason == DLL_PROCESS_ATTACH {
        MODULE.store(module.0, Ordering::Relaxed);
    }
    true.into()
}

/// Hands COM the factory for [`crate::CLSID`].
///
/// # Safety
///
/// Called by COM with valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllGetClassObject(
    class: *const GUID,
    iid: *const GUID,
    object: *mut *mut c_void,
) -> HRESULT {
    if object.is_null() || class.is_null() || iid.is_null() {
        return E_POINTER;
    }
    unsafe { *object = std::ptr::null_mut() };
    if unsafe { *class } != clsid() {
        return CLASS_E_CLASSNOTAVAILABLE;
    }
    let factory: IClassFactory = Factory.into();
    unsafe { factory.query(iid, object) }
}

/// The surrogate process that hosts this DLL ends when Explorer is done
/// with it; never unloading early is the simplest safe answer.
#[unsafe(no_mangle)]
pub extern "system" fn DllCanUnloadNow() -> HRESULT {
    S_FALSE
}

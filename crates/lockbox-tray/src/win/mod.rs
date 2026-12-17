//! The Windows side of the tray app: the icon and its menu, the password
//! window, the shortcut, and the messages Windows sends when the screen
//! locks, the PC goes to sleep or the user signs out.
//!
//! One hidden window receives everything. Its messages turn into calls on
//! [`App`], and the [`Action`]s that come back are carried out here:
//! questions are asked one at a time, and opening or closing a vault runs
//! on a worker thread, which posts its result back to the window.
#![allow(unsafe_code)]

/// The password window (shared with `lockbox --windows`).
pub use lockbox_ui::ask as dialog;

pub mod net;

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::ffi::OsString;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use lockbox_vault::shell::Registry;
use lockbox_vault::{fsutil, volume};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, HWND, INVALID_HANDLE_VALUE, LPARAM,
    LRESULT, POINT, WPARAM,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::DataExchange::COPYDATASTRUCT;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::RemoteDesktop::{
    NOTIFY_FOR_THIS_SESSION, WTSRegisterSessionNotification, WTSUnRegisterSessionNotification,
};
use windows_sys::Win32::System::SystemInformation::GetTickCount;
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::HiDpi::{
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetProcessDpiAwarenessContext,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetLastInputInfo, LASTINPUTINFO, RegisterHotKey, UnregisterHotKey,
};
use windows_sys::Win32::UI::Shell::{
    NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIM_ADD, NIM_DELETE, NIM_MODIFY,
    NOTIFYICONDATAW, Shell_NotifyIconW, ShellExecuteW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::*;
use zeroize::Zeroizing;

use crate::app::{Action, App, Command, MenuItem, SystemProbe, VaultState};
use crate::opener::{self, OpenError, Opener};
use crate::update::{self, Release, UpdateState};

/// The tray icon's messages.
const WM_TRAY: u32 = WM_APP + 1;
/// A worker finished.
const WM_RESULT: u32 = WM_APP + 2;
/// "Unlock with Lockbox" paths are waiting in [`Shared::unlocks`].
const WM_UNLOCK: u32 = WM_APP + 3;
/// Posted when drives arrive; the drives wait in `State::arrived`.
const WM_DRIVES: u32 = WM_APP + 4;
/// `WM_COPYDATA`'s tag for a path to unlock, from a second
/// `lockbox-tray --unlock` (the right-click menu).
const COPYDATA_UNLOCK: usize = 0x4C42_0001;
/// The window's class and title, which a second start looks for.
const CLASS: &str = "LockboxTray";
const TITLE: &str = "Lockbox";
const TIMER_ID: usize = 1;
const TIMER_MS: u32 = 5_000;
const HOTKEY_ID: i32 = 1;
const ICON_ID: u32 = 1;
/// `WM_WTSSESSION_CHANGE`'s "the screen was locked".
const WTS_SESSION_LOCK: usize = 0x7;
/// `WM_POWERBROADCAST`'s "going to sleep".
const PBT_APMSUSPEND: usize = 0x4;
/// How long sleep waits for vaults to close (Windows allows about two
/// seconds before it sleeps anyway).
const SLEEP_WAIT: Duration = Duration::from_millis(1_800);
/// How long signing out or shutting down waits.
const END_SESSION_WAIT: Duration = Duration::from_secs(5);
/// How long "Safely remove" waits for the vaults on the drive to lock
/// before the tray says to try again. Windows waits longer than this for
/// an answer.
const REMOVE_WAIT: Duration = Duration::from_secs(20);

/// The questions the tray asks, and opening a folder. [`Dialogs`] uses
/// real windows; tests answer by themselves.
pub trait Prompter {
    /// Asks for a password; `None` if cancelled.
    fn password(&mut self, title: &str, problem: Option<&str>) -> Option<Zeroizing<String>>;
    /// Asks for the path of a vault to add; `None` if cancelled.
    fn vault_path(&mut self, problem: Option<&str>) -> Option<String>;
    /// Shows a folder or drive in Explorer.
    fn show_folder(&mut self, path: &str) {
        let op = wide("open");
        let file = wide(path);
        // SAFETY: both strings outlive the call.
        unsafe {
            ShellExecuteW(
                null_mut(),
                op.as_ptr(),
                file.as_ptr(),
                null_mut(),
                null_mut(),
                SW_SHOWNORMAL,
            )
        };
    }
}

/// Asks with [`dialog`] windows.
pub struct Dialogs;

impl Prompter for Dialogs {
    fn password(&mut self, title: &str, problem: Option<&str>) -> Option<Zeroizing<String>> {
        dialog::ask(&dialog::Ask {
            title,
            prompt: "Password:",
            problem,
            secret: true,
        })
    }

    fn vault_path(&mut self, problem: Option<&str>) -> Option<String> {
        dialog::ask(&dialog::Ask {
            title: "Add a vault",
            prompt: "The vault's folder (or the folder it was locked from):",
            problem,
            secret: false,
        })
        .map(|s| s.to_string())
    }
}

/// What the tray is showing, for tests (and anyone watching).
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    pub vaults: Vec<(PathBuf, VaultState)>,
    /// Every notice shown: (title, text).
    pub notices: Vec<(String, String)>,
    pub hotkey_problem: Option<String>,
    pub tooltip: String,
    /// Whether the menu shows "Start when I sign in" ticked (`None`: not
    /// shown).
    pub start_at_sign_in: Option<bool>,
    /// Where updating stands.
    pub update: UpdateState,
}

struct Shared {
    snapshot: Mutex<Snapshot>,
    changed: Condvar,
    /// Paths to unlock, from the right-click menu.
    unlocks: Mutex<VecDeque<PathBuf>>,
}

/// Talks to a running tray from another thread.
#[derive(Clone)]
pub struct Handle {
    hwnd: isize,
    shared: Arc<Shared>,
}

impl Handle {
    fn post(&self, msg: u32, wparam: usize, lparam: isize) {
        // SAFETY: PostMessageW is safe to call from any thread; a window
        // that's gone makes it fail, nothing more.
        unsafe { PostMessageW(self.hwnd as HWND, msg, wparam, lparam) };
    }

    /// As if `cmd` were chosen from the menu.
    pub fn choose(&self, cmd: Command) {
        self.post(WM_COMMAND, cmd.id() as usize, 0);
    }

    /// As if the shortcut were pressed.
    pub fn press_hotkey(&self) {
        self.post(WM_HOTKEY, HOTKEY_ID as usize, 0);
    }

    /// As if Windows had locked the screen.
    pub fn screen_locked(&self) {
        self.post(WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK, 0);
    }

    /// As if the PC were going to sleep.
    pub fn suspend(&self) {
        self.post(WM_POWERBROADCAST, PBT_APMSUSPEND, 0);
    }

    /// As if the drives in `mask` (bit 0 is `A:`) had just been connected.
    pub fn drives_arrived(&self, mask: u32) {
        let msg = DEV_BROADCAST_VOLUME {
            dbcv_size: size_of::<DEV_BROADCAST_VOLUME>() as u32,
            dbcv_devicetype: DBT_DEVTYP_VOLUME,
            dbcv_unitmask: mask,
            ..Default::default()
        };
        // SAFETY: SendMessageW returns once the window has handled the
        // message, so `msg` outlives every read of it.
        unsafe {
            SendMessageW(
                self.hwnd as HWND,
                WM_DEVICECHANGE,
                DBT_DEVICEARRIVAL as usize,
                (&raw const msg) as isize,
            )
        };
    }

    /// As if "Unlock with Lockbox" were chosen on `path`.
    pub fn unlock(&self, path: &Path) {
        self.shared
            .unlocks
            .lock()
            .unwrap()
            .push_back(path.to_path_buf());
        self.post(WM_UNLOCK, 0, 0);
    }

    /// As a second `lockbox-tray --unlock <path>` asks: sends the path to
    /// the window with `WM_COPYDATA` from this thread. Returns whether the
    /// tray took it.
    pub fn send_unlock(&self, path: &Path) -> bool {
        send_unlock_to(self.hwnd as HWND, path)
    }

    /// Rechecks the vaults and the idle time now rather than in 5 seconds.
    pub fn tick(&self) {
        self.post(WM_TIMER, TIMER_ID, 0);
    }

    /// What the tray shows now.
    pub fn snapshot(&self) -> Snapshot {
        self.shared.snapshot.lock().unwrap().clone()
    }

    /// Waits until `done` holds for what the tray shows, or `timeout`.
    pub fn wait_for(
        &self,
        timeout: Duration,
        done: impl Fn(&Snapshot) -> bool,
    ) -> Option<Snapshot> {
        let deadline = Instant::now() + timeout;
        let mut s = self.shared.snapshot.lock().unwrap();
        loop {
            if done(&s) {
                return Some(s.clone());
            }
            let left = deadline.checked_duration_since(Instant::now())?;
            s = self.shared.changed.wait_timeout(s, left).unwrap().0;
        }
    }
}

/// What a worker reports.
enum Done {
    Opened(PathBuf, Result<String, OpenError>),
    Closed(PathBuf, Result<(), String>),
    /// A `lockbox` process ended; check the vaults again.
    Exited,
    /// The newest release's `latest.txt`.
    Checked(Result<Release, String>),
    /// The setup downloaded and checked.
    Downloaded(Result<(), String>),
}

struct State {
    hwnd: HWND,
    app: App,
    opener: Opener,
    probe: SystemProbe,
    tx: Sender<Done>,
    rx: Receiver<Done>,
    shared: Arc<Shared>,
    notices: Vec<(String, String)>,
    icon: bool,
    hotkey: bool,
    session: bool,
    /// Questions waiting their turn.
    asks: VecDeque<Action>,
    /// Closes started and not yet reported.
    closing: usize,
    startup: Option<Startup>,
    updates: Option<Updates>,
    /// When the timer next checks for updates.
    next_check: Instant,
    /// A handle on each busy vault's folder, so Windows asks the tray
    /// before removing the drive under it.
    watches: Vec<Watch>,
    /// Drives that arrived, for `WM_DRIVES`.
    arrived: Vec<PathBuf>,
}

/// A handle on a busy vault's folder, registered for the drive's removal
/// messages. While the tray holds it, Windows sends `DBT_DEVICEQUERYREMOVE`
/// before "Safely remove" or Eject takes the drive away, and the tray
/// locks the vault first. Dropping it closes the handle, so the tray never
/// keeps a drive in use itself.
struct Watch {
    vault: PathBuf,
    handle: HANDLE,
    notify: HDEVNOTIFY,
}

impl Watch {
    fn new(hwnd: HWND, vault: &Path) -> Option<Self> {
        let wide = fsutil::wide_path(vault);
        // SAFETY: `wide` is null-terminated; the handle is checked and
        // owned by the value returned.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return None;
        }
        let filter = DEV_BROADCAST_HANDLE {
            dbch_size: size_of::<DEV_BROADCAST_HANDLE>() as u32,
            dbch_devicetype: DBT_DEVTYP_HANDLE,
            dbch_handle: handle,
            ..Default::default()
        };
        // SAFETY: the filter lives for the call; our live window.
        let notify = unsafe {
            RegisterDeviceNotificationW(
                hwnd,
                (&raw const filter).cast(),
                DEVICE_NOTIFY_WINDOW_HANDLE,
            )
        };
        if notify.is_null() {
            // SAFETY: the handle just opened.
            unsafe { CloseHandle(handle) };
            return None;
        }
        Some(Self {
            vault: vault.to_path_buf(),
            handle,
            notify,
        })
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        // SAFETY: both were opened by `Watch::new` and are closed once.
        unsafe {
            UnregisterDeviceNotification(self.notify);
            CloseHandle(self.handle);
        }
    }
}

/// Watches the folders of the vaults that are busy now, and lets go of
/// the rest.
fn sync_watches(hwnd: HWND) {
    with_state(|s| {
        let busy = s.app.busy_vaults();
        s.watches
            .retain(|w| busy.iter().any(|b| fsutil::same_path(b, &w.vault)));
        for vault in busy {
            if !s
                .watches
                .iter()
                .any(|w| fsutil::same_path(&w.vault, &vault))
                && let Some(w) = Watch::new(hwnd, &vault)
            {
                s.watches.push(w);
            }
        }
    });
}

/// `WM_DEVICECHANGE`. Returns what the message returns: `TRUE`, or
/// `BROADCAST_QUERY_DENY` to keep a drive from being removed for now.
fn device_change(hwnd: HWND, event: u32, lparam: LPARAM) -> LRESULT {
    if lparam == 0 {
        return 1;
    }
    // SAFETY: Windows sends a DEV_BROADCAST_HDR with these events; the
    // longer structs are read only when the header says that's what it is.
    let kind = unsafe { (*(lparam as *const DEV_BROADCAST_HDR)).dbch_devicetype };
    match (event, kind) {
        (DBT_DEVICEARRIVAL, DBT_DEVTYP_VOLUME) => {
            // SAFETY: as above.
            let mask = unsafe { (*(lparam as *const DEV_BROADCAST_VOLUME)).dbcv_unitmask };
            // Windows waits on this message; read the drive afterwards.
            with_state(|s| s.arrived.extend(volume::roots_from_mask(mask)));
            // SAFETY: our live window.
            unsafe { PostMessageW(hwnd, WM_DRIVES, 0, 0) };
            1
        }
        (DBT_DEVICEQUERYREMOVE, DBT_DEVTYP_HANDLE) => {
            // SAFETY: as above.
            let handle = unsafe { (*(lparam as *const DEV_BROADCAST_HANDLE)).dbch_handle };
            let Some(vault) = with_state(|s| {
                s.watches
                    .iter()
                    .find(|w| w.handle == handle)
                    .map(|w| w.vault.clone())
            })
            .flatten() else {
                return 1;
            };
            let actions =
                with_state(|s| s.app.drive_removing(&vault, &s.probe)).unwrap_or_default();
            carry_out(hwnd, actions);
            wait_for_closes(hwnd, REMOVE_WAIT);
            sync_watches(hwnd);
            let root = volume::root_of(&vault);
            let still_busy =
                with_state(|s| s.watches.iter().any(|w| volume::root_of(&w.vault) == root))
                    .unwrap_or(false);
            if still_busy {
                notify(
                    hwnd,
                    "Lockbox is still locking",
                    "Wait until it says the drive can be removed, then remove it again.",
                );
                BROADCAST_QUERY_DENY as LRESULT
            } else {
                1
            }
        }
        _ => 1,
    }
}

thread_local! {
    static STATE: RefCell<Option<State>> = const { RefCell::new(None) };
    static PROMPTER: RefCell<Option<Box<dyn Prompter>>> = const { RefCell::new(None) };
    static ASKING: Cell<bool> = const { Cell::new(false) };
    static TASKBAR_CREATED: Cell<u32> = const { Cell::new(0) };
}

fn with_state<R>(f: impl FnOnce(&mut State) -> R) -> Option<R> {
    STATE.with(|s| s.borrow_mut().as_mut().map(f))
}

/// Where "Start when I sign in" is kept, and the program it starts.
pub struct Startup {
    pub registry: Registry,
    /// `lockbox-tray.exe`.
    pub tray: PathBuf,
}

impl Startup {
    fn is_on(&self) -> bool {
        self.registry.start_at_sign_in().is_some()
    }
}

/// Where updates come from and go.
pub struct Updates {
    /// The releases page: [`update::RELEASES`], or a test server.
    pub releases: String,
    /// Where setups are downloaded to (`%LOCALAPPDATA%\\Lockbox\\updates`).
    pub dir: PathBuf,
    /// How long after starting the first automatic check waits.
    pub first_check: Duration,
}

impl Updates {
    /// The real releases, downloaded beside Lockbox's local data.
    /// `LOCKBOX_UPDATE_URL` points the tray at another copy of the
    /// releases (the installer test's local server) and checks 5 seconds
    /// after starting.
    pub fn from_env(config_dir: &Path) -> Self {
        let local = std::env::var_os("LOCALAPPDATA")
            .map(|d| PathBuf::from(d).join("Lockbox"))
            .unwrap_or_else(|| config_dir.to_path_buf());
        let test = std::env::var("LOCKBOX_UPDATE_URL")
            .ok()
            .filter(|u| !u.is_empty());
        Self {
            first_check: if test.is_some() {
                Duration::from_secs(5)
            } else {
                update::FIRST_CHECK_AFTER
            },
            releases: test.unwrap_or_else(|| update::RELEASES.to_string()),
            dir: local.join("updates"),
        }
    }
}

/// Reads and checks the newest release's `latest.txt`.
fn check_latest(releases: &str) -> Result<Release, String> {
    let body = net::get(&update::latest_url(releases), update::MAX_LATEST_BYTES)
        .map_err(|e| format!("{e:#}"))?;
    let text = String::from_utf8(body).map_err(|_| "the answer isn't text".to_string())?;
    Release::parse(&text).map_err(|e| format!("{e:#}"))
}

/// Downloads `release`'s setup into `dir` (removing older ones) and checks
/// its SHA-256 before giving it its name.
fn download(releases: &str, dir: &Path, release: &Release) -> Result<(), String> {
    let fail = |what: &str, e: &dyn std::fmt::Display| format!("{what}: {e}");
    std::fs::create_dir_all(dir).map_err(|e| fail("can't make the updates folder", &e))?;
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("Lockbox-Setup-") {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
    let body = net::get(&release.setup_url(releases), update::MAX_SETUP_BYTES)
        .map_err(|e| format!("{e:#}"))?;
    if update::sha256(&body) != release.sha256 {
        return Err("the download doesn't match its SHA-256, so it wasn't kept".to_string());
    }
    let part = dir.join(format!("{}.part", release.setup));
    std::fs::write(&part, &body).map_err(|e| fail("can't save the download", &e))?;
    std::fs::rename(&part, dir.join(&release.setup))
        .map_err(|e| fail("can't save the download", &e))
}

/// Starts the downloaded setup: unattended, waiting for this tray to end,
/// keeping the right-click menu and "Start when I sign in" as they are,
/// and starting the new tray when it's done (or this one again if it
/// fails).
fn start_setup(dir: &Path, release: &Release) -> Result<(), String> {
    let setup = dir.join(&release.setup);
    let bytes = std::fs::read(&setup).map_err(|e| format!("can't read the setup: {e}"))?;
    if update::sha256(&bytes) != release.sha256 {
        return Err("the downloaded setup changed since it was checked".to_string());
    }
    let tray = std::env::current_exe().map_err(|e| format!("{e}"))?;
    std::process::Command::new(&setup)
        .arg("/VERYSILENT")
        .arg("/SUPPRESSMSGBOXES")
        .arg("/NORESTART")
        .arg("/FROMTRAY=1")
        .arg(format!("/TRAY={}", tray.display()))
        .arg(format!("/LOG={}", dir.join("setup.log").display()))
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("can't start the setup: {e}"))
}

/// What [`run`] needs.
pub struct Options {
    /// Lockbox's settings folder (vault list, `tray.txt`, logs).
    pub config_dir: PathBuf,
    /// Starts and stops vaults.
    pub opener: Opener,
    /// Asks the questions.
    pub prompter: Box<dyn Prompter>,
    /// "Start when I sign in" (`None` leaves it off the menu).
    pub startup: Option<Startup>,
    /// Checking for and installing updates (`None` leaves them off the
    /// menu).
    pub updates: Option<Updates>,
}

/// Runs the tray on this thread until it exits. `ready` gets a [`Handle`]
/// once the icon is up.
pub fn run(options: Options, ready: impl FnOnce(Handle)) -> Result<()> {
    let Options {
        config_dir,
        opener,
        prompter,
        startup,
        updates,
    } = options;
    let class = wide(CLASS);
    // SAFETY: plain Win32 calls; every pointer passed points at a live
    // local for the length of the call.
    let hwnd = unsafe {
        let instance = GetModuleHandleW(null_mut());
        let wc = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            lpfnWndProc: Some(window_proc),
            hInstance: instance,
            lpszClassName: class.as_ptr(),
            ..std::mem::zeroed()
        };
        RegisterClassExW(&wc);
        let title = wide(TITLE);
        // A hidden top-level window: message-only windows don't get the
        // sleep and sign-out broadcasts.
        let hwnd = CreateWindowExW(
            WS_EX_TOOLWINDOW,
            class.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            null_mut(),
            null_mut(),
            instance,
            null_mut(),
        );
        if hwnd.is_null() {
            bail!("can't create the tray window (error {})", GetLastError());
        }
        let taskbar = wide("TaskbarCreated");
        TASKBAR_CREATED.with(|t| t.set(RegisterWindowMessageW(taskbar.as_ptr())));
        hwnd
    };

    let probe = SystemProbe;
    let (mut app, notices) = App::load(&config_dir, &probe);
    app.start_at_sign_in = startup.as_ref().map(Startup::is_on);
    app.updates = updates.is_some();
    let next_check = Instant::now()
        + updates
            .as_ref()
            .map_or(update::CHECK_EVERY, |u| u.first_check);
    let (tx, rx) = channel();
    let shared = Arc::new(Shared {
        snapshot: Mutex::new(Snapshot::default()),
        changed: Condvar::new(),
        unlocks: Mutex::new(VecDeque::new()),
    });
    STATE.with(|s| {
        *s.borrow_mut() = Some(State {
            hwnd,
            app,
            opener,
            probe,
            tx,
            rx,
            shared: Arc::clone(&shared),
            notices: Vec::new(),
            icon: false,
            hotkey: false,
            session: false,
            asks: VecDeque::new(),
            closing: 0,
            startup,
            updates,
            next_check,
            watches: Vec::new(),
            arrived: Vec::new(),
        })
    });
    PROMPTER.with(|p| *p.borrow_mut() = Some(prompter));

    add_icon(hwnd);
    register_hotkey(hwnd);
    // SAFETY: our live window.
    unsafe {
        let session = WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) != 0;
        with_state(|s| s.session = session);
        SetTimer(hwnd, TIMER_ID, TIMER_MS, None);
    }
    carry_out(hwnd, notices);
    // USB drives already in: find vaults on them, or under a new letter.
    let removable: Vec<PathBuf> = volume::connected_roots()
        .into_iter()
        .filter(|r| volume::is_removable(r))
        .collect();
    let actions = with_state(|s| s.app.drives_arrived(&removable, &s.probe)).unwrap_or_default();
    carry_out(hwnd, actions);
    publish();
    ready(Handle {
        hwnd: hwnd as isize,
        shared,
    });

    // SAFETY: the usual message loop.
    unsafe {
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    STATE.with(|s| s.borrow_mut().take());
    PROMPTER.with(|p| p.borrow_mut().take());
    Ok(())
}

/// What `lockbox-tray.exe` was asked to do.
#[derive(Debug, PartialEq, Eq)]
pub enum Start {
    /// Just run (the Start menu, or signing in).
    Tray,
    /// `--unlock <path>`: "Unlock with Lockbox" on the right-click menu.
    Unlock(PathBuf),
}

/// Reads `lockbox-tray.exe`'s arguments (without the program name).
pub fn parse_args(args: &[OsString]) -> Result<Start, String> {
    match args {
        [] => Ok(Start::Tray),
        [flag, path] if flag == "--unlock" && !path.is_empty() => {
            Ok(Start::Unlock(PathBuf::from(path)))
        }
        _ => Err(format!(
            "lockbox-tray {}: run it with no arguments, or with --unlock <vault> as the \
             right-click menu does.",
            env!("CARGO_PKG_VERSION")
        )),
    }
}

/// `lockbox-tray.exe`'s main: one tray per signed-in user, with the real
/// dialogs. `--unlock <vault>` asks the running tray to unlock it, or
/// starts the tray and does. Returns the exit code.
pub fn start() -> i32 {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let what = match parse_args(&args) {
        Ok(w) => w,
        Err(usage) => {
            message_box(&usage);
            return 2;
        }
    };
    // SAFETY: plain Win32 calls with live arguments.
    unsafe {
        SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let name = wide("Local\\LockboxTray");
        // Held until the process ends.
        let mutex = CreateMutexW(null_mut(), 0, name.as_ptr());
        if !mutex.is_null() && GetLastError() == ERROR_ALREADY_EXISTS {
            return match what {
                Start::Unlock(path) => {
                    if forward_unlock(&path) {
                        0
                    } else {
                        message_box(
                            "Lockbox is running but didn't answer. Unlock the vault from the \
                             shield in the notification area.",
                        );
                        1
                    }
                }
                Start::Tray => {
                    message_box(
                        "Lockbox is already running. Look for the shield in the notification \
                         area (you may need to click the ^ arrow).",
                    );
                    0
                }
            };
        }
    }
    let config_dir = match lockbox_vault::config::config_dir() {
        Ok(d) => d,
        Err(e) => {
            message_box(&format!("Lockbox can't start: {e:#}"));
            return 1;
        }
    };
    let opener = match Opener::beside_this_program(&config_dir) {
        Ok(o) => o,
        Err(e) => {
            message_box(&format!("Lockbox can't start: {e:#}"));
            return 1;
        }
    };
    let config_dir_for_updates = config_dir.clone();
    let startup = std::env::current_exe().ok().map(|tray| Startup {
        registry: Registry::from_env(),
        tray,
    });
    let options = Options {
        config_dir,
        opener,
        prompter: Box::new(Dialogs),
        startup,
        updates: Some(Updates::from_env(&config_dir_for_updates)),
    };
    let ready = move |tray: Handle| {
        if let Start::Unlock(path) = what {
            tray.unlock(&path);
        }
    };
    match run(options, ready) {
        Ok(()) => 0,
        Err(e) => {
            message_box(&format!("Lockbox can't start: {e:#}"));
            1
        }
    }
}

/// Hands `path` to the tray that's already running (it may still be
/// starting, so this looks for its window for a few seconds).
fn forward_unlock(path: &Path) -> bool {
    let class = wide(CLASS);
    let title = wide(TITLE);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        // SAFETY: both names are null-terminated.
        let hwnd = unsafe { FindWindowW(class.as_ptr(), title.as_ptr()) };
        if !hwnd.is_null() {
            return send_unlock_to(hwnd, path);
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Sends `path` to the tray's window as `WM_COPYDATA`, letting it bring
/// its password window to the front (this process was started by a click,
/// so it may; the tray, running in the background, may not).
fn send_unlock_to(hwnd: HWND, path: &Path) -> bool {
    let text: Vec<u16> = path.as_os_str().encode_wide().collect();
    let data = COPYDATASTRUCT {
        dwData: COPYDATA_UNLOCK,
        cbData: (text.len() * 2) as u32,
        lpData: text.as_ptr() as *mut _,
    };
    let mut answer: usize = 0;
    // SAFETY: `hwnd` is a window handle (a stale one makes the calls
    // fail); `data` and the text it points at outlive the call, which
    // copies them into the receiving process.
    unsafe {
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid != 0 {
            AllowSetForegroundWindow(pid);
        }
        let sent = SendMessageTimeoutW(
            hwnd,
            WM_COPYDATA,
            0,
            &data as *const COPYDATASTRUCT as isize,
            SMTO_ABORTIFHUNG,
            10_000,
            &mut answer,
        );
        sent != 0 && answer == 1
    }
}

/// The longest path accepted over `WM_COPYDATA` (UTF-16 units).
const MAX_PATH_UNITS: usize = 32_767;

/// Reads a path sent by [`send_unlock_to`].
///
/// # Safety
/// `lparam` must be the `COPYDATASTRUCT` pointer of a `WM_COPYDATA`
/// message being handled now.
unsafe fn received_unlock(lparam: LPARAM) -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    // SAFETY: the caller's promise; Windows keeps the data alive until
    // the message returns.
    let data = unsafe { &*(lparam as *const COPYDATASTRUCT) };
    let units = data.cbData as usize / 2;
    if data.dwData != COPYDATA_UNLOCK
        || data.cbData % 2 != 0
        || units == 0
        || units > MAX_PATH_UNITS
        || data.lpData.is_null()
    {
        return None;
    }
    // SAFETY: `lpData` points at `cbData` bytes; u16 alignment is
    // Windows' (it copies into an aligned buffer).
    let text = unsafe { std::slice::from_raw_parts(data.lpData as *const u16, units) };
    Some(PathBuf::from(OsString::from_wide(text)))
}

fn message_box(text: &str) {
    let text = wide(text);
    let title = wide("Lockbox");
    // SAFETY: both strings outlive the call.
    unsafe {
        MessageBoxW(
            null_mut(),
            text.as_ptr(),
            title.as_ptr(),
            MB_OK | MB_ICONINFORMATION,
        )
    };
}

unsafe extern "system" fn window_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let handled = match msg {
        WM_TRAY => {
            let event = (lparam & 0xffff) as u32;
            if matches!(event, WM_LBUTTONUP | WM_RBUTTONUP | WM_CONTEXTMENU) {
                show_menu(hwnd);
            }
            Some(0)
        }
        WM_COMMAND => {
            if let Some(cmd) = Command::from_id((wparam & 0xffff) as u32) {
                let actions = with_state(|s| s.app.command(cmd)).unwrap_or_default();
                carry_out(hwnd, actions);
            }
            Some(0)
        }
        WM_HOTKEY if wparam == HOTKEY_ID as usize => {
            let actions = with_state(|s| s.app.hotkey()).unwrap_or_default();
            carry_out(hwnd, actions);
            Some(0)
        }
        WM_WTSSESSION_CHANGE => {
            if wparam == WTS_SESSION_LOCK {
                let actions = with_state(|s| s.app.screen_locked()).unwrap_or_default();
                carry_out(hwnd, actions);
            }
            Some(0)
        }
        WM_POWERBROADCAST => {
            if wparam == PBT_APMSUSPEND {
                let actions = with_state(|s| s.app.suspending()).unwrap_or_default();
                carry_out(hwnd, actions);
                wait_for_closes(hwnd, SLEEP_WAIT);
            }
            Some(1)
        }
        WM_QUERYENDSESSION => Some(1),
        WM_ENDSESSION => {
            if wparam != 0 {
                let actions =
                    with_state(|s| s.app.lock_all(crate::app::Trigger::Exit)).unwrap_or_default();
                carry_out(hwnd, actions);
                wait_for_closes(hwnd, END_SESSION_WAIT);
            }
            Some(0)
        }
        WM_TIMER if wparam == TIMER_ID => {
            let idle = idle_time();
            let actions = with_state(|s| {
                let mut actions = Vec::new();
                if let Err(e) = s.app.refresh(&s.probe) {
                    // Shown once per change of problem would be nicer;
                    // the list file is rarely unreadable.
                    actions.push(Action::Notify {
                        title: "Lockbox's list of vaults".into(),
                        text: format!("{e:#}"),
                    });
                }
                actions.extend(s.app.take_lost());
                actions.extend(s.app.idle_tick(idle));
                if s.updates.is_some() && Instant::now() >= s.next_check {
                    s.next_check = Instant::now() + update::CHECK_EVERY;
                    if s.app.settings.update_automatically {
                        actions.extend(s.app.check_for_updates(true));
                    }
                }
                let asking = ASKING.with(Cell::get) || !s.asks.is_empty();
                actions.extend(s.app.update_tick(asking));
                actions
            })
            .unwrap_or_default();
            carry_out(hwnd, actions);
            Some(0)
        }
        WM_RESULT => {
            drain_results(hwnd);
            Some(0)
        }
        WM_COPYDATA => {
            // SAFETY: this is the WM_COPYDATA being handled.
            match unsafe { received_unlock(lparam) } {
                Some(path) => {
                    // Answer the sender at once; the password window
                    // comes from the posted message.
                    with_state(|s| s.shared.unlocks.lock().unwrap().push_back(path));
                    // SAFETY: our live window.
                    unsafe { PostMessageW(hwnd, WM_UNLOCK, 0, 0) };
                    Some(1)
                }
                None => Some(0),
            }
        }
        WM_UNLOCK => {
            let paths: Vec<PathBuf> =
                with_state(|s| s.shared.unlocks.lock().unwrap().drain(..).collect())
                    .unwrap_or_default();
            for path in paths {
                let actions =
                    with_state(|s| s.app.unlock_path(&path, &s.probe)).unwrap_or_default();
                carry_out(hwnd, actions);
            }
            Some(0)
        }
        WM_DEVICECHANGE => Some(device_change(hwnd, wparam as u32, lparam)),
        WM_DRIVES => {
            let roots = with_state(|s| std::mem::take(&mut s.arrived)).unwrap_or_default();
            if !roots.is_empty() {
                let actions =
                    with_state(|s| s.app.drives_arrived(&roots, &s.probe)).unwrap_or_default();
                carry_out(hwnd, actions);
            }
            Some(0)
        }
        WM_DESTROY => {
            with_state(|s| s.watches.clear());
            remove_icon(hwnd);
            // SAFETY: our live window.
            unsafe {
                KillTimer(hwnd, TIMER_ID);
                if with_state(|s| std::mem::take(&mut s.hotkey)).unwrap_or(false) {
                    UnregisterHotKey(hwnd, HOTKEY_ID);
                }
                if with_state(|s| std::mem::take(&mut s.session)).unwrap_or(false) {
                    WTSUnRegisterSessionNotification(hwnd);
                }
                PostQuitMessage(0);
            }
            Some(0)
        }
        m if m != 0 && m == TASKBAR_CREATED.with(Cell::get) => {
            // Explorer restarted: put the icon back.
            with_state(|s| s.icon = false);
            add_icon(hwnd);
            Some(0)
        }
        _ => None,
    };
    if handled.is_some() {
        publish();
    }
    match handled {
        Some(r) => r,
        // SAFETY: passing Windows' own arguments on.
        None => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

/// Carries out `actions`, and whatever they lead to.
fn carry_out(hwnd: HWND, actions: Vec<Action>) {
    let mut queue: VecDeque<Action> = actions.into();
    while let Some(action) = queue.pop_front() {
        match action {
            Action::AskPassword { .. } | Action::AskVaultPath { .. } => {
                with_state(|s| s.asks.push_back(action));
            }
            Action::Open {
                vault,
                open_at,
                password,
            } => {
                let Some((opener, tx)) = with_state(|s| (s.opener.clone(), s.tx.clone())) else {
                    continue;
                };
                let target = hwnd as isize;
                std::thread::spawn(move || {
                    let exit_tx = tx.clone();
                    let result = opener.open(&vault, open_at, &password, move || {
                        let _ = exit_tx.send(Done::Exited);
                        post_result(target);
                    });
                    drop(password);
                    let _ = tx.send(Done::Opened(vault, result));
                    post_result(target);
                });
            }
            Action::Close { vault } => {
                let Some(tx) = with_state(|s| {
                    s.closing += 1;
                    s.tx.clone()
                }) else {
                    continue;
                };
                let target = hwnd as isize;
                std::thread::spawn(move || {
                    let result = opener::close(&vault)
                        .map(|_| ())
                        .map_err(|e| format!("{e:#}"));
                    let _ = tx.send(Done::Closed(vault, result));
                    post_result(target);
                });
            }
            Action::ShowFolder(path) => {
                if let Some(mut p) = PROMPTER.with(|p| p.borrow_mut().take()) {
                    p.show_folder(&path);
                    PROMPTER.with(|slot| *slot.borrow_mut() = Some(p));
                }
            }
            Action::Notify { title, text } => notify(hwnd, &title, &text),
            Action::SetStartAtSignIn(on) => {
                let actions = with_state(|s| {
                    let Some(startup) = &s.startup else {
                        return Vec::new();
                    };
                    let result = startup
                        .registry
                        .set_start_at_sign_in(on.then_some(startup.tray.as_path()));
                    let now = startup.is_on();
                    s.app
                        .start_at_sign_in_changed(Some(now), result.err().map(|e| format!("{e:#}")))
                })
                .unwrap_or_default();
                queue.extend(actions);
            }
            Action::CheckForUpdate => {
                let Some((releases, tx)) = with_state(|s| {
                    s.updates
                        .as_ref()
                        .map(|u| (u.releases.clone(), s.tx.clone()))
                })
                .flatten() else {
                    continue;
                };
                let target = hwnd as isize;
                std::thread::spawn(move || {
                    let _ = tx.send(Done::Checked(check_latest(&releases)));
                    post_result(target);
                });
            }
            Action::DownloadUpdate(release) => {
                let Some((releases, dir, tx)) = with_state(|s| {
                    s.updates
                        .as_ref()
                        .map(|u| (u.releases.clone(), u.dir.clone(), s.tx.clone()))
                })
                .flatten() else {
                    continue;
                };
                let target = hwnd as isize;
                std::thread::spawn(move || {
                    let _ = tx.send(Done::Downloaded(download(&releases, &dir, &release)));
                    post_result(target);
                });
            }
            Action::InstallUpdate(release) => {
                let Some(dir) = with_state(|s| s.updates.as_ref().map(|u| u.dir.clone())).flatten()
                else {
                    continue;
                };
                match start_setup(&dir, &release) {
                    // The setup waits for this process to end.
                    // SAFETY: our live window.
                    Ok(()) => unsafe {
                        DestroyWindow(hwnd);
                    },
                    Err(e) => {
                        let actions = with_state(|s| s.app.install_failed(e)).unwrap_or_default();
                        queue.extend(actions);
                    }
                }
            }
            Action::Quit => {
                // SAFETY: our live window.
                unsafe { DestroyWindow(hwnd) };
            }
        }
    }
    sync_watches(hwnd);
    ask_waiting(hwnd);
}

/// Asks the waiting questions, one at a time. Windows keep delivering
/// messages while a question is open, so this may be re-entered: the
/// second call leaves the asking to the first.
fn ask_waiting(hwnd: HWND) {
    if ASKING.with(Cell::get) {
        return;
    }
    ASKING.with(|a| a.set(true));
    loop {
        // Taken out while asking (a folder being shown has it too).
        let Some(mut prompter) = PROMPTER.with(|p| p.borrow_mut().take()) else {
            break;
        };
        let Some(ask) = with_state(|s| s.asks.pop_front()).flatten() else {
            PROMPTER.with(|p| *p.borrow_mut() = Some(prompter));
            break;
        };
        // No borrows are held here: the question runs its own message loop.
        let actions = match ask {
            Action::AskPassword {
                vaults,
                title,
                problem,
            } => {
                let answer = prompter.password(&title, problem.as_deref());
                match answer {
                    Some(pw) if !pw.is_empty() => {
                        with_state(|s| s.app.password_entered(&vaults, pw)).unwrap_or_default()
                    }
                    _ => Vec::new(),
                }
            }
            Action::AskVaultPath { problem } => match prompter.vault_path(problem.as_deref()) {
                Some(text) => with_state(|s| s.app.add_vault(&text, &s.probe)).unwrap_or_default(),
                None => Vec::new(),
            },
            _ => Vec::new(),
        };
        PROMPTER.with(|p| *p.borrow_mut() = Some(prompter));
        ASKING.with(|a| a.set(false));
        carry_out(hwnd, actions);
        publish();
        ASKING.with(|a| a.set(true));
    }
    ASKING.with(|a| a.set(false));
}

fn post_result(hwnd: isize) {
    // SAFETY: PostMessageW works from any thread.
    unsafe { PostMessageW(hwnd as HWND, WM_RESULT, 0, 0) };
}

/// Feeds finished work into the app.
fn drain_results(hwnd: HWND) {
    while let Some(done) = with_state(|s| s.rx.try_recv().ok()).flatten() {
        let actions = with_state(|s| match done {
            Done::Opened(vault, result) => s.app.open_finished(&vault, result),
            Done::Closed(vault, result) => {
                s.closing = s.closing.saturating_sub(1);
                s.app.close_finished(&vault, result)
            }
            Done::Exited => {
                let _ = s.app.refresh(&s.probe);
                Vec::new()
            }
            Done::Checked(result) => s.app.update_checked(result),
            Done::Downloaded(result) => s.app.update_downloaded(result),
        })
        .unwrap_or_default();
        carry_out(hwnd, actions);
    }
}

/// Waits (up to `limit`) for the closes just started, before Windows
/// sleeps or signs out.
fn wait_for_closes(hwnd: HWND, limit: Duration) {
    let deadline = Instant::now() + limit;
    while with_state(|s| s.closing).unwrap_or(0) > 0 {
        let Some(left) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        let got = with_state(|s| s.rx.recv_timeout(left).ok()).flatten();
        let Some(done) = got else { break };
        let actions = with_state(|s| match done {
            Done::Opened(vault, result) => s.app.open_finished(&vault, result),
            Done::Closed(vault, result) => {
                s.closing = s.closing.saturating_sub(1);
                s.app.close_finished(&vault, result)
            }
            Done::Exited => Vec::new(),
            Done::Checked(result) => s.app.update_checked(result),
            Done::Downloaded(result) => s.app.update_downloaded(result),
        })
        .unwrap_or_default();
        carry_out(hwnd, actions);
    }
}

fn idle_time() -> Duration {
    let mut info = LASTINPUTINFO {
        cbSize: size_of::<LASTINPUTINFO>() as u32,
        dwTime: 0,
    };
    // SAFETY: the struct is sized for the call.
    unsafe {
        if GetLastInputInfo(&mut info) == 0 {
            return Duration::ZERO;
        }
        Duration::from_millis(u64::from(GetTickCount().wrapping_sub(info.dwTime)))
    }
}

/// Shows the menu at the mouse and carries out the choice.
fn show_menu(hwnd: HWND) {
    let Some(items) = with_state(|s| {
        let _ = s.app.refresh(&s.probe);
        // The installer or another copy may have changed it.
        s.app.start_at_sign_in = s.startup.as_ref().map(Startup::is_on);
        s.app.menu()
    }) else {
        return;
    };
    publish();
    // SAFETY: the menu is built, shown and destroyed here; `hwnd` is ours.
    let chosen = unsafe {
        let menu = CreatePopupMenu();
        build_menu(menu, &items);
        let mut pt = POINT { x: 0, y: 0 };
        GetCursorPos(&mut pt);
        // Without this the menu doesn't close when clicking elsewhere.
        SetForegroundWindow(hwnd);
        let chosen = TrackPopupMenu(
            menu,
            TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON,
            pt.x,
            pt.y,
            0,
            hwnd,
            null_mut(),
        );
        PostMessageW(hwnd, WM_NULL, 0, 0);
        DestroyMenu(menu);
        chosen
    };
    if let Some(cmd) = u32::try_from(chosen).ok().and_then(Command::from_id) {
        let actions = with_state(|s| s.app.command(cmd)).unwrap_or_default();
        carry_out(hwnd, actions);
    }
}

/// # Safety
/// `menu` must be a live menu.
unsafe fn build_menu(menu: HMENU, items: &[MenuItem]) {
    for item in items {
        // SAFETY: `menu` is live; strings outlive each call.
        unsafe {
            match item {
                MenuItem::Item {
                    id,
                    label,
                    enabled,
                    checked,
                    default,
                } => {
                    let mut flags = MF_STRING;
                    if !enabled {
                        flags |= MF_GRAYED;
                    }
                    if *checked {
                        flags |= MF_CHECKED;
                    }
                    let text = wide(label);
                    AppendMenuW(menu, flags, *id as usize, text.as_ptr());
                    if *default {
                        SetMenuDefaultItem(menu, *id, 0);
                    }
                }
                MenuItem::Separator => {
                    AppendMenuW(menu, MF_SEPARATOR, 0, null_mut());
                }
                MenuItem::Submenu { label, items } => {
                    let sub = CreatePopupMenu();
                    build_menu(sub, items);
                    let text = wide(label);
                    AppendMenuW(menu, MF_POPUP, sub as usize, text.as_ptr());
                }
            }
        }
    }
}

fn icon_data(hwnd: HWND) -> NOTIFYICONDATAW {
    // SAFETY: an all-zero NOTIFYICONDATAW is valid.
    let mut data: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    data.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
    data.hWnd = hwnd;
    data.uID = ICON_ID;
    data
}

fn copy_into(dst: &mut [u16], text: &str) {
    let w: Vec<u16> = text.encode_utf16().take(dst.len() - 1).collect();
    dst[..w.len()].copy_from_slice(&w);
    dst[w.len()] = 0;
}

fn add_icon(hwnd: HWND) {
    let mut data = icon_data(hwnd);
    data.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    data.uCallbackMessage = WM_TRAY;
    // SAFETY: a stock icon.
    data.hIcon = unsafe { LoadIconW(null_mut(), IDI_SHIELD) };
    let tip = with_state(|s| s.app.tooltip()).unwrap_or_default();
    copy_into(&mut data.szTip, &tip);
    // SAFETY: `data` is filled in and sized.
    let ok = unsafe { Shell_NotifyIconW(NIM_ADD, &data) } != 0;
    with_state(|s| s.icon = ok);
}

fn update_tooltip(hwnd: HWND, tip: &str) {
    let mut data = icon_data(hwnd);
    data.uFlags = NIF_TIP;
    copy_into(&mut data.szTip, tip);
    // SAFETY: as in `add_icon`.
    unsafe { Shell_NotifyIconW(NIM_MODIFY, &data) };
}

fn remove_icon(hwnd: HWND) {
    if with_state(|s| std::mem::take(&mut s.icon)).unwrap_or(false) {
        let data = icon_data(hwnd);
        // SAFETY: as in `add_icon`.
        unsafe { Shell_NotifyIconW(NIM_DELETE, &data) };
    }
}

fn notify(hwnd: HWND, title: &str, text: &str) {
    with_state(|s| s.notices.push((title.to_string(), text.to_string())));
    let mut data = icon_data(hwnd);
    data.uFlags = NIF_INFO;
    data.dwInfoFlags = NIIF_INFO;
    copy_into(&mut data.szInfoTitle, title);
    copy_into(&mut data.szInfo, text);
    // SAFETY: as in `add_icon`.
    unsafe { Shell_NotifyIconW(NIM_MODIFY, &data) };
}

fn register_hotkey(hwnd: HWND) {
    let Some(key) = with_state(|s| s.app.settings.hotkey).flatten() else {
        return;
    };
    // SAFETY: our live window.
    let ok = unsafe { RegisterHotKey(hwnd, HOTKEY_ID, key.modifiers(), key.virtual_key()) } != 0;
    with_state(|s| {
        s.hotkey = ok;
        s.app.set_hotkey_problem(
            (!ok).then(|| format!("{key} is taken by another program; set another in tray.txt")),
        );
    });
}

/// Publishes what the tray shows (for tests) and refreshes the tooltip.
fn publish() {
    let Some((snapshot, shared, tip_hwnd)) = with_state(|s| {
        let snapshot = Snapshot {
            vaults: s
                .app
                .vaults()
                .iter()
                .map(|v| (v.entry.path.clone(), v.state.clone()))
                .collect(),
            notices: s.notices.clone(),
            hotkey_problem: s.app.hotkey_problem.clone(),
            tooltip: s.app.tooltip(),
            start_at_sign_in: s.app.start_at_sign_in,
            update: s.app.update.clone(),
        };
        let old = s.shared.snapshot.lock().unwrap().tooltip.clone();
        let tip_hwnd = (old != snapshot.tooltip && s.icon).then_some(s.hwnd);
        (snapshot, Arc::clone(&s.shared), tip_hwnd)
    }) else {
        return;
    };
    if let Some(hwnd) = tip_hwnd {
        update_tooltip(hwnd, &snapshot.tooltip);
    }
    *shared.snapshot.lock().unwrap() = snapshot;
    shared.changed.notify_all();
}

/// A NUL-terminated UTF-16 string.
pub(crate) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

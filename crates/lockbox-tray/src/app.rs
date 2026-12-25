//! What the tray app does, without any Windows code: the vaults and their
//! states, the menu, and what each click, shortcut, screen lock, sleep or
//! idle spell leads to.
//!
//! The Windows layer (`win`) feeds events in and carries out the
//! [`Action`]s that come back: asking for a password, starting or closing
//! a vault on a worker thread, showing a folder or a notice. Keeping the
//! decisions here means they're tested on any system.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use lockbox_vault::config::{OpenAt, VaultEntry, VaultList};
use lockbox_vault::{fsutil, vault, volume};
use zeroize::Zeroizing;

use crate::opener::OpenError;
use crate::settings::{IDLE_CHOICES, TraySettings};
use crate::update::{self, Release, UpdateState, Version};

/// A vault's state as the tray sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultState {
    Locked,
    /// Its password is being checked and the drive mounted.
    Opening,
    /// Open; where, if the tray opened it (one opened from the command
    /// line shows as open without a place).
    Open(Option<String>),
    /// Asked to close; saving and unmounting.
    Closing,
    /// No vault at its path any more (moved, deleted, or on a drive that
    /// isn't connected).
    Missing,
}

/// One vault in the menu.
#[derive(Debug, Clone)]
pub struct VaultView {
    pub entry: VaultEntry,
    pub state: VaultState,
    /// Lock it as soon as it has opened (a lock came in while opening).
    close_when_open: bool,
    /// Opened as part of "Unlock all", so a wrong password is a notice
    /// rather than another password window.
    in_batch: bool,
    /// Being locked because Windows asked to remove its drive.
    for_removal: bool,
    /// Where it opened, kept while it's locking.
    place: Option<String>,
    /// Asked to lock, but it was still saving when the wait ran out.
    late: bool,
}

/// What the Windows layer should do.
#[derive(Debug)]
pub enum Action {
    /// Ask for the password for `vaults` (one, or every locked one), with
    /// the problem from the last try if there was one.
    AskPassword {
        vaults: Vec<PathBuf>,
        title: String,
        problem: Option<String>,
    },
    /// Start the vault on a worker thread (`Opener::open`), then call
    /// [`App::open_finished`].
    Open {
        vault: PathBuf,
        open_at: OpenAt,
        password: Arc<Zeroizing<String>>,
    },
    /// Close the vault on a worker thread (`opener::close`), then call
    /// [`App::close_finished`].
    Close { vault: PathBuf },
    /// Show this folder or drive in Explorer, or open this file in its
    /// program (a vault that holds one file).
    ShowFolder(String),
    /// Ask for the path of a vault to add, then call [`App::add_vault`].
    AskVaultPath { problem: Option<String> },
    /// Show a short notice from the tray icon.
    Notify { title: String, text: String },
    /// Start the tray when the user signs in (`true`), or stop doing so;
    /// then call [`App::start_at_sign_in_changed`].
    SetStartAtSignIn(bool),
    /// Read the newest release's `latest.txt` on a worker thread, then
    /// call [`App::update_checked`].
    CheckForUpdate,
    /// Download this release's setup and check its SHA-256 on a worker
    /// thread, then call [`App::update_downloaded`].
    DownloadUpdate(Release),
    /// Every vault is locked: start this release's downloaded setup and
    /// exit (the setup waits for the tray to end, then starts the new
    /// one). Call [`App::install_failed`] if it can't start.
    InstallUpdate(Release),
    /// Every vault is closed and the app was asked to exit.
    Quit,
}

/// What made every open vault lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trigger {
    Menu,
    Hotkey,
    ScreenLock,
    Sleep,
    Idle,
    Exit,
    Update,
}

/// A menu command. Its id is what the menu returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Unlock(usize),
    Lock(usize),
    Show(usize),
    OpenAtDrive(usize),
    OpenAtFolder(usize),
    Remove(usize),
    UnlockAll,
    LockAll,
    AddVault,
    ToggleScreenLock,
    ToggleSleep,
    SetIdle(u32),
    ToggleStartAtSignIn,
    CheckForUpdates,
    UpdateNow,
    ToggleUpdateAutomatically,
    Exit,
}

const VAULT_BASE: u32 = 2000;
const PER_VAULT: u32 = 16;
const IDLE_BASE: u32 = 100;

impl Command {
    /// The menu id for this command (never 0, which a menu returns when
    /// nothing was chosen).
    pub fn id(self) -> u32 {
        let v = |i: usize, k: u32| VAULT_BASE + i as u32 * PER_VAULT + k;
        match self {
            Command::UnlockAll => 1,
            Command::LockAll => 2,
            Command::AddVault => 3,
            Command::ToggleScreenLock => 4,
            Command::ToggleSleep => 5,
            Command::Exit => 6,
            Command::ToggleStartAtSignIn => 7,
            Command::CheckForUpdates => 8,
            Command::UpdateNow => 9,
            Command::ToggleUpdateAutomatically => 10,
            Command::SetIdle(m) => IDLE_BASE + m,
            Command::Unlock(i) => v(i, 0),
            Command::Lock(i) => v(i, 1),
            Command::Show(i) => v(i, 2),
            Command::OpenAtDrive(i) => v(i, 3),
            Command::OpenAtFolder(i) => v(i, 4),
            Command::Remove(i) => v(i, 5),
        }
    }

    /// The command for a menu id.
    pub fn from_id(id: u32) -> Option<Self> {
        Some(match id {
            1 => Command::UnlockAll,
            2 => Command::LockAll,
            3 => Command::AddVault,
            4 => Command::ToggleScreenLock,
            5 => Command::ToggleSleep,
            6 => Command::Exit,
            7 => Command::ToggleStartAtSignIn,
            8 => Command::CheckForUpdates,
            9 => Command::UpdateNow,
            10 => Command::ToggleUpdateAutomatically,
            id if (IDLE_BASE..IDLE_BASE + 24 * 60 + 1).contains(&id) => {
                Command::SetIdle(id - IDLE_BASE)
            }
            id if id >= VAULT_BASE => {
                let i = ((id - VAULT_BASE) / PER_VAULT) as usize;
                match (id - VAULT_BASE) % PER_VAULT {
                    0 => Command::Unlock(i),
                    1 => Command::Lock(i),
                    2 => Command::Show(i),
                    3 => Command::OpenAtDrive(i),
                    4 => Command::OpenAtFolder(i),
                    5 => Command::Remove(i),
                    _ => return None,
                }
            }
            _ => return None,
        })
    }
}

/// A menu line, drawn by the Windows layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MenuItem {
    Item {
        id: u32,
        label: String,
        enabled: bool,
        checked: bool,
        /// Shown in bold: what a double-click does.
        default: bool,
    },
    Separator,
    Submenu {
        label: String,
        items: Vec<MenuItem>,
    },
}

fn item(cmd: Command, label: impl Into<String>, enabled: bool) -> MenuItem {
    MenuItem::Item {
        id: cmd.id(),
        label: label.into(),
        enabled,
        checked: false,
        default: false,
    }
}

fn check(cmd: Command, label: impl Into<String>, checked: bool) -> MenuItem {
    MenuItem::Item {
        id: cmd.id(),
        label: label.into(),
        enabled: true,
        checked,
        default: false,
    }
}

/// Looks at the disk and at running mounts, so tests can fake both.
pub trait Probe {
    /// Whether a vault (its header) is at `vault`.
    fn exists(&self, vault: &Path) -> bool;
    /// Whether the vault at `vault` is open in a running `lockbox`.
    fn is_mounted(&self, vault: &Path) -> bool;
    /// The serial number of the drive `path` is on.
    fn volume_serial(&self, path: &Path) -> Option<u32> {
        let _ = path;
        None
    }
    /// The vaults at the top of the drive whose root is `root`.
    fn vaults_at(&self, root: &Path) -> Vec<PathBuf> {
        let _ = root;
        Vec::new()
    }
    /// The root of the drive `path` is on, worked out from the path alone
    /// (its drive may not be connected).
    fn drive_root(&self, path: &Path) -> Option<PathBuf> {
        volume::root_of(path)
    }
}

/// The real disk and the real mounts.
pub struct SystemProbe;

impl Probe for SystemProbe {
    fn exists(&self, vault: &Path) -> bool {
        vault.join(vault::HEADER_FILE).is_file()
    }
    fn is_mounted(&self, vault: &Path) -> bool {
        lockbox_mount::is_mounted(vault)
    }
    fn volume_serial(&self, path: &Path) -> Option<u32> {
        volume::info(path).map(|v| v.serial)
    }
    fn vaults_at(&self, root: &Path) -> Vec<PathBuf> {
        let Ok(entries) = std::fs::read_dir(root) else {
            return Vec::new();
        };
        let mut found: Vec<PathBuf> = entries
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                p.extension()
                    .is_some_and(|x| x.eq_ignore_ascii_case("lockbox"))
                    && self.exists(p)
            })
            .collect();
        found.sort();
        found
    }
}

/// Fires once each time input stops for the idle limit.
#[derive(Debug, Default)]
pub struct IdleWatch {
    fired: bool,
}

impl IdleWatch {
    /// `idle` is how long since the last keyboard or mouse input. Returns
    /// `true` the first time it reaches `limit`; again only after input.
    pub fn check(&mut self, idle: Duration, limit: Option<Duration>) -> bool {
        match limit {
            Some(limit) if idle >= limit => !std::mem::replace(&mut self.fired, true),
            _ => {
                self.fired = false;
                false
            }
        }
    }
}

/// The tray app's state.
pub struct App {
    config_dir: PathBuf,
    pub settings: TraySettings,
    vaults: Vec<VaultView>,
    idle: IdleWatch,
    quitting: bool,
    /// Why the vault list can't be read, if it can't (shown in the menu).
    list_problem: Option<String>,
    /// Why the shortcut isn't working, if it isn't (shown in the menu).
    pub hotkey_problem: Option<String>,
    /// Whether the tray starts when the user signs in; `None` hides the
    /// menu line (not known, or not this system's business).
    pub start_at_sign_in: Option<bool>,
    /// This program's version.
    pub version: Version,
    /// Whether this tray can update itself (the menu's update lines).
    pub updates: bool,
    /// Where updating stands.
    pub update: UpdateState,
    /// The check under way was started by the timer, not the menu.
    check_automatic: bool,
    /// The downloaded update a check under way is looking at again.
    waiting: Option<Release>,
    /// Install the update as soon as it has downloaded ("Update now").
    install_when_downloaded: bool,
    /// Locking every vault in order to install the update.
    installing: bool,
    /// Vaults that vanished while open (their drive was pulled out), for
    /// [`App::take_lost`].
    lost: Vec<String>,
    /// Vaults that locked after the wait for them ran out, likewise.
    locked_late: Vec<String>,
}

impl App {
    /// Loads the settings and the vault list from `config_dir`. Problems
    /// come back as notices; the app still starts.
    pub fn load(config_dir: &Path, probe: &dyn Probe) -> (Self, Vec<Action>) {
        let mut notices = Vec::new();
        let settings = match TraySettings::load_from(config_dir) {
            Ok((s, problems)) => {
                for p in problems {
                    notices.push(notice("Lockbox settings", p));
                }
                s
            }
            Err(e) => {
                notices.push(notice("Lockbox settings", format!("{e:#}")));
                TraySettings::default()
            }
        };
        let mut app = Self {
            config_dir: config_dir.to_path_buf(),
            settings,
            vaults: Vec::new(),
            idle: IdleWatch::default(),
            quitting: false,
            list_problem: None,
            hotkey_problem: None,
            start_at_sign_in: None,
            version: Version::this(),
            updates: false,
            update: UpdateState::NotChecked,
            check_automatic: false,
            waiting: None,
            install_when_downloaded: false,
            installing: false,
            lost: Vec::new(),
            locked_late: Vec::new(),
        };
        notices.extend(app.refresh_and_say(probe));
        (app, notices)
    }

    /// The vaults, in the list's order.
    pub fn vaults(&self) -> &[VaultView] {
        &self.vaults
    }

    fn index(&self, vault: &Path) -> Option<usize> {
        self.vaults
            .iter()
            .position(|v| lockbox_vault::fsutil::same_path(&v.entry.path, vault))
    }

    /// [`App::refresh`], with a notice the first time the list can't be
    /// read (the timer calls this every few seconds).
    pub fn refresh_and_say(&mut self, probe: &dyn Probe) -> Vec<Action> {
        let problem = self.refresh(probe).err().map(|e| format!("{e:#}"));
        if problem == self.list_problem {
            return vec![];
        }
        self.list_problem = problem.clone();
        problem
            .map(|p| notice("Lockbox can't read its list of vaults", p))
            .into_iter()
            .collect()
    }

    /// Re-reads the vault list (the command line may have changed it) and
    /// which vaults are open. A vault being opened or closed keeps that
    /// state until its worker reports back.
    pub fn refresh(&mut self, probe: &dyn Probe) -> Result<()> {
        let list = VaultList::load_from(&self.config_dir)?;
        let mut next = Vec::with_capacity(list.entries.len());
        for entry in list.entries {
            let old = self.index(&entry.path).map(|i| self.vaults[i].clone());
            let mut view = old.unwrap_or(VaultView {
                entry: entry.clone(),
                state: VaultState::Locked,
                close_when_open: false,
                in_batch: false,
                for_removal: false,
                place: None,
                late: false,
            });
            view.entry = entry;
            view.state = match view.state {
                s @ (VaultState::Opening | VaultState::Closing) => s,
                old => {
                    if !probe.exists(&view.entry.path) {
                        if matches!(old, VaultState::Open(_)) {
                            self.lost.push(view.entry.display_name());
                        }
                        VaultState::Missing
                    } else if probe.is_mounted(&view.entry.path) {
                        match old {
                            VaultState::Open(at) => VaultState::Open(at),
                            _ => VaultState::Open(None),
                        }
                    } else {
                        if std::mem::take(&mut view.late) {
                            self.locked_late.push(view.entry.display_name());
                        }
                        VaultState::Locked
                    }
                }
            };
            next.push(view);
        }
        self.vaults = next;
        Ok(())
    }

    /// Whether any vault is open, opening or closing.
    pub fn any_open(&self) -> bool {
        self.vaults.iter().any(|v| {
            matches!(
                v.state,
                VaultState::Open(_) | VaultState::Opening | VaultState::Closing
            )
        })
    }

    /// The tray icon's tooltip.
    pub fn tooltip(&self) -> String {
        let open = self
            .vaults
            .iter()
            .filter(|v| matches!(v.state, VaultState::Open(_)))
            .count();
        let v = self.version;
        match open {
            0 => format!("Lockbox {v}: all vaults locked"),
            1 => format!("Lockbox {v}: 1 vault open"),
            n => format!("Lockbox {v}: {n} vaults open"),
        }
    }

    /// The menu, as it should look now.
    pub fn menu(&self) -> Vec<MenuItem> {
        let mut items = Vec::new();
        let nothing = match &self.list_problem {
            Some(_) => Some("Can't read the list of vaults (the vaults are still there)"),
            None if self.vaults.is_empty() => Some("No vaults yet: lock a folder, or add a vault"),
            None => None,
        };
        if let Some(label) = nothing {
            items.push(MenuItem::Item {
                id: 0,
                label: label.to_string(),
                enabled: false,
                checked: false,
                default: false,
            });
        }
        for (i, v) in self.vaults.iter().enumerate() {
            let name = v.entry.display_name();
            let state = match &v.state {
                VaultState::Locked => "locked".to_string(),
                VaultState::Opening => "opening...".to_string(),
                VaultState::Open(Some(at)) => format!("open at {at}"),
                VaultState::Open(None) => "open".to_string(),
                VaultState::Closing => "locking...".to_string(),
                VaultState::Missing => "not found".to_string(),
            };
            let locked = v.state == VaultState::Locked;
            let open = matches!(v.state, VaultState::Open(_));
            let shown = matches!(v.state, VaultState::Open(Some(_)));
            let on_drive = matches!(v.entry.open_at, OpenAt::Drive(_));
            let drive_label = match v.entry.open_at {
                OpenAt::Drive(Some(c)) => format!("Open on drive {c}:"),
                _ => "Open on a drive letter".to_string(),
            };
            let mut sub = vec![
                MenuItem::Item {
                    id: Command::Unlock(i).id(),
                    label: "Unlock...".to_string(),
                    enabled: locked,
                    checked: false,
                    default: locked,
                },
                MenuItem::Item {
                    id: Command::Show(i).id(),
                    label: "Show files".to_string(),
                    enabled: shown,
                    checked: false,
                    default: shown,
                },
                item(Command::Lock(i), "Lock", open),
                MenuItem::Separator,
                check(Command::OpenAtDrive(i), drive_label, on_drive),
                check(
                    Command::OpenAtFolder(i),
                    "Open where its folder was",
                    !on_drive,
                ),
                MenuItem::Separator,
                item(
                    Command::Remove(i),
                    "Remove from this list",
                    locked || v.state == VaultState::Missing,
                ),
            ];
            if !on_drive {
                sub.insert(
                    6,
                    MenuItem::Item {
                        id: 0,
                        label: "(git, cargo and .NET builds can fail there)".to_string(),
                        enabled: false,
                        checked: false,
                        default: false,
                    },
                );
            }
            items.push(MenuItem::Submenu {
                label: format!("{name}: {state}"),
                items: sub,
            });
        }
        let any_locked = self.vaults.iter().any(|v| v.state == VaultState::Locked);
        let any_open = self
            .vaults
            .iter()
            .any(|v| matches!(v.state, VaultState::Open(_) | VaultState::Opening));
        items.push(MenuItem::Separator);
        items.push(item(Command::UnlockAll, "Unlock all...", any_locked));
        let lock_all = match (self.settings.hotkey, &self.hotkey_problem) {
            (Some(k), None) => format!("Lock all\t{k}"),
            _ => "Lock all".to_string(),
        };
        items.push(item(Command::LockAll, lock_all, any_open));
        items.push(MenuItem::Separator);
        items.push(item(Command::AddVault, "Add a vault...", true));
        let mut auto = vec![
            check(
                Command::ToggleScreenLock,
                "When the screen locks",
                self.settings.lock_on_screen_lock,
            ),
            check(
                Command::ToggleSleep,
                "When the PC sleeps",
                self.settings.lock_on_sleep,
            ),
            MenuItem::Separator,
        ];
        for m in IDLE_CHOICES {
            let label = match m {
                0 => "Never when idle".to_string(),
                m => format!("After {m} minutes idle"),
            };
            auto.push(check(
                Command::SetIdle(m),
                label,
                self.settings.idle_minutes == m,
            ));
        }
        if !IDLE_CHOICES.contains(&self.settings.idle_minutes) {
            auto.push(check(
                Command::SetIdle(self.settings.idle_minutes),
                format!("After {} minutes idle", self.settings.idle_minutes),
                true,
            ));
        }
        if let Some(problem) = &self.hotkey_problem {
            auto.push(MenuItem::Separator);
            auto.push(MenuItem::Item {
                id: 0,
                label: problem.clone(),
                enabled: false,
                checked: false,
                default: false,
            });
        }
        items.push(MenuItem::Submenu {
            label: "Lock automatically".to_string(),
            items: auto,
        });
        if let Some(on) = self.start_at_sign_in {
            items.push(check(
                Command::ToggleStartAtSignIn,
                "Start when I sign in",
                on,
            ));
        }
        items.push(MenuItem::Separator);
        items.extend(self.update_menu());
        items.push(MenuItem::Separator);
        items.push(item(
            Command::Exit,
            if self.any_open() {
                "Lock all and exit"
            } else {
                "Exit"
            },
            true,
        ));
        items
    }

    /// The menu's lines about this version and updating.
    fn update_menu(&self) -> Vec<MenuItem> {
        let disabled = |label: String| MenuItem::Item {
            id: 0,
            label,
            enabled: false,
            checked: false,
            default: false,
        };
        let mut items = Vec::new();
        let mut version = format!("Lockbox version {}", self.version);
        if self.updates {
            let (line, note) = match &self.update {
                UpdateState::NotChecked => (
                    item(Command::CheckForUpdates, "Check for updates", true),
                    None,
                ),
                UpdateState::Checking => (disabled("Checking for updates...".into()), None),
                UpdateState::UpToDate => (
                    item(Command::CheckForUpdates, "Check for updates", true),
                    Some("up to date".to_string()),
                ),
                UpdateState::Available(r) | UpdateState::Ready(r) => (
                    item(
                        Command::UpdateNow,
                        format!("Update now to {}", r.version),
                        true,
                    ),
                    Some(format!("{} is out", r.version)),
                ),
                UpdateState::Downloading(r) => (
                    disabled(format!("Downloading {}...", r.version)),
                    Some(format!("{} is out", r.version)),
                ),
                UpdateState::Installing(r) => {
                    (disabled(format!("Updating to {}...", r.version)), None)
                }
                UpdateState::Failed(_) => (
                    item(Command::CheckForUpdates, "Check for updates", true),
                    Some("couldn't check for updates".to_string()),
                ),
            };
            if let Some(note) = note {
                version = format!("{version} ({note})");
            }
            items.push(line);
            items.push(check(
                Command::ToggleUpdateAutomatically,
                "Update automatically",
                self.settings.update_automatically,
            ));
        }
        items.push(disabled(version));
        items
    }

    fn updating_now() -> Action {
        notice(
            "Lockbox is updating",
            "Nothing was unlocked. Unlock it again once Lockbox is back, in about a minute.",
        )
    }

    /// Whether a password window for `vaults` still makes sense when its
    /// turn comes: "Unlock" chosen twice asks twice, and the first answer
    /// may already be opening them.
    pub fn still_asking(&self, vaults: &[PathBuf]) -> bool {
        vaults.iter().any(|path| {
            self.index(path)
                .is_some_and(|i| self.vaults[i].state == VaultState::Locked)
        })
    }

    /// A menu choice.
    pub fn command(&mut self, cmd: Command) -> Vec<Action> {
        let valid = |i: usize| i < self.vaults.len();
        if self.installing && matches!(cmd, Command::Unlock(_) | Command::UnlockAll) {
            return vec![Self::updating_now()];
        }
        match cmd {
            Command::Unlock(i) if valid(i) && self.vaults[i].state == VaultState::Locked => {
                vec![Action::AskPassword {
                    vaults: vec![self.vaults[i].entry.path.clone()],
                    title: format!("Unlock {}", self.vaults[i].entry.display_name()),
                    problem: None,
                }]
            }
            Command::Lock(i) if valid(i) => self.lock_one(i),
            Command::Show(i) if valid(i) => match &self.vaults[i].state {
                VaultState::Open(Some(at)) => vec![Action::ShowFolder(at.clone())],
                _ => vec![],
            },
            Command::OpenAtDrive(i) if valid(i) => self.set_open_at(i, OpenAt::Drive(None)),
            Command::OpenAtFolder(i) if valid(i) => self.set_open_at(i, OpenAt::Folder),
            Command::Remove(i) if valid(i) => {
                let path = self.vaults[i].entry.path.clone();
                match self.edit_list(|list| Ok(list.remove(&path))) {
                    Ok(()) => {
                        self.vaults.remove(i);
                        vec![]
                    }
                    Err(e) => vec![notice("Couldn't change the list", format!("{e:#}"))],
                }
            }
            Command::UnlockAll => {
                let locked: Vec<PathBuf> = self
                    .vaults
                    .iter()
                    .filter(|v| v.state == VaultState::Locked)
                    .map(|v| v.entry.path.clone())
                    .collect();
                if locked.is_empty() {
                    return vec![];
                }
                let title = if locked.len() == 1 {
                    format!("Unlock {}", lockbox_vault::config::display_name(&locked[0]))
                } else {
                    format!("Unlock {} vaults", locked.len())
                };
                vec![Action::AskPassword {
                    vaults: locked,
                    title,
                    problem: None,
                }]
            }
            Command::LockAll => self.lock_all(Trigger::Menu),
            Command::AddVault => vec![Action::AskVaultPath { problem: None }],
            Command::ToggleScreenLock => {
                let on = !self.settings.lock_on_screen_lock;
                self.change_settings(|s| s.lock_on_screen_lock = on)
            }
            Command::ToggleSleep => {
                let on = !self.settings.lock_on_sleep;
                self.change_settings(|s| s.lock_on_sleep = on)
            }
            Command::SetIdle(m) => self.change_settings(|s| s.idle_minutes = m),
            Command::ToggleStartAtSignIn => match self.start_at_sign_in {
                Some(on) => vec![Action::SetStartAtSignIn(!on)],
                None => vec![],
            },
            Command::CheckForUpdates => self.check_for_updates(false),
            Command::UpdateNow => match self.update.clone() {
                UpdateState::Available(r) => {
                    self.install_when_downloaded = true;
                    self.update = UpdateState::Downloading(r.clone());
                    vec![Action::DownloadUpdate(r)]
                }
                UpdateState::Ready(_) => self.begin_install(),
                _ => vec![],
            },
            Command::ToggleUpdateAutomatically => {
                let on = !self.settings.update_automatically;
                self.change_settings(|s| s.update_automatically = on)
            }
            Command::Exit => {
                self.quitting = true;
                self.lock_all(Trigger::Exit)
            }
            _ => vec![],
        }
    }

    /// Checks for a newer Lockbox: from the menu (`automatic` false, which
    /// reports the answer) or the daily timer (which reports nothing, and
    /// downloads a newer one if updating automatically is on).
    pub fn check_for_updates(&mut self, automatic: bool) -> Vec<Action> {
        if !self.updates {
            return vec![];
        }
        match self.update {
            UpdateState::NotChecked | UpdateState::UpToDate | UpdateState::Failed(_) => {}
            // A downloaded update may wait days for the vaults to lock:
            // look again in case it was withdrawn or a newer one is out.
            UpdateState::Ready(ref r) if automatic && !self.installing => {
                self.waiting = Some(r.clone());
            }
            // A manual check after a newer one was found checks again (a
            // still newer one may be out); otherwise one thing at a time.
            UpdateState::Available(_) if !automatic => {}
            _ => return vec![],
        }
        self.check_automatic = automatic;
        self.update = UpdateState::Checking;
        vec![Action::CheckForUpdate]
    }

    /// The newest release's `latest.txt`, or why it couldn't be read.
    pub fn update_checked(&mut self, result: Result<Release, String>) -> Vec<Action> {
        if self.update != UpdateState::Checking {
            return vec![];
        }
        let manual = !self.check_automatic;
        if let Some(r) = self.waiting.take()
            && result.as_ref().map_or(true, |latest| *latest == r)
        {
            // Still the newest, or no answer: go on waiting to install it.
            self.update = UpdateState::Ready(r);
            return vec![];
        }
        match result {
            // Its setup already ran and this is still the old version.
            // Trying again by itself would download it and restart the
            // tray over and over, so wait for Update now.
            Ok(r)
                if !manual
                    && r.version > self.version
                    && self.settings.update_automatically
                    && update::tried(&self.config_dir) == Some(r.version) =>
            {
                let text = format!(
                    "Lockbox {} didn't install. Choose Update now on the menu to try again.",
                    r.version
                );
                self.update = UpdateState::Available(r);
                vec![notice("Lockbox didn't update", text)]
            }
            Ok(r) if r.version > self.version => {
                if self.settings.update_automatically {
                    self.update = UpdateState::Downloading(r.clone());
                    let mut actions = vec![Action::DownloadUpdate(r.clone())];
                    if manual {
                        actions.push(notice(
                            &format!("Lockbox {} is out", r.version),
                            "Downloading it; it installs when no vault is open, or choose \
                             Update now on the menu.",
                        ));
                    }
                    actions
                } else {
                    self.update = UpdateState::Available(r.clone());
                    if manual {
                        vec![notice(
                            &format!("Lockbox {} is out", r.version),
                            "Choose Update now on the menu to install it.",
                        )]
                    } else {
                        vec![]
                    }
                }
            }
            Ok(_) => {
                self.update = UpdateState::UpToDate;
                if manual {
                    vec![notice(
                        "Lockbox is up to date",
                        format!("Version {} is the newest.", self.version),
                    )]
                } else {
                    vec![]
                }
            }
            Err(e) => {
                self.update = UpdateState::Failed(e.clone());
                if manual {
                    vec![notice("Couldn't check for updates", e)]
                } else {
                    vec![]
                }
            }
        }
    }

    /// The setup finished downloading and its SHA-256 matched, or why not.
    pub fn update_downloaded(&mut self, result: Result<(), String>) -> Vec<Action> {
        let UpdateState::Downloading(r) = self.update.clone() else {
            return vec![];
        };
        match result {
            Ok(()) => {
                self.update = UpdateState::Ready(r);
                if std::mem::take(&mut self.install_when_downloaded) {
                    self.begin_install()
                } else {
                    vec![]
                }
            }
            Err(e) => {
                self.update = UpdateState::Failed(e.clone());
                if std::mem::take(&mut self.install_when_downloaded) {
                    vec![notice("Couldn't download the update", e)]
                } else {
                    vec![]
                }
            }
        }
    }

    /// Called every few seconds: installs a downloaded update by itself
    /// when updating automatically is on, no vault is open and no window
    /// (`asking`) is waiting for an answer.
    pub fn update_tick(&mut self, asking: bool) -> Vec<Action> {
        let ready = matches!(self.update, UpdateState::Ready(_));
        if ready
            && self.settings.update_automatically
            && !self.installing
            && !self.quitting
            && !asking
            && !self.any_open()
        {
            self.begin_install()
        } else {
            vec![]
        }
    }

    /// Locks every vault, then installs.
    fn begin_install(&mut self) -> Vec<Action> {
        let UpdateState::Ready(r) = self.update.clone() else {
            return vec![];
        };
        self.installing = true;
        self.update = UpdateState::Installing(r);
        let mut actions = vec![];
        if self.any_open() {
            actions.push(notice(
                "Updating Lockbox",
                "Locking your vaults first. Lockbox starts again once it has updated.",
            ));
        }
        actions.extend(self.lock_all(Trigger::Update));
        actions.extend(self.install_if_locked());
        actions
    }

    fn install_if_locked(&mut self) -> Vec<Action> {
        match &self.update {
            UpdateState::Installing(r) if self.installing && !self.any_open() => {
                self.installing = false;
                update::note_tried(&self.config_dir, r.version);
                vec![Action::InstallUpdate(r.clone())]
            }
            _ => vec![],
        }
    }

    /// The setup couldn't be started.
    pub fn install_failed(&mut self, problem: String) -> Vec<Action> {
        self.installing = false;
        self.update = UpdateState::Failed(problem.clone());
        vec![notice("Lockbox didn't update", problem)]
    }

    /// Makes one change to the settings and to their file, keeping whatever
    /// else the file says now (it may have been edited since the start). A
    /// file that can't be read is left alone.
    fn change_settings(&mut self, change: impl Fn(&mut TraySettings)) -> Vec<Action> {
        change(&mut self.settings);
        let saved = TraySettings::load_from(&self.config_dir).and_then(|(mut file, _)| {
            change(&mut file);
            file.save_to(&self.config_dir)?;
            Ok(file)
        });
        match saved {
            Ok(file) => {
                // The shortcut in use stays until the next start.
                let hotkey = self.settings.hotkey;
                self.settings = TraySettings { hotkey, ..file };
                vec![]
            }
            Err(e) => vec![notice("Couldn't save the settings", format!("{e:#}"))],
        }
    }

    fn edit_list(&self, change: impl FnOnce(&mut VaultList) -> Result<bool>) -> Result<()> {
        let mut list = VaultList::load_from(&self.config_dir)?;
        if change(&mut list)? {
            list.save_to(&self.config_dir)?;
        }
        Ok(())
    }

    fn set_open_at(&mut self, i: usize, open_at: OpenAt) -> Vec<Action> {
        // Keep a chosen letter when switching back to a drive.
        let open_at = match (open_at, self.vaults[i].entry.open_at) {
            (OpenAt::Drive(None), OpenAt::Drive(Some(c))) => OpenAt::Drive(Some(c)),
            (o, _) => o,
        };
        let path = self.vaults[i].entry.path.clone();
        match self.edit_list(|list| {
            list.add(&path)?;
            Ok(list.set_open_at(&path, open_at))
        }) {
            Ok(()) => {
                self.vaults[i].entry.open_at = open_at;
                vec![]
            }
            Err(e) => vec![notice("Couldn't change the list", format!("{e:#}"))],
        }
    }

    /// The password window's answer for `vaults`.
    pub fn password_entered(
        &mut self,
        vaults: &[PathBuf],
        password: Zeroizing<String>,
    ) -> Vec<Action> {
        if self.installing {
            return vec![Self::updating_now()];
        }
        let password = Arc::new(password);
        let batch = vaults.len() > 1;
        let mut actions = Vec::new();
        for path in vaults {
            let Some(i) = self.index(path) else { continue };
            let v = &mut self.vaults[i];
            if v.state != VaultState::Locked {
                continue;
            }
            v.state = VaultState::Opening;
            v.close_when_open = false;
            v.in_batch = batch;
            actions.push(Action::Open {
                vault: v.entry.path.clone(),
                open_at: v.entry.open_at,
                password: Arc::clone(&password),
            });
        }
        actions
    }

    /// A worker finished opening `vault`.
    pub fn open_finished(
        &mut self,
        vault: &Path,
        result: Result<String, OpenError>,
    ) -> Vec<Action> {
        let Some(i) = self.index(vault) else {
            return vec![];
        };
        let v = &mut self.vaults[i];
        match result {
            Ok(at) => {
                v.state = VaultState::Open(Some(at.clone()));
                v.late = false;
                if std::mem::take(&mut v.close_when_open) || self.quitting || self.installing {
                    return self.lock_one(i);
                }
                // A vault that holds one file opens where that file is
                // (`Z:\report.pdf`): open the file, as double-clicking it
                // would, unless several vaults opened at once.
                if !v.in_batch && Path::new(&at).is_file() {
                    return vec![Action::ShowFolder(at)];
                }
                vec![]
            }
            Err(e) => {
                v.state = VaultState::Locked;
                let name = v.entry.display_name();
                let mut actions = Vec::new();
                if e.wrong_password
                    && !v.in_batch
                    && !v.close_when_open
                    && !self.quitting
                    && !self.installing
                {
                    actions.push(Action::AskPassword {
                        vaults: vec![v.entry.path.clone()],
                        title: format!("Unlock {name}"),
                        problem: Some("That password didn't open it. Try again.".to_string()),
                    });
                } else if !v.close_when_open {
                    let text = if e.wrong_password {
                        "The password didn't open it. Unlock it on its own to try another."
                            .to_string()
                    } else {
                        e.message
                    };
                    actions.push(notice(&format!("{name} didn't open"), text));
                }
                v.close_when_open = false;
                actions.extend(self.quit_if_done());
                actions.extend(self.install_if_locked());
                actions
            }
        }
    }

    /// A worker finished closing `vault`.
    pub fn close_finished(&mut self, vault: &Path, result: Result<(), String>) -> Vec<Action> {
        let mut actions = Vec::new();
        if let Some(i) = self.index(vault) {
            let v = &mut self.vaults[i];
            match result {
                Ok(()) => {
                    v.state = VaultState::Locked;
                    v.late = false;
                    if std::mem::take(&mut v.for_removal) {
                        actions.push(notice(
                            &format!("{} is locked", v.entry.display_name()),
                            "You can remove the drive now.",
                        ));
                    }
                }
                Err(e) => {
                    v.for_removal = false;
                    // Still open (the close timed out); show it as open. It
                    // closes by itself once it has saved everything.
                    v.state = VaultState::Open(v.place.take());
                    v.late = true;
                    actions.push(notice(
                        &format!("{} didn't lock", v.entry.display_name()),
                        e,
                    ));
                    if self.quitting {
                        // Don't leave without saying; the vault stays open.
                        self.quitting = false;
                    }
                    if std::mem::take(&mut self.installing)
                        && let UpdateState::Installing(r) = self.update.clone()
                    {
                        self.update = UpdateState::Ready(r);
                        actions.push(notice(
                            "Lockbox didn't update",
                            "A vault didn't lock. Lock it, then choose Update now again.",
                        ));
                    }
                }
            }
        }
        actions.extend(self.quit_if_done());
        actions.extend(self.install_if_locked());
        actions
    }

    fn quit_if_done(&mut self) -> Vec<Action> {
        if self.quitting && !self.any_open() {
            vec![Action::Quit]
        } else {
            vec![]
        }
    }

    fn lock_one(&mut self, i: usize) -> Vec<Action> {
        let v = &mut self.vaults[i];
        match &mut v.state {
            VaultState::Open(at) => {
                v.place = at.take();
                v.state = VaultState::Closing;
                vec![Action::Close {
                    vault: v.entry.path.clone(),
                }]
            }
            VaultState::Opening => {
                v.close_when_open = true;
                vec![]
            }
            _ => vec![],
        }
    }

    /// Locks every open vault.
    pub fn lock_all(&mut self, trigger: Trigger) -> Vec<Action> {
        let mut actions = Vec::new();
        for i in 0..self.vaults.len() {
            actions.extend(self.lock_one(i));
        }
        if trigger == Trigger::Exit {
            actions.extend(self.quit_if_done());
        }
        actions
    }

    /// Vaults being opened, open, or being locked: the ones whose drive
    /// can't be removed yet.
    pub fn busy_vaults(&self) -> Vec<PathBuf> {
        self.vaults
            .iter()
            .filter(|v| {
                matches!(
                    v.state,
                    VaultState::Opening | VaultState::Open(_) | VaultState::Closing
                )
            })
            .map(|v| v.entry.path.clone())
            .collect()
    }

    /// Windows asks to remove the drive that holds `vault` ("Safely remove"
    /// or Eject): lock every vault on that drive, saying so when each is
    /// done.
    pub fn drive_removing(&mut self, vault: &Path, probe: &dyn Probe) -> Vec<Action> {
        let Some(root) = probe.drive_root(vault) else {
            return vec![];
        };
        let mut actions = Vec::new();
        for i in 0..self.vaults.len() {
            let on_drive = probe
                .drive_root(&self.vaults[i].entry.path)
                .is_some_and(|r| fsutil::same_path(&r, &root));
            if on_drive && self.busy_vaults().contains(&self.vaults[i].entry.path) {
                self.vaults[i].for_removal = true;
                actions.extend(self.lock_one(i));
            }
        }
        actions
    }

    /// A notice for each vault that vanished while it was open since the
    /// last call: its drive was pulled out without being ejected. The
    /// vault's own process closes it (`lockbox_mount::mount_and_wait`). And
    /// one for each vault that has locked after the tray said it hadn't.
    pub fn take_lost(&mut self) -> Vec<Action> {
        let late = std::mem::take(&mut self.locked_late)
            .into_iter()
            .map(|name| {
                notice(
                    &format!("{name} is locked"),
                    "It has finished saving its files.",
                )
            });
        std::mem::take(&mut self.lost)
            .into_iter()
            .map(|name| {
                notice(
                    &format!("{name}'s drive was removed"),
                    format!(
                        "Lockbox closed {name}. Files you saved are in the vault; a file still \
                         open in a program may not have been saved. Next time, lock it or eject \
                         the drive first."
                    ),
                )
            })
            .chain(late)
            .collect()
    }

    /// Drives were connected (`roots`, like `E:\\`), or the tray just
    /// started and these are the removable drives already in.
    ///
    /// A listed vault that went missing because its USB drive came back
    /// under another letter moves to the new letter. A vault at the top of
    /// a new drive that isn't listed yet is added, with a notice, so a USB
    /// drive with a vault on it opens on any PC with Lockbox.
    pub fn drives_arrived(&mut self, roots: &[PathBuf], probe: &dyn Probe) -> Vec<Action> {
        let _ = self.refresh(probe);
        // Open vaults show up as drives too; they're not new drives.
        let mounted: Vec<String> = self
            .vaults
            .iter()
            .filter_map(|v| match &v.state {
                VaultState::Open(Some(at)) => Some(at.to_ascii_uppercase()),
                _ => None,
            })
            .collect();
        let roots: Vec<&PathBuf> = roots
            .iter()
            .filter(|r| {
                let r = r.to_string_lossy().to_ascii_uppercase();
                !mounted.iter().any(|m| m.starts_with(&r))
            })
            .collect();
        let mut added = Vec::new();
        let result = self.edit_list(|list| {
            let mut changed = false;
            for root in &roots {
                let serial = probe.volume_serial(root);
                // Listed vaults whose drive came back as `root`.
                for entry in list.entries.iter_mut() {
                    if probe.exists(&entry.path) {
                        continue;
                    }
                    let Some(rest) = probe
                        .drive_root(&entry.path)
                        .and_then(|old| entry.path.strip_prefix(&old).ok().map(Path::to_path_buf))
                    else {
                        continue;
                    };
                    let moved = root.join(rest);
                    let same_drive = entry.volume.is_none() || entry.volume == serial;
                    if same_drive && probe.exists(&moved) {
                        entry.path = moved;
                        entry.volume = serial;
                        changed = true;
                    }
                }
                // New vaults at the top of the drive.
                for found in probe.vaults_at(root) {
                    if list.find(&found).is_none() && list.add(&found)? {
                        if let Some(i) = list.find(&found) {
                            list.entries[i].volume = serial.or(list.entries[i].volume);
                        }
                        added.push((found, root.to_path_buf()));
                        changed = true;
                    }
                }
            }
            // Older lists have no serial numbers; note them while the
            // drives are here.
            for entry in list.entries.iter_mut() {
                if entry.volume.is_none() && probe.exists(&entry.path) {
                    entry.volume = probe.volume_serial(&entry.path);
                    changed |= entry.volume.is_some();
                }
            }
            Ok(changed)
        });
        let mut actions = Vec::new();
        if let Err(e) = result {
            actions.push(notice("Couldn't change the list", format!("{e:#}")));
        }
        if let Err(e) = self.refresh(probe) {
            actions.push(notice("Lockbox's list of vaults", format!("{e:#}")));
        }
        for (vault, root) in added {
            let drive = root.to_string_lossy().trim_end_matches('\\').to_string();
            actions.push(notice(
                &format!(
                    "Found {} on drive {drive}",
                    lockbox_vault::config::display_name(&vault)
                ),
                "It's on Lockbox's list now. Unlock it from the Lockbox icon.",
            ));
        }
        actions
    }

    /// The shortcut was pressed.
    pub fn hotkey(&mut self) -> Vec<Action> {
        self.lock_all(Trigger::Hotkey)
    }

    /// Windows locked the screen.
    pub fn screen_locked(&mut self) -> Vec<Action> {
        if self.settings.lock_on_screen_lock {
            self.lock_all(Trigger::ScreenLock)
        } else {
            vec![]
        }
    }

    /// The PC is going to sleep or hibernate.
    pub fn suspending(&mut self) -> Vec<Action> {
        if self.settings.lock_on_sleep {
            self.lock_all(Trigger::Sleep)
        } else {
            vec![]
        }
    }

    /// Called every few seconds with the time since the last input.
    pub fn idle_tick(&mut self, idle: Duration) -> Vec<Action> {
        let fire = self.idle.check(idle, self.settings.idle_limit());
        if fire && self.any_open() {
            self.lock_all(Trigger::Idle)
        } else {
            vec![]
        }
    }

    /// The "Add a vault" window's answer.
    pub fn add_vault(&mut self, text: &str, probe: &dyn Probe) -> Vec<Action> {
        let text = text.trim().trim_matches('"');
        if text.is_empty() {
            return vec![];
        }
        let root = match vault::resolve(Path::new(text)) {
            Ok(root) => root,
            Err(e) => {
                return vec![Action::AskVaultPath {
                    problem: Some(format!("{e:#}")),
                }];
            }
        };
        if let Err(e) = self.edit_list(|list| list.add(&root)) {
            return vec![notice("Couldn't change the list", format!("{e:#}"))];
        }
        if let Err(e) = self.refresh(probe) {
            return vec![notice("Lockbox's list of vaults", format!("{e:#}"))];
        }
        vec![]
    }

    /// "Unlock with Lockbox" on `path` (the right-click menu, or
    /// `lockbox-tray --unlock`): asks for its password, adding it to the
    /// list first if it isn't there. One that's already open is shown.
    pub fn unlock_path(&mut self, path: &Path, probe: &dyn Probe) -> Vec<Action> {
        let shown = path.display().to_string();
        let root = match vault::resolve(path) {
            Ok(root) => root,
            Err(e) => return vec![notice(&format!("Can't unlock {shown}"), format!("{e:#}"))],
        };
        if self.index(&root).is_none()
            && let Err(e) = self.edit_list(|list| list.add(&root))
        {
            return vec![notice("Couldn't change the list", format!("{e:#}"))];
        }
        if let Err(e) = self.refresh(probe) {
            return vec![notice("Lockbox's list of vaults", format!("{e:#}"))];
        }
        let Some(i) = self.index(&root) else {
            return vec![];
        };
        let name = self.vaults[i].entry.display_name();
        match &self.vaults[i].state {
            VaultState::Locked => self.command(Command::Unlock(i)),
            VaultState::Open(Some(at)) => vec![Action::ShowFolder(at.clone())],
            VaultState::Open(None) => vec![notice(
                &format!("{name} is already open"),
                "It was opened from the command line; its window or `lockbox vaults list` \
                 shows where.",
            )],
            VaultState::Opening => vec![],
            VaultState::Closing => vec![notice(
                &format!("{name} is locking"),
                "Try again once it has locked.",
            )],
            VaultState::Missing => vec![notice(
                &format!("Can't unlock {name}"),
                format!("{} isn't there any more.", root.display()),
            )],
        }
    }

    /// The Windows layer changed (or failed to change) whether the tray
    /// starts at sign-in; `now` is what's true now.
    pub fn start_at_sign_in_changed(
        &mut self,
        now: Option<bool>,
        problem: Option<String>,
    ) -> Vec<Action> {
        self.start_at_sign_in = now;
        match problem {
            Some(p) => vec![notice("Couldn't change starting at sign-in", p)],
            None => vec![],
        }
    }

    /// Registering the shortcut worked (`None`), or why it didn't: a notice
    /// says so, or someone could press it and walk away from open vaults.
    pub fn set_hotkey_problem(&mut self, problem: Option<String>) -> Vec<Action> {
        self.hotkey_problem = problem;
        self.hotkey_problem
            .iter()
            .map(|p| {
                notice(
                    "The Lock all shortcut doesn't work",
                    format!("{p}. Until then, lock your vaults from Lockbox's menu."),
                )
            })
            .collect()
    }
}

fn notice(title: &str, text: impl Into<String>) -> Action {
    Action::Notify {
        title: title.to_string(),
        text: text.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashSet;
    use std::fs;

    /// Fakes the disk and the mounts.
    #[derive(Default)]
    struct FakeProbe {
        missing: RefCell<HashSet<PathBuf>>,
        mounted: RefCell<HashSet<PathBuf>>,
    }

    impl Probe for FakeProbe {
        fn exists(&self, vault: &Path) -> bool {
            !self.missing.borrow().contains(vault)
        }
        fn is_mounted(&self, vault: &Path) -> bool {
            self.mounted.borrow().contains(vault)
        }
    }

    struct Setup {
        dir: tempfile::TempDir,
        probe: FakeProbe,
        a: PathBuf,
        b: PathBuf,
    }

    fn setup() -> Setup {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("Taxes.lockbox");
        let b = dir.path().join("Photos.lockbox");
        let mut list = VaultList::default();
        list.add(&a).unwrap();
        list.add(&b).unwrap();
        list.save_to(dir.path()).unwrap();
        Setup {
            dir,
            probe: FakeProbe::default(),
            a,
            b,
        }
    }

    fn app(s: &Setup) -> App {
        let (app, notices) = App::load(s.dir.path(), &s.probe);
        assert!(notices.is_empty(), "{notices:?}");
        app
    }

    fn pw(text: &str) -> Zeroizing<String> {
        Zeroizing::new(text.to_string())
    }

    fn opens(actions: &[Action]) -> Vec<PathBuf> {
        actions
            .iter()
            .filter_map(|a| match a {
                Action::Open { vault, .. } => Some(vault.clone()),
                _ => None,
            })
            .collect()
    }

    fn closes(actions: &[Action]) -> Vec<PathBuf> {
        actions
            .iter()
            .filter_map(|a| match a {
                Action::Close { vault } => Some(vault.clone()),
                _ => None,
            })
            .collect()
    }

    fn open_ok(app: &mut App, v: &Path, at: &str) {
        let actions = app.open_finished(v, Ok(at.to_string()));
        assert!(actions.is_empty(), "{actions:?}");
    }

    #[test]
    fn command_ids_round_trip() {
        let all = [
            Command::Unlock(0),
            Command::Lock(3),
            Command::Show(7),
            Command::OpenAtDrive(1),
            Command::OpenAtFolder(200),
            Command::Remove(2),
            Command::UnlockAll,
            Command::LockAll,
            Command::AddVault,
            Command::ToggleScreenLock,
            Command::ToggleSleep,
            Command::SetIdle(0),
            Command::SetIdle(30),
            Command::SetIdle(1440),
            Command::ToggleStartAtSignIn,
            Command::Exit,
        ];
        let mut ids = HashSet::new();
        for c in all {
            assert_ne!(c.id(), 0);
            assert!(c.id() <= u32::from(u16::MAX), "menu ids are 16 bits");
            assert!(ids.insert(c.id()), "{c:?} shares an id");
            assert_eq!(Command::from_id(c.id()), Some(c));
        }
        assert_eq!(Command::from_id(0), None);
        assert_eq!(Command::from_id(2000 + 6), None);
    }

    #[test]
    fn a_vault_that_holds_one_file_opens_that_file() {
        let s = setup();
        let mut app = app(&s);
        let file = s.dir.path().join("report.pdf");
        fs::write(&file, b"%PDF").unwrap();
        let at = file.display().to_string();
        app.command(Command::Unlock(0));
        app.password_entered(std::slice::from_ref(&s.a), pw("pw"));
        let actions = app.open_finished(&s.a, Ok(at.clone()));
        assert!(
            matches!(&actions[..], [Action::ShowFolder(p)] if *p == at),
            "{actions:?}"
        );
        assert_eq!(app.vaults()[0].state, VaultState::Open(Some(at)));
    }

    #[test]
    fn unlock_asks_then_opens_where_the_list_says() {
        let s = setup();
        let mut app = app(&s);
        assert_eq!(app.vaults().len(), 2);
        let actions = app.command(Command::Unlock(0));
        let [
            Action::AskPassword {
                vaults,
                title,
                problem,
            },
        ] = &actions[..]
        else {
            panic!("{actions:?}")
        };
        assert_eq!(vaults, &vec![s.a.clone()]);
        assert_eq!(title, "Unlock Taxes");
        assert!(problem.is_none());

        let actions = app.password_entered(std::slice::from_ref(&s.a), pw("pw"));
        let [
            Action::Open {
                vault,
                open_at,
                password,
            },
        ] = &actions[..]
        else {
            panic!("{actions:?}")
        };
        assert_eq!(vault, &s.a);
        assert_eq!(*open_at, OpenAt::Drive(None));
        assert_eq!(password.as_str(), "pw");
        assert_eq!(app.vaults()[0].state, VaultState::Opening);
        assert!(app.any_open());

        open_ok(&mut app, &s.a, "V:\\");
        assert_eq!(app.vaults()[0].state, VaultState::Open(Some("V:\\".into())));
        assert_eq!(
            app.tooltip(),
            format!("Lockbox {}: 1 vault open", Version::this())
        );
        let actions = app.command(Command::Show(0));
        assert!(matches!(&actions[..], [Action::ShowFolder(p)] if p == "V:\\"));
        // Not locked, so no second unlock.
        assert!(app.command(Command::Unlock(0)).is_empty());

        let actions = app.command(Command::Lock(0));
        assert_eq!(closes(&actions), vec![s.a.clone()]);
        assert_eq!(app.vaults()[0].state, VaultState::Closing);
        assert!(app.close_finished(&s.a, Ok(())).is_empty());
        assert_eq!(app.vaults()[0].state, VaultState::Locked);
        assert_eq!(
            app.tooltip(),
            format!("Lockbox {}: all vaults locked", Version::this())
        );
    }

    #[test]
    fn a_wrong_password_asks_again_but_not_in_a_batch() {
        let s = setup();
        let mut app = app(&s);
        app.password_entered(std::slice::from_ref(&s.a), pw("nope"));
        let wrong = OpenError {
            message: "wrong password (or the vault header is damaged)".into(),
            wrong_password: true,
        };
        let actions = app.open_finished(&s.a, Err(wrong.clone()));
        assert!(
            matches!(
                &actions[..],
                [Action::AskPassword {
                    problem: Some(_),
                    ..
                }]
            ),
            "{actions:?}"
        );
        assert_eq!(app.vaults()[0].state, VaultState::Locked);

        // "Unlock all": one password for both; a failure is a notice.
        let actions = app.command(Command::UnlockAll);
        let [Action::AskPassword { vaults, title, .. }] = &actions[..] else {
            panic!("{actions:?}")
        };
        assert_eq!(vaults.len(), 2);
        assert_eq!(title, "Unlock 2 vaults");
        let actions = app.password_entered(vaults, pw("shared"));
        assert_eq!(opens(&actions), vec![s.a.clone(), s.b.clone()]);
        let actions = app.open_finished(&s.a, Err(wrong));
        assert!(
            matches!(&actions[..], [Action::Notify { .. }]),
            "{actions:?}"
        );
        open_ok(&mut app, &s.b, "W:\\");
        let other = app.open_finished(
            &s.b,
            Err(OpenError {
                message: "late".into(),
                wrong_password: false,
            }),
        );
        assert!(matches!(&other[..], [Action::Notify { .. }]));
    }

    #[test]
    fn every_trigger_locks_every_open_vault_when_turned_on() {
        let s = setup();
        let mut app = app(&s);
        let open_both = |app: &mut App| {
            app.password_entered(&[s.a.clone(), s.b.clone()], pw("pw"));
            open_ok(app, &s.a, "V:\\");
            open_ok(app, &s.b, "W:\\");
        };
        let finish = |app: &mut App, actions: Vec<Action>| {
            let c = closes(&actions);
            for v in &c {
                app.close_finished(v, Ok(()));
            }
            c.len()
        };

        open_both(&mut app);
        let a = app.hotkey();
        assert_eq!(finish(&mut app, a), 2);
        assert!(!app.any_open());

        open_both(&mut app);
        let a = app.screen_locked();
        assert_eq!(finish(&mut app, a), 2);
        open_both(&mut app);
        let a = app.suspending();
        assert_eq!(finish(&mut app, a), 2);

        // Turned off: nothing happens.
        app.command(Command::ToggleScreenLock);
        app.command(Command::ToggleSleep);
        open_both(&mut app);
        assert!(app.screen_locked().is_empty());
        assert!(app.suspending().is_empty());
        let a = app.command(Command::LockAll);
        assert_eq!(finish(&mut app, a), 2);

        // The toggles were saved.
        let (saved, _) = TraySettings::load_from(s.dir.path()).unwrap();
        assert!(!saved.lock_on_screen_lock && !saved.lock_on_sleep);
    }

    #[test]
    fn idle_locks_once_per_idle_spell() {
        let s = setup();
        let mut app = app(&s);
        app.command(Command::SetIdle(5));
        let min = |m: u64| Duration::from_secs(m * 60);
        // Nothing open: nothing to lock.
        assert!(app.idle_tick(min(6)).is_empty());
        assert!(app.idle_tick(min(0)).is_empty());

        app.password_entered(std::slice::from_ref(&s.a), pw("pw"));
        open_ok(&mut app, &s.a, "V:\\");
        assert!(app.idle_tick(min(4)).is_empty());
        let actions = app.idle_tick(min(5));
        assert_eq!(closes(&actions), vec![s.a.clone()]);
        app.close_finished(&s.a, Ok(()));

        // Still idle: opened again (from the command line, say), it isn't
        // locked again until there's been input and another spell.
        app.password_entered(std::slice::from_ref(&s.a), pw("pw"));
        open_ok(&mut app, &s.a, "V:\\");
        assert!(app.idle_tick(min(7)).is_empty());
        assert!(app.idle_tick(Duration::from_secs(1)).is_empty());
        assert_eq!(closes(&app.idle_tick(min(5))), vec![s.a.clone()]);
        app.close_finished(&s.a, Ok(()));

        app.command(Command::SetIdle(0));
        app.password_entered(std::slice::from_ref(&s.a), pw("pw"));
        open_ok(&mut app, &s.a, "V:\\");
        assert!(app.idle_tick(min(600)).is_empty());
        assert_eq!(
            TraySettings::load_from(s.dir.path())
                .unwrap()
                .0
                .idle_minutes,
            0
        );
    }

    #[test]
    fn a_lock_while_opening_waits_for_the_open() {
        let s = setup();
        let mut app = app(&s);
        app.password_entered(std::slice::from_ref(&s.a), pw("pw"));
        assert!(app.hotkey().is_empty(), "nothing to close yet");
        let actions = app.open_finished(&s.a, Ok("V:\\".into()));
        assert_eq!(closes(&actions), vec![s.a.clone()]);

        // If that open fails instead, there's nothing to say.
        app.close_finished(&s.a, Ok(()));
        app.password_entered(std::slice::from_ref(&s.a), pw("pw"));
        app.screen_locked();
        let actions = app.open_finished(
            &s.a,
            Err(OpenError {
                message: "wrong password".into(),
                wrong_password: true,
            }),
        );
        assert!(actions.is_empty(), "{actions:?}");
    }

    #[test]
    fn exit_locks_everything_first() {
        let s = setup();
        let mut app = app(&s);
        // Nothing open: exits at once.
        let actions = app.command(Command::Exit);
        assert!(matches!(&actions[..], [Action::Quit]), "{actions:?}");

        let s = setup();
        let mut app = self::app(&s);
        app.password_entered(std::slice::from_ref(&s.a), pw("pw"));
        open_ok(&mut app, &s.a, "V:\\");
        assert!(
            app.menu()
                .iter()
                .any(|m| matches!(m, MenuItem::Item { label, .. } if label == "Lock all and exit"))
        );
        let actions = app.command(Command::Exit);
        assert_eq!(closes(&actions), vec![s.a.clone()]);
        let actions = app.close_finished(&s.a, Ok(()));
        assert!(matches!(&actions[..], [Action::Quit]), "{actions:?}");

        // A vault that won't close stops the exit, with a notice.
        let s = setup();
        let mut app = self::app(&s);
        app.password_entered(std::slice::from_ref(&s.a), pw("pw"));
        open_ok(&mut app, &s.a, "V:\\");
        app.command(Command::Exit);
        let actions = app.close_finished(&s.a, Err("files in use".into()));
        assert!(
            matches!(&actions[..], [Action::Notify { .. }]),
            "{actions:?}"
        );
        assert_eq!(app.vaults()[0].state, VaultState::Open(Some("V:\\".into())));
    }

    #[test]
    fn a_vault_that_locks_late_keeps_its_place_and_says_when_its_done() {
        let s = setup();
        let mut app = app(&s);
        app.password_entered(std::slice::from_ref(&s.a), pw("pw"));
        open_ok(&mut app, &s.a, "V:\\");
        s.probe.mounted.borrow_mut().insert(s.a.clone());
        app.lock_all(Trigger::Menu);
        let n = notices(&app.close_finished(&s.a, Err("still saving".into())));
        assert_eq!(n, ["Taxes didn't lock"]);
        // Its files can still be shown.
        assert_eq!(app.vaults()[0].state, VaultState::Open(Some("V:\\".into())));
        assert!(matches!(
            &app.command(Command::Show(0))[..],
            [Action::ShowFolder(at)] if at == "V:\\"
        ));
        app.refresh(&s.probe).unwrap();
        assert!(app.take_lost().is_empty());

        // It was asked to close and does, once it has saved everything.
        s.probe.mounted.borrow_mut().clear();
        app.refresh(&s.probe).unwrap();
        assert_eq!(app.vaults()[0].state, VaultState::Locked);
        assert_eq!(notices(&app.take_lost()), ["Taxes is locked"]);
        app.refresh(&s.probe).unwrap();
        assert!(app.take_lost().is_empty());
    }

    #[test]
    fn refresh_follows_the_command_line_and_the_disk() {
        let s = setup();
        let mut app = app(&s);
        // Opened from the command line.
        s.probe.mounted.borrow_mut().insert(s.b.clone());
        app.refresh(&s.probe).unwrap();
        assert_eq!(app.vaults()[1].state, VaultState::Open(None));
        assert_eq!(closes(&app.hotkey()), vec![s.b.clone()]);
        // Closing keeps its state until the worker reports.
        app.refresh(&s.probe).unwrap();
        assert_eq!(app.vaults()[1].state, VaultState::Closing);
        s.probe.mounted.borrow_mut().clear();
        app.close_finished(&s.b, Ok(()));
        app.refresh(&s.probe).unwrap();
        assert_eq!(app.vaults()[1].state, VaultState::Locked);

        // A tray-opened vault keeps its place while it stays mounted, and
        // turns locked when its process ends.
        app.password_entered(std::slice::from_ref(&s.a), pw("pw"));
        open_ok(&mut app, &s.a, "V:\\");
        s.probe.mounted.borrow_mut().insert(s.a.clone());
        app.refresh(&s.probe).unwrap();
        assert_eq!(app.vaults()[0].state, VaultState::Open(Some("V:\\".into())));
        s.probe.mounted.borrow_mut().clear();
        app.refresh(&s.probe).unwrap();
        assert_eq!(app.vaults()[0].state, VaultState::Locked);

        // Missing from disk; removed from the list by the command line.
        s.probe.missing.borrow_mut().insert(s.b.clone());
        app.refresh(&s.probe).unwrap();
        assert_eq!(app.vaults()[1].state, VaultState::Missing);
        let mut list = VaultList::load_from(s.dir.path()).unwrap();
        list.remove(&s.a);
        list.save_to(s.dir.path()).unwrap();
        app.refresh(&s.probe).unwrap();
        assert_eq!(app.vaults().len(), 1);
        assert_eq!(app.vaults()[0].entry.path, s.b);
    }

    #[test]
    fn where_it_opens_and_the_list_are_saved() {
        let s = setup();
        let mut app = app(&s);
        assert!(app.command(Command::OpenAtFolder(0)).is_empty());
        let list = VaultList::load_from(s.dir.path()).unwrap();
        assert_eq!(list.get(&s.a).unwrap().open_at, OpenAt::Folder);
        let menu = app.menu();
        let MenuItem::Submenu { label, items } = &menu[0] else {
            panic!("{menu:?}")
        };
        assert_eq!(label, "Taxes: locked");
        assert!(items.iter().any(|m| matches!(m,
            MenuItem::Item { id, checked: true, .. } if *id == Command::OpenAtFolder(0).id())));
        assert!(items.iter().any(|m| matches!(m,
            MenuItem::Item { id, default: true, .. } if *id == Command::Unlock(0).id())));

        // A letter chosen on the command line stays checked as "drive";
        // after a switch to the folder, drive means any free letter.
        let mut list = list;
        list.set_open_at(&s.b, OpenAt::Drive(Some('Q')));
        list.save_to(s.dir.path()).unwrap();
        app.refresh(&s.probe).unwrap();
        let open_at = |s: &Setup| {
            VaultList::load_from(s.dir.path())
                .unwrap()
                .get(&s.b)
                .unwrap()
                .open_at
        };
        app.command(Command::OpenAtDrive(1));
        assert_eq!(open_at(&s), OpenAt::Drive(Some('Q')));
        app.command(Command::OpenAtFolder(1));
        assert_eq!(open_at(&s), OpenAt::Folder);
        app.command(Command::OpenAtDrive(1));
        assert_eq!(open_at(&s), OpenAt::Drive(None));

        // Opening uses the choice.
        let actions = app.password_entered(std::slice::from_ref(&s.a), pw("pw"));
        assert!(matches!(
            &actions[..],
            [Action::Open {
                open_at: OpenAt::Folder,
                ..
            }]
        ));

        // Removing takes it off the list only.
        app.open_finished(
            &s.a,
            Err(OpenError {
                message: "x".into(),
                wrong_password: false,
            }),
        );
        assert!(app.command(Command::Remove(0)).is_empty());
        assert_eq!(app.vaults().len(), 1);
        assert_eq!(VaultList::load_from(s.dir.path()).unwrap().entries.len(), 1);
    }

    #[test]
    fn a_menu_choice_keeps_what_was_edited_in_the_settings_file() {
        let s = setup();
        let mut app = app(&s);
        let file = s.dir.path().join(crate::settings::FILE_NAME);
        // As the menu suggests when the shortcut is taken.
        fs::write(&file, "hotkey=Ctrl+Shift+F12\nlock_on_sleep=no\n").unwrap();
        assert!(app.command(Command::SetIdle(5)).is_empty());
        assert!(app.command(Command::ToggleScreenLock).is_empty());
        let saved = TraySettings::load_from(s.dir.path()).unwrap().0;
        assert_eq!(saved.idle_minutes, 5);
        assert!(!saved.lock_on_screen_lock);
        assert!(!saved.lock_on_sleep);
        assert_eq!(saved.hotkey.unwrap().to_string(), "Ctrl+Shift+F12");
        // The shortcut registered at the start is still the one that works.
        assert_eq!(app.settings.hotkey, Some(crate::hotkey::Hotkey::DEFAULT));

        // A file that can't be read isn't replaced with the defaults.
        fs::write(&file, b"hotkey=off\n\xff\n").unwrap();
        assert_eq!(app.command(Command::SetIdle(15)).len(), 1);
        assert_eq!(fs::read(&file).unwrap(), b"hotkey=off\n\xff\n");
        assert_eq!(app.settings.idle_minutes, 15);
    }

    #[test]
    fn adding_a_vault_checks_it_is_one() {
        let s = setup();
        let mut app = app(&s);
        let actions = app.add_vault(&s.dir.path().join("nothing").to_string_lossy(), &s.probe);
        assert!(
            matches!(&actions[..], [Action::AskVaultPath { problem: Some(p) }] if p.contains("no Lockbox vault")),
            "{actions:?}"
        );
        assert!(app.add_vault("  ", &s.probe).is_empty());
    }

    #[test]
    fn a_vault_list_that_cant_be_read_is_said_once() {
        let s = setup();
        let good = fs::read(s.dir.path().join("vaults.txt")).unwrap();
        fs::write(s.dir.path().join("vaults.txt"), "[vault]\npath").unwrap();
        let (mut app, n) = App::load(s.dir.path(), &s.probe);
        assert_eq!(notices(&n), ["Lockbox can't read its list of vaults"]);
        // The menu doesn't say there are no vaults.
        let first = labels(&app.menu()).remove(0);
        assert!(first.starts_with("Can't read"), "{first}");
        // The timer doesn't repeat it every few seconds.
        assert!(app.refresh_and_say(&s.probe).is_empty());

        fs::write(s.dir.path().join("vaults.txt"), good).unwrap();
        assert!(app.refresh_and_say(&s.probe).is_empty());
        assert_eq!(app.vaults().len(), 2);
        let first = labels(&app.menu()).remove(0);
        assert!(!first.starts_with("Can't read"), "{first}");
    }

    #[test]
    fn the_menu_reflects_the_state() {
        let s = setup();
        let mut app = app(&s);
        app.set_hotkey_problem(Some("Ctrl+Alt+L is taken by another program".into()));
        let menu = app.menu();
        let labels: Vec<String> = menu
            .iter()
            .filter_map(|m| match m {
                MenuItem::Item { label, .. } | MenuItem::Submenu { label, .. } => {
                    Some(label.clone())
                }
                MenuItem::Separator => None,
            })
            .collect();
        assert_eq!(
            labels,
            [
                "Taxes: locked",
                "Photos: locked",
                "Unlock all...",
                "Lock all",
                "Add a vault...",
                "Lock automatically",
                &format!("Lockbox version {}", Version::this()),
                "Exit"
            ]
        );
        let lock_all = menu
            .iter()
            .find(|m| matches!(m, MenuItem::Item { id, .. } if *id == Command::LockAll.id()))
            .unwrap();
        assert!(matches!(lock_all, MenuItem::Item { enabled: false, .. }));
        app.set_hotkey_problem(None);
        let menu = app.menu();
        assert!(
            menu.iter().any(
                |m| matches!(m, MenuItem::Item { label, .. } if label == "Lock all\tCtrl+Alt+L")
            )
        );

        // No vaults: one line that says what to do.
        let empty = tempfile::tempdir().unwrap();
        let (app, _) = App::load(empty.path(), &s.probe);
        assert!(matches!(
            &app.menu()[0],
            MenuItem::Item { enabled: false, .. }
        ));
    }

    /// A folder that looks like a vault to `vault::resolve`.
    fn fake_vault(dir: &Path, name: &str) -> PathBuf {
        let v = dir.join(name);
        std::fs::create_dir_all(&v).unwrap();
        std::fs::write(v.join(vault::HEADER_FILE), b"header").unwrap();
        v
    }

    #[test]
    fn unlock_from_the_right_click_menu_adds_asks_or_shows() {
        let s = setup();
        let a = fake_vault(s.dir.path(), "Taxes.lockbox");
        assert_eq!(a, s.a);
        let mut app = app(&s);

        // A listed, locked vault: its password window, as from the menu.
        let actions = app.unlock_path(&s.a, &s.probe);
        assert!(
            matches!(&actions[..], [Action::AskPassword { vaults, title, problem: None }]
                if vaults == std::slice::from_ref(&s.a) && title == "Unlock Taxes"),
            "{actions:?}"
        );

        // A vault that isn't listed yet is added first.
        let new = fake_vault(s.dir.path(), "Letters.lockbox");
        let actions = app.unlock_path(&new, &s.probe);
        assert!(
            matches!(&actions[..], [Action::AskPassword { title, .. }] if title == "Unlock Letters"),
            "{actions:?}"
        );
        assert_eq!(app.vaults().len(), 3);
        let listed = VaultList::load_from(s.dir.path()).unwrap();
        assert!(listed.entries.iter().any(|e| e.path == new));
        // Asking twice doesn't list it twice.
        app.unlock_path(&new, &s.probe);
        assert_eq!(VaultList::load_from(s.dir.path()).unwrap().entries.len(), 3);

        // Open: shown rather than asked.
        let actions = app.password_entered(std::slice::from_ref(&s.a), pw("pw"));
        assert_eq!(opens(&actions), std::slice::from_ref(&s.a));
        assert!(app.unlock_path(&s.a, &s.probe).is_empty(), "still opening");
        open_ok(&mut app, &s.a, "V:\\");
        s.probe.mounted.borrow_mut().insert(s.a.clone());
        let actions = app.unlock_path(&s.a, &s.probe);
        assert!(
            matches!(&actions[..], [Action::ShowFolder(at)] if at == "V:\\"),
            "{actions:?}"
        );

        // Not a vault: a notice, and nothing is listed.
        let plain = s.dir.path().join("Plain");
        std::fs::create_dir(&plain).unwrap();
        let actions = app.unlock_path(&plain, &s.probe);
        assert!(
            matches!(&actions[..], [Action::Notify { title, .. }] if title.starts_with("Can't unlock")),
            "{actions:?}"
        );
        assert_eq!(VaultList::load_from(s.dir.path()).unwrap().entries.len(), 3);
    }

    #[test]
    fn a_shortcut_that_doesnt_work_is_said_not_only_in_the_menu() {
        let s = setup();
        let mut app = app(&s);
        assert!(app.set_hotkey_problem(None).is_empty());
        let actions = app.set_hotkey_problem(Some("Ctrl+Alt+L is taken".into()));
        assert_eq!(notices(&actions), ["The Lock all shortcut doesn't work"]);
        assert!(labels(&app.menu()).contains(&"Lock all".to_string()));
    }

    #[test]
    fn start_at_sign_in_shows_only_when_known_and_toggles() {
        let s = setup();
        let mut app = app(&s);
        let has_line = |app: &App| {
            app.menu().iter().find_map(|m| match m {
                MenuItem::Item { id, checked, .. } if *id == Command::ToggleStartAtSignIn.id() => {
                    Some(*checked)
                }
                _ => None,
            })
        };
        assert_eq!(has_line(&app), None);
        assert!(app.command(Command::ToggleStartAtSignIn).is_empty());

        app.start_at_sign_in = Some(false);
        assert_eq!(has_line(&app), Some(false));
        let actions = app.command(Command::ToggleStartAtSignIn);
        assert!(
            matches!(&actions[..], [Action::SetStartAtSignIn(true)]),
            "{actions:?}"
        );
        assert!(app.start_at_sign_in_changed(Some(true), None).is_empty());
        assert_eq!(has_line(&app), Some(true));
        let actions = app.command(Command::ToggleStartAtSignIn);
        assert!(matches!(&actions[..], [Action::SetStartAtSignIn(false)]));

        let actions = app.start_at_sign_in_changed(Some(true), Some("access denied".into()));
        assert!(
            matches!(&actions[..], [Action::Notify { text, .. }] if text == "access denied"),
            "{actions:?}"
        );
        assert_eq!(has_line(&app), Some(true));
    }

    fn release(v: &str) -> Release {
        let version = Version::parse(v).unwrap();
        Release {
            version,
            setup: crate::update::setup_name(version),
            sha256: [7; 32],
        }
    }

    fn updating_app(s: &Setup, auto: bool) -> App {
        let mut app = app(s);
        app.updates = true;
        app.version = Version::parse("0.2.0").unwrap();
        app.settings.update_automatically = auto;
        app
    }

    fn labels(menu: &[MenuItem]) -> Vec<String> {
        menu.iter()
            .filter_map(|m| match m {
                MenuItem::Item { label, .. } | MenuItem::Submenu { label, .. } => {
                    Some(label.clone())
                }
                MenuItem::Separator => None,
            })
            .collect()
    }

    fn notices(actions: &[Action]) -> Vec<String> {
        actions
            .iter()
            .filter_map(|a| match a {
                Action::Notify { title, .. } => Some(title.clone()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn the_menu_shows_the_version_and_a_manual_check_reports_back() {
        let s = setup();
        let mut app = updating_app(&s, false);
        let l = labels(&app.menu());
        assert!(l.contains(&"Check for updates".to_string()), "{l:?}");
        assert!(l.contains(&"Update automatically".to_string()), "{l:?}");
        assert!(l.contains(&"Lockbox version 0.2.0".to_string()), "{l:?}");
        assert_eq!(app.tooltip(), "Lockbox 0.2.0: all vaults locked");

        // Up to date.
        let actions = app.command(Command::CheckForUpdates);
        assert!(
            matches!(&actions[..], [Action::CheckForUpdate]),
            "{actions:?}"
        );
        assert_eq!(app.update, UpdateState::Checking);
        assert!(labels(&app.menu()).contains(&"Checking for updates...".to_string()));
        // A second click while checking does nothing.
        assert!(app.command(Command::CheckForUpdates).is_empty());
        let actions = app.update_checked(Ok(release("0.2.0")));
        assert_eq!(notices(&actions), ["Lockbox is up to date"]);
        assert!(labels(&app.menu()).contains(&"Lockbox version 0.2.0 (up to date)".to_string()));

        // Couldn't check.
        app.command(Command::CheckForUpdates);
        let actions = app.update_checked(Err("no answer".into()));
        assert_eq!(notices(&actions), ["Couldn't check for updates"]);
        assert!(matches!(app.update, UpdateState::Failed(_)));

        // A newer one, with updating automatically off: offered, not fetched.
        app.command(Command::CheckForUpdates);
        let actions = app.update_checked(Ok(release("0.10.0")));
        assert_eq!(notices(&actions), ["Lockbox 0.10.0 is out"]);
        assert_eq!(app.update, UpdateState::Available(release("0.10.0")));
        let l = labels(&app.menu());
        assert!(l.contains(&"Update now to 0.10.0".to_string()), "{l:?}");
        assert!(
            l.contains(&"Lockbox version 0.2.0 (0.10.0 is out)".to_string()),
            "{l:?}"
        );
        // Ticking "Update automatically" saves it.
        app.command(Command::ToggleUpdateAutomatically);
        assert!(
            TraySettings::load_from(s.dir.path())
                .unwrap()
                .0
                .update_automatically
        );
    }

    #[test]
    fn update_now_downloads_locks_everything_then_installs() {
        let s = setup();
        let mut app = updating_app(&s, false);
        app.command(Command::CheckForUpdates);
        app.update_checked(Ok(release("0.3.0")));
        // A vault is open, another opening.
        app.command(Command::Unlock(0));
        app.password_entered(std::slice::from_ref(&s.a), pw("pw"));
        open_ok(&mut app, &s.a, "V:\\");
        app.password_entered(std::slice::from_ref(&s.b), pw("pw"));

        let actions = app.command(Command::UpdateNow);
        assert!(
            matches!(&actions[..], [Action::DownloadUpdate(r)] if r.version.to_string() == "0.3.0"),
            "{actions:?}"
        );
        assert!(labels(&app.menu()).contains(&"Downloading 0.3.0...".to_string()));

        let actions = app.update_downloaded(Ok(()));
        assert_eq!(closes(&actions), vec![s.a.clone()]);
        assert_eq!(notices(&actions), ["Updating Lockbox"]);
        assert!(matches!(app.update, UpdateState::Installing(_)));
        // No unlocking while it updates.
        let actions = app.command(Command::UnlockAll);
        assert_eq!(notices(&actions), ["Lockbox is updating"]);
        let actions = app.command(Command::Unlock(0));
        assert_eq!(notices(&actions), ["Lockbox is updating"]);

        // The first vault locks; the second finishes opening, so it locks too.
        assert!(app.close_finished(&s.a, Ok(())).is_empty());
        let actions = app.open_finished(&s.b, Ok("W:\\".into()));
        assert_eq!(closes(&actions), vec![s.b.clone()]);
        let actions = app.close_finished(&s.b, Ok(()));
        assert!(
            matches!(&actions[..], [Action::InstallUpdate(r)] if r.version.to_string() == "0.3.0"),
            "{actions:?}"
        );
    }

    #[test]
    fn a_vault_that_wont_lock_stops_the_update() {
        let s = setup();
        let mut app = updating_app(&s, false);
        app.command(Command::CheckForUpdates);
        app.update_checked(Ok(release("0.3.0")));
        app.command(Command::Unlock(0));
        app.password_entered(std::slice::from_ref(&s.a), pw("pw"));
        open_ok(&mut app, &s.a, "V:\\");
        app.command(Command::UpdateNow);
        app.update_downloaded(Ok(()));
        let actions = app.close_finished(&s.a, Err("busy".into()));
        assert_eq!(
            notices(&actions),
            ["Taxes didn't lock", "Lockbox didn't update"]
        );
        assert_eq!(app.update, UpdateState::Ready(release("0.3.0")));
        // Unlocking works again; Update now tries again.
        assert!(!app.command(Command::Unlock(1)).is_empty());
        app.close_finished(&s.a, Ok(()));
        let actions = app.command(Command::UpdateNow);
        assert!(
            matches!(&actions[..], [Action::InstallUpdate(_)]),
            "{actions:?}"
        );
        // The setup didn't start.
        let actions = app.install_failed("not there".into());
        assert_eq!(notices(&actions), ["Lockbox didn't update"]);
        assert!(matches!(app.update, UpdateState::Failed(_)));
    }

    #[test]
    fn unlocking_during_an_update_says_why_nothing_opens() {
        let s = setup();
        let mut app = updating_app(&s, false);
        app.command(Command::CheckForUpdates);
        app.update_checked(Ok(release("0.3.0")));
        app.password_entered(std::slice::from_ref(&s.a), pw("pw"));
        open_ok(&mut app, &s.a, "V:\\");
        // A password window for the other vault is up.
        app.command(Command::Unlock(1));
        app.command(Command::UpdateNow);
        app.update_downloaded(Ok(()));
        let typed = app.password_entered(std::slice::from_ref(&s.b), pw("pw"));
        assert_eq!(notices(&typed), ["Lockbox is updating"]);
        let clicked = app.command(Command::Unlock(1));
        assert_eq!(notices(&clicked), ["Lockbox is updating"]);
    }

    #[test]
    fn unlock_chosen_twice_asks_once() {
        let s = setup();
        let mut app = app(&s);
        // Both questions were put in line; the first is answered.
        assert!(app.still_asking(std::slice::from_ref(&s.a)));
        app.password_entered(std::slice::from_ref(&s.a), pw("pw"));
        assert!(!app.still_asking(std::slice::from_ref(&s.a)));
        // Unlock all still asks for the other one.
        assert!(app.still_asking(&[s.a.clone(), s.b.clone()]));
    }

    #[test]
    fn updating_automatically_downloads_quietly_and_installs_when_nothing_is_open() {
        let s = setup();
        let mut app = updating_app(&s, true);
        let actions = app.check_for_updates(true);
        assert!(matches!(&actions[..], [Action::CheckForUpdate]));
        // Up to date or failing: nothing said.
        assert!(app.update_checked(Ok(release("0.1.9"))).is_empty());
        assert_eq!(app.update, UpdateState::UpToDate);
        app.check_for_updates(true);
        assert!(app.update_checked(Err("offline".into())).is_empty());

        app.check_for_updates(true);
        let actions = app.update_checked(Ok(release("0.2.1")));
        assert!(
            matches!(&actions[..], [Action::DownloadUpdate(_)]),
            "{actions:?}"
        );
        // While downloading, the timer doesn't check again.
        assert!(app.check_for_updates(true).is_empty());
        // A failed download is retried at the next check, without a word.
        assert!(app.update_downloaded(Err("cut off".into())).is_empty());
        app.check_for_updates(true);
        app.update_checked(Ok(release("0.2.1")));
        assert!(app.update_downloaded(Ok(())).is_empty());
        assert_eq!(app.update, UpdateState::Ready(release("0.2.1")));

        // Waits while a vault is open or a window is waiting for an answer.
        app.command(Command::Unlock(0));
        app.password_entered(std::slice::from_ref(&s.a), pw("pw"));
        open_ok(&mut app, &s.a, "V:\\");
        assert!(app.update_tick(false).is_empty());
        app.command(Command::Lock(0));
        app.close_finished(&s.a, Ok(()));
        assert!(app.update_tick(true).is_empty());
        let actions = app.update_tick(false);
        assert!(
            matches!(&actions[..], [Action::InstallUpdate(_)]),
            "{actions:?}"
        );

        // Turned off: a downloaded update waits for Update now.
        let mut app = updating_app(&s, false);
        app.update = UpdateState::Ready(release("0.2.1"));
        assert!(app.update_tick(false).is_empty());
        // And the timer's checks don't download.
        app.update = UpdateState::NotChecked;
        app.check_for_updates(true);
        assert!(app.update_checked(Ok(release("0.2.1"))).is_empty());
        assert_eq!(app.update, UpdateState::Available(release("0.2.1")));
    }

    #[test]
    fn an_update_that_didnt_install_isnt_tried_again_by_itself() {
        let s = setup();
        let check = |app: &mut App, v: &str| {
            app.check_for_updates(true);
            app.update_checked(Ok(release(v)))
        };
        let mut app = updating_app(&s, true);
        check(&mut app, "0.2.1");
        app.update_downloaded(Ok(()));
        let actions = app.update_tick(false);
        assert!(matches!(&actions[..], [Action::InstallUpdate(_)]));

        // The setup stopped early and started the old version again.
        let mut app = updating_app(&s, true);
        let actions = check(&mut app, "0.2.1");
        assert_eq!(notices(&actions), ["Lockbox didn't update"]);
        assert_eq!(actions.len(), 1, "{actions:?}");
        assert_eq!(app.update, UpdateState::Available(release("0.2.1")));
        // Update now still tries it.
        let actions = app.command(Command::UpdateNow);
        assert!(matches!(&actions[..], [Action::DownloadUpdate(_)]));

        // A later version is fetched by itself as usual.
        let mut app = updating_app(&s, true);
        let actions = check(&mut app, "0.2.2");
        assert!(matches!(&actions[..], [Action::DownloadUpdate(_)]));
    }

    #[test]
    fn a_waiting_update_is_checked_again() {
        let s = setup();
        let waiting = || {
            let mut app = updating_app(&s, true);
            app.update = UpdateState::Ready(release("0.2.1"));
            let actions = app.check_for_updates(true);
            assert!(matches!(&actions[..], [Action::CheckForUpdate]));
            // Not installed while the answer is out.
            assert!(app.update_tick(false).is_empty());
            app
        };
        // Still the newest, or no answer: it stays ready.
        for answer in [Ok(release("0.2.1")), Err("offline".to_string())] {
            let mut app = waiting();
            assert!(app.update_checked(answer).is_empty());
            assert_eq!(app.update, UpdateState::Ready(release("0.2.1")));
        }
        // Withdrawn: not installed any more.
        let mut app = waiting();
        assert!(app.update_checked(Ok(release("0.2.0"))).is_empty());
        assert_eq!(app.update, UpdateState::UpToDate);
        assert!(app.update_tick(false).is_empty());
        // Replaced by a newer one: that one is fetched instead.
        let actions = waiting().update_checked(Ok(release("0.2.2")));
        assert!(
            matches!(&actions[..], [Action::DownloadUpdate(r)] if r == &release("0.2.2")),
            "{actions:?}"
        );
    }

    #[test]
    fn without_updates_only_the_version_shows() {
        let s = setup();
        let mut app = app(&s);
        let l = labels(&app.menu());
        assert!(!l.iter().any(|l| l.contains("update")), "{l:?}");
        assert!(app.check_for_updates(false).is_empty());
        assert!(app.command(Command::CheckForUpdates).is_empty());
    }

    /// Drives as folders under a temporary folder: `connect` makes one
    /// appear with a serial number, `disconnect` hides it (its files go
    /// with it).
    struct Drives {
        dir: tempfile::TempDir,
        connected: RefCell<Vec<(PathBuf, u32)>>,
        mounted: RefCell<HashSet<PathBuf>>,
    }

    impl Drives {
        fn new() -> Self {
            Self {
                dir: tempfile::tempdir().unwrap(),
                connected: RefCell::new(Vec::new()),
                mounted: RefCell::new(HashSet::new()),
            }
        }
        fn root(&self, letter: &str) -> PathBuf {
            self.dir.path().join(letter)
        }
        /// Settings folder for the app.
        fn config(&self) -> PathBuf {
            self.dir.path().join("settings")
        }
        fn vault(&self, letter: &str, name: &str) -> PathBuf {
            let v = self.root(letter).join(format!("{name}.lockbox"));
            fs::create_dir_all(&v).unwrap();
            fs::write(v.join(vault::HEADER_FILE), b"header").unwrap();
            v
        }
        fn connect(&self, letter: &str, serial: u32) -> PathBuf {
            let root = self.root(letter);
            let away = self.dir.path().join(format!("away-{serial}"));
            if away.exists() {
                fs::rename(&away, &root).unwrap();
            }
            fs::create_dir_all(&root).unwrap();
            self.connected.borrow_mut().push((root.clone(), serial));
            root
        }
        fn disconnect(&self, letter: &str) {
            let root = self.root(letter);
            let mut c = self.connected.borrow_mut();
            let i = c.iter().position(|(r, _)| *r == root).unwrap();
            let (_, serial) = c.remove(i);
            fs::rename(&root, self.dir.path().join(format!("away-{serial}"))).unwrap();
        }
    }

    impl Probe for Drives {
        fn exists(&self, vault: &Path) -> bool {
            vault.join(vault::HEADER_FILE).is_file()
        }
        fn is_mounted(&self, vault: &Path) -> bool {
            self.mounted.borrow().contains(vault)
        }
        fn volume_serial(&self, path: &Path) -> Option<u32> {
            self.connected
                .borrow()
                .iter()
                .find(|(r, _)| path.starts_with(r))
                .map(|(_, s)| *s)
        }
        fn vaults_at(&self, root: &Path) -> Vec<PathBuf> {
            SystemProbe.vaults_at(root)
        }
        fn drive_root(&self, path: &Path) -> Option<PathBuf> {
            let rest = path.strip_prefix(self.dir.path()).ok()?;
            let letter = rest.components().next()?;
            Some(self.dir.path().join(letter))
        }
    }

    fn drive_app(d: &Drives) -> App {
        let (app, notices) = App::load(&d.config(), d);
        assert!(notices.is_empty(), "{notices:?}");
        app
    }

    #[test]
    fn a_usb_vault_is_found_under_another_drive_letter() {
        let d = Drives::new();
        d.connect("E", 7);
        let taxes = d.vault("E", "Taxes");
        let mut list = VaultList::default();
        list.add(&taxes).unwrap();
        // A list from before serial numbers were kept.
        list.entries[0].volume = None;
        list.save_to(&d.config()).unwrap();
        let mut app = drive_app(&d);
        // The tray notes the drive's serial number while it's there.
        assert!(app.drives_arrived(&[], &d).is_empty());
        let list = VaultList::load_from(&d.config()).unwrap();
        assert_eq!(list.entries[0].volume, Some(7));

        d.disconnect("E");
        app.refresh(&d).unwrap();
        assert_eq!(app.vaults()[0].state, VaultState::Missing);

        // Another drive laid out the same way is a different vault.
        let g = d.connect("G", 9);
        d.vault("G", "Taxes");
        let n = notices(&app.drives_arrived(std::slice::from_ref(&g), &d));
        assert_eq!(n.len(), 1, "{n:?}");
        assert!(n[0].starts_with("Found Taxes on drive"), "{n:?}");
        assert_eq!(app.vaults()[0].state, VaultState::Missing);
        assert_eq!(app.vaults().len(), 2);

        // The same drive back as F: moves the listed vault, quietly.
        let f = d.connect("F", 7);
        assert!(app.drives_arrived(std::slice::from_ref(&f), &d).is_empty());
        assert_eq!(app.vaults()[0].entry.path, f.join("Taxes.lockbox"));
        assert_eq!(app.vaults()[0].state, VaultState::Locked);
        let list = VaultList::load_from(&d.config()).unwrap();
        assert_eq!(list.entries[0].path, f.join("Taxes.lockbox"));
        assert_eq!(list.entries[0].volume, Some(7));
        assert_eq!(list.entries[1].volume, Some(9));
    }

    #[test]
    fn vaults_on_a_new_drive_are_added_once() {
        let d = Drives::new();
        let h = d.connect("H", 3);
        let photos = d.vault("H", "Photos");
        fs::create_dir_all(h.join("Plain folder")).unwrap();
        fs::create_dir_all(h.join("Empty.lockbox")).unwrap();
        let mut app = drive_app(&d);
        let n = notices(&app.drives_arrived(std::slice::from_ref(&h), &d));
        assert_eq!(n.len(), 1, "{n:?}");
        assert!(n[0].starts_with("Found Photos on drive"), "{n:?}");
        assert_eq!(app.vaults().len(), 1);
        assert_eq!(app.vaults()[0].entry.path, photos);
        assert_eq!(app.vaults()[0].entry.volume, Some(3));
        assert!(app.drives_arrived(std::slice::from_ref(&h), &d).is_empty());
        assert_eq!(app.vaults().len(), 1);

        // An open vault's own drive letter isn't a new drive to look on.
        let v = d.connect("V", 4);
        d.vault("V", "Inside");
        app.password_entered(std::slice::from_ref(&photos), pw("pw"));
        open_ok(&mut app, &photos, &v.to_string_lossy());
        d.mounted.borrow_mut().insert(photos.clone());
        assert!(app.drives_arrived(std::slice::from_ref(&v), &d).is_empty());
        assert_eq!(app.vaults().len(), 1);
    }

    #[test]
    fn removing_a_drive_locks_the_vaults_on_it() {
        let d = Drives::new();
        d.connect("E", 1);
        d.connect("F", 2);
        let a = d.vault("E", "Taxes");
        let b = d.vault("E", "Photos");
        let c = d.vault("F", "Work");
        let mut list = VaultList::default();
        for v in [&a, &b, &c] {
            list.add(v).unwrap();
        }
        list.save_to(&d.config()).unwrap();
        let mut app = drive_app(&d);
        let all = vec![a.clone(), b.clone(), c.clone()];
        app.password_entered(&all, pw("pw"));
        open_ok(&mut app, &a, "X:\\");
        open_ok(&mut app, &b, "Y:\\");
        open_ok(&mut app, &c, "Z:\\");
        assert_eq!(app.busy_vaults(), all);

        let actions = app.drive_removing(&a, &d);
        assert_eq!(closes(&actions), vec![a.clone(), b.clone()]);
        assert_eq!(app.busy_vaults(), all, "still locking");
        let n = notices(&app.close_finished(&a, Ok(())));
        assert_eq!(n, vec!["Taxes is locked".to_string()]);
        assert_eq!(app.busy_vaults(), vec![b.clone(), c.clone()]);
        // A close that fails says so, not that the drive can go.
        let n = notices(&app.close_finished(&b, Err("timed out".into())));
        assert_eq!(n, vec!["Photos didn't lock".to_string()]);
        // A later lock of the same vault is an ordinary one.
        let actions = app.lock_all(Trigger::Menu);
        assert_eq!(closes(&actions), vec![b.clone(), c.clone()]);
        assert!(notices(&app.close_finished(&b, Ok(()))).is_empty());
        // Nothing busy on a drive: nothing to do.
        assert!(app.drive_removing(&a, &d).is_empty());
    }

    #[test]
    fn a_vault_pulled_out_while_open_says_so_once() {
        let d = Drives::new();
        d.connect("E", 1);
        let a = d.vault("E", "Taxes");
        let mut list = VaultList::default();
        list.add(&a).unwrap();
        list.save_to(&d.config()).unwrap();
        let mut app = drive_app(&d);
        app.password_entered(std::slice::from_ref(&a), pw("pw"));
        open_ok(&mut app, &a, "X:\\");
        d.mounted.borrow_mut().insert(a.clone());
        app.refresh(&d).unwrap();
        assert!(app.take_lost().is_empty());

        d.disconnect("E");
        app.refresh(&d).unwrap();
        assert_eq!(app.vaults()[0].state, VaultState::Missing);
        let n = notices(&app.take_lost());
        assert_eq!(n, vec!["Taxes's drive was removed".to_string()]);
        app.refresh(&d).unwrap();
        assert!(app.take_lost().is_empty());
        assert!(app.busy_vaults().is_empty());
    }
}

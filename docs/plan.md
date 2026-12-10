# Plan: a File Lock Pro replacement in Rust

Written 2026-12-10. Working name: **Lockbox** (change it any time).

## Summary and recommendation

**Don't write a kernel driver.** Build a normal (user-mode) Rust app that turns each locked folder into an encrypted vault, and shows the vault back at the folder's original path only while it's unlocked.

- **Locked:** the folder is gone from Explorer. Its files sit on disk only as encrypted data, protected by the master password.
- **Unlocked:** the folder reappears in the same place, and programs read and write it normally. The app encrypts and decrypts on the fly through **WinFsp**, a mature, signed, open-source file system driver that Cryptomator, rclone and SSHFS-Win use.
- **Why this avoids the blue screens:** File Lock Pro's `FileLock.sys` is a filter that sits in the path of every file operation on the PC, so one bug crashes Windows. In this design all of our code runs in user mode: a bug crashes the Lockbox app, not Windows, and only the vault's own files are affected. WinFsp is still a kernel driver, but it only serves its own drives and folders, not every disk, and it's actively maintained (a 2026 beta shipped a security fix).
- **Better security than hiding:** File Lock Pro's "hide" only works while its driver is running. Booting another OS or pulling the drive shows everything. Lockbox encrypts, so the files stay unreadable even then.

There's a free tool that already does most of this: **Cryptomator** (open source, uses WinFsp on Windows). It works as a stopgap while Lockbox is built, and its published design is a good reference.

**Before uninstalling File Lock Pro:** unlock or unhide everything in it first. I couldn't check how its uninstaller handles items that are still locked.

---

## 1. The core design choice

| Approach | Locks / hides? | Blue screen risk | What it takes |
|---|---|---|---|
| **A. Kernel minifilter driver** (how File Lock Pro works) | Hides and blocks access in place | **High.** Our code runs in the kernel on every file operation. Same risk class as `FileLock.sys` | EV certificate, Microsoft Partner Center account, attestation signing for each build, a minifilter "altitude" from Microsoft. Rust support isn't there yet (see below) |
| **B. Encrypted vault + WinFsp mount** (recommended) | Encrypts; the folder disappears when locked and reappears when unlocked | **Low.** Our code is user mode; WinFsp's driver is mature and only serves its own mounts | Install WinFsp once (admin). No driver signing of our own |
| **C. Encrypt in place, no virtual drive** | Lock = encrypt files and remove originals; unlock = decrypt back | **None.** No driver at all | Simplest. But while unlocked the files are plain on disk, and big folders are slow to lock and unlock |
| **D. Windows only: ACLs, hidden attribute, EFS** | Weak | None | ACLs and attributes can be undone by the same user or an admin; EFS is tied to the Windows account, not a master password. Fine as extra layers, not on their own |
| **E. ProjFS** (Projected File System) | No | Low | Not a security feature: once a file is read, ProjFS writes it to disk unencrypted. Ruled out |

**Recommendation: B, built on top of C.** Milestones 1 and 2 build the crypto core and a command-line tool that already works the C way. Milestone 3 adds the WinFsp mount so unlocked folders open in place without decrypting everything.

### What a kernel driver would need today (why A is ruled out)

- **Signing:** Windows 10/11 desktop accepts **attestation-signed** drivers. Submitting to the Partner Center (Hardware Dev Center) dashboard requires an **EV code-signing certificate** (Microsoft, [Driver signing offerings](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/driver-signing-offerings), updated 2026-04-14). Microsoft says attestation is meant for testing, and attested drivers can't go to Windows Update for retail users. Windows Server doesn't accept attested filter drivers.
- **Azure Artifact Signing** (formerly Trusted Signing) **can't** replace the EV certificate for drivers (Microsoft Q&A answer, 2026-04-22).
- **Test signing** for personal use means turning off Secure Boot and running in test mode. I didn't re-check this today, but it's long-standing behavior.
- **Rust:** Microsoft's `windows-drivers-rs` (crates `wdk` 0.5.0, `wdk-sys` 0.5.2, `cargo-wdk` 0.2.0, all updated 2026-10-26) supports WDM, KMDF and UMDF drivers. Microsoft's own post (Sept 2025, updated Nov 2025) says it "still requires writing significant amounts of unsafe Rust" and that the safe wrappers aren't final. `wdk-sys` has **no Filter Manager (minifilter) bindings**: its features are gpio, hid, parallel-ports, spb, storage and usb. The community `fsfilter-rs` crate was last released in March 2023.

So a Rust minifilter would mean hand-written unsafe kernel code with no official bindings, an EV certificate, and the same kind of crash risk we're trying to get away from.

---

## 2. Security model

### Keys and the master password

- **One master password** unlocks every vault, like File Lock Pro.
- Each vault gets its own **random 256-bit vault key**. Its header stores that key twice:
  1. wrapped by a key derived from the master password with **Argon2id**
  2. wrapped by a **recovery key**
- Each vault header is self-contained, so a vault still opens if the app's settings folder is lost.
- **Changing the password** only rewraps the headers. No file gets re-encrypted.
- **Argon2id settings:** calibrate on first run to about 1 second on his PC. Never go below RFC 9106's second recommended option (t=3, p=4, 64 MiB). RFC 9106's first option is t=1, p=4, 2 GiB, which a desktop can usually afford. Use a 128-bit random salt and store the settings in the header.

### Encryption

- **File contents:** XChaCha20-Poly1305 in **64 KiB chunks**, with a random 192-bit nonce per chunk. Random nonces are safe at that size, which matters because chunks get rewritten. Each file gets its own key, derived with HKDF from the vault key and a random file ID. Each chunk is authenticated together with the file ID, its chunk number and a "last chunk" flag, so chunks can't be swapped, reordered or cut off without detection.
  - AES-256-GCM would also work and is very fast on the Ryzen's AES instructions. Its 96-bit nonce makes random nonces riskier, so XChaCha is the simpler safe choice.
- **File and folder names:** encrypted with **AES-SIV**. Folder structure is flattened into random IDs, as Cryptomator does, so the vault on disk shows neither names nor nesting. Very long names get shortened through a hash.
- **Anything that fails authentication is refused, never shown.** A tampered or corrupt chunk gives a read error, not garbage.

### What "hide" protects against vs real encryption

| Threat | File Lock Pro "hide" | Lockbox |
|---|---|---|
| Someone using the PC while it's locked | Protected | Protected |
| Booting Linux or a USB stick, or pulling the drive | **Exposed** | Protected (encrypted) |
| Admin removes the driver or app | **Exposed** | Protected |
| Malware running while a folder is unlocked | Exposed | Exposed (no tool can stop this) |

### What can still leak (stated plainly in the app)

- **Files that existed in plain form before locking.** Deleting them after encryption doesn't securely erase them, especially on SSDs. The best protection is BitLocker or Device Encryption on the drive, or creating sensitive files inside an unlocked vault from the start.
- **Windows itself:** the Search index, thumbnail cache, Recent files and jump lists, and apps' autosave and temp copies (Office, editors). Lockbox marks mounts as not indexed and documents the rest.
- **Memory:** keys are kept in locked memory (`VirtualLock`) and wiped on lock (`zeroize`). The pagefile and hibernation file are only fully covered by drive encryption.

### Lost password

- At vault creation, Lockbox shows a **recovery key once**, as 24 words (`bip39` crate) and as a printable page. It's never stored in plain form.
- **Without the password or the recovery key, the files can't be recovered. There is no back door.** The app says so at setup and asks him to confirm he has saved the key.

### Crash safety (files are never left half-encrypted)

- **Locking a folder:** encrypt each file into the vault, flush it to disk, read it back and check it decrypts, record it in a journal, and only then delete the original. If the PC dies midway, the next start finishes or rolls back from the journal. Either the plain file or a verified encrypted copy always exists.
- **Editing while unlocked:** writes go to a new encrypted copy, which replaces the old one with an atomic rename (`ReplaceFileW` / `MoveFileExW` with write-through) when the program closes the file. Big files (over about 64 MiB) later get in-place chunk writes with a small undo journal.
- **Startup cleanup:** WinFsp can't guarantee a folder mount point disappears if the app crashes (WinFsp FAQ), so Lockbox removes stale mount points at startup.

---

## 3. Rust crates and Windows APIs

All crates checked on crates.io on 2026-12-10. Versions and last update dates are as published there.

| Purpose | Crate | Version / updated | License |
|---|---|---|---|
| WinFsp bindings | `winfsp` | 0.13.2 (WinFsp 2.1) / 2026-10-20 | GPL-3.0 |
| WinFsp bindings, MIT alternative | `winfsp_wrs` (by Scille/Parsec) | 0.4.1 / 2026-01-05 | MIT |
| Password key derivation | `argon2` | 0.6.0 / 2026-08-27 | MIT or Apache-2.0 |
| File encryption | `chacha20poly1305` (XChaCha20-Poly1305) | 0.11.0 / 2026-08-05 | MIT or Apache-2.0 |
| Alternative cipher | `aes-gcm` | 0.11.1 / 2026-08-21 | MIT or Apache-2.0 |
| Name encryption | `aes-siv` | 0.8.0 / 2026-08-11 | MIT or Apache-2.0 |
| Per-file keys | `hkdf` | 0.13.0 / 2026-03-30 | MIT or Apache-2.0 |
| Wiping keys | `zeroize` | 1.9.2 / 2026-11-17 | MIT or Apache-2.0 |
| Randomness | `getrandom` | 0.4.4 / 2026-12-07 | MIT or Apache-2.0 |
| Recovery words | `bip39` | 3.0.0 / 2026-09-17 | CC0-1.0 |
| Windows APIs | `windows` / `windows-sys` | 0.101.0 / 2026-11-30 | MIT or Apache-2.0 |
| Tray icon | `tray-icon` | 0.28.0 / 2026-12-03 | MIT or Apache-2.0 |
| Windows (password box, vault list) | `eframe` (egui) | 0.38.0 / 2026-12-01 | MIT or Apache-2.0 |
| Folder walking | `walkdir` | 3.1.0 / 2026-12-09 | Unlicense or MIT |
| Tests | `proptest` 1.12.0, `cargo-fuzz` 0.13.2, `tempfile` 3.27.0, `criterion` 0.8.2 | | |

**License note:** WinFsp itself is GPLv3 with an exception for free and open-source software. A commercial license ($3,000 to $24,000 per 3 years, per winfsp.dev) is only needed to use it outside those terms. Simplest path: license Lockbox as **GPL-3.0-or-later** and use the `winfsp` crate. `winfsp_wrs` (MIT) keeps the option of a looser license.

**Windows APIs:**
- WinFsp file system API through the crate; mount on a drive letter first, then on the folder's original path. WinFsp mounts on a directory, but not over a non-empty one.
- `WTSRegisterSessionNotification` to lock when the screen locks.
- `WM_POWERBROADCAST` / `PBT_APMSUSPEND` to lock on sleep.
- `GetLastInputInfo` for an idle timeout.
- `VirtualLock` for key memory.
- `ReplaceFileW` and `MoveFileExW` (write-through) for atomic saves.
- `RegisterHotKey` for a "lock everything" shortcut.

---

## 4. Features

### First version

- Set a master password; get a recovery key.
- **Lock a folder:** it's encrypted into a vault and disappears.
- **Unlock:** enter the password; the folder reappears at its original path and works normally.
- **Relock:** from the tray, with the hotkey, on screen lock, on sleep, or after an idle timeout.
- **Unlock for good:** decrypt back to a normal folder and delete the vault.
- **Change password; recover with the recovery key.**
- **Verify:** check every chunk of a vault and report anything damaged.
- **Tray app:** list of vaults with locked/unlocked state, Unlock all, Lock all.
- **Right-click "Lock with Lockbox" / "Unlock with Lockbox"** on folders, through classic registry verbs under `HKCU\Software\Classes\Directory\shell` (no admin needed). On Windows 11 these show under **Show more options**.
- **Installer** that bundles the WinFsp installer.

### Later

- Windows 11 first-level right-click menu: this needs a sparse package for app identity plus an `IExplorerCommand` COM handler (Microsoft docs). It can be written in Rust with the `windows` crate.
- Single files (store each locked file in a per-folder vault).
- Windows Hello unlock for convenience, with the master password still required after a restart.
- A "quick hide" mode using attributes and ACLs only, clearly labeled as not secure.
- Portable vaults on USB drives.
- Big-file in-place writes with an undo journal.
- Code signing through Azure Artifact Signing, so Windows SmartScreen stops warning on downloads. For his own PC, unsigned is fine.

---

## 5. Milestones

Each milestone ends with tests passing and its own commit.

1. **Setup.** New repo (Rust workspace: `lockbox-core`, `lockbox-cli`, `lockbox-mount`, `lockbox-tray`), GPL-3.0-or-later, CI on `windows-latest` running tests and `cargo deny` license and advisory checks.
2. **Crypto core (`lockbox-core`).** Vault header, Argon2id, key wrapping, recovery key, chunked file encryption, name encryption. No Windows code. Known-answer tests, property tests (encrypt then decrypt gives the same bytes; any flipped byte is refused) and fuzzing of the header and chunk readers.
3. **Command-line tool.** `lockbox lock <folder>`, `unlock --extract`, `passwd`, `recover`, `verify`, with the crash-safe journal. This is already a usable tool, the C approach from section 1. Kill tests: stop the process at random points during lock and unlock, and check nothing is lost.
4. **WinFsp mount, read-only.** Mount a vault on a drive letter and browse it.
5. **WinFsp mount, read-write.** Create, edit, rename and delete, with atomic saves. Then mount on the original folder path.
6. **Heavy-load gate (must pass before real files go in).** See section 6.
7. **Tray app and auto-lock.** Password window, vault list, hotkey, lock on screen lock, sleep and idle.
8. **Right-click menu and installer.**
9. **Move his real files** from File Lock Pro (already unlocked) into Lockbox, one folder at a time, keeping a backup until each one is verified.

---

## 6. Testing, including the load that crashed his PC

His PC crashed during builds, git and test runs, so the gate in milestone 5 recreates exactly that inside an unlocked vault:

- `git clone` of a large repo (OpenBook), then `git status`, checkout and rebase loops.
- **OpenBook builds and tests inside the vault:** `dotnet build`, then `tools/run-tests.ps1` with `-Filter` (always through that script, which caps parallel load).
- `cargo build` of Lockbox itself inside a vault.
- **File system torture tests:** the tests and benchmarks in the WinFsp repository (`winfsp-tests`, `fsbench`; not re-checked this session) and a random-operation exerciser comparing the vault against a plain folder.
- **Crash tests:** kill the app mid-write, and hard-reset a virtual machine mid-write in a loop. After each, `lockbox verify` must find either the old or the new version of every file, never a torn one.
- **Tamper tests:** flip, swap and cut bytes in the vault on disk; every case must be refused.
- **Overnight soak:** the build-and-test loop runs all night with the tray app locking and unlocking on a timer.
- **Pass bar:** zero data loss, zero refusals of good data, and no blue screens. Keep watching the Windows Event Log and minidump folder during the soak, since WinFsp's driver is still in the path.

---

## Open choices

- **Vault format:** our own format (above) or Cryptomator's published format, so Cryptomator can always open the vaults if Lockbox has a bug. Cryptomator's uses scrypt rather than Argon2id. Recommendation: our own format, plus an `extract` command that never needs WinFsp.
- **License:** GPL-3.0-or-later (simplest with WinFsp) or MIT through `winfsp_wrs`.

## Sources

- Microsoft, Driver signing offerings: https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/driver-signing-offerings
- Microsoft Q&A, Trusted Signing vs EV for hardware program: https://learn.microsoft.com/en-us/answers/questions/5866910/hardware-program-verification-using-azures-trusted
- Microsoft, Towards Rust in Windows drivers: https://techcommunity.microsoft.com/blog/WindowsDriverDev/towards-rust-in-windows-drivers/4449718
- WinFsp FAQ: https://winfsp.dev/doc/Frequently-Asked-Questions/
- WinFsp commercial license page: https://winfsp.dev/com/
- WinFsp 2026 Beta1 announcement: https://groups.google.com/g/winfsp/c/74H72ha1XJM
- winfsp crate README: https://docs.rs/crate/winfsp/latest/source/README.md
- Microsoft, ProjFS programming guide: https://learn.microsoft.com/en-us/windows/win32/projfs/projfs-programming-guide
- Cryptomator security architecture: https://docs.cryptomator.org/security/architecture/
- RFC 9106 (Argon2): https://www.rfc-editor.org/rfc/rfc9106
- Microsoft, Integrate a packaged app with File Explorer: https://learn.microsoft.com/en-my/WINDOWS/APPS/desktop/modernize/integrate-packaged-app-with-file-explorer
- Azure Artifact Signing pricing: https://azure.microsoft.com/en-us/pricing/details/trusted-signing/
- crates.io API, checked 2026-12-10 for every crate in section 3

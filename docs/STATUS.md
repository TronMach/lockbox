# Status

Read this first. The design is in [plan.md](plan.md) (section 5 lists the milestones); read only the sections the current milestone needs.

## Done

### Milestone 1: setup (2026-12-10)

- Cargo workspace with four crates under `crates/`: `lockbox-core` (lib), `lockbox-cli` (bin named `lockbox`), `lockbox-mount` (lib), `lockbox-tray` (bin). Each is a stub that builds and has at most one placeholder test.
- Licence GPL-3.0-or-later (`LICENSE`, and `license` in every crate through `[workspace.package]`).
- CI (`.github/workflows/ci.yml`) on `windows-latest`: fmt, clippy, build and test with `--locked` and warnings as errors, plus a `cargo deny` job (advisories, licences, bans, sources).
- `deny.toml`: permissive licences, CC0 and GPL-3.0 allowed; yanked crates and unknown registries or git sources denied.

### Milestone 2: crypto core (2026-12-10)

`lockbox-core` now holds the whole vault format, with no Windows or file system code. Public API:

- `VaultHeader`: `create(password, kdf, &recovery) -> (header, vault_key)`, `open_with_password`, `open_with_recovery_key`, `set_password` (rewraps only; no file is re-encrypted), `set_recovery_key`, `to_bytes` / `from_bytes` (231 bytes).
- `KdfParams`: Argon2id settings, `MINIMUM`, `validate`, `calibrate(target, max_memory_kib)`.
- `RecoveryKey`: `generate`, `to_words` (24 BIP-39 words), `from_words` (ignores case and spacing, checks the checksum).
- `VaultKey`, `FileId`: wiped on drop, `Debug` prints nothing secret.
- `file`: `encrypt_bytes` / `decrypt_bytes`, streaming `EncryptWriter` (must `finish()`) and `DecryptReader`, chunk-level `FileCipher` (`encrypt_chunk` / `decrypt_chunk`, for the mount's random access later), `encrypted_len` / `plain_len`.
- `names`: `NameCipher` (`encrypt` / `decrypt` a name within a `DirId`, `dir_storage_name`), `DirId::ROOT` / `generate`, `shortened_name` for encrypted names over `MAX_STORED_NAME_LEN`.
- `Error`: one enum; `Tampered` for anything that fails authentication, `WrongPasswordOrKey` for a failed unwrap.

Tests (`cargo test -p lockbox-core`, a few seconds):

- Known-answer tests (`src/kat.rs`): the full header, password key, file key, a last and a full chunk, a name and two folder storage names, all matching an independent Python build of the format (`tests/kat/generate.py`, using `cryptography`, with its own HChaCha20 checked against the XChaCha draft). Plus RFC 9106's Argon2id vector and BIP-39's reference vectors.
- Property tests (`tests/properties.rs`, `proptest`, 256 cases each): round trip for whole and streamed files at sizes around chunk boundaries; any flipped bit, cut, extension, wrong key, swapped chunk or chunk from another file is refused by both readers; name round trip and changed names refused.
- Every one of the header's 231 bytes, flipped, is refused (`header.rs`).
- Fuzz targets in `crates/lockbox-core/fuzz` (`vault_header`, `file_chunks`, `file_tamper`, `names`), run 60 s each in a new Linux CI job on nightly.

### Milestone 3: command-line tool (2026-12-10)

`crates/lockbox-cli` builds the `lockbox` binary. Commands:

- `lockbox lock <folder> [--vault V] [--use-recovery-key | --recovery-key-out FILE]`: makes a vault (default `<folder>.lockbox` beside the folder), moves every file in, removes the plain folder. Run again after an interruption to finish.
- `lockbox unlock --extract <vault> [--to F]`: decrypts back to the original path (kept encrypted in the vault's `info` file) or `--to`, then deletes the vault. Run again to finish; on a vault with an unfinished lock it rolls the lock back. `unlock` without `--extract` explained that mounting comes later (milestone 4 replaced this).
- `lockbox passwd <vault>`, `lockbox recover <vault> [--new-recovery-key [--recovery-key-out FILE]]`, `lockbox verify <vault>` (exit 1 if anything is damaged).
- `<vault>` may be the vault folder or the original folder path (its `.lockbox` sibling is found).

Modules (`src/`): `vault.rs` (on-disk layout, entries, info file), `journal.rs`, `lock.rs`, `extract.rs`, `verify.rs`, `keys.rs` (passwd, recover, showing a recovery key), `settings.rs`, `prompt.rs`, `fsutil.rs` (atomic writes, deletes, crash points).

Tests (`cargo test -p lockbox-cli`, about a minute, most of it the kill tests):

- Unit: journal (torn tail dropped, earlier damage refused, wrong key refused), settings.
- `tests/cli.rs` (9): lock/verify/extract round trip (nested and empty folders, empty file, chunk-boundary sizes, a shortened long name, non-ASCII names, modified time kept, nothing plain visible in the vault), wrong password changes nothing, passwd and recover (including replacing the recovery key), one recovery key shared by two vaults, verify and extract refuse a flipped byte, verify reports a missing folder entry, refusals (vault inside folder, mismatched passwords, already locked, non-empty `--to`, no vault), links refused before anything changes (Unix), and the typed-back recovery-word check driven through pipes.
- `tests/kill.rs` (3): a lock stopped at every one of its steps (about 55 with the test tree), then finished, rolled back or stopped again; an unlock stopped at every step (about 40), sometimes twice; and real kills at random moments during lock and unlock of 1.5 MB files. Each ends by comparing every byte with the original.

### Format and behaviour decisions (milestone 3)

- **Vault layout** (documented at the top of `vault.rs`): `vault.lockbox` header, `info` (encrypted original path), `journal` (only while unfinished), `d/<2>/<30>/` per folder from `dir_storage_name`. A file entry is its encrypted name holding the encrypted contents; a folder entry is `<name>.dir` holding its encrypted `DirId`; long names are `<hash>.lbs` (`.lbs.dir` for folders) with the full encrypted name in `<hash>.lbs.name`. `*.tmp` files are interrupted writes and are ignored. A folder's storage folder exists even when it's empty, so empty folders come back.
- **Crash safety.** Lock: encrypt to `.tmp`, flush, read back to the end and compare SHA-256 with the original's, rename into place, journal `file <rel>`, then delete the original. Unlock: decrypt to `<name>.lockbox-tmp`, flush, re-read and compare with the authenticated stream's hash, rename, journal, then delete the vault's copy; a file already at the target is kept, and the vault copy dropped only if identical (otherwise it stops and asks him to move it). When all files are out: journal `cleanup`, delete `d/`, `info`, the header, the journal, the folder. A new vault's header is written last, so a folder without a header holding only `journal`/`info`/`*.tmp` is a lock that moved nothing (or an unlock that moved everything) and is cleared away by the next command.
- **Journal**: records of 4-byte length plus `file::encrypt_bytes` of `lock <path>` / `extract <path>` / `file <rel>` / `cleanup`, each flushed. Encrypted so it shows no names; reading it needs the password, which resuming asks for anyway. A torn last record is dropped and cut off; damage before the end is refused.
- **On Windows a folder can't be flushed**; `sync_dir` is a no-op there and NTFS's ordered metadata log is relied on. Renames use `std::fs::rename` (`MoveFileExW` with replace). Milestone 5 added `fsutil::replace` (`MOVEFILE_WRITE_THROUGH`) for the mount's saves.
- **Recovery key: one per vault by default** (never stored; a lost paper only exposes one vault). `--use-recovery-key` reuses an existing key so one paper can open all his vaults. A new key is shown once and he types back two random words, or it goes to a file he chose with `--recovery-key-out` (to print, then delete).
- **Settings file** `%APPDATA%\Lockbox\settings.txt` (or `LOCKBOX_CONFIG_DIR`): the Argon2id settings from the first run's `calibrate(1 s, 1 GiB)`, used for new vaults and new passwords.
- **Passwords at a terminal** are read without echo (`rpassword`); from a pipe, one line each (scripts, tests).
- **Kept:** contents, names, empty folders, modified times (the vault file's own modified time carries it, as gocryptfs does). **Not kept:** other timestamps, attributes (read-only, hidden), alternate data streams, ACLs. Read-only originals are deleted after clearing the attribute.
- **Refused before anything changes:** links and junctions, special files, non-Unicode names, a vault inside the folder or the reverse.
- **Known limits:** a deleted file entry can't be detected (no manifest; the format binds contents to a file ID, not to the name, so two files' contents could also be swapped by someone with write access). Two `lockbox` processes on one vault aren't prevented (`File::try_lock` needs Rust 1.89). Extract stops at the first damaged file rather than salvaging the rest.
- **Crash points** (`fsutil::crash_point`, `LOCKBOX_TEST_CRASH_AT=n`) exist only in debug builds.
- New dependencies: `anyhow`, `clap` (derive), `rpassword`, `getrandom`, `sha2`, `zeroize`; `tempfile` for tests. All MIT/Apache-2.0 and Rust 1.85 or older.

### Milestone 4: read-only drive (2026-12-11)

New crate `crates/lockbox-vault`: `vault.rs` and `fsutil.rs` moved out of the CLI unchanged (`git mv`), so the CLI and the mount share one layout implementation. The CLI imports them with `use lockbox_vault::{fsutil, vault};`.

`crates/lockbox-mount`:

- `fs.rs` (portable, no Windows code): `ReadOnlyFs::new(vault, report)` refuses a vault with a journal ("unfinished lock or unlock"). `lookup(path)` splits on `\` and `/`, tries an exact name, then a case-insensitive one (`to_uppercase`), and tells "not found" (last part) from "path not found" (a folder on the way). `list(node)` decrypts a folder once and caches it; entries whose names don't decrypt, fail `check_plain_name`, have an impossible encrypted length or a damaged folder ID are left out and reported once through the `report` callback. `open(node) -> OpenFile` checks the length and file header; `OpenFile::read_at(offset, buf)` decrypts only the chunks a read touches (the last decrypted chunk is cached) and returns `FsError::Damaged`, never data, when a chunk fails.
- `win.rs` (Windows, `unsafe` allowed with `// SAFETY:` comments): loads `winfsp-x64.dll` from WinFsp's install folder (`HKLM\SOFTWARE\WOW6432Node\WinFsp`, `InstallDir`) before `winfsp_init`, so no DLL has to sit beside `lockbox.exe`; a missing WinFsp gives an error pointing to https://winfsp.dev/rel/. Security descriptor `O:<user>G:<user>D:P(A;;FA;;;SY)(A;;FA;;;<user>)`: only him and SYSTEM. Picks a free drive letter from Z down to D. A named event `Local\LockboxMount-<vault id in hex>` marks a vault as open: creating it twice fails ("already open"), setting it asks the mount to close, Ctrl+C sets it too.
- `winfsp_host.rs` (Windows): the `winfsp` crate's `FileSystemContext` over `ReadOnlyFs`. Volume is read-only, case-insensitive and case-preserving, label "Lockbox", serial from the vault ID. Every file and folder has `READONLY` and `NOT_CONTENT_INDEXED`, so Windows Search skips it. Writes, creates, renames and deletes are refused by WinFsp's read-only volume flag.
- `lib.rs`: `is_mounted(root)`, `request_close(root)` (sets the event and waits up to 30 s for the mount to go; the error mentions files in use), `mount_and_wait(fs, drive, on_mounted)`. On other systems these exist but say mounting needs Windows.
- `build.rs` in `lockbox-mount` and `lockbox-cli` delay-loads `winfsp-x64.dll` (x86/a64 too), as the `winfsp` crate requires of each final binary. `lockbox-tray` will need the same `build.rs` once it mounts (milestone 7).

CLI changes:

- `lockbox unlock <vault> [--drive X]` asks for the password, opens the vault as a drive (the first free letter from Z, or `--drive`), prints the drive (`Z:\`) on stdout, and waits. Ctrl+C or `lockbox lock` closes it. It refuses a vault with a journal or one that's already open. On other systems it says to use `--extract`.
- `lockbox lock <vault or folder>` on an open vault closes the drive ("Locked: closed the open vault ..."); on a vault that isn't open it says it's already locked.
- `lockbox unlock --extract` refuses while the vault is open as a drive.

Tests:

- `crates/lockbox-mount/tests/readonly.rs` (10, any system, about 10 s): every file reads back byte for byte (empty, one chunk, chunk plus one, three chunks plus a bit, non-ASCII and long names, nested and empty folders), listings, case-insensitive lookups, reads at and past the end, random ranges (`proptest`), a damaged chunk fails only the reads that touch it, a file cut at a chunk boundary fails at the end, damaged entries left out and reported once, a journal refused, nothing plain on disk.
- `crates/lockbox-mount/tests/winfsp.rs` (Windows): through a real drive, the listing, contents, case-insensitive open, attributes, refused writes (vault bytes unchanged), a damaged chunk giving a read error, the drive gone after unmounting; and another thread closing the mount through the event.
- `crates/lockbox-cli/tests/mount.rs` (Windows): `lockbox unlock` as a child process, browse the drive, second unlock and extract refused, `lockbox lock` closes it, `--drive`, then extract restores the folder.
- The Windows tests skip when WinFsp isn't installed, unless `LOCKBOX_REQUIRE_WINFSP` is set; CI installs WinFsp with `choco install winfsp` and sets it. Locally they were only type-checked (`RUSTC_BOOTSTRAP=1 cargo clippy --target x86_64-pc-windows-msvc --workspace --features winfsp/docsrs --all-targets` from Linux), so CI on this PR is their first real run.

Dependencies: `winfsp` 0.13.2 and `winfsp-sys` (GPL-3.0; `deny.toml` allows their old SPDX id `GPL-3.0` for these two crates only), `windows-sys` 0.61. `winfsp-sys` runs bindgen at build time, so Windows builds need libclang (`LIBCLANG_PATH`, set in CI to the runner's LLVM).

Known limits: the volume reports 0 bytes total and free. Mounting is on a drive letter only. Nothing removes a stale drive after a crash yet (WinFsp removes a drive letter when the process ends; folder mount points are milestone 5). `lockbox lock` waits up to 30 s if a program holds a file open on the drive, then gives up with a message.

## Decisions

- Licence: GPL-3.0-or-later, so the `winfsp` crate (GPL-3.0) can be used in milestone 4. The plan's open choice of MIT through `winfsp_wrs` is closed unless JohnMark reopens it.
- Edition 2024, resolver 3. `Cargo.lock` is committed (the workspace ships binaries).
- Workspace lints: `unsafe_code = "deny"` and clippy `all` as warnings (CI turns warnings into errors). `lockbox-core` should stay free of `unsafe`. `lockbox-mount` and `lockbox-tray` will need `unsafe` for Windows APIs: allow it in that crate's own code where needed, with a `// SAFETY:` comment.
- Dependencies are added per crate, not in `[workspace.dependencies]`, until two crates share one.
- Vault format version starts at 1 (`lockbox_core::FORMAT_VERSION`).
- Commits and pull requests carry no Claude attribution lines. Merging into `main` is JohnMark's call.

- Rust 1.88 is the minimum (was 1.85): `ctutils` 0.4.2 had RUSTSEC-2026-0385 (non-constant-time comparisons, used by `digest`), and its fix needs 1.87; `sha2` 0.11.3 needs 1.88.
- Argon2id, the ciphers and SHA-2 build optimized even in debug (`[profile.dev.package]` in the root `Cargo.toml`), or tests take minutes.

### Format decisions (milestone 2)

The layouts are documented at the top of `header.rs`, `file.rs` and `names.rs`. Changing any byte of them needs a new `FORMAT_VERSION`; `kat.rs` will fail otherwise.

- **Header (231 bytes).** Magic `LBXVAULT`, version, random vault ID, Argon2id settings and 128-bit salt, then two slots. Each slot is the vault key wrapped with XChaCha20-Poly1305 (random nonce). The password slot's associated data covers the settings and salt, so they can't be swapped; the recovery slot's covers only the magic, version and vault ID, so a password change leaves it alone. An HMAC-SHA256 over the whole header, keyed from the vault key, is checked after either slot opens, so a header with any changed byte is refused whichever secret is used.
- **Argon2id bounds.** Minimum is RFC 9106's second option: 64 MiB, 3 passes. Lanes may be 1 to 16 (fewer lanes don't make an attacker's work smaller); `MINIMUM` uses 4. Maximum 4 GiB and 32 passes, so a damaged or hostile header can't ask for unbounded memory or time. `calibrate` raises memory first (doubling, up to a cap the caller gives, 1 GiB suggested), then passes.
- **Recovery key.** 256 random bits as 24 BIP-39 English words. No Argon2id for it (it's already full-strength); HKDF-SHA256 with the vault ID as salt gives the wrapping key. `create` takes the recovery key as an argument, so milestone 3 can choose one key per vault or one shared by all his vaults.
- **Passwords** are taken as raw bytes (the UTF-8 of what was typed). No Unicode normalization, so the CLI and tray must pass the same bytes for the same password.
- **Keys from the vault key** (HKDF-SHA256, separate labels): header HMAC key, name key (64 bytes, AES-SIV-256), folder-path key, and one key per file from its random 128-bit file ID.
- **Files.** 22-byte header (`LBXF`, version, file ID), then 64 KiB chunks: random 24-byte nonce, ciphertext, 16-byte tag. Associated data: file header, chunk number, "last chunk" byte. Every file ends with a chunk marked last (an empty file is one empty last chunk), so a file cut at a chunk boundary, or a writer that crashed before `finish()`, is refused. `DecryptReader` returns a chunk only after it authenticates and stays failed after any error; only reading to the end proves the whole file is intact (milestone 3's lock check must do that).
- **Names.** AES-SIV with the folder's `DirId` as associated data, written as lower-case base32 (RFC 4648 alphabet, no padding, one canonical form). Lower case because Windows names ignore case. `DirId::ROOT` is all zeros; other folders get random IDs. A folder's entries live under `dir_storage_name(dir_id)`: 32 base32 characters of an HMAC of the ID, so the disk shows no nesting. Encrypted names longer than 220 characters are stored as `shortened_name` (base32 SHA-256 plus `.lbs`), with the full encrypted name kept beside it by the caller.
- **Not in this crate:** locking key memory with `VirtualLock` (Windows; not done in milestone 4, left for milestone 7). Keys are wiped on drop with `zeroize`.

### Milestone 5: read-write drive, atomic saves, folder mount (2026-12-11)

`crates/lockbox-mount`:

- `fs.rs` (portable): `ReadOnlyFs` became `VaultFs` (`ReadOnlyFs` stays as an alias). The module comment at the top explains listings, open files, the order of changes on disk and the lock order (tree, then one file's state, then the vault). What it does:
  - Listings are loaded once per folder and kept up to date by every change (keyed by the upper-cased name, as Windows compares names). Each `Node` knows its `parent` folder and gives an `index_number()` from where it's stored, so Windows can tell files apart.
  - **Handles.** `open_handle(path)` / `create(path, Kind)` return an `Arc<FileState>` shared by every handle on that entry (so all handles see unsaved writes); each must be given back with `close`. `read`, `write(state, offset or None for end, data, no_grow)`, `set_size`, `set_modified`, `flush`, `can_delete`, `delete`, `rename(state, new_path, replace)`, `flush_all`.
  - **Atomic saves** (`draft.rs`): the first change to a file starts a `Draft`, an encrypted copy `<entry>.<16 hex>.tmp` in the same storage folder with a **new file ID**, written chunk by chunk (unchanged chunks are read from the saved version only when needed). Saving (WinFsp cleanup, flush, last close, unmount) re-encrypts any chunk not yet in its final form, cuts the copy to its exact length, flushes it, reads it all back through `vault::hash_encrypted` to prove it authenticates, then replaces the saved file. A new file ID per version means chunks of two versions can never be spliced into a file that reads. A crash leaves the old version plus a stray `.tmp`, which readers ignore.
  - **Create:** the long-name side file and the folder's storage folder first, the entry last (with `fsutil::write_atomic`). **Delete:** the entry, then its side file, then (for a folder, which must be empty) its storage folder. **Rename:** new side file, `fsutil::replace` onto the new name, then the old side file. A folder is never replaced, an open file is never replaced, a folder can't move into itself, and the top folder can't be deleted or renamed.
  - Names Windows refuses (`<>:"|?*`, control characters, trailing dot or space) are refused.
- `lockbox-vault`'s `fsutil::replace(from, to)`: on Windows `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`, retried for up to about 5 s while something (antivirus, the search indexer) holds the target; elsewhere `rename` plus flushing both folders. `write_atomic` now ends with it. The CLI's lock and extract still use `std::fs::rename`.
- `winfsp_host.rs`: read-write volume. Files are `ARCHIVE | NOT_CONTENT_INDEXED`, folders `DIRECTORY | NOT_CONTENT_INDEXED`. Implements open (checks file vs folder), create, overwrite, cleanup (delete, or save), close, flush, read, write (append and paging writes), set file size, set basic info (only the modified time is kept), set delete, rename, volume info (the vault disk's real total and free space). Security changes and attributes are accepted and ignored. `file_info_timeout(1000)`, so Windows' cache manager doesn't hold data.
- `lib.rs`: `MountAt::{Drive(Option<char>), Folder(PathBuf)}` replaces the drive argument of `Mount::new` and `mount_and_wait`. `remove_stale_mount_point(path)` removes a folder mount point left by a killed mount (a reparse point whose contents can't be read); a no-op elsewhere.
- `win.rs`: `disk_space`, `remove_stale_mount_point`, `prepare_folder_mount_point` (removes a stale mount point or an empty plain folder; refuses anything else, suggesting `--drive`; the parent folder must exist).

CLI changes:

- `lockbox unlock <vault>` opens the vault **where its folder was** (the path in `info`) and prints that path; `--drive X` still opens it on a letter. A vault without a readable `info` opens on a drive letter, with a message.
- `lockbox lock` on a vault that isn't open removes a stale mount point at the folder's path. `lockbox lock` refuses to lock a link or mount point (so an open vault can't be locked into another vault with `--vault`).
- `lockbox unlock --extract` removes a stale mount point at the target first.
- `lockbox verify`: an unreachable **empty** storage folder is now a note, not damage (a delete or create of a folder that stopped partway leaves one); unreachable folders holding files are still reported.

Tests:

- `crates/lockbox-mount/tests/readwrite.rs` (8, any system, about 25 s): new files and folders at chunk-boundary sizes and with long names; refused names and existing names in any case; writes across chunk edges, a second handle seeing unsaved writes, cut then grow (zeros, not old bytes), append, paging writes that don't grow, a gap of zeros, save then change again, emptying; renames (case only, into folders and long names, replace only when asked, a folder with its contents, never into itself, never onto a folder or an open file); renaming an open file with unsaved changes; deletes (non-empty folder and top folder refused, the name reusable at once); changes never saved leave the old version and only a `.tmp`; a saved file can't be spliced with its old version; and a `proptest` of random opens, closes, writes, appends, size changes, flushes, renames, deletes and checks against a plain map. Every test reads the result back through a fresh `VaultFs`.
- `winfsp.rs` (Windows): browse and read as before, then writes, overwrite, append, `set_len`, nested new folders, renames (across folders, case only, save-by-rename over an existing file), deletes, a non-empty folder refused, a damaged chunk is a read error, and the vault read back afterwards holds exactly the model with no `.tmp` left; a folder mount (a junction to nowhere is cleaned up, a folder with files is refused, an empty folder is used, the mount point goes on unmount); another thread closing the mount.
- `cli/tests/mount.rs` (Windows): unlock opens at the original folder path, edits through `std::fs`, second unlock / extract / locking into another vault refused, `lockbox lock` closes it and `verify` passes, `--drive` shows the edits, extract gives back the edited folder; and a mount **killed mid-write** with a file open: `verify` passes, unlock works again at the same path with the file's old version (or new, never a mix), and extract works after another kill.
- Locally only Linux ran and Windows was type-checked; the PR's CI is the first real run of the WinFsp code.

Known limits:

- Every save re-encrypts and re-reads the whole file, and flushes it to disk: right for correctness, slow for big files edited often (a database, a VM disk). Milestone 6's load tests will show whether it matters.
- If saving fails at the last close (disk full, the vault folder unreachable), the changes are dropped and reported on the console.
- A folder's modified time set by a program is kept only while mounted; attributes, ACLs and alternate data streams are not kept (as in milestone 3).
- A rename or delete that stops partway (crash) can leave a stray `.lbs.name` side file or an empty storage folder; `verify` notes them. The entry itself moves in one step, so nothing is lost.
- Stray `.tmp` files from a killed mount aren't cleaned up yet (harmless; `verify` ignores them). Milestone 6 or 7 could remove them at mount time.
- Two handles opening one file share one draft; there's no locking between programs beyond what Windows' share modes give.

## Next: milestone 6, heavy-load gate

Read plan.md section 6 (the whole section) and the milestone 6 line in section 5; milestone 5 above says where everything is. This milestone is about testing, not new features: it must pass before his real files go in.

- **What can run in CI** (`windows-latest`, WinFsp installed by choco): a script (PowerShell, in `tools/`) that locks a folder, unlocks it at its folder path with `lockbox unlock` in the background, then inside it runs `git clone` of a mid-sized public repo, `git status` / checkout / rebase loops, and `cargo build` of this repository's own copy (`git clone` of TronMach/lockbox into the vault). Then `lockbox lock`, `lockbox verify`, `lockbox unlock --extract`, and compare with the same steps in a plain folder. Keep it within the job's time (an extra job, not added to the test job).
- **WinFsp's own test suites:** `winfsp-tests` and `fsbench` from the WinFsp release (check how they're distributed now; they may need the WinFsp source or the "Developer" install feature). Expect some tests to fail for features the mount doesn't keep (ACLs, alternate streams, attributes, short names): list which ones and why, and fix the rest.
- **Random-operation exerciser on the real mount:** a Rust test or tool driving `std::fs` on the mounted folder and on a plain folder with the same random operations (including several handles at once and save-by-rename), comparing after each step.
- **Kill loop:** repeat "write, kill the mount, verify, remount" many times with large files and many files, checking each file is its old or new version. Hard reset of a virtual machine is for JohnMark's PC; write the steps down (`docs/`) rather than automating it.
- **OpenBook builds and tests inside a vault** (`dotnet build`, `tools/run-tests.ps1 -Filter ...`), the overnight soak with lock/unlock on a timer, and watching the Event Log and minidumps: these need his PC. Write a checklist (`docs/load-test.md`) he can run, and a script that does the loop.
- Fix whatever the load finds (likely: slow saves of big files, programs that hold files open across saves, rename-over patterns from editors and git, sharing violations). The cleanup of stray `.tmp` files at mount time fits here.

Milestone 7 (tray app and auto-lock) follows.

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
- **Crash safety.** Lock: encrypt to `.tmp`, flush, read back to the end and compare SHA-256 with the original's, rename into place, journal `file <rel>`, then delete the original. Unlock: decrypt to `<name>.lockbox-tmp`, flush, re-read and compare with the authenticated stream's hash, rename, journal, then delete the vault's copy; a file already at the target is kept, and the vault copy dropped only if identical (otherwise it stops and asks you to move it). When all files are out: journal `cleanup`, delete `d/`, `info`, the header, the journal, the folder. A new vault's header is written last, so a folder without a header holding only `journal`/`info`/`*.tmp` is a lock that moved nothing (or an unlock that moved everything) and is cleared away by the next command.
- **Journal**: records of 4-byte length plus `file::encrypt_bytes` of `lock <path>` / `extract <path>` / `file <rel>` / `cleanup`, each flushed. Encrypted so it shows no names; reading it needs the password, which resuming asks for anyway. A torn last record is dropped and cut off; damage before the end is refused.
- **On Windows a folder can't be flushed**; `sync_dir` is a no-op there and NTFS's ordered metadata log is relied on. Renames use `std::fs::rename` (`MoveFileExW` with replace). Milestone 5 added `fsutil::replace` (`MOVEFILE_WRITE_THROUGH`) for the mount's saves.
- **Recovery key: one per vault by default** (never stored; a lost paper only exposes one vault). `--use-recovery-key` reuses an existing key so one paper can open all your vaults. A new key is shown once and you type back two random words, or it goes to a file you chose with `--recovery-key-out` (to print, then delete).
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
- `win.rs` (Windows, `unsafe` allowed with `// SAFETY:` comments): loads `winfsp-x64.dll` from WinFsp's install folder (`HKLM\SOFTWARE\WOW6432Node\WinFsp`, `InstallDir`) before `winfsp_init`, so no DLL has to sit beside `lockbox.exe`; a missing WinFsp gives an error pointing to https://winfsp.dev/rel/. Security descriptor `O:<user>G:<user>D:P(A;;FA;;;SY)(A;;FA;;;<user>)`: only that user and SYSTEM. Picks a free drive letter from Z down to D. A named event `Local\LockboxMount-<vault id in hex>` marks a vault as open: creating it twice fails ("already open"), setting it asks the mount to close, Ctrl+C sets it too.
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

- Licence: GPL-3.0-or-later, so the `winfsp` crate (GPL-3.0) can be used in milestone 4. The plan's open choice of MIT through `winfsp_wrs` is closed unless the owner reopens it.
- Edition 2024, resolver 3. `Cargo.lock` is committed (the workspace ships binaries).
- Workspace lints: `unsafe_code = "deny"` and clippy `all` as warnings (CI turns warnings into errors). `lockbox-core` should stay free of `unsafe`. `lockbox-mount` and `lockbox-tray` will need `unsafe` for Windows APIs: allow it in that crate's own code where needed, with a `// SAFETY:` comment.
- Dependencies are added per crate, not in `[workspace.dependencies]`, until two crates share one.
- Vault format version starts at 1 (`lockbox_core::FORMAT_VERSION`).
- Commits and pull requests carry no Claude attribution lines. Merging into `main` is the owner's call.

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
- `winfsp_host.rs`: read-write volume. Files are `ARCHIVE | NOT_CONTENT_INDEXED`, folders `DIRECTORY | NOT_CONTENT_INDEXED`. Implements open (checks file vs folder), create, overwrite, cleanup (delete, or save), close, flush, read, write (append and paging writes), set file size, set basic info (only the modified time is kept), set delete, rename, volume info (the vault disk's real total and free space). Security changes and attributes are accepted and ignored. `file_info_timeout(1000)`, which also turns on Windows' cache manager for file data (milestone 6 made cleanup flush it; see there).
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
- Stray `.tmp` files from a killed mount aren't cleaned up yet (harmless; `verify` ignores them). Done in milestone 6: removed at mount time.
- Two handles opening one file share one draft; there's no locking between programs beyond what Windows' share modes give.

### Milestone 6: heavy-load gate, the parts CI can run (2026-12-11)

Everything in plan.md section 6 that a `windows-latest` machine can run is in a new CI job, **Heavy load (Windows)** (`.github/workflows/ci.yml`, about 20 minutes). Each step runs even if an earlier one failed, so one run shows every problem; the job keeps its logs as an artifact. The parts that need JohnMark's PC are a checklist in [load-test.md](load-test.md) (see "Next" below).

What the job runs, and the results on the last run:

| Step | What it does | Result |
| --- | --- | --- |
| Save cost by file size | `lockbox-mount/tests/save_cost.rs`: write and save 1, 16, 64 and 256 MiB files, then change one byte and save | Changing 1 byte saves in about 25-50 ms at 1 MiB, 0.25 s at 16 MiB, 1.0-1.1 s at 64 MiB and 3.5-4.4 s at 256 MiB (60-77 MB/s; one run was 3-4 times slower at 16 and 64 MiB, as CI's disk varies; the same 256 MiB save takes 0.67 s on a fast local disk) |
| Path resolution on a folder mount | `winfsp.rs` prints whether `fs::canonicalize` works on a folder and a drive mount (recorded, not checked) | Fails on both with error 1005 (see "Full paths" below) |
| Random-operation exerciser | `lockbox-mount/tests/exerciser.rs`: the same random `std::fs` operations on a plain NTFS folder and on a mounted vault (writes, appends, offset writes, cuts, renames, save-by-rename, deletes, folders, up to three handles kept open across steps), comparing after every step and the whole tree every few steps; 3 seeds x 3000 steps | Pass (about 1400-1500 of each 3000 operations fail on purpose, alike on both sides) |
| Kill loop under load | `lockbox-cli/tests/load.rs`: four threads rewrite 120 small files and 3 files of 6-18 MiB (in place, or save-by-rename like editors), `lockbox` is killed at a random moment, then `verify`, unlock again, and every file must be its last saved version or the one being written; 12 rounds, then extract and check again | Pass (12 rounds), after the test fix in "Kill loop" below |
| git and cargo inside a vault | `tools/load-test.ps1 -Drive V:`: the same work in a plain folder and in a vault on a drive letter: `git clone` (ripgrep), fsck, checkout and status loops over 6 tags, 8 commits and a rebase, `git gc`, then `git clone` of this repository, `cargo build -p lockbox-cli` and `cargo test -p lockbox-core`; the results (HEAD, index, status, every file and its length) must match; then `lockbox lock`, `verify`, `unlock --extract` and every byte compared | Pass. Extracted copy matched (2674 entries). Time in the vault vs plain: git clone 6.9x (9.6 s vs 1.4 s), checkout loops 2.0x, commits and rebase 2.4x, cargo build 1.2x, cargo test 0.9x |
| The same at the vault's folder | `load-test.ps1` without `-Drive` (recorded, not checked) | Fails: `cargo build` can't map an object file (see "Folder mounts" below) |
| Mount Manager trial | `tools/mount-manager-trial.ps1` (recorded, not checked) | See "Full paths" below |
| WinFsp's own tests | `tools/winfsp-tests.ps1`: `winfsp-tests-x64.exe` from the WinFsp release, each test separately in a fresh folder of a vault on `L:` with a 5-minute limit; the names in `tools/winfsp-tests-exclusions.txt` are skipped | Pass: all 76 tests that run pass; 30 are skipped on purpose (attributes, security descriptors, reparse points, alternate streams, and `rename_mmap_test`, a known limit). `fsbench` isn't in the release archive, so it's skipped |

Changes to the mount:

- **Saves of big files are faster** (`draft.rs`): the chunks a save has to re-encrypt and the read-back check now run on up to 8 threads, 64 chunks at a time (`encrypt_batch`, `check_read_back`, `in_parallel`). Locally a 1-byte change to a 256 MiB file went from about 210 to about 400 MB/s. Still a whole new copy per save (see the known limits).
- **Leftover `.tmp` files are removed at mount time** (`VaultFs::remove_stray_temporary_files`, reported on the console), once nothing else has the vault open.
- **Cleanup flushes Windows' cache first** (`flush_and_purge_on_cleanup(true)` in `winfsp_host.rs`): with `file_info_timeout(1000)` Windows keeps data a program wrote in its cache and hands it over later; this makes it hand everything over before the closed file is saved, so a file is saved by the time the program's close returns.
- **Names come back in the case they were made** (`set_normalized_name` with `VaultFs::stored_path`): Windows used to report full paths in upper case (`GetFinalPathNameByHandle`, `getfileinfo_name_test`, `dirnotify_test`). New test `full_names_come_back_in_the_case_they_were_made`.
- `lockbox-vault`'s `check_encrypted(key, path)` reads a vault file to the end without hashing (the save's check used `hash_encrypted`).
- **Trace for debugging:** `LOCKBOX_TRACE=<file>` makes the mount append each step (open, create, overwrite, write, set size, cleanup, close, flush, rename, save) with the time and thread; names only, no contents. Off by default (`crates/lockbox-mount/src/trace.rs`). The kill loop uses it and prints a file's steps when a check fails.
- **Mount Manager trial switch:** `LOCKBOX_MOUNT_MANAGER=1` (or `mkdir`, which makes the folder first) mounts through Windows' Mount Manager (`\\.\X:` / `\\.\C:\path`). A trial only, not a setting; it needs administrator rights.
- New test in `readwrite.rs`: `saving_a_file_of_many_chunks_keeps_every_byte` (150 chunks, changes at chunks 3, 70 and 129, a cut and a write past the end).

Tools for a real PC (all in `tools/`): `load-test.ps1` (above; `-Drive X:` or the folder), `soak.ps1` (the overnight loop: work, lock, verify, unlock, repeat, with Event Log and minidump checks), `lockbox-test-helpers.ps1` (shared), `winfsp-tests.ps1`, `mount-manager-trial.ps1`.

#### Kill loop

Two earlier CI runs each found one file holding its version from before an in-place write that had "returned success". The trace showed why: the mount was killed while it was saving that file at its close, and Windows still returned success for the close, because a close (cleanup) can't fail. So a program's close only means "saved" if the mount is still running when it returns. Nothing was torn or damaged (the old version stayed, as the atomic save promises), and a normal lock or unmount saves first; only a kill or crash in the middle of a save loses that last save. The test now counts only writes that returned before the kill as saved.

#### Full paths (for milestone 7)

Windows can't give the full path of a file in a vault unless it's mounted through Mount Manager: `GetFinalPathNameByHandle` fails with error 1005 on both drive letters and folders. What this affects: `fs::canonicalize` and `realpath` in Rust, Python, Node and .NET; cargo warns "could not canonicalize path" (and builds anyway); git failed once with "Invalid path '/Device...'" at a folder mount.

The Mount Manager trial (`mount-manager-trial.ps1`, CI runs as administrator):

| Way | Opened | Full path of a file | git clone (local) | git clone (public) |
| --- | --- | --- | --- | --- |
| drive | ok | fails (1005) | ok | ok |
| drive, Mount Manager | ok | ok (`\\?\M:\seed.txt`) | ok | ok |
| folder | ok | fails (1005) | ok | ok |
| folder, Mount Manager | ok | ok | ok | ok |
| folder made first, Mount Manager | fails: "Object Name already exists" | | | |

Mount Manager fixes full paths, but WinFsp only uses it for an administrator, or when the machine setting `HKLM\SOFTWARE\WinFsp\MountUseMountmgrFromFSD` is 1 (WinFsp calls that "not recommended for general use"). Choosing between them was a decision for milestone 7 (it changes the machine's settings). The folder must not exist beforehand.

#### `cargo build` and error 1006: found and fixed (2026-12-12)

`cargo build` in a vault failed at the same step every time: LLVM couldn't map an object file it had just written ("The volume for a file has been externally altered so that the opened file is no longer valid", error 1006). This was recorded here as a folder-mount problem, because a drive letter happened to pass. **Both were the same bug, and the mount point had nothing to do with it.**

`fsutil::replace` calls `MoveFileExW` itself, for the `MOVEFILE_WRITE_THROUGH` that `std::fs::rename` doesn't ask for. A Win32 path argument stops at `MAX_PATH` (260) unless it's given in `\\?\` form, and `std::fs` converts long paths by itself while that call didn't. So the mount could create an entry and write a draft on paths `std::fs` was happy with, and then fail to rename the draft into place with `ERROR_PATH_NOT_FOUND` (3). The entry stayed the empty file `create` had written; the program saw a 0-byte file, and `CreateFileMapping` on a zero-length file answers error 1006. The mount said `changes to … couldn't be saved: The system cannot find the path specified`, but `load-test.ps1` threw away that message when the workload failed first (fixed).

A stored path is the vault's own path, `d\<2>\<30>\`, and the encrypted name, which is longer than the name it stands for (about 1.6 times, in 8-character steps); a draft adds `.<16 hex>.tmp` on top. So there are three bands, and only the middle one lost data:

| Encrypted name | What happened |
| --- | --- |
| short enough that the draft path fits | fine |
| draft path past `MAX_PATH`, entry path not | **write succeeded, save lost the contents** |
| entry path past `MAX_PATH` too | `create` failed, the program got an I/O error |
| past `MAX_STORED_NAME_LEN` (220) | fine again: stored as a 56-character hash |

That last row is why the tests missed it for so long: `common::long_name` is in it. Only names in between break, and in a build tree exactly one file was long enough — which is why it looked like a cargo-specific problem.

The fix is `fsutil::wide_path`, which puts a fully-qualified path into `\\?\` form (and `\\?\UNC\…`) once it passes the old limit, and leaves anything that still needs resolving alone. `lockbox-mount`'s `win.rs` used its own non-converting copy for `GetDiskFreeSpaceExW` and `FindFirstFileW` (a mount point is a path someone typed, so it can be long too) and now calls the same one. Tests: `lockbox-vault/tests/fsutil.rs` (the raw calls, past `MAX_PATH`), `lockbox-mount/tests/long_names.rs` (names across the whole range in a deep vault, written and read back), and the exerciser now draws a middling name as well as a long one.

Worth knowing when comparing runs: a difference of a couple of characters in the vault's own path moves the boundary, so two runs are only comparable if the vault root is the same length. A `-j 1` build looked like it passed for exactly that reason.

Known limits, as found by this milestone:

- **Big files:** every save writes a whole new encrypted copy and reads it back. About 4 s for a 256 MiB file on CI's disk. Fine for documents and source trees; slow for a database or a virtual machine disk that saves often. Fixed for files of 64 MiB or more on 2026-12-17: they're saved in place (see "Faster saves of big files").
- A rename or delete onto a file that's open (including memory-mapped) is refused (`rename_mmap_test`); NTFS allows some of these. git and the editors tried here don't need it.
- Attributes (read-only, hidden), security descriptors, alternate data streams and links (reparse points) aren't kept, as planned. git sees that links can't be made and writes them as plain files (`core.symlinks=false`); the load test clones with that setting on both sides.
- A kill or crash during a save loses that save (the old version stays) even though the program's close returned success; see "Kill loop".
- Full paths and folder mounts, above.

### Milestone 7: tray app, auto-lock, drive letter by default (2026-12-12)

Built on milestone 6 with the long-path fix (`14c603e`, PR #6's branch).

**Drive letter by default** (chosen 2026-12-11; `lockbox unlock <vault>` now opens on a free drive letter. `--at-folder` opens where the folder was, as before, and `--drive X:` picks the letter. A vault can keep its own choice in the vault list (below): `lockbox vaults open-at <vault> folder` (or `drive`, or `X:`). A flag on the command line wins over the list. The folder mount stays an option, not the default, because full paths still fail there (git clone fails at the folder in CI's load test; see "Full paths"). The load test, the kill loop, the soak and the Mount Manager trial pass `--at-folder` where they meant the folder.

**The vault list** (`lockbox-vault/src/config.rs`, `vaults.txt` in the settings folder): every vault `lockbox lock` makes is added, `unlock --extract` removes it, and the tray shows it. `lockbox vaults list | add | remove | open-at`. The format is `[vault]` blocks of `key=value` lines; unknown keys are ignored so a later version can add some. A vault that's moved shows as "missing" (`not found` in the tray) until it's removed or put back. Writes go through `write_settings_file` (temporary file, flush, replace), with no crash points, so the kill tests' counts didn't move.

**The tray app** (`lockbox-tray.exe`, `crates/lockbox-tray`):

- A shield in the notification area. Its menu lists each vault with its state (locked, opening, open at `V:\`, locking, not found); each vault's submenu has Unlock (asks for the password), Show files, Lock, where it opens (a drive letter or its folder, with a note that builds can fail at the folder) and Remove from this list. Then Unlock all (one password tried on every locked vault), Lock all, Add a vault, Lock automatically, and Exit, which reads "Lock all and exit" while anything is open and waits for every vault to close.
- **Password window:** a small window of its own (no dialog resource): prompt, a hidden box, a red line for the last problem ("That password didn't open it. Try again."), OK and Cancel; Enter and Esc work. The text is wiped from the box and from the read buffer once taken. A wrong password asks again for a single unlock; for Unlock all it's a notice, since the vaults may have different passwords.
- **Each open vault runs in its own `lockbox unlock` process**, started hidden, with the password on its standard input and `LOCKBOX_CONFIG_DIR` set to the tray's settings folder. Its messages go to `logs\<name>-<hash>.log` in the settings folder, and the last `lockbox: …` line is what the tray shows when it fails. Closing uses the same named event as `lockbox lock`. So the tray crashing or exiting never touches an open vault, a vault opened from the command line shows as open in the tray and can be locked from it, and the other way round.
- **Locks every open vault** on: the shortcut (Ctrl+Alt+L by default), Windows locking the screen (Win+L, or the lid with "require sign-in"), sleep or hibernate, signing out or shutting down, and no keyboard or mouse input for the idle time (5, 15, 30 or 60 minutes, or never; default 30). The idle lock fires once per idle spell: a vault opened while still idle isn't locked again until there has been input. A vault still opening when a lock comes in is locked as soon as it opens.
- Settings in `tray.txt` beside the vault list: `idle_minutes`, `lock_on_screen_lock`, `lock_on_sleep`, `hotkey` (e.g. `Ctrl+Shift+F12`, or `off`). The menu changes the first three; a line that doesn't parse keeps its default and shows a notice. If another program holds the shortcut, the menu says so under Lock automatically.
- One tray per signed-in user (named mutex `Local\LockboxTray`); a second start says it's already running. It puts the icon back if Explorer restarts.

**Decisions:**

- **Win32 directly through `windows-sys`, not `tray-icon` and `eframe`** as plan.md listed: the tray needs one icon, one menu and one small window, and `windows-sys` is already a dependency. That avoids a GPU-drawn UI toolkit and its dependencies in the program that handles the password. The Windows code is in `src/win/` (`#![allow(unsafe_code)]`, a `// SAFETY:` note on each block); everything the tray decides is in `src/app.rs`, which has no Windows code and is unit-tested on any system.
- Before sleep the tray waits up to 1.8 s for vaults to close (Windows gives about 2 s); a vault that takes longer finishes closing on its own, or as Windows freezes it and finishes on wake. Signing out waits up to 5 s.
- Key memory isn't locked with `VirtualLock` (planned for this milestone in the format notes): the keys live in the `lockbox unlock` processes, not the tray, and are wiped on drop. Left as a known limit.

Tests: `lockbox-vault` config tests (list format, edits, paths compared without case on Windows); `cli.rs` `the_vault_list_keeps_itself_and_can_be_edited`; `mount.rs` now checks the drive-letter default, `--at-folder`, the list's choice and the flag winning over it; 19 unit tests in `lockbox-tray` (menu ids, every trigger, idle once per spell, a lock while opening, exit waiting for closes, refresh following the command line and the disk, settings and shortcut parsing); `lockbox-cli/tests/tray.rs` on Windows: the password window (type, OK, Cancel, the red line), and the tray opening a real vault with a wrong then a right password, then locking it by the shortcut, a screen lock, sleep, from the menu after the command line opened it, and "Lock all and exit". Windows' messages are posted to the tray's window in that test; the real key presses, screen lock and sleep need his PC (below).

**Checked on a real PC (2026-12-12):** a test vault was unlocked (`TrayTest`) from the tray and it opened on `Z:`; Ctrl+Alt+L locked it; with Lock automatically at 5 minutes it locked by itself when left alone. Win+L and sleep were skipped on that PC (CI's tray test covers the screen-lock and sleep messages). The heavy-load steps ran on the same PC that day (a lighter run: drive `V:` only, 20 kills, 5,000 exerciser steps): sections 1 to 3 pass after the long-path fix; the overnight soak (section 4) wasn't run, as the PC can't stay on overnight.

### Milestone 8: right-click menu, installer, tray at sign-in (2026-12-12)

**Right-click menu** (`lockbox-vault/src/shell.rs`, `lockbox menu add | remove | status`): two classic Explorer verbs under `HKCU\Software\Classes\Directory\shell`, so no administrator. On Windows 11 they're under "Show more options" (the first-level menu needs a packaged app with a COM handler; added 2026-12-17, see "First right-click menu on Windows 11").

- **Lock with Lockbox** (`Lockbox.Lock`), on every folder: runs `"<lockbox.exe>" lock --windows "%V"` (the Lock window, below; it ran `lock --wait-at-end` in a console until 2026-12-13). On an open vault it closes it, as `lockbox lock <vault>` does.
- **Unlock with Lockbox** (`Lockbox.Unlock`), only on folders ending in `.lockbox` (`AppliesTo` = `System.ItemName:~>".lockbox"`): runs `"<lockbox-tray.exe>" --unlock "%V"`. If the tray is running, the new process hands the path over (`WM_COPYDATA` to the tray's window, after `AllowSetForegroundWindow` so the password window can come to the front) and ends; otherwise it becomes the tray and unlocks. The tray adds the vault to its list if it isn't there, asks for the password, and for a vault that's already open shows its files instead.
- Both are single-folder (`MultiSelectModel=Single`). `lockbox menu add` writes the commands for the `lockbox.exe` it runs and the `lockbox-tray.exe` beside it (it refuses without the tray); `status` says `off`, `on: …` or `on, for another copy of Lockbox: …` (a build folder versus the install). `LOCKBOX_REGISTRY_ROOT` moves everything under a test key, which the tests use so they never touch the real menu.

**Start when I sign in:** a tick in the tray's menu, kept as the `HKCU\...\CurrentVersion\Run` value `Lockbox` = `"<lockbox-tray.exe>"`. The installer sets the same value. The menu reads the registry each time it opens, so the installer and the tray never disagree.

**Installer** (`packaging/windows/Lockbox.iss`, Inno Setup 6, built by `tools/package.ps1` into `target\installer\Lockbox-Setup-<version>.exe`):

- Installs for the person running it, without administrator rights, into `%LOCALAPPDATA%\Programs\Lockbox`: `lockbox.exe`, `lockbox-tray.exe`, `LICENSE.txt`, and a Start menu shortcut to the tray.
- **WinFsp:** if it's missing or older than 2.1, Setup runs WinFsp's own installer (2.2.26323, bundled, checked against its SHA-256 when packaging), which asks for an administrator once because WinFsp installs for the whole computer. If that's declined, Lockbox still installs and says WinFsp is needed (run Setup again, or get it from winfsp.dev).
- Two choices, both ticked: the right-click menu (`lockbox menu add`, or `menu remove` if unticked on an update) and starting at sign-in. "Start Lockbox now" on the last page.
- **Updating:** Setup stops, with a message, while the tray runs or a listed vault is open (`lockbox vaults list` from the installed copy), since closing them by force could lose a save. Lock, Exit the tray, run Setup again.
- **Uninstalling** removes the programs, the shortcut, the menu and the `Run` value. WinFsp, the vaults, the vault list and the settings in `%APPDATA%\Lockbox` stay. It also refuses while the tray runs.
- No licence page to accept (GPL needs no acceptance); the licence is installed beside the programs. Not code-signed, so Windows SmartScreen warns the first time ("More info", then "Run anyway").

**Decisions:**

- The Lock verb first used the command line in a console; typing passwords you can't see, and typing back recovery words, turned out to be hard, so it now uses windows (below).
- Per-user install, not Program Files: the menu and the `Run` value are per-user anyway, and an elevated install could write them for the administrator's account instead of the person's.
- Inno Setup 6, as OpenBook's Windows packages use; WiX would need an MSI chain for WinFsp's MSI.

Tests: `shell.rs` unit tests (the commands quote paths; compared without case); `lockbox-tray` unit tests for "Unlock with Lockbox" (adds an unlisted vault, asks, shows an open one, refuses a non-vault) and the Start when I sign in tick; on Windows, `menu.rs` (add refuses without the tray; add writes every value; status sees another copy; remove twice; `lock --wait-at-end` waits after both a failure and a real lock) and `tray.rs` (`--unlock` argument parsing; the tick writes and removes the `Run` value under a test key; a path handed over by `WM_COPYDATA` is added, asked and opened through WinFsp, then shown when open, and a non-vault gives a notice). A new CI job, **Installer (Windows)**, builds the setup on a runner without WinFsp and runs `tools/test-install.ps1`: silent install with both choices, the files and registry values, WinFsp installed by Setup, a vault locked and opened with the installed programs, the Unlock command handing over to the running tray (its password window opens), Setup refusing while the tray runs, an update without start-at-sign-in, and uninstalling (everything gone except WinFsp and the vault). The setup and the logs are kept as the job's artifact.

### Lock window (2026-12-13)

Trying Lock with Lockbox in the console showed that typing a password you can't see was hard, and "type word number 7" read as asking for the number. So right-click Lock now asks in windows.

**`lockbox lock --windows <folder>`** (the menu's command): the same lock (`lock.rs`, crash-safe journal), with every question in a window (`prompt.rs` switches when `--windows` is on) and the outcome in a window at the end:

1. **New password** (`lockbox-ui/src/win/password.rs`): two boxes and a **Show password** tick box that shows both. OK only closes it once both match and aren't empty; otherwise a red line says what to fix.
2. **Recovery key** (`recovery.rs`): the 24 words numbered in a large font, **Save to a file...** (Windows' Save As; refused inside the folder being locked or the vault, where the key would be locked away), **Copy** (marked to stay out of Windows' clipboard history and cloud clipboard), Next and Cancel.
3. **Two checks**: "Which is word number N of your recovery key?" with four words from the key as big buttons. A wrong click says so in red and stays; **Show the key again** goes back to the words.
4. **The outcome** (`notice.rs`): "Locked" with the counts and how to open it, or "Lockbox couldn't finish" with the error, until OK. Cancelling any window stops with nothing changed and shows nothing more.

The console still opens beside them (lockbox.exe is a console program) and closes when it's done. Asking for an existing password (finishing an interrupted lock) or an existing recovery key also uses windows.

**`crates/lockbox-ui`**: the windows, shared by the tray and `lockbox`. Everything is sized from Windows' message font a quarter larger, with buttons 2.5 lines high, so they're easy to hit. The tray's password window moved here and gained Show password too. `remote.rs` finds these windows from another process and fills them in, for tests.

Tests: `choices.rs` unit tests (the right word is offered exactly once among four different words, in a varying place; repeated words are never wrong answers); on Windows, `lockbox-ui/tests/windows.rs` (each window shown and filled in: Show password, both password boxes, the key's 24 numbered words, Show the key again, cancelling, the notice) and `lockbox-cli/tests/lock_windows.rs` (the real `lockbox lock --windows` driven from the test process: empty and different passwords refused, the words read off the window, a wrong word refused, the vault then opened with the password and with the recovery key, and its files back the same; cancelling at the password or the key changes nothing; an error shows in a window).

### Version and updates (2026-12-17)

The tray shows which Lockbox it is and keeps itself up to date.

- **The version** is in the menu ("Lockbox version 0.2.0", with "up to date" or "0.2.1 is out" after a check) and in the shield's tooltip ("Lockbox 0.2.0: all vaults locked").
- **Check for updates** reads `latest.txt` from the newest GitHub release (`releases/latest/download/latest.txt`): the version, the setup's name and its SHA-256. It says whether Lockbox is up to date, a newer one is out, or the check failed.
- **Update now to X** downloads the setup to `%LOCALAPPDATA%\Lockbox\updates`, checks its SHA-256 (a mismatch is thrown away), locks every vault (one that won't lock stops the update and says so), then runs the setup unattended and exits. The setup waits for the tray to end, installs, and starts the new tray. If the setup stops early (a vault opened from the command line is still open, say), it starts the old tray again. The setup's log is `updates\setup.log`.
- **Update automatically** (on by default; `update_automatically` in `tray.txt`): a minute after the tray starts and then once a day it checks; a newer version downloads quietly and installs as soon as no vault is open and no window is waiting for an answer. Off, a check that finds one only offers Update now.
- An update from the tray leaves the right-click menu and Start when I sign in as you last set them (Setup's `/FROMTRAY=1`), rather than re-applying the choices from the first install.
- Downloads use WinHTTP (Windows' own HTTP client, its certificates and proxy settings), so no TLS library was added. Only https is followed, except a test server on 127.0.0.1.

**Publishing a release:** the **Release** workflow (Actions, Release, Run workflow) builds the setup, runs the installer test, writes `latest.txt` and publishes release `v<version>` with both files. Raise `version` in `Cargo.toml` first; the workflow refuses a version that already has a release. Trays can only read releases once the repository is public.

The first version that can update itself is 0.2.0, so it has to be installed by hand once. The setup isn't signed yet, so Windows SmartScreen may warn when it's run by hand; updates from the tray don't come through a browser, so they don't get that warning.

Tests: `update.rs` unit tests (versions compare by number; `latest.txt` round-trips, ignores new keys, and refuses a missing or odd version, a setup name that doesn't match the version or points elsewhere, and a bad hash); `app.rs` unit tests (the menu lines in each state, a manual check reporting up to date, failed and newer; Update now downloading, locking an open and an opening vault, then installing; no unlocking while updating; a vault that won't lock stopping it; updating automatically staying quiet and waiting for no open vault and no open window; off, only offering); `settings.rs` (the new line). On Windows, `tray.rs` runs the tray against a small web server on 127.0.0.1: no releases (the check fails and says so), a `latest.txt` whose hash doesn't match the setup (refused, nothing kept), and a good one (downloaded, kept, then the stand-in setup fails to start and the tray says so). The installer test (`tools/test-install.ps1`) publishes its own setup as the next version on a local server, starts the installed tray pointed at it (`LOCKBOX_UPDATE_URL`, a test setting that also checks after 5 seconds), and checks the tray exits, the setup installs, the new tray starts, and Start when I sign in, turned off beforehand, stays off.

### Single files (2026-12-17)

A single file can be locked on its own, without putting it in a folder first.

- **Lock:** `lockbox lock <file>`, or right-click a file and choose **Lock with Lockbox** (new: `HKCU\Software\Classes\*\shell\Lockbox.Lock`, running `"<lockbox.exe>" lock --windows "%1"`). It makes `<file>.lockbox` beside it, a vault like any other holding just that file, asks for a new password and shows a new recovery key (`--use-recovery-key` reuses one), and removes the plain file. The steps and their crash safety are the folder lock's: the encrypted copy is read back and checked before the file is deleted, and running the command again finishes an interrupted lock.
- **The vault remembers it holds a file:** its encrypted `info` says `file=<path>` instead of `path=<folder>` (`Vault::read_original`). Older versions of Lockbox can't read such a vault's `info`; vaults made from folders are unchanged.
- **Unlock** (tray, right-click Unlock with Lockbox, or `lockbox unlock`): it opens on a drive letter (always, since a folder can't go where the file was; `--at-folder` and `open=folder` fall back to a letter and say so), and the first line `lockbox unlock` prints is the file's path there, such as `Z:\report.pdf`. The tray then opens the file in its usual program. Changes saved there go into the vault; Lock in the tray, or `lockbox lock <file>`, closes it.
- **Extract:** `lockbox unlock --extract <vault or file>` puts the file back where it was (never over another file of the same name) and removes the vault; `--to` is then the file's new path.
- Updates from the tray now add the right-click menu again when it's on, so a new item like this one appears after an update.

Tests: `vault.rs` (the `info` file's two forms, and damaged ones refused); `app.rs` (a vault that opens at a file opens the file); `single_file.rs`, any system (lock, nothing plain in the vault, verify, already locked, extract by the file's path with its contents and modified time; never over a new file of the same name; `--to` into a new folder; an empty file; a lock and an unlock stopped at every step, finished or rolled back, lose nothing); on Windows, `mount.rs` (it opens at `X:\<name>`, with and without `--at-folder`, a change saves, locking the file's path closes it), `tray.rs` (the right-click Unlock opens the file itself), and the installer test (the files' Lock item is added and removed, and an update from the tray adds it back).

### Vaults on USB drives (2026-12-17)

A vault on a USB drive works like one on the PC's own drive, and on any PC that has Lockbox installed (with its own password; the other PC needs nothing else from this one).

- **Another drive letter:** the vault list now keeps the serial number of the drive each vault is on (`volume=1a2b3c4d` in `vaults.txt`; `lockbox_vault::volume`). When a drive is connected, or the tray starts with USB drives already in, a listed vault that went missing because its drive came back under another letter moves to the new letter. A drive with another serial number laid out the same way is a different vault, and is added rather than taken for this one. Lists from before this get their serial numbers filled in while the drives are connected.
- **A new drive with a vault on it:** vaults at the top of a newly connected drive that aren't on the list yet are added, with a notice ("Found Taxes on drive E:"), so plugging the drive into another PC with Lockbox shows the vault in its tray. Only the top folder of the drive is looked at; a vault deeper in is added with Add a vault, as before. A drive letter that's one of Lockbox's own open vaults isn't looked at.
- **Ejecting the drive:** while a vault is open, being opened or being locked, the tray holds a handle on its folder registered for the drive's removal messages. "Safely remove" or Eject then asks the tray first, and it locks every vault on that drive, waits up to 20 seconds, lets go of its handles and lets the drive go; a notice says "Taxes is locked. You can remove the drive now." If the vaults haven't locked in that time, Windows is told to wait and a notice says to try again once they have.
- **Pulling it out without ejecting:** an open vault's process checks every 2 seconds that its header is still there; missing twice in a row, it unmounts and exits with "the vault isn't at … any more (its drive was removed, or the vault was moved)". The tray says "Taxes's drive was removed": files that were saved are in the vault, a file still open in a program may not have been. Plugging the drive back in shows the vault as locked again.
- **FAT32 drives:** many USB sticks are FAT32, which can't hold a file of 4 GB or more. `lockbox lock` now checks before anything moves and refuses, naming the file and the drive, when a file wouldn't fit once encrypted. exFAT and NTFS have no such limit. A file grown past it inside an open vault fails to save, as it would on the drive itself.
- FAT32 and exFAT don't journal folder changes as NTFS does. Lockbox's journal still finishes or rolls back an interrupted lock, but ejecting before removing (which Windows' default "Quick removal" for USB drives makes less important) is the safe habit.

Tests: `volume.rs` (drive letters from Windows' unit mask, the FAT32 limit, drive roots); `config.rs` (`volume=` saved, read, and an unreadable one ignored); `app.rs` with drives as folders (a vault found under another letter by its serial number and not mistaken for another drive's vault of the same name; a new drive's vault added once, with a notice, and an open vault's drive letter skipped; removing a drive locks only the vaults on it and says when each is locked, or that one didn't; a vault pulled out while open says so once); on Windows with WinFsp, `mount.rs` (a vault whose header disappears closes itself, and what was saved is there afterwards) and `tray.rs` (a drive letter made with `subst` stands in for a USB drive: another PC's empty tray adds the vault from it and opens it, and the same folder under another letter moves the entry). Ejecting a real USB drive needs a real one, so it's a check on the PC.

### When a save fails (2026-12-17)

Windows asks the drive to save a file when the program closes it, and that step can't return an error, so a save that failed there used to go unnoticed: the changes were dropped at the last close, and a program that saves by writing a new copy and renaming it over the old file then renamed the empty copy over it.

- **The changes are kept:** when the last close can't save, the file stays open inside the drive with its changes (`unsaved` in `fs.rs`). The folder listing and a new handle show the changes, and the next close, flush or rename tries the save again.
- **The rename is refused:** a file whose save failed can't be renamed until it saves, so the program that renames a new copy over the old file gets an error (its "couldn't save" message), and the old file stays as it was in the vault.
- **A window says so:** `lockbox unlock` shows "A file couldn't be saved" with the reason (one window at a time, on a thread of its own so the drive keeps working). `LOCKBOX_NO_SAVE_WINDOWS` turns the window off. A flush (`FlushFileBuffers`) already returned the error to the program.
- **At lock:** the drive tries once more to save every file with changes (`save_before_closing`), and names the ones it still can't.
- Most failures (a full disk, FAT32's 4 GB limit, a removed drive) already show up while the program writes, since the changes go into a file on the vault's disk as they're written; this covers the ones that only show up at the save (a long path, a file held by another program, a copy that doesn't read back).

Tests: `readwrite.rs` (with saves switched off by `fail_saves`: the changes are kept and shown, a rename over the saved file is refused and it stays as it was, both go through once saving works; changes still unsaved when the vault closes are reported, then saved).

### Faster saves of big files (2026-12-17)

A save of a big file now writes only the chunks that changed into the file where it is, instead of a whole new encrypted copy. A 1-byte change to a 10 GB file writes one 64 KiB chunk and a small table, not 10 GB.

- **Which files:** a file of 64 MiB or more when it's saved becomes "updatable" (`UPDATABLE_FROM` in `lockbox_vault::updates`). A new file written in one go switches as it grows past that size, re-encrypting the under-64 MiB written so far; an existing smaller file switches on the save that takes it past the size. Smaller files are saved as before: a whole new copy, read back, then swapped in.
- **Format:** an updatable file has file header version 2 (same 22 bytes and chunk layout as version 1; the version is in every chunk's associated data, so chunks of the two kinds can't be mixed). Beside it, in the vault's `t/` folder, is its chunk table `t/<file id>.lbt`: the size, and the 16-byte tag of every chunk, sealed with an HMAC under a key of its own (`lockbox_core::table`, label "lockbox v1 chunk table"). The table is found by the file id in the header, so renames don't touch it. Lengths in the folder listing work out as before.
- **Why the table:** each chunk is authenticated on its own, so without it someone with the vault folder could put back a chunk from an earlier version of the same file and it would decrypt. A reader now refuses any chunk whose tag isn't the table's, so a file only ever reads as the version last saved.
- **How a save in place goes:** the changed chunks are encrypted into a scratch file `t/<id>.<random>.tmp` and read back; the list of where each goes, the file's path in the vault and the new sealed table are added at its end; it's flushed, then renamed to `t/<id>.redo`. That rename is the commit. Then each chunk is checked again and written into the file, the length set, the file flushed, the table replaced, and the redo removed.
- **After a crash:** a scratch file that was never renamed is thrown away (the old version stands). A redo that was committed is finished when the drive opens (`VaultFs::finish_interrupted_saves`, beside removing stray temporary files), when the file is next opened, and by `lockbox unlock --extract` and `lockbox verify` (when the vault isn't open). Finishing writes the same bytes again, so it's safe to stop and start it any number of times.
- Deleting a file, or replacing it with a rename, removes its table; `unlock --extract` removes the `t/` folder with the vault.

Tests: `table.rs` (round trip, any flipped byte refused, wrong count or file id, cut tables; an updatable file reads only with its table, and a chunk from an earlier version spliced in is refused); `updates.rs` (writing in place changes only the chunk's bytes; growing and cutting; a save stopped at each step and then recovered reads as the old or the new version, never a mix; a redo for another file or a damaged one refused; paths in a redo checked); `in_place.rs` through the drive's file system (a change rewrites only its chunk; growing, cutting with gaps, cut and grown in one save; a save stopped right after its commit is finished on the next open or by the mount; a scratch file without a commit is thrown away; an old chunk put back and a missing table are refused; deletes and renames remove tables; small files switch as they grow); the fuzz target `chunk_table`. A debug build reads `LOCKBOX_TEST_UPDATABLE_FROM` to lower the size, for tests of the real drive on Windows.

Known limits:
- A save that rewrites most of an updatable file (a program that writes the whole file again) writes the changed data twice, once into the scratch file and once into the file. A whole-copy save would be faster there; for databases and disk images, which change a little at a time, the in-place save is far faster.
- `lockbox lock` still writes files in the version 1 format; a big one switches on its first save in the open vault.
- A crash between replacing a file and removing a table it no longer needs leaves a harmless unused table in `t/`.
- Not yet measured on the PC: the load test (`docs/load-test.md`) with a big file edited in place.

### First right-click menu on Windows 11 (2026-12-17)

Lock with Lockbox and Unlock with Lockbox now show on Windows 11's first right-click menu, not only under Show more options.

- **How:** Windows 11 shows only packaged extensions there: a COM class implementing `IExplorerCommand`, named in an app package. `crates/lockbox-menu` is that class, built as `lockbox_menu.dll`. One command serves files and folders: on a vault's folder (name ending in `.lockbox`) it reads Unlock with Lockbox and runs `lockbox-tray.exe --unlock "<vault>"`, on anything else Lock with Lockbox and `lockbox.exe lock --windows "<path>"`, the same programs and arguments as the classic verbs, found beside the DLL. It hides itself for more than one selected item, a drive's root, or something that isn't on a disk. Explorer loads it in a `dllhost.exe` of its own.
- **The package:** a sparse package (`packaging/windows/menu/AppxManifest.xml`, name `Lockbox.Menu`) holding only its manifest and a logo; the DLL and programs stay in the install folder, given as its external location. `tools/package.ps1` packs it with the Windows SDK's `makeappx` (GitHub's Windows runners have it; without it the setup is built without the package, with a warning).
- **Signing:** Windows registers a package only when its signature is trusted, and there's no paid certificate. Each build makes a certificate of its own (`CN=Lockbox menu`), signs the package, keeps the public part as `lockbox-menu.cer` and deletes the private key, so the certificate can't sign anything else.
- **Setup** (Windows 11, menu ticked): copies `lockbox-menu.msix`, the `.cer` and `menu.ps1` beside the DLL and runs `menu.ps1 -Action Add`, which registers the package for the person installing. The first time, the certificate has to go into the computer's Trusted People, so Setup runs `menu.ps1 -Action Trust` as an administrator: one Windows permission prompt. Declining it leaves the classic menu working. Later installs find the package there and don't ask, and the package only changes when its manifest's version is raised, so updates replace just the DLL.
- **Updates from the tray** never ask for an administrator: they register the package only when its certificate is already trusted. After updating to this version from the tray, running the setup once adds the first menu.
- A running `dllhost.exe` may hold the old DLL during an update; Windows lets Setup rename it aside (`lockbox_menu.dll.<time>.old`), and the next update deletes the leftovers.
- **Removing:** unticking the menu, `lockbox menu remove` and uninstalling remove the package for the person. The certificate stays in Trusted People (removing it needs an administrator, and it can't sign anything).
- `lockbox menu add` also registers the package when `menu.ps1` is beside it and the certificate is trusted (otherwise it says to run the setup), and `lockbox menu status` adds a line for the first menu.

Tests: `lockbox-menu`'s own (vault names; Unlock on a vault folder, Lock on anything else, hidden for several items, roots and items without a path; the programs and arguments match the classic verbs; the class id matches the manifest). The installer test records whether the package registered on the runner (Windows Server may not take it) and checks it's gone after uninstalling. Whether the items show on the first menu and run is a check on the PC.

### Fixes from the 0.2.0 audit (2026-12-25)

An audit before real files go in found ways to lose saved work. Each fix has a test that failed before it.

**Saves in an open vault** (`draft.rs`, `fs.rs`, `updates.rs`, `fsutil.rs`):

- A chunk that can't be written (a full disk, one passing error) stays in memory. It was dropped, and the next save put zeros or the old bytes in its place and reported success. A write that fails past the end no longer leaves the file longer, and a cut that fails cuts nothing.
- A modified time that can't be set no longer fails a save, and the scratch file stays open over the rename that commits it.
- A redo log is checked whole before its first chunk is written. It's found again when its file was renamed or moved, removed with its file, and set aside (`.redo.orphan`) when its file is nowhere in the vault.
- Growing past 64 MiB rewrites nothing until the save.
- A folder holding entries that can't be shown isn't deleted as empty. A changed file is saved before it moves to another folder.
- `fsutil::replace` also waits out a sharing or lock violation (an antivirus holding the new file).
- When a vault opens, a whole draft whose file is gone (a FAT or exFAT drive pulled out during the replace) is put back instead of deleted.

**Lock and unlock** (`lock.rs`, `extract.rs`, `journal.rs`, `verify.rs`, `vault.rs`):

- An original is deleted only if it's still what was copied. On Windows no program can write to it while it's being locked, so a file open for writing stops the lock with an error. A file saved again after an interrupted lock is locked again.
- An unlock makes its target first, can go on into another folder (`--to`) if it can't finish where it started, stops while a save is unfinished, and never drops the vault's copy of a file without comparing it.
- Renames are write-through. A whole `.tmp` copy with no entry is put in place, not deleted.
- A tail of zeros in the journal (a power cut) is dropped.
- Refused up front: unlocking into the vault, a vault or a recovery key file inside the folder being locked (by any path), names that differ only in capitals or end in a dot or space. Someone's own files named `journal` or `info` aren't taken for leftovers.
- A lock isn't finished without its folder, a plain folder beside its vault isn't called locked, and a one-file vault whose file is missing is reported.
- Names are compared letter by letter, so `Straße.txt` and `Strasse.txt` are two files.

**Tray:** save problems wait to be read before `lockbox` ends; a vault that locks late keeps its place and says when it's done; a menu choice keeps edits made to `tray.txt`; an unreadable vault list is said once; a shortcut another program holds is said in a notice; Unlock during an update says why nothing opens; an update that didn't install isn't retried by itself, and a waiting one is checked again before it's installed.

Only the Linux tests ran while these were written; the Windows ones run in CI.

## Next: milestone 9, moving real files

**First, a few checks on a real PC** (about 10 minutes; nothing uses Win+L or needs the PC on overnight):

Done 2026-12-16: steps 1, 2, 3 and 5 passed (the setup, Lock and Unlock with the new windows). Step 4 is still to do.

1. Get the setup: from the PR's CI run, Artifacts, `lockbox-setup` (or build it: `powershell -File tools/package.ps1`). If the tray is running, Exit it first. Run `Lockbox-Setup-<version>.exe`; SmartScreen may warn, since it isn't signed. If WinFsp 2.2 is already installed, no administrator question comes up.
2. Right-click a small test folder (File Explorer, Show more options): Lock with Lockbox. Choose a password (Show password helps), save or copy the recovery key, click the two words it asks for, and read the result.
3. Right-click the new `.lockbox` folder: Unlock with Lockbox should be there (and not on ordinary folders). Type the password; it opens on a drive letter. Right-click it again with it open: its files are shown.
4. In the tray's menu, untick and tick Start when I sign in. Optional: sign out and back in (Start, your name, Sign out), and check the shield comes back.
5. Say if the right-click items, the console window or the password window read badly at the screen's scaling.

**Then milestone 9** (plan.md section 5): move real files from the old folder locker (already unlocked) into Lockbox, one folder at a time, keeping a backup until each one is verified (`lockbox verify`, then opening the files).

Noticed while testing milestone 8, fixed 2026-12-17: two vaults opening at the same moment on "the highest free drive letter" could both pick the same letter, and the second hid the first; the tray's Unlock all opens vaults at the same time. Now every mount on a drive letter first claims it with a named mutex (`Local\Lockbox.Drive.<letter>`), held for as long as it's mounted and let go by Windows even if the process is killed. A second vault looking at the same moment finds the claim and takes the next letter down; `--drive X` on a claimed letter says another vault is using it. Tests: `win.rs` (a held letter can't be claimed again, the next claim gets another letter, and it's free once let go) and, on Windows with WinFsp, `tray.rs` (Unlock all opens two vaults with one password on two different letters, each showing its own files).

Settled 2026-12-17 (see "When a save fails"): a save that fails no longer leaves an empty file in place of the program's changes.

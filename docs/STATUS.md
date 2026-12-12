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
- **Not in this crate:** locking key memory with `VirtualLock` (Windows; milestone 4 or 7). Keys are wiped on drop with `zeroize`.

## Next: milestone 3, command-line tool (`lockbox-cli`)

Start in `crates/lockbox-cli`. Read plan.md section 2 "Lost password" and "Crash safety", and the milestone 3 line in section 5. Use `lockbox-core`'s API above; don't re-read its internals unless something's missing. Scope:

- Commands: `lockbox lock <folder>`, `unlock --extract`, `passwd`, `recover`, `verify`. Plus a crash-safe journal: encrypt each file, flush, read it back to the end with `DecryptReader` (or `decrypt_bytes`), record it in the journal, then delete the original. On start, finish or roll back from the journal.
- Decide and document the vault's folder layout. Suggested, following the core's names module: `vault.lockbox` (the header), `d/<first 2 chars>/<rest of dir_storage_name>/` per folder, each entry named by `NameCipher::encrypt`, a folder entry holding its child's `DirId` (encrypted with `file::encrypt_bytes`), long names via `shortened_name` with the full name in a side file.
- First run: `KdfParams::calibrate(about 1 s, 1 GiB)` and store the result (in each header it's already stored; a settings file only needs it for new vaults).
- Recovery key: show the 24 words once at vault creation and ask him to confirm he has saved them. Decide one key per vault or one shared key.
- Kill tests: stop the process at random points during lock and unlock, and check nothing is lost.
- Use `tempfile` for test folders. The CLI needs the same `unsafe_code = "deny"` as the core.

Milestone 4 (read-only WinFsp mount) follows in `crates/lockbox-mount`.

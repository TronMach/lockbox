//! `lockbox lock <folder>`: encrypts a folder into a vault, then removes
//! the plain folder. `lockbox lock <file>` does the same for one file: its
//! vault holds just that file, and remembers it was a file (see
//! `Vault::write_info`), so unlocking puts it back as a file.
//!
//! For each file: encrypt it to a `.tmp` file in the vault, flush it, read
//! it back to the end and compare its hash with the original's, rename it
//! into place, record it in the journal, and only then delete the
//! original. At every moment each file is either still in the folder or
//! verified in the vault. If the process stops, running the same command
//! again finishes the job (or `unlock --extract` rolls it back).

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use lockbox_core::names::SHORTENED_SUFFIX;
use lockbox_core::{DirId, RecoveryKey, VaultHeader, file::EncryptWriter};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::fsutil::{self, crash_point};
use crate::journal::{self, Journal, Operation, Record};
use crate::keys::{self, NO_BACK_DOOR};
use crate::vault::{self, Kind, TMP_SUFFIX, Vault};
use crate::{prompt, settings};

/// How a new vault gets its recovery key.
pub struct RecoveryChoice<'a> {
    /// Ask for an existing recovery key (to share one across vaults).
    pub reuse: bool,
    /// Write a new key to this file instead of showing it.
    pub out: Option<&'a Path>,
}

/// The folders and files under a folder, as `/`-separated relative paths.
/// Folders come parents first.
#[derive(Debug, Default)]
pub struct Tree {
    pub dirs: Vec<String>,
    pub files: Vec<String>,
}

/// Lists everything under `root`, refusing anything Lockbox can't lock
/// safely: links and junctions (which point elsewhere), special files, and
/// names that aren't valid Unicode.
pub fn scan(root: &Path) -> Result<Tree> {
    let mut tree = Tree::default();
    let mut problems = Vec::new();
    scan_into(root, "", &mut tree, &mut problems)?;
    if !problems.is_empty() {
        let shown: Vec<_> = problems.iter().take(5).map(|p| format!("  {p}")).collect();
        bail!(
            "{} can't be locked; nothing was changed. Lockbox doesn't follow links or \
             junctions and needs names Windows can open. Found:\n{}{}",
            root.display(),
            shown.join("\n"),
            if problems.len() > 5 {
                format!("\n  and {} more", problems.len() - 5)
            } else {
                String::new()
            }
        );
    }
    Ok(tree)
}

fn scan_into(dir: &Path, rel: &str, tree: &mut Tree, problems: &mut Vec<String>) -> Result<()> {
    let mut items = Vec::new();
    for item in fs::read_dir(dir).with_context(|| format!("can't read {}", dir.display()))? {
        items.push(item?);
    }
    items.sort_by_key(|i| i.file_name());
    let mut seen = HashMap::new();
    for item in items {
        let path = item.path();
        let Some(name) = item.file_name().to_str().map(str::to_owned) else {
            problems.push(format!("{} (name isn't valid Unicode)", path.display()));
            continue;
        };
        // An open vault could show only one of them, and only one of them
        // could be unlocked back to a Windows folder.
        if let Some(other) = seen.insert(vault::fold_name(&name), name.clone()) {
            problems.push(format!(
                "{} (its name differs only in capitals from \"{other}\"; rename one)",
                path.display()
            ));
        }
        if name.ends_with(['.', ' ']) {
            problems.push(format!(
                "{} (Windows programs can't open a name that ends in a dot or a space)",
                path.display()
            ));
        }
        let child = if rel.is_empty() {
            name
        } else {
            format!("{rel}/{name}")
        };
        let kind = item.file_type()?;
        if kind.is_symlink() {
            problems.push(format!("{} (a link or junction)", path.display()));
        } else if kind.is_dir() {
            tree.dirs.push(child.clone());
            scan_into(&path, &child, tree, problems)?;
        } else if kind.is_file() {
            tree.files.push(child);
        } else {
            problems.push(format!("{} (not a regular file)", path.display()));
        }
    }
    Ok(())
}

/// Splits `a/b/c` into (`a/b`, `c`).
fn split_rel(rel: &str) -> (&str, &str) {
    match rel.rsplit_once('/') {
        Some((parent, name)) => (parent, name),
        None => ("", rel),
    }
}

/// What `lockbox lock` did (`--windows` shows it).
#[cfg_attr(not(windows), allow(dead_code))]
pub enum Outcome {
    /// Locked a folder or a file (or finished an interrupted lock) into
    /// `vault`.
    Locked {
        files: usize,
        folders: usize,
        vault: std::path::PathBuf,
        /// It was one file, not a folder.
        is_file: bool,
    },
    /// Closed this open vault.
    Closed(std::path::PathBuf),
}

pub fn run(folder: &Path, vault_path: Option<&Path>, recovery: &RecoveryChoice) -> Result<Outcome> {
    let source = fsutil::absolute(folder)?;
    if vault_path.is_none() && vault::read_header(&source).is_ok() {
        // The vault itself was named: close it if it's open.
        if close_if_open(&source)? {
            return Ok(Outcome::Closed(source));
        }
        bail!(
            "{} is a Lockbox vault and it isn't open, so it's already locked",
            source.display()
        );
    }
    let root = match vault_path {
        Some(v) => fsutil::absolute(v)?,
        None => vault::default_vault_for(&source)?,
    };
    if fsutil::is_really_within(&root, &source) || fsutil::is_really_within(&source, &root) {
        bail!("the vault can't be inside the folder it locks, or the other way round");
    }
    if let Some(out) = recovery.out {
        let out = fsutil::absolute(out)?;
        if [&source, &root]
            .iter()
            .any(|f| fsutil::is_really_within(&out, f))
        {
            bail!(
                "{} is inside the folder being locked, so the recovery key would be locked away \
                 with it; nothing was changed. Choose somewhere else for it",
                out.display()
            );
        }
    }

    if root.join(vault::HEADER_FILE).is_file() {
        if !root.join(vault::JOURNAL_FILE).is_file() {
            let closed = close_if_open(&root)?;
            if holds_plain_files(&source) {
                bail!(
                    "{} is locked in the vault {}, but there's also a plain {0} on the disk, \
                     made since then: it is NOT locked. Unlock the vault and move those files \
                     into it, or rename the plain one and lock it as a vault of its own",
                    source.display(),
                    root.display()
                );
            }
            if closed {
                return Ok(Outcome::Closed(root));
            }
            if lockbox_mount::remove_stale_mount_point(&source)? {
                eprintln!(
                    "Removed a mount point left at {} by a vault that didn't close normally.",
                    source.display()
                );
            }
            bail!(
                "{} is already locked into the vault {}",
                source.display(),
                root.display()
            );
        }
        return resume(&source, &root);
    }
    if root.exists() {
        match vault::leftover(&root)? {
            // An earlier lock stopped before it moved anything.
            Some(files) => vault::remove_leftover(&root, &files)?,
            None => bail!(
                "{} already exists and isn't a Lockbox vault",
                root.display()
            ),
        }
    }
    create(&source, &root, recovery)
}

/// Whether there's a plain file, or a plain folder with something in it, at
/// `path` (not a mount point or a link).
fn holds_plain_files(path: &Path) -> bool {
    is_link(path).is_ok_and(|link| !link)
        && (path.is_file() || fs::read_dir(path).is_ok_and(|mut items| items.next().is_some()))
}

/// Closes the vault at `root` if it's open as a drive. Returns whether it was.
fn close_if_open(root: &Path) -> Result<bool> {
    if lockbox_mount::request_close(root)? {
        eprintln!("Locked: closed the open vault {}.", root.display());
        return Ok(true);
    }
    Ok(false)
}

/// Whether `path` is a link, junction or mount point rather than a folder.
fn is_link(path: &Path) -> Result<bool> {
    let meta = std::fs::symlink_metadata(path)?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        Ok(meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
    }
    #[cfg(not(windows))]
    {
        Ok(meta.file_type().is_symlink())
    }
}

fn create(source: &Path, root: &Path, recovery: &RecoveryChoice) -> Result<Outcome> {
    if !source.exists() {
        bail!("there's no file or folder at {}", source.display());
    }
    if is_link(source)? {
        // An open vault shows up as a mount point: locking it would move
        // its files out of one vault into another.
        bail!(
            "{} is a link or an open vault, not a plain file or folder. Lockbox only locks \
             plain files and folders",
            source.display()
        );
    }
    let source_is_file = source.is_file();
    if !source_is_file && !source.is_dir() {
        bail!("{} isn't a file or a folder", source.display());
    }
    if source.to_str().is_none() {
        bail!("the path {} isn't valid Unicode", source.display());
    }
    let tree = if source_is_file {
        Tree {
            dirs: Vec::new(),
            files: vec![file_name(source)?.to_string()],
        }
    } else {
        scan(source)?
    };
    check_files_fit(source, source_is_file, &tree, root)?;
    let kdf = settings::kdf_for_new_password()?;

    if source_is_file {
        eprintln!("Locking {} into {}.", source.display(), root.display());
    } else {
        eprintln!(
            "Locking {} ({} files, {} folders) into {}.",
            source.display(),
            tree.files.len(),
            tree.dirs.len(),
            root.display()
        );
    }
    let password = prompt::new_password("New master password: ")?;
    let recovery_key = if recovery.reuse {
        prompt::recovery_key()?
    } else {
        let key = RecoveryKey::generate()?;
        keys::show_new_recovery_key(&key, recovery.out, root, &[source, root])?;
        key
    };
    if recovery.reuse {
        eprintln!("{NO_BACK_DOOR}");
    }

    let (header, key) = VaultHeader::create(password.as_bytes(), kdf, &recovery_key)?;
    drop(recovery_key);
    fs::create_dir(root).with_context(|| format!("can't create {}", root.display()))?;
    crash_point();
    let mut vault = Vault::new(root.to_path_buf(), header, key);
    // The header is written last: until it exists nothing has moved, and a
    // later run clears these files away (see `vault::leftover`).
    let mut journal = Journal::open(root, vault.key())?;
    journal.append(Record::Lock(source.to_path_buf()))?;
    vault.write_info(source, source_is_file)?;
    vault::write_header(root, &vault.header, password.as_bytes())?;
    drop(password);
    lock_files(&mut vault, journal, source, source_is_file)
}

/// Refuses, before anything moves, a file too big for the drive the vault
/// goes on: a USB drive formatted as FAT32 can't hold a file of 4 GiB or
/// more, and a locked file is a little bigger than the file itself.
fn check_files_fit(source: &Path, is_file: bool, tree: &Tree, root: &Path) -> Result<()> {
    let Some(volume) = root.parent().and_then(lockbox_vault::volume::info) else {
        return Ok(());
    };
    let Some(limit) = volume.max_file_size() else {
        return Ok(());
    };
    for rel in &tree.files {
        let path = if is_file {
            source.to_path_buf()
        } else {
            fsutil::join_rel(source, rel)
        };
        let len = fs::metadata(&path)
            .with_context(|| format!("can't read {}", path.display()))?
            .len();
        if lockbox_core::file::encrypted_len(len) > limit {
            bail!(
                "{} is too big for drive {}, which is formatted as {}: that can't hold a file \
                 of 4 GB or more. Nothing was locked. Format the drive as exFAT or NTFS, or \
                 move that file somewhere else first",
                path.display(),
                volume.root.display(),
                volume.file_system
            );
        }
    }
    Ok(())
}

/// A file's name, which has to be valid Unicode to go in a vault.
fn file_name(path: &Path) -> Result<&str> {
    path.file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("{} has no name Lockbox can use", path.display()))
}

fn resume(source: &Path, root: &Path) -> Result<Outcome> {
    let password = prompt::password()?;
    let mut vault = Vault::open(root, password.as_bytes())?;
    let state = journal::read(root, vault.key())?.unwrap_or_default();
    match &state.operation {
        Some(Operation::Lock(p)) if fsutil::same_path(p, source) => {}
        Some(Operation::Lock(p)) => bail!(
            "the vault {} has an unfinished lock of {}, not {}",
            root.display(),
            p.display(),
            source.display()
        ),
        Some(Operation::Extract(_)) => bail!(
            "the vault {} has an unfinished unlock; run `lockbox unlock --extract` again to \
             finish it",
            root.display()
        ),
        None => bail!(
            "{} is already locked into {}",
            source.display(),
            root.display()
        ),
    }
    let is_file = vault.read_original()?.is_file;
    // Without this, a folder that's only out of reach (its drive isn't
    // plugged in, it was renamed) would count as locked with files left in it.
    let all_moved = if is_file {
        file_name(source).is_ok_and(|name| state.done.contains(name))
    } else {
        state.cleanup
    };
    if !source.exists() && !all_moved {
        bail!(
            "{} isn't there, so its lock can't be finished; nothing was changed. If its drive \
             isn't plugged in or it was moved, put it back and try again. To get back the files \
             already in the vault, run `lockbox unlock --extract \"{}\"`",
            source.display(),
            root.display()
        );
    }
    eprintln!("Finishing an interrupted lock of {}.", source.display());
    let journal = Journal::open(root, vault.key())?;
    lock_files(&mut vault, journal, source, is_file)
}

fn lock_files(
    vault: &mut Vault,
    journal: Journal,
    source: &Path,
    is_file: bool,
) -> Result<Outcome> {
    let root = vault.root.clone();
    let (files, folders) = move_files(vault, journal, source, is_file).context(
        "the lock stopped partway. Every file is either still where it was or verified in \
         the vault. Fix the problem and run the same command again to finish, or run \
         `lockbox unlock --extract` to put everything back",
    )?;
    if is_file {
        println!("Locked {} into {}.", source.display(), root.display());
    } else {
        println!(
            "Locked {} files and {} folders into {}.",
            files,
            folders,
            root.display()
        );
    }
    crate::vaults::remember(&root);
    Ok(Outcome::Locked {
        files,
        folders,
        vault: root,
        is_file,
    })
}

fn move_files(
    vault: &mut Vault,
    mut journal: Journal,
    source: &Path,
    is_file: bool,
) -> Result<(usize, usize)> {
    vault.ensure_storage(&DirId::ROOT)?;
    let mut counts = (0, 0);
    if is_file && source.exists() {
        let name = file_name(source)?.to_string();
        counts = (1, 0);
        move_file(vault, &mut journal, &DirId::ROOT, &name, source, &name)?;
        if let Some(parent) = source.parent() {
            fsutil::sync_dir(parent)?;
        }
        crash_point();
    } else if !is_file && source.exists() {
        let tree = scan(source)?;
        counts = (tree.files.len(), tree.dirs.len());
        let mut ids: HashMap<&str, DirId> = HashMap::new();
        ids.insert("", DirId::ROOT);
        for rel in &tree.dirs {
            let (parent, name) = split_rel(rel);
            let parent_id = ids[parent];
            let id = vault.ensure_folder(&parent_id, name)?;
            ids.insert(rel, id);
        }
        for rel in &tree.files {
            let (parent, name) = split_rel(rel);
            let src = fsutil::join_rel(source, rel);
            move_file(vault, &mut journal, &ids[parent], name, &src, rel)?;
            crash_point();
        }
        // Every file is in the vault: from here the folder may be gone.
        if !journal.state.cleanup {
            journal.append(Record::Cleanup)?;
        }
        for rel in tree.dirs.iter().rev() {
            let dir = fsutil::join_rel(source, rel);
            fs::remove_dir(&dir).with_context(|| {
                format!(
                    "can't remove {} (was something added to it?)",
                    dir.display()
                )
            })?;
            crash_point();
        }
        fs::remove_dir(source).with_context(|| format!("can't remove {}", source.display()))?;
        if let Some(parent) = source.parent() {
            fsutil::sync_dir(parent)?;
        }
        crash_point();
    }
    remove_temporary_files(vault)?;
    journal.finish(&vault.root)?;
    Ok(counts)
}

/// An original file, held open from before it's read until it's deleted, so
/// that what's deleted is what was copied. On Windows no program can write to
/// it meanwhile (and it can't be opened here while one can); elsewhere, and
/// for a program that replaces the file, [`Self::remove`] notices.
struct Original<'a> {
    path: &'a Path,
    file: File,
    before: fs::Metadata,
}

impl<'a> Original<'a> {
    fn open(path: &'a Path) -> Result<Self> {
        let mut options = File::options();
        options.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // FILE_SHARE_READ | FILE_SHARE_DELETE: not FILE_SHARE_WRITE.
            options.share_mode(0x1 | 0x4);
        }
        let file = options
            .open(path)
            .with_context(|| format!("can't read {}", path.display()))?;
        let before = file.metadata()?;
        Ok(Self { path, file, before })
    }

    /// Deletes the original, unless it was changed since it was opened.
    fn remove(self) -> Result<()> {
        let now = fs::symlink_metadata(self.path)
            .with_context(|| format!("can't read {}", self.path.display()))?;
        if now.len() != self.before.len() || now.modified().ok() != self.before.modified().ok() {
            bail!(
                "{} was changed while it was being locked, so it wasn't deleted",
                self.path.display()
            );
        }
        fsutil::remove_file(self.path)
    }
}

/// Moves one file into the vault: copies it, unless an earlier run already
/// did, and deletes the original.
fn move_file(
    vault: &mut Vault,
    journal: &mut Journal,
    dir: &DirId,
    name: &str,
    src: &Path,
    rel: &str,
) -> Result<()> {
    let original = Original::open(src)?;
    if journal.state.done.contains(rel) {
        // An earlier run copied it but couldn't delete it. It may have been
        // saved again since: then the file here is the one to lock.
        let copy = vault.target(dir, name, Kind::File).path;
        let copied = vault::hash_encrypted(vault.key(), &copy).ok().map(|h| h.0);
        if copied == Some(vault::hash_plain(src)?) {
            return original.remove();
        }
        eprintln!(
            "{} changed since it was copied; locking it again.",
            src.display()
        );
    }
    lock_file(vault, journal, dir, name, &original, rel)?;
    original.remove()
}

/// Encrypts one file into the vault and verifies the copy. The original
/// is left for the caller to delete.
fn lock_file(
    vault: &mut Vault,
    journal: &mut Journal,
    dir: &DirId,
    name: &str,
    original: &Original,
    rel: &str,
) -> Result<()> {
    let src = original.path;
    let target = vault.target(dir, name, Kind::File);
    if let Some((side, encrypted)) = &target.long_name {
        fsutil::write_atomic(side, encrypted.as_bytes())?;
    }
    let tmp = fsutil::with_suffix(&target.path, TMP_SUFFIX);

    let expected = {
        let mut input = &original.file;
        let modified = original.before.modified().ok();
        let out = File::create(&tmp).with_context(|| format!("can't write {}", tmp.display()))?;
        let mut writer =
            EncryptWriter::new(vault.key(), BufWriter::with_capacity(vault::COPY_BUF, out))?;
        let mut hasher = Sha256::new();
        let mut buf = Zeroizing::new(vec![0u8; vault::COPY_BUF]);
        loop {
            let n = input
                .read(&mut buf)
                .with_context(|| format!("can't read {}", src.display()))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            writer.write_all(&buf[..n])?;
        }
        let out = writer
            .finish()?
            .into_inner()
            .map_err(|e| anyhow!("can't write {}: {}", tmp.display(), e.error()))?;
        if let Some(time) = modified {
            out.set_modified(time)?;
        }
        out.sync_all()?;
        <[u8; 32]>::from(hasher.finalize())
    };
    crash_point();

    let (actual, _) = vault::hash_encrypted(vault.key(), &tmp)?;
    if actual != expected {
        fsutil::remove_file(&tmp)?;
        bail!(
            "the encrypted copy of {} didn't read back the same; the original is untouched",
            src.display()
        );
    }
    crash_point();

    fsutil::replace(&tmp, &target.path)
        .with_context(|| format!("can't write {}", target.path.display()))?;
    crash_point();
    journal.append(Record::File(rel.to_string()))?;
    Ok(())
}

/// Renames each `.tmp` file in `dir` that's a file's whole copy to its name,
/// if nothing has that name.
pub fn put_whole_copies_in_place(vault: &Vault, dir: &Path) -> Result<()> {
    for item in fs::read_dir(dir)? {
        let tmp = item?.path();
        let name = tmp.file_name().unwrap_or_default().to_string_lossy();
        let Some(base) = name.strip_suffix(TMP_SUFFIX) else {
            continue;
        };
        let place = dir.join(base);
        let is_file = !base.trim_end_matches(SHORTENED_SUFFIX).contains('.');
        if is_file && !place.exists() && vault::hash_encrypted(vault.key(), &tmp).is_ok() {
            fsutil::replace(&tmp, &place)?;
        }
    }
    Ok(())
}

/// Deletes `.tmp` files and `.name` files with no entry, left in the vault
/// by interrupted writes. A whole `.tmp` copy of a file that isn't in the
/// vault is kept, and put in place: a drive pulled out (or a power cut) can
/// undo the rename that finished it after its original was deleted.
fn remove_temporary_files(vault: &Vault) -> Result<()> {
    for dir in vault.all_storage_dirs()? {
        put_whole_copies_in_place(vault, &dir)?;
        for item in fs::read_dir(&dir)? {
            let item = item?;
            let name = item.file_name().to_string_lossy().into_owned();
            let stray = if name.ends_with(TMP_SUFFIX) {
                true
            } else if let Some(base) = name.strip_suffix(vault::LONG_NAME_SUFFIX) {
                !dir.join(base).exists()
                    && !dir.join(format!("{base}{}", vault::FOLDER_SUFFIX)).exists()
            } else {
                false
            };
            if stray {
                fsutil::remove_file(&item.path())?;
            }
        }
    }
    Ok(())
}

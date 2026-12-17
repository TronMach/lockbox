//! `lockbox lock <folder>`: encrypts a folder into a vault, then removes
//! the plain folder.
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
             junctions and needs Unicode names. Found:\n{}{}",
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
    for item in items {
        let path = item.path();
        let Some(name) = item.file_name().to_str().map(str::to_owned) else {
            problems.push(format!("{} (name isn't valid Unicode)", path.display()));
            continue;
        };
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
    /// Locked a folder (or finished an interrupted lock) into `vault`.
    Locked {
        files: usize,
        folders: usize,
        vault: std::path::PathBuf,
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
    if fsutil::is_within(&root, &source) || fsutil::is_within(&source, &root) {
        bail!("the vault can't be inside the folder it locks, or the other way round");
    }

    if root.join(vault::HEADER_FILE).is_file() {
        if !root.join(vault::JOURNAL_FILE).is_file() {
            if close_if_open(&root)? {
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
    if !source.is_dir() {
        bail!("{} isn't a folder", source.display());
    }
    if is_link(source)? {
        // An open vault shows up as a mount point: locking it would move
        // its files out of one vault into another.
        bail!(
            "{} is a link or an open vault, not a plain folder. Lockbox only locks plain folders",
            source.display()
        );
    }
    if source.to_str().is_none() {
        bail!("the folder's path isn't valid Unicode");
    }
    let tree = scan(source)?;
    let kdf = settings::kdf_for_new_password()?;

    eprintln!(
        "Locking {} ({} files, {} folders) into {}.",
        source.display(),
        tree.files.len(),
        tree.dirs.len(),
        root.display()
    );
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
    vault.write_info(source)?;
    vault::write_header(root, &vault.header, password.as_bytes())?;
    drop(password);
    lock_files(&mut vault, journal, source)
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
    eprintln!("Finishing an interrupted lock of {}.", source.display());
    let journal = Journal::open(root, vault.key())?;
    lock_files(&mut vault, journal, source)
}

fn lock_files(vault: &mut Vault, journal: Journal, source: &Path) -> Result<Outcome> {
    let root = vault.root.clone();
    let (files, folders) = move_files(vault, journal, source).context(
        "the lock stopped partway. Every file is either still in the folder or verified in \
         the vault. Fix the problem and run the same command again to finish, or run \
         `lockbox unlock --extract` to put everything back",
    )?;
    println!(
        "Locked {} files and {} folders into {}.",
        files,
        folders,
        root.display()
    );
    crate::vaults::remember(&root);
    Ok(Outcome::Locked {
        files,
        folders,
        vault: root,
    })
}

fn move_files(vault: &mut Vault, mut journal: Journal, source: &Path) -> Result<(usize, usize)> {
    vault.ensure_storage(&DirId::ROOT)?;
    let mut counts = (0, 0);
    if source.exists() {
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
            if !journal.state.done.contains(rel) {
                lock_file(vault, &mut journal, &ids[parent], name, &src, rel)?;
            }
            fsutil::remove_file(&src)?;
            crash_point();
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

/// Encrypts one file into the vault and verifies the copy. The original
/// is left for the caller to delete.
fn lock_file(
    vault: &mut Vault,
    journal: &mut Journal,
    dir: &DirId,
    name: &str,
    src: &Path,
    rel: &str,
) -> Result<()> {
    let target = vault.target(dir, name, Kind::File);
    if let Some((side, encrypted)) = &target.long_name {
        fsutil::write_atomic(side, encrypted.as_bytes())?;
    }
    let tmp = fsutil::with_suffix(&target.path, TMP_SUFFIX);

    let expected = {
        let mut input = File::open(src).with_context(|| format!("can't read {}", src.display()))?;
        let modified = input.metadata()?.modified().ok();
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
            "the encrypted copy of {} didn't read back the same (was it changed while \
             locking?); the original is untouched",
            src.display()
        );
    }
    crash_point();

    fs::rename(&tmp, &target.path)
        .with_context(|| format!("can't write {}", target.path.display()))?;
    if let Some(parent) = target.path.parent() {
        fsutil::sync_dir(parent)?;
    }
    crash_point();
    journal.append(Record::File(rel.to_string()))?;
    Ok(())
}

/// Deletes `.tmp` files and `.name` files with no entry, left in the vault
/// by interrupted writes.
fn remove_temporary_files(vault: &Vault) -> Result<()> {
    for dir in vault.all_storage_dirs()? {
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

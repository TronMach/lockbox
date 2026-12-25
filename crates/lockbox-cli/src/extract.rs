//! `lockbox unlock --extract`: decrypts a vault back into a plain folder,
//! then deletes the vault.
//!
//! For each file: decrypt it to `<name>.lockbox-tmp`, flush it, read it
//! back and compare its hash with the decrypted stream's (which, read to
//! the end, proves every chunk authentic), rename it into place, record it
//! in the journal, and only then delete the vault's copy. If the process
//! stops, running the same command again finishes the job.
//!
//! It also rolls back an unfinished lock: the files already in the vault go
//! back to the original folder, beside the ones the lock hadn't reached.
//!
//! A vault that holds one locked file puts that file back where it was (or
//! at `--to`, which is then the file's new path).

use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use lockbox_core::DirId;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::fsutil::{self, crash_point};
use crate::journal::{self, Journal, Operation, Record};
use crate::vault::{self, Entry, Kind, Vault};
use crate::{lock, prompt};

/// Suffix of a file being written in the unlocked folder.
pub const PART_SUFFIX: &str = ".lockbox-tmp";

#[derive(Default)]
struct Counts {
    files: usize,
    folders: usize,
}

pub fn run(path: &Path, to: Option<&Path>) -> Result<()> {
    let root = match vault::resolve(path) {
        Ok(root) => root,
        Err(e) => {
            // An unlock that stopped after deleting the header had already
            // moved every file out; only its journal is left.
            let abs = fsutil::absolute(path)?;
            for candidate in [Some(abs.clone()), vault::default_vault_for(&abs).ok()]
                .into_iter()
                .flatten()
            {
                if let Some(files) = vault::leftover(&candidate)?
                    && (files.is_empty() || files.iter().any(|f| f.ends_with(vault::JOURNAL_FILE)))
                {
                    vault::remove_leftover(&candidate, &files)?;
                    crate::vaults::forget(&candidate);
                    println!(
                        "That vault was already unlocked; removed what was left of it at {}.",
                        candidate.display()
                    );
                    return Ok(());
                }
            }
            return Err(e);
        }
    };
    let to = to.map(fsutil::absolute).transpose()?;
    if let Some(to) = &to
        && fsutil::is_really_within(to, &root)
    {
        // The vault is deleted at the end, and the files with it.
        bail!(
            "{} is inside the vault, which unlocking removes; nothing was changed. Choose \
             another place with --to",
            to.display()
        );
    }
    if lockbox_mount::is_mounted(&root) {
        bail!(
            "{} is open as a drive; lock it first with `lockbox lock`, then extract it",
            root.display()
        );
    }

    let password = prompt::password()?;
    let mut vault = Vault::open(&root, password.as_bytes())?;
    drop(password);
    if !finish_saves(&vault) {
        // Going on would put an older version of the file in the folder and
        // then delete the vault, with the newest version in it.
        bail!(
            "a save of a file isn't finished (see above), so nothing was unlocked. If the \
             drive is full or another program is using the vault, fix that and run the \
             command again. If the save is damaged, move its .redo file out of the vault's \
             \"t\" folder to go back to the version of the file before it"
        );
    }
    let state = journal::read(&root, vault.key())?.unwrap_or_default();
    // Once every file is out (`cleanup`), the info file may be gone already.
    let is_file = !state.cleanup && vault.read_original()?.is_file;
    if is_file && state.operation.is_none() && vault.list(&DirId::ROOT)?.is_empty() {
        bail!(
            "the file this vault was made for is missing from it; the vault was kept. Look for \
             a backup of {}",
            root.display()
        );
    }

    let check_to = |p: &Path| -> Result<()> {
        match &to {
            Some(t) if !fsutil::same_path(t, p) => bail!(
                "this vault has an unfinished operation for {}; run the command again without \
                 --to to finish it first",
                p.display()
            ),
            _ => Ok(()),
        }
    };
    // An unlock that can't finish where it started (that drive is full, gone
    // or never existed on this PC) can go on somewhere else: what it already
    // unlocked stays where it is, and the rest is still in the vault.
    let elsewhere = match (&state.operation, &to) {
        (Some(Operation::Extract(p)), Some(t)) if !state.cleanup && !fsutil::same_path(t, p) => {
            eprintln!(
                "An unlock into {} stopped partway. What it unlocked stays there; the rest \
                 goes to {}.",
                p.display(),
                t.display()
            );
            true
        }
        _ => false,
    };
    let (target, start) = match &state.operation {
        operation if operation.is_none() || elsewhere => {
            let target = match to {
                Some(t) => t,
                None => vault.read_info()?,
            };
            // A crashed mount can leave a link folder where the files go.
            lockbox_mount::remove_stale_mount_point(&target)?;
            if is_file && target.exists() {
                bail!(
                    "{} already exists; nothing was changed. Choose another place with --to",
                    target.display()
                );
            }
            if target.exists() {
                let empty = target.is_dir() && fs::read_dir(&target)?.next().is_none();
                if !empty {
                    bail!(
                        "{} already exists and isn't empty; nothing was changed. Choose \
                         another place with --to",
                        target.display()
                    );
                }
            }
            (target, true)
        }
        Some(Operation::Lock(p)) => {
            check_to(p)?;
            eprintln!(
                "Rolling back an unfinished lock: putting the files back in {}.",
                p.display()
            );
            (p.clone(), true)
        }
        Some(Operation::Extract(p)) => {
            check_to(p)?;
            eprintln!("Finishing an interrupted unlock into {}.", p.display());
            (p.clone(), false)
        }
        None => unreachable!("handled above"),
    };
    if start {
        // Before the journal says so: until then the vault is unchanged and
        // still opens as a drive.
        let folder = if is_file {
            target.parent()
        } else {
            Some(&*target)
        };
        if let Some(folder) = folder {
            fs::create_dir_all(folder).with_context(|| {
                format!(
                    "can't create {}; nothing was changed. Choose another place with --to",
                    folder.display()
                )
            })?;
        }
    }

    let mut journal = Journal::open(&root, vault.key())?;
    if start {
        journal.append(Record::Extract(target.clone()))?;
    }
    let counts = extract_all(&mut vault, &mut journal, &target, is_file).context(
        "the unlock stopped partway. Every file is either in the vault or verified in the \
         unlocked folder. Fix the problem and run the same command again to finish",
    )?;
    remove_vault(&vault.root, journal)?;
    crate::vaults::forget(&root);
    match counts {
        Some(_) if is_file => println!("Unlocked {} and removed the vault.", target.display()),
        Some(c) => println!(
            "Unlocked {} files and {} folders into {} and removed the vault.",
            c.files,
            c.folders,
            target.display()
        ),
        None => println!(
            "Finished unlocking into {} and removed the vault.",
            target.display()
        ),
    }
    Ok(())
}

/// Moves every file out. `None` if an earlier run already had.
fn extract_all(
    vault: &mut Vault,
    journal: &mut Journal,
    target: &Path,
    is_file: bool,
) -> Result<Option<Counts>> {
    let mut counts = Counts::default();
    if journal.state.cleanup {
        return Ok(None);
    }
    // A verified copy whose last rename a pulled drive undid is still a file.
    for dir in vault.all_storage_dirs()? {
        lock::put_whole_copies_in_place(vault, &dir)?;
    }
    if is_file {
        extract_single(vault, journal, target, &mut counts)?;
    } else {
        fs::create_dir_all(target).with_context(|| format!("can't create {}", target.display()))?;
        crash_point();
        extract_folder(vault, journal, &DirId::ROOT, target, "", &mut counts)?;
    }

    // Every file is out. Check nothing was missed before deleting the vault.
    for dir in vault.all_storage_dirs()? {
        for item in fs::read_dir(&dir)? {
            let name = item?.file_name().to_string_lossy().into_owned();
            let ignorable = name.ends_with(vault::FOLDER_SUFFIX)
                || name.ends_with(vault::LONG_NAME_SUFFIX)
                || name.ends_with(vault::TMP_SUFFIX);
            if !ignorable {
                bail!(
                    "the vault still holds a file that no folder points to ({}); the vault \
                     was kept. Run `lockbox verify`",
                    dir.join(name).display()
                );
            }
        }
    }
    journal.append(Record::Cleanup)?;
    Ok(Some(counts))
}

/// A vault that holds one file: puts it at `target`. The vault's top
/// folder has just that file, or nothing once an earlier run moved it.
fn extract_single(
    vault: &mut Vault,
    journal: &mut Journal,
    target: &Path,
    counts: &mut Counts,
) -> Result<()> {
    let entries = vault.list(&DirId::ROOT)?;
    if entries.len() > 1 || entries.iter().any(|e| e.kind != Kind::File) {
        bail!("this vault should hold one file but holds more; run `lockbox verify`");
    }
    let Some(entry) = entries.first() else {
        return Ok(());
    };
    let name = entry
        .name
        .as_ref()
        .map_err(|why| anyhow!("the vault's file is damaged: {why}. Run `lockbox verify`"))?;
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).with_context(|| format!("can't create {}", parent.display()))?;
    }
    let rel = name.clone();
    extract_file(vault, journal, entry, target, &rel)?;
    counts.files += 1;
    Ok(())
}

fn extract_folder(
    vault: &mut Vault,
    journal: &mut Journal,
    dir: &DirId,
    out_dir: &Path,
    rel: &str,
    counts: &mut Counts,
) -> Result<()> {
    for entry in vault.list(dir)? {
        let name = entry.name.as_ref().map_err(|why| {
            anyhow!(
                "an entry in the vault's folder \"{}\" is damaged: {why}. Run `lockbox verify`",
                if rel.is_empty() { "(top)" } else { rel }
            )
        })?;
        vault::check_plain_name(name)?;
        let child_rel = if rel.is_empty() {
            name.clone()
        } else {
            format!("{rel}/{name}")
        };
        let out = out_dir.join(name);
        match entry.kind {
            Kind::Folder => {
                let id = vault.read_folder_id(&entry.path)?;
                if !out.is_dir() {
                    fs::create_dir(&out)
                        .with_context(|| format!("can't create {}", out.display()))?;
                    crash_point();
                }
                counts.folders += 1;
                extract_folder(vault, journal, &id, &out, &child_rel, counts)?;
            }
            Kind::File => {
                extract_file(vault, journal, &entry, &out, &child_rel)?;
                counts.files += 1;
            }
        }
    }
    Ok(())
}

fn extract_file(
    vault: &Vault,
    journal: &mut Journal,
    entry: &Entry,
    out: &Path,
    rel: &str,
) -> Result<()> {
    if out.exists() {
        // Written out by an earlier run, the original of a file whose lock
        // was interrupted after its copy was verified, or a file someone put
        // here: keep it, and drop the vault's copy only if it's the same. The
        // journal's word isn't enough: a drive that was pulled out (or a
        // power cut) can leave the file empty or half written.
        let (in_vault, _) = vault::hash_encrypted(vault.key(), &entry.path)?;
        let existing = if out.is_file() {
            Some(vault::hash_plain(out)?)
        } else {
            None
        };
        if existing != Some(in_vault) {
            bail!(
                "{} already exists and differs from the vault's copy; nothing was \
                 overwritten. Move it away and run the command again",
                out.display()
            );
        }
        journal.append(Record::File(rel.to_string()))?;
        return remove_entry(entry);
    }

    let part = fsutil::with_suffix(out, PART_SUFFIX);
    let written = (|| -> Result<[u8; 32]> {
        let modified = fs::metadata(&entry.path)?.modified().ok();
        let mut reader = vault::open_encrypted(vault.key(), &entry.path)?;
        let file =
            File::create(&part).with_context(|| format!("can't write {}", part.display()))?;
        let mut writer = BufWriter::with_capacity(vault::COPY_BUF, file);
        let mut hasher = Sha256::new();
        let mut buf = Zeroizing::new(vec![0u8; vault::COPY_BUF]);
        loop {
            let n = reader
                .read(&mut buf)
                .with_context(|| format!("{} is damaged", entry.path.display()))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            writer.write_all(&buf[..n])?;
        }
        let file = writer
            .into_inner()
            .map_err(|e| anyhow!("can't write {}: {}", part.display(), e.error()))?;
        if let Some(time) = modified {
            file.set_modified(time)?;
        }
        file.sync_all()?;
        Ok(<[u8; 32]>::from(hasher.finalize()))
    })();
    let expected = match written {
        Ok(hash) => hash,
        Err(e) => {
            // Don't leave part of a damaged file behind.
            fsutil::remove_file(&part)?;
            return Err(e);
        }
    };
    crash_point();

    if vault::hash_plain(&part)? != expected {
        fsutil::remove_file(&part)?;
        bail!(
            "{} didn't read back the same after writing; the vault's copy is untouched",
            out.display()
        );
    }
    crash_point();
    fsutil::replace(&part, out).with_context(|| format!("can't write {}", out.display()))?;
    crash_point();
    journal.append(Record::File(rel.to_string()))?;
    remove_entry(entry)
}

fn remove_entry(entry: &Entry) -> Result<()> {
    fsutil::remove_file(&entry.path)?;
    crash_point();
    if let Some(side) = &entry.long_name {
        fsutil::remove_file(side)?;
        crash_point();
    }
    Ok(())
}

/// Deletes the vault once every file is out. The header goes last but one:
/// until then the vault still opens; after it, only the journal is left,
/// which the next `unlock` clears away.
fn remove_vault(root: &Path, journal: Journal) -> Result<()> {
    let dirs = root.join(vault::DIRS);
    if dirs.exists() {
        fs::remove_dir_all(&dirs).with_context(|| format!("can't remove {}", dirs.display()))?;
        crash_point();
    }
    let tables = lockbox_vault::updates::tables_dir(root);
    if tables.exists() {
        fs::remove_dir_all(&tables)
            .with_context(|| format!("can't remove {}", tables.display()))?;
        crash_point();
    }
    fsutil::remove_file(&root.join(vault::INFO_FILE))?;
    crash_point();
    fsutil::remove_file(&root.join(vault::HEADER_FILE))?;
    fsutil::sync_dir(root)?;
    crash_point();
    journal.finish(root)?;
    for leftover in ["info.tmp", "vault.lockbox.tmp"] {
        fsutil::remove_file(&root.join(leftover))?;
    }
    if let Err(e) = fs::remove_dir(root) {
        eprintln!(
            "Note: couldn't remove the empty vault folder {}: {e}",
            root.display()
        );
    }
    Ok(())
}

/// Finishes the saves of big files a crash stopped partway, so every file
/// reads as its last saved version. Returns whether none is left
/// unfinished. Only while the vault isn't open.
pub fn finish_saves(vault: &Vault) -> bool {
    let done = lockbox_vault::updates::recover(&vault.root, vault.key());
    if done.finished > 0 {
        eprintln!(
            "Finished {} save(s) that an earlier crash stopped partway.",
            done.finished
        );
    }
    for problem in &done.problems {
        eprintln!("Warning: {problem}");
    }
    done.problems.is_empty()
}

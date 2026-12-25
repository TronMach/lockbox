//! `lockbox verify`: reads every name and every chunk of a vault and
//! reports anything damaged.

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use anyhow::Result;
use lockbox_core::DirId;

use crate::journal::{self, Operation};
use crate::prompt;
use crate::vault::{self, Kind, Vault};

/// What `verify` found.
#[derive(Debug, Default)]
pub struct Report {
    pub files: usize,
    pub folders: usize,
    pub bytes: u64,
    pub problems: Vec<String>,
    pub notes: Vec<String>,
}

pub fn run(path: &Path) -> Result<bool> {
    let root = vault::resolve(path)?;
    let password = prompt::password()?;
    let mut vault = Vault::open(&root, password.as_bytes())?;
    drop(password);
    // While it's open as a drive, the drive finishes them.
    if !lockbox_mount::is_mounted(&root) {
        crate::extract::finish_saves(&vault);
    }
    let report = check(&mut vault)?;

    for note in &report.notes {
        println!("Note: {note}");
    }
    for problem in &report.problems {
        println!("Damaged: {problem}");
    }
    println!(
        "Checked {} files ({} bytes) in {} folders.",
        report.files,
        report.bytes,
        report.folders + 1
    );
    if report.problems.is_empty() {
        println!("Everything decrypted and authenticated.");
        Ok(true)
    } else {
        println!("{} problems found.", report.problems.len());
        Ok(false)
    }
}

/// Checks the whole vault.
pub fn check(vault: &mut Vault) -> Result<Report> {
    let mut report = Report::default();

    match journal::read(&vault.root, vault.key()) {
        Ok(Some(state)) => match state.operation {
            Some(Operation::Lock(p)) => report.notes.push(format!(
                "a lock of {} is unfinished; run `lockbox lock` on it again to finish",
                p.display()
            )),
            Some(Operation::Extract(p)) => report.notes.push(format!(
                "an unlock into {} is unfinished; run `lockbox unlock --extract` again to \
                 finish",
                p.display()
            )),
            None => {}
        },
        Ok(None) => {}
        Err(e) => report.problems.push(format!("journal: {e}")),
    }
    match vault.read_original() {
        // An unfinished lock or unlock can have the file outside the vault.
        Ok(original) if original.is_file && !vault.root.join(vault::JOURNAL_FILE).exists() => {
            if vault.list(&DirId::ROOT).is_ok_and(|e| e.is_empty()) {
                report
                    .problems
                    .push("the file this vault was made for is missing from it".to_string());
            }
        }
        Ok(_) => {}
        Err(e) => report.problems.push(format!("info file: {e:#}")),
    }

    let mut reached = HashSet::new();
    let mut stack = vec![(DirId::ROOT, String::new())];
    while let Some((dir, rel)) = stack.pop() {
        let shown = if rel.is_empty() {
            "(top folder)".to_string()
        } else {
            rel.clone()
        };
        reached.insert(vault.storage_dir(&dir));
        let entries = match vault.list(&dir) {
            Ok(entries) => entries,
            Err(e) => {
                report.problems.push(format!("{shown}: {e:#}"));
                continue;
            }
        };
        for entry in entries {
            let stored = entry
                .path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let name = match &entry.name {
                Ok(name) => name.clone(),
                Err(why) => {
                    report.problems.push(format!("{shown}/{stored}: {why}"));
                    continue;
                }
            };
            let child = if rel.is_empty() {
                name
            } else {
                format!("{rel}/{name}")
            };
            match entry.kind {
                Kind::Folder => match vault.read_folder_id(&entry.path) {
                    Ok(id) => {
                        report.folders += 1;
                        stack.push((id, child));
                    }
                    Err(e) => report.problems.push(format!("{child}/ (folder): {e:#}")),
                },
                Kind::File => match vault::hash_encrypted(vault.key(), &entry.path) {
                    Ok((_, len)) => {
                        report.files += 1;
                        report.bytes += len;
                    }
                    Err(e) => report.problems.push(format!("{child}: {e:#}")),
                },
            }
        }
    }

    let mut unreached = 0;
    let mut unreached_empty = 0;
    let mut temporary = 0;
    for dir in vault.all_storage_dirs()? {
        let mut entries = 0;
        for item in fs::read_dir(&dir)? {
            let name = item?.file_name().to_string_lossy().into_owned();
            if name.ends_with(vault::TMP_SUFFIX) {
                temporary += 1;
            } else if !name.ends_with(vault::LONG_NAME_SUFFIX) {
                entries += 1;
            }
        }
        if !reached.contains(&dir) {
            // A folder deleted (or created) when the PC stopped, between
            // its entry and its empty storage folder, loses nothing.
            if entries == 0 {
                unreached_empty += 1;
            } else {
                unreached += 1;
            }
        }
    }
    if unreached_empty > 0 {
        report.notes.push(format!(
            "{unreached_empty} empty vault folders aren't used by any folder (left by an \
             interrupted delete or create; harmless)"
        ));
    }
    if unreached > 0 {
        report.problems.push(format!(
            "{unreached} vault folders aren't reachable from the top folder (a folder entry \
             may be missing)"
        ));
    }
    if temporary > 0 {
        report.notes.push(format!(
            "{temporary} temporary files left by an interrupted write (harmless)"
        ));
    }
    Ok(report)
}

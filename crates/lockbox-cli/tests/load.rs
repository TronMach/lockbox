//! Kill loop under load (milestone 6, Windows only): open a vault with
//! `lockbox unlock`, rewrite many small files and a few large ones from
//! several threads at once, kill `lockbox` at a random moment, then check
//! with `lockbox verify` and by opening it again that every file is its
//! last saved version or the one being written when the kill came, never
//! a mix, and that nothing saved was lost. Repeated many times.
//!
//! Ignored by default (a few minutes); the load job in CI runs it with
//! `cargo test --release -p lockbox-cli --test load -- --ignored`.
//! `LOCKBOX_KILL_ROUNDS` sets the number of rounds (default 12).
//!
//! Needs WinFsp; skipped without it unless `LOCKBOX_REQUIRE_WINFSP` is set.
#![cfg(windows)]

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::*;

fn winfsp_available() -> bool {
    if lockbox_mount::winfsp_install_dir().is_some() {
        return true;
    }
    assert!(
        std::env::var_os("LOCKBOX_REQUIRE_WINFSP").is_none(),
        "LOCKBOX_REQUIRE_WINFSP is set but WinFsp isn't installed"
    );
    eprintln!("WinFsp isn't installed; skipping the kill loop");
    false
}

/// Opens `vault` in the background; the mount records each step it takes
/// in `trace` (see `lockbox_mount`'s trace module).
fn unlock(env: &Env, vault: &str, trace: &Path) -> (std::process::Child, PathBuf) {
    let mut child = env
        .command()
        // At the folder, as before milestone 7 made a drive letter the
        // default: the round checks below use the folder's paths.
        .args(["unlock", vault, "--at-folder"])
        .env("LOCKBOX_TRACE", trace)
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{PASSWORD}\n").as_bytes())
        .unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    if line.is_empty() {
        let out = child.wait_with_output().unwrap();
        panic!(
            "unlock exited without mounting: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    (child, PathBuf::from(line.trim()))
}

fn wait_until_gone(path: &Path) {
    let start = Instant::now();
    while path.exists() {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "{} is still there",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// What each file may hold: its last saved version, and the one being
/// written (if a write had started and not finished when the kill came).
#[derive(Clone)]
struct Versions {
    saved: Vec<u8>,
    writing: Option<Vec<u8>>,
    /// Every version written, for the message if a check fails: round,
    /// how it was written, a hash of the bytes, the length, and whether
    /// the write returned success.
    history: Vec<(u64, &'static str, u64, usize, &'static str)>,
}

fn hash(data: &[u8]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    data.hash(&mut h);
    h.finish()
}

const SMALL_FILES: usize = 120;
const LARGE_FILES: usize = 3;
const LARGE: usize = 12 << 20;

fn rel_name(i: usize) -> String {
    if i < LARGE_FILES {
        format!("large/{i}.bin")
    } else {
        format!("small/{}/{i}.dat", i % 7)
    }
}

/// Number of `.tmp` files in the vault folder.
fn temporary_files(root: &Path) -> usize {
    let mut n = 0;
    for item in fs::read_dir(root).unwrap() {
        let item = item.unwrap();
        if item.file_type().unwrap().is_dir() {
            n += temporary_files(&item.path());
        } else if item.file_name().to_string_lossy().ends_with(".tmp") {
            n += 1;
        }
    }
    n
}

#[test]
#[ignore = "several minutes; run by the load job"]
fn killing_lockbox_under_load_keeps_old_or_new_versions() {
    if !winfsp_available() {
        return;
    }
    let rounds: u64 = std::env::var("LOCKBOX_KILL_ROUNDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(12);
    let env = Env::new();
    let folder = env.path("Busy");
    let mut model: BTreeMap<usize, Versions> = BTreeMap::new();
    for i in 0..SMALL_FILES + LARGE_FILES {
        let path = folder.join(rel_name(i));
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let len = if i < LARGE_FILES { LARGE } else { 1 + i * 997 };
        let data = noise(len, i as u64);
        fs::write(&path, &data).unwrap();
        model.insert(
            i,
            Versions {
                history: vec![(
                    0,
                    "made before locking",
                    hash(&data),
                    data.len(),
                    "returned success",
                )],
                saved: data,
                writing: None,
            },
        );
    }
    ok(&env.lock(&folder, "key.txt"));
    let vault_dir = env.path("Busy.lockbox");
    let v = vault_dir.to_str().unwrap().to_string();

    let mut seed = 0x1234_5678_9ABC_DEF1u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };

    let mut last_stderr = String::new();
    for round in 0..rounds {
        let (mut child, shown) = unlock(&env, &v, &env.path(&format!("trace-{round}.txt")));
        assert_eq!(shown, folder);
        // A fresh mount clears what the last kill left.
        assert_eq!(
            temporary_files(&vault_dir),
            0,
            "round {round}: leftovers after remount"
        );

        // Every file is its saved version or the one that was being written.
        for (i, versions) in model.iter_mut() {
            let now = fs::read(folder.join(rel_name(*i)))
                .unwrap_or_else(|e| panic!("round {round}: {}: {e}", rel_name(*i)));
            if now == versions.saved {
            } else if versions.writing.as_ref() == Some(&now) {
                versions.saved = now;
            } else {
                let h = hash(&now);
                let history: Vec<String> = versions
                    .history
                    .iter()
                    .rev()
                    .take(8)
                    .map(|(r, how, vh, len, outcome)| {
                        format!(
                            "  round {r}, {how}, {len} bytes, {outcome}{}",
                            if *vh == h {
                                "  <- what the file holds"
                            } else {
                                ""
                            }
                        )
                    })
                    .collect();
                // What the last two mounts did with this file (and its
                // save-by-rename copy), from their traces.
                let stem = format!("\"{i}.");
                let mut steps = Vec::new();
                for name in [
                    format!("trace-{}.txt", round.saturating_sub(1)),
                    format!("trace-{}-tidy.txt", round.saturating_sub(1)),
                ] {
                    let text = fs::read_to_string(env.path(&name)).unwrap_or_default();
                    let lines: Vec<&str> = text.lines().filter(|l| l.contains(&stem)).collect();
                    steps.push(format!("{name}:"));
                    steps.extend(lines.iter().rev().take(80).rev().map(|l| format!("  {l}")));
                }
                panic!(
                    "round {round}: {} is neither its saved nor its new version ({} bytes); \
                     its versions, newest first:\n{}\nwhat the killed mount said:\n{}\n\
                     what the mounts did with it:\n{}",
                    rel_name(*i),
                    now.len(),
                    history.join("\n"),
                    last_stderr,
                    steps.join("\n")
                );
            }
            versions.writing = None;
        }

        // Four writers, each rewriting its share of the files in a loop
        // until the mount goes away under it.
        let shared = Arc::new(Mutex::new(model.clone()));
        // Set just before the kill. Windows can't fail a close, so a close
        // whose save the kill cut short still returns success; only a write
        // that returned before this was set is known to be saved.
        let killing = Arc::new(AtomicBool::new(false));
        let mut writers = Vec::new();
        for w in 0..4usize {
            let shared = shared.clone();
            let killing = killing.clone();
            let folder = folder.clone();
            let mut s = next() | 1;
            writers.push(std::thread::spawn(move || {
                let mut rng = move || {
                    s ^= s << 13;
                    s ^= s >> 7;
                    s ^= s << 17;
                    s
                };
                loop {
                    // Each file has one writer: two programs writing one
                    // file at once may leave a mix of both, on any disk.
                    let i = if w == 0 {
                        (rng() % LARGE_FILES as u64) as usize
                    } else {
                        let share = SMALL_FILES / 3;
                        LARGE_FILES + (w - 1) * share + (rng() % share as u64) as usize
                    };
                    let len = if i < LARGE_FILES {
                        LARGE / 2 + (rng() as usize % LARGE)
                    } else {
                        (rng() % 300_000) as usize
                    };
                    let data = noise(len, rng());
                    let in_place = rng() % 2 == 0;
                    let how = if in_place {
                        "in place"
                    } else {
                        "save by rename"
                    };
                    shared.lock().unwrap().get_mut(&i).unwrap().writing = Some(data.clone());
                    let path = folder.join(rel_name(i));
                    // Half the time in place, half the way editors save.
                    let result = if in_place {
                        fs::write(&path, &data)
                    } else {
                        let tmp = path.with_extension("saving");
                        fs::write(&tmp, &data).and_then(|_| fs::rename(&tmp, &path))
                    };
                    let after_kill = killing.load(Ordering::SeqCst);
                    let mut m = shared.lock().unwrap();
                    let v = m.get_mut(&i).unwrap();
                    let outcome = match (&result, after_kill) {
                        (Ok(()), false) => "returned success",
                        (Ok(()), true) => "returned success after the kill",
                        (Err(_), _) => "failed or cut off",
                    };
                    v.history
                        .push((round, how, hash(&data), data.len(), outcome));
                    match result {
                        Ok(()) if !after_kill => {
                            v.saved = data;
                            v.writing = None;
                        }
                        // The mount went away: this one may or may not
                        // have been saved (it stays as `writing`).
                        _ => return,
                    }
                }
            }));
        }

        std::thread::sleep(Duration::from_millis(200 + next() % 1500));
        killing.store(true, Ordering::SeqCst);
        child.kill().unwrap();
        child.wait().unwrap();
        last_stderr.clear();
        if let Some(mut err) = child.stderr.take() {
            use std::io::Read;
            let _ = err.read_to_string(&mut last_stderr);
        }
        for line in last_stderr.lines().filter(|l| l.contains("couldn't")) {
            println!("round {round}: the mount said: {line}");
        }
        for writer in writers {
            writer.join().unwrap();
        }
        model = Arc::try_unwrap(shared)
            .unwrap_or_else(|_| panic!("writers still hold the model"))
            .into_inner()
            .unwrap();
        // An interrupted save-by-rename leaves a `.saving` file in the
        // vault; it's a file like any other, so drop it from the check by
        // deleting it after the next mount.
        ok(&env.run(&["verify", &v], &format!("{PASSWORD}\n")));
        let pending = model.values().filter(|m| m.writing.is_some()).count();
        println!("round {round}: killed with {pending} write(s) in flight");

        // Drop any half-done save-by-rename copies on the next mount.
        let (mut child, _) = unlock(&env, &v, &env.path(&format!("trace-{round}-tidy.txt")));
        for i in model.keys() {
            let saving = folder.join(rel_name(*i)).with_extension("saving");
            let _ = fs::remove_file(saving);
        }
        ok(&env.run(&["lock", &v], ""));
        let start = Instant::now();
        while child.try_wait().unwrap().is_none() {
            assert!(
                start.elapsed() < Duration::from_secs(60),
                "unlock didn't exit"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        wait_until_gone(&folder);
    }

    // Finally everything comes out intact.
    ok(&env.run(&["unlock", "--extract", &v], &format!("{PASSWORD}\n")));
    for (i, versions) in &model {
        let now = fs::read(folder.join(rel_name(*i))).unwrap();
        assert!(
            now == versions.saved || versions.writing.as_ref() == Some(&now),
            "{} after extract",
            rel_name(*i)
        );
    }
}

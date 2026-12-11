//! How long saving takes, by file size (milestone 6). Every save writes a
//! whole new encrypted copy and reads it back (see `draft.rs`), so changing
//! one byte of a big file costs about as much as writing it all again.
//!
//! Ignored by default: run with
//! `cargo test --release -p lockbox-mount --test save_cost -- --ignored --nocapture`.
//! The load job in CI runs it and prints the table. The bound at the end
//! only catches a save that became far slower than this design allows.

mod common;

use std::time::{Duration, Instant};

use lockbox_vault::vault::Kind;

#[test]
#[ignore = "timing; run by the load job"]
fn save_cost_by_file_size() {
    let dir = tempfile::tempdir().unwrap();
    let tv = common::build(dir.path());
    let (fs, _) = common::open(&tv.root);
    println!("size     | write+save   | 1-byte change saved | MB/s for the change");
    for mib in [1u64, 16, 64, 256] {
        let name = format!("f{mib}.bin");
        let data = common::noise((mib << 20) as usize, mib);

        let start = Instant::now();
        let state = fs.create(&name, Kind::File).unwrap();
        for (i, piece) in data.chunks(1 << 20).enumerate() {
            fs.write(&state, Some((i as u64) << 20), piece, false)
                .unwrap();
        }
        fs.close(&state);
        let first = start.elapsed();

        // The worst case for this design: one byte in the middle.
        let start = Instant::now();
        let state = fs.open_handle(&name).unwrap();
        fs.write(&state, Some((mib << 20) / 2), b"x", false)
            .unwrap();
        fs.close(&state);
        let change = start.elapsed();

        let rate = mib as f64 * 1.048_576 / change.as_secs_f64();
        println!("{mib:>4} MiB | {first:>12.2?} | {change:>19.2?} | {rate:>8.0}");
        // Far below what any disk this runs on does; a failure here means
        // a save started doing much more work than one copy and a read-back.
        assert!(
            change < Duration::from_secs(mib.max(4) / 2),
            "saving a one-byte change to {mib} MiB took {change:?}"
        );
    }
}

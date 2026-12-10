//! `lockbox` command-line tool. Milestone 3 adds the commands
//! (`lock`, `unlock --extract`, `passwd`, `recover`, `verify`).

fn main() {
    println!(
        "lockbox {} (vault format {}): no commands yet",
        env!("CARGO_PKG_VERSION"),
        lockbox_core::FORMAT_VERSION
    );
}

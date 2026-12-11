//! A Lockbox vault on disk: where its header, folders and files live, and
//! the file system helpers that write them safely.
//!
//! `lockbox-core` turns bytes into encrypted bytes; this crate decides where
//! those bytes go. The command-line tool and the mount both use it, so they
//! read and write one layout (see [`vault`]).

pub mod fsutil;
pub mod vault;

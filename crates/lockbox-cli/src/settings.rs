//! The settings file: Argon2id settings for new passwords.
//!
//! Each vault header stores its own Argon2id settings, so a vault opens
//! without this file. The file only remembers this PC's calibration, so new
//! vaults and new passwords don't measure again every time.

use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use lockbox_core::KdfParams;

use crate::fsutil;

const FILE_NAME: &str = "settings.txt";

/// How long one password check should take on this PC.
pub const TARGET: Duration = Duration::from_secs(1);

/// The folder for Lockbox's settings: `LOCKBOX_CONFIG_DIR` if set, else
/// `%APPDATA%\Lockbox` on Windows and `~/.config/lockbox` elsewhere.
pub fn config_dir() -> Result<PathBuf> {
    if let Some(dir) = std::env::var_os("LOCKBOX_CONFIG_DIR") {
        return Ok(PathBuf::from(dir));
    }
    #[cfg(windows)]
    {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            return Ok(PathBuf::from(appdata).join("Lockbox"));
        }
    }
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        return Ok(PathBuf::from(xdg).join("lockbox"));
    }
    if let Some(home) = std::env::var_os("HOME") {
        return Ok(PathBuf::from(home).join(".config").join("lockbox"));
    }
    bail!("can't find a folder for Lockbox's settings; set LOCKBOX_CONFIG_DIR")
}

/// Parses the settings file's `key=value` lines.
pub fn parse(text: &str) -> Result<KdfParams> {
    let mut memory = None;
    let mut iterations = None;
    let mut parallelism = None;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            bail!("settings line without '=': {line}");
        };
        let value: u32 = value
            .trim()
            .parse()
            .with_context(|| format!("not a number in settings: {line}"))?;
        match key.trim() {
            "kdf_memory_kib" => memory = Some(value),
            "kdf_iterations" => iterations = Some(value),
            "kdf_parallelism" => parallelism = Some(value),
            _ => {}
        }
    }
    let (Some(memory_kib), Some(iterations), Some(parallelism)) = (memory, iterations, parallelism)
    else {
        bail!("settings file is missing an Argon2id setting");
    };
    let params = KdfParams {
        memory_kib,
        iterations,
        parallelism,
    };
    params
        .validate()
        .context("Argon2id settings in the settings file are out of range")?;
    Ok(params)
}

/// The settings file's text for `params`.
pub fn format(params: &KdfParams) -> String {
    format!(
        "# Lockbox settings. Argon2id settings for new vaults and new passwords,\n\
         # measured on this PC. Each vault keeps its own copy in its header.\n\
         kdf_memory_kib={}\nkdf_iterations={}\nkdf_parallelism={}\n",
        params.memory_kib, params.iterations, params.parallelism
    )
}

/// Argon2id settings for a new password: the saved calibration, or a new
/// one (about one second on this PC, at most 1 GiB) saved for next time.
pub fn kdf_for_new_password() -> Result<KdfParams> {
    let path = config_dir()?.join(FILE_NAME);
    match fs::read_to_string(&path) {
        Ok(text) => return parse(&text).with_context(|| format!("in {}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("can't read {}", path.display())),
    }
    eprintln!("Measuring this PC so a password check takes about a second (first run only)...");
    let params = KdfParams::calibrate(TARGET, KdfParams::DEFAULT_CALIBRATION_MEMORY_KIB)
        .context("can't measure Argon2id on this PC")?;
    eprintln!(
        "Using Argon2id with {} MiB, {} passes, {} lanes.",
        params.memory_kib / 1024,
        params.iterations,
        params.parallelism
    );
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).with_context(|| format!("can't create {}", dir.display()))?;
    }
    fsutil::write_atomic(&path, format(&params).as_bytes())?;
    Ok(params)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let params = KdfParams::MINIMUM;
        assert_eq!(parse(&format(&params)).unwrap(), params);
    }

    #[test]
    fn refuses_weak_or_incomplete_settings() {
        assert!(parse("kdf_memory_kib=1024\nkdf_iterations=1\nkdf_parallelism=1\n").is_err());
        assert!(parse("kdf_memory_kib=65536\n").is_err());
        assert!(parse("kdf_memory_kib=lots\n").is_err());
    }
}

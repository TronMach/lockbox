//! Updates: which version this is, what a release's `latest.txt` says, and
//! where its setup comes from. No Windows code (the downloads and the
//! install are in `win`).
//!
//! Each GitHub release of Lockbox carries a `latest.txt` beside its setup:
//!
//! ```text
//! version=0.2.0
//! setup=Lockbox-Setup-0.2.0.exe
//! sha256=<64 hex digits of the setup>
//! ```
//!
//! The tray reads it from `<base>/latest/download/latest.txt` (GitHub sends
//! that address to the newest release) and downloads the setup from
//! `<base>/download/v<version>/<setup>`, then checks its SHA-256 before
//! running it.

use std::cmp::Ordering;
use std::fmt;
use std::path::Path;

use anyhow::{Context, Result, bail};

/// Where Lockbox's releases are.
pub const RELEASES: &str = "https://github.com/TronMach/lockbox/releases";

/// The release file the tray reads.
pub const LATEST_FILE: &str = "latest.txt";

/// The largest `latest.txt` read (bytes).
pub const MAX_LATEST_BYTES: usize = 16 * 1024;

/// The largest setup downloaded (bytes).
pub const MAX_SETUP_BYTES: usize = 200 * 1024 * 1024;

/// How often the tray checks by itself.
pub const CHECK_EVERY: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);

/// How long after starting the tray first checks (signing in is busy).
pub const FIRST_CHECK_AFTER: std::time::Duration = std::time::Duration::from_secs(60);

/// A version number: major.minor.patch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Version {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl Version {
    /// This program's version.
    pub fn this() -> Self {
        Self::parse(env!("CARGO_PKG_VERSION")).expect("the package version is x.y.z")
    }

    /// Reads "1.2.3" (a leading "v" is allowed).
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        let text = text.strip_prefix('v').unwrap_or(text);
        let mut parts = text.split('.');
        let mut next = || -> Option<u32> {
            let p = parts.next()?;
            if p.is_empty() || p.len() > 9 || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            p.parse().ok()
        };
        let v = Self {
            major: next()?,
            minor: next()?,
            patch: next()?,
        };
        if parts.next().is_some() {
            return None;
        }
        Some(v)
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch).cmp(&(other.major, other.minor, other.patch))
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// A release, as its `latest.txt` describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub version: Version,
    /// The setup's file name: `Lockbox-Setup-<version>.exe`.
    pub setup: String,
    /// The setup's SHA-256, as 32 bytes.
    pub sha256: [u8; 32],
}

impl Release {
    /// Reads a `latest.txt`. Anything unexpected is refused: the file
    /// decides what gets downloaded and run.
    pub fn parse(text: &str) -> Result<Self> {
        let (mut version, mut setup, mut sha256) = (None, None, None);
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                bail!("{LATEST_FILE} has a line without '='");
            };
            let value = value.trim();
            match key.trim() {
                "version" => version = Some(Version::parse(value).context("its version")?),
                "setup" => setup = Some(value.to_string()),
                "sha256" => sha256 = Some(parse_sha256(value).context("its sha256")?),
                // Later releases may add lines; older trays skip them.
                _ => {}
            }
        }
        let version = version.with_context(|| format!("{LATEST_FILE} has no version"))?;
        let setup = setup.with_context(|| format!("{LATEST_FILE} has no setup"))?;
        let sha256 = sha256.with_context(|| format!("{LATEST_FILE} has no sha256"))?;
        if setup != setup_name(version) {
            bail!(
                "{LATEST_FILE} names the setup {setup:?}, not {}",
                setup_name(version)
            );
        }
        Ok(Self {
            version,
            setup,
            sha256,
        })
    }

    /// Where its setup is, under `releases` (normally [`RELEASES`]).
    pub fn setup_url(&self, releases: &str) -> String {
        format!(
            "{}/download/v{}/{}",
            releases.trim_end_matches('/'),
            self.version,
            self.setup
        )
    }

    /// Writes the `latest.txt` for this release (the release workflow's
    /// format, used by tests).
    pub fn to_text(&self) -> String {
        format!(
            "version={}\nsetup={}\nsha256={}\n",
            self.version,
            self.setup,
            hex(&self.sha256)
        )
    }
}

/// The setup's file name for `version`.
pub fn setup_name(version: Version) -> String {
    format!("Lockbox-Setup-{version}.exe")
}

/// Where the newest release's `latest.txt` is, under `releases`.
pub fn latest_url(releases: &str) -> String {
    format!(
        "{}/latest/download/{LATEST_FILE}",
        releases.trim_end_matches('/')
    )
}

fn parse_sha256(text: &str) -> Option<[u8; 32]> {
    let text = text.trim();
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in text.as_bytes().chunks(2).enumerate() {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out[i] = (hi * 16 + lo) as u8;
    }
    Some(out)
}

/// Lower-case hex.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The SHA-256 of `bytes`.
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}

/// Remembers, in the settings folder `dir`, the last version whose setup
/// was started.
const TRIED_FILE: &str = "update-tried.txt";

/// The last version whose setup was started, if known.
pub fn tried(dir: &Path) -> Option<Version> {
    Version::parse(&std::fs::read_to_string(dir.join(TRIED_FILE)).ok()?)
}

/// Notes that the setup of `version` is about to start. Not being able to
/// only means it may be tried again.
pub fn note_tried(dir: &Path, version: Version) {
    let _ = std::fs::write(dir.join(TRIED_FILE), version.to_string());
}

/// What the tray knows about updates.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum UpdateState {
    /// Not checked yet.
    #[default]
    NotChecked,
    Checking,
    /// The newest release is this version or older.
    UpToDate,
    /// A newer release.
    Available(Release),
    Downloading(Release),
    /// Downloaded and checked; waiting for the vaults to lock (or, when
    /// updating by itself, for none to be open).
    Ready(Release),
    /// Locking the vaults, then installing.
    Installing(Release),
    /// The last check or download failed.
    Failed(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(text: &str) -> Version {
        Version::parse(text).unwrap()
    }

    #[test]
    fn versions_read_and_compare_by_number() {
        assert_eq!(
            v("0.1.0"),
            Version {
                major: 0,
                minor: 1,
                patch: 0
            }
        );
        assert_eq!(v("v1.2.3"), v("1.2.3"));
        assert!(v("0.10.0") > v("0.9.9"));
        assert!(v("1.0.0") > v("0.99.99"));
        assert!(v("0.2.1") > v("0.2.0"));
        assert_eq!(v("0.2.0").to_string(), "0.2.0");
        for bad in [
            "",
            "1",
            "1.2",
            "1.2.3.4",
            "1.2.x",
            "1..3",
            "-1.2.3",
            "1.2.3-beta",
            " .1.2",
        ] {
            assert_eq!(Version::parse(bad), None, "{bad:?}");
        }
        assert!(Version::parse(env!("CARGO_PKG_VERSION")).is_some());
    }

    fn sample() -> Release {
        Release {
            version: v("0.3.1"),
            setup: "Lockbox-Setup-0.3.1.exe".into(),
            sha256: sha256(b"setup"),
        }
    }

    #[test]
    fn latest_txt_round_trips() {
        let r = sample();
        assert_eq!(Release::parse(&r.to_text()).unwrap(), r);
        let with_extras = format!("# Lockbox\n\n{}notes=faster\n", r.to_text());
        assert_eq!(Release::parse(&with_extras).unwrap(), r);
        let crlf = r.to_text().replace('\n', "\r\n");
        assert_eq!(Release::parse(&crlf).unwrap(), r);
    }

    #[test]
    fn latest_txt_refuses_anything_odd() {
        let good = sample().to_text();
        let cases = [
            good.replace("version=0.3.1", "version=0.3"),
            good.replace("version=0.3.1\n", ""),
            good.replace(
                "setup=Lockbox-Setup-0.3.1.exe",
                "setup=Lockbox-Setup-0.3.2.exe",
            ),
            good.replace("setup=Lockbox-Setup-0.3.1.exe", "setup=..\\evil.exe"),
            good.replace(
                "setup=Lockbox-Setup-0.3.1.exe",
                "setup=https://example.com/x.exe",
            ),
            good.replace("setup=Lockbox-Setup-0.3.1.exe\n", ""),
            good.replace(&hex(&sample().sha256), "abc"),
            good.replace(&hex(&sample().sha256), &"g".repeat(64)),
            good.replace("sha256=", "sha512="),
            format!("{good}just words\n"),
            "<html>Not Found</html>".to_string(),
        ];
        for text in cases {
            assert!(Release::parse(&text).is_err(), "{text:?}");
        }
    }

    #[test]
    fn addresses() {
        let r = sample();
        assert_eq!(
            r.setup_url(RELEASES),
            "https://github.com/TronMach/lockbox/releases/download/v0.3.1/Lockbox-Setup-0.3.1.exe"
        );
        assert_eq!(
            latest_url("http://127.0.0.1:5000/r/"),
            "http://127.0.0.1:5000/r/latest/download/latest.txt"
        );
    }

    #[test]
    fn hashes() {
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}

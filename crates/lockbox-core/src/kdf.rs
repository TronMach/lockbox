//! Argon2id: from the master password to the key that wraps the vault key.

use std::time::{Duration, Instant};

use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

use crate::keys::KEY_LEN;
use crate::{Error, Result};

/// Length of the random Argon2id salt in bytes (128 bits).
pub const SALT_LEN: usize = 16;

/// Argon2id settings, stored in each vault header.
///
/// [`KdfParams::MINIMUM`] is RFC 9106's second recommended option
/// (64 MiB, 3 passes, 4 lanes). Nothing below it is written or read.
/// The maximums stop a damaged or hostile header from asking for
/// unbounded memory or time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory in KiB.
    pub memory_kib: u32,
    /// Passes over memory (Argon2's t).
    pub iterations: u32,
    /// Lanes (Argon2's p).
    pub parallelism: u32,
}

impl KdfParams {
    /// RFC 9106 section 4, second recommended option: 64 MiB, t=3, p=4.
    pub const MINIMUM: Self = Self {
        memory_kib: 64 * 1024,
        iterations: 3,
        parallelism: 4,
    };

    /// Most memory a header may ask for: 4 GiB.
    pub const MAX_MEMORY_KIB: u32 = 4 * 1024 * 1024;
    /// Most passes a header may ask for.
    pub const MAX_ITERATIONS: u32 = 32;
    /// Most lanes a header may ask for.
    pub const MAX_PARALLELISM: u32 = 16;

    /// Default memory cap for [`KdfParams::calibrate`]: 1 GiB.
    pub const DEFAULT_CALIBRATION_MEMORY_KIB: u32 = 1024 * 1024;

    /// Checks the settings are within the allowed range.
    ///
    /// Fewer lanes than [`KdfParams::MINIMUM`] are allowed: lanes only
    /// change how the work is split, not how much an attacker has to do.
    pub fn validate(&self) -> Result<()> {
        let ok = (Self::MINIMUM.memory_kib..=Self::MAX_MEMORY_KIB).contains(&self.memory_kib)
            && (Self::MINIMUM.iterations..=Self::MAX_ITERATIONS).contains(&self.iterations)
            && (1..=Self::MAX_PARALLELISM).contains(&self.parallelism)
            // Argon2 needs at least 8 KiB per lane.
            && self.memory_kib >= 8 * self.parallelism;
        if ok {
            Ok(())
        } else {
            Err(Error::KdfParamsOutOfRange)
        }
    }

    /// Finds settings that take about `target` on this computer, starting
    /// from [`KdfParams::MINIMUM`] and never going below it.
    ///
    /// Memory doubles first, up to `max_memory_kib` (capped at
    /// [`KdfParams::MAX_MEMORY_KIB`]), then passes go up. Each step runs
    /// Argon2id once, so this takes a few times `target`. Call it once,
    /// at first run, and store the result.
    pub fn calibrate(target: Duration, max_memory_kib: u32) -> Result<Self> {
        let max_memory_kib = max_memory_kib.clamp(Self::MINIMUM.memory_kib, Self::MAX_MEMORY_KIB);
        let mut params = Self::MINIMUM;
        let mut took = time_one(&params)?;

        // Memory is the main cost to an attacker, so spend the budget there
        // first. Time grows about linearly with memory.
        while took * 2 <= target && params.memory_kib.saturating_mul(2) <= max_memory_kib {
            params.memory_kib *= 2;
            took = time_one(&params)?;
        }

        if took < target && !took.is_zero() {
            let scale = target.as_secs_f64() / took.as_secs_f64();
            let wanted = (f64::from(params.iterations) * scale).floor();
            // `wanted` is positive and finite here; clamp before converting.
            let wanted = wanted.clamp(
                f64::from(params.iterations),
                f64::from(Self::MAX_ITERATIONS),
            );
            params.iterations = wanted as u32;
        }
        params.validate()?;
        Ok(params)
    }

    fn argon2(&self) -> Result<Argon2<'static>> {
        self.validate()?;
        let params = Params::new(
            self.memory_kib,
            self.iterations,
            self.parallelism,
            Some(KEY_LEN),
        )
        .map_err(|_| Error::KdfParamsOutOfRange)?;
        Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
    }
}

/// Derives the 256-bit key that wraps the vault key from a password.
pub(crate) fn derive_password_key(
    password: &[u8],
    salt: &[u8; SALT_LEN],
    params: &KdfParams,
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let argon2 = params.argon2()?;
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(password, salt, out.as_mut())
        .map_err(|_| Error::Kdf)?;
    Ok(out)
}

fn time_one(params: &KdfParams) -> Result<Duration> {
    let start = Instant::now();
    derive_password_key(b"lockbox calibration", &[0u8; SALT_LEN], params)?;
    Ok(start.elapsed())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimum_is_valid() {
        KdfParams::MINIMUM.validate().unwrap();
    }

    #[test]
    fn below_minimum_is_refused() {
        let weak = [
            KdfParams {
                memory_kib: 64 * 1024 - 1,
                ..KdfParams::MINIMUM
            },
            KdfParams {
                iterations: 2,
                ..KdfParams::MINIMUM
            },
            KdfParams {
                parallelism: 0,
                ..KdfParams::MINIMUM
            },
        ];
        for p in weak {
            assert_eq!(p.validate(), Err(Error::KdfParamsOutOfRange), "{p:?}");
            assert_eq!(
                derive_password_key(b"pw", &[0; SALT_LEN], &p).unwrap_err(),
                Error::KdfParamsOutOfRange
            );
        }
    }

    #[test]
    fn above_maximum_is_refused() {
        let huge = [
            KdfParams {
                memory_kib: KdfParams::MAX_MEMORY_KIB + 1,
                ..KdfParams::MINIMUM
            },
            KdfParams {
                iterations: KdfParams::MAX_ITERATIONS + 1,
                ..KdfParams::MINIMUM
            },
            KdfParams {
                parallelism: KdfParams::MAX_PARALLELISM + 1,
                ..KdfParams::MINIMUM
            },
        ];
        for p in huge {
            assert_eq!(p.validate(), Err(Error::KdfParamsOutOfRange), "{p:?}");
        }
    }

    #[test]
    fn fewer_lanes_are_allowed() {
        KdfParams {
            parallelism: 1,
            ..KdfParams::MINIMUM
        }
        .validate()
        .unwrap();
    }

    #[test]
    fn calibrate_never_goes_below_minimum() {
        let p = KdfParams::calibrate(Duration::ZERO, KdfParams::DEFAULT_CALIBRATION_MEMORY_KIB)
            .unwrap();
        assert_eq!(p, KdfParams::MINIMUM);
    }

    #[test]
    fn calibrate_respects_memory_cap() {
        // A large target with the cap at the minimum can only raise passes.
        let p = KdfParams::calibrate(Duration::from_millis(400), 0).unwrap();
        assert_eq!(p.memory_kib, KdfParams::MINIMUM.memory_kib);
        assert!(p.iterations >= KdfParams::MINIMUM.iterations);
        p.validate().unwrap();
    }
}

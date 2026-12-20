use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use jiff::Timestamp;
use rand::RngCore;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::fs_util::{FileLock, atomic_write_private};
use crate::{Error, Result};

type HmacSha1 = Hmac<Sha1>;

pub const DEFAULT_TIME_STEP: i64 = 30;
pub const DEFAULT_WINDOW: i64 = 1;

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TotpReplayState {
    last_used_step: Option<i64>,
}

pub fn generate_totp_secret() -> SecretString {
    let mut bytes = Zeroizing::new([0u8; 20]);
    rand::rng().fill_bytes(bytes.as_mut());
    SecretString::from(BASE32_NOPAD.encode(bytes.as_ref()))
}

pub fn totp_code_at(secret: &str, now: Timestamp, offset: i64, time_step: i64) -> Result<String> {
    if time_step <= 0 {
        return Err(Error::Totp("time step must be positive".into()));
    }
    let cleaned = Zeroizing::new(
        secret
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '=')
            .map(|c| c.to_ascii_uppercase())
            .collect::<String>(),
    );

    let key = Zeroizing::new(
        BASE32_NOPAD
            .decode(cleaned.as_bytes())
            .map_err(|_| Error::Totp("invalid base32 TOTP secret".into()))?,
    );

    let counter = now.as_second().div_euclid(time_step) + offset;
    let counter_u64 =
        u64::try_from(counter).map_err(|_| Error::Totp("timestamp before Unix epoch".into()))?;

    let mut mac = HmacSha1::new_from_slice(&key)
        .map_err(|_| Error::Totp("failed to initialize HMAC-SHA1".into()))?;
    mac.update(&counter_u64.to_be_bytes());
    let digest = mac.finalize().into_bytes();

    let offset_idx = usize::from(digest[digest.len() - 1] & 0x0f);
    let truncated = u32::from_be_bytes([
        digest[offset_idx] & 0x7f,
        digest[offset_idx + 1],
        digest[offset_idx + 2],
        digest[offset_idx + 3],
    ]);

    Ok(format!("{:06}", truncated % 1_000_000))
}

/// Verifies `provided` across `[-window, +window]` and returns the matched time-step
/// counter (`Some(step)`) on success, or `None` if invalid.
pub fn verify_totp_step_at(
    secret: &str,
    provided: &str,
    now: Timestamp,
    window: i64,
) -> Result<Option<i64>> {
    let trimmed = provided.trim();
    if trimmed.len() != 6 || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(None);
    }

    let base_step = now.as_second().div_euclid(DEFAULT_TIME_STEP);
    for offset in -window..=window {
        let Some(step) = base_step.checked_add(offset) else {
            continue;
        };
        if step < 0 {
            continue;
        }
        let expected = totp_code_at(secret, now, offset, DEFAULT_TIME_STEP)?;
        if bool::from(trimmed.as_bytes().ct_eq(expected.as_bytes())) {
            return Ok(Some(step));
        }
    }
    Ok(None)
}

pub fn verify_totp_at(secret: &str, provided: &str, now: Timestamp, window: i64) -> Result<bool> {
    Ok(verify_totp_step_at(secret, provided, now, window)?.is_some())
}

/// RFC 6238 §5.2 replay-protected TOTP verification.
/// Persists `lastUsedStep` under an exclusive lock and rejects any replayed or older step.
pub fn verify_totp_once_at(
    state_path: &Path,
    secret: &str,
    provided: &str,
    now: Timestamp,
    window: i64,
) -> Result<bool> {
    let _lock = FileLock::acquire(state_path)?;
    let mut state = match fs::read_to_string(state_path) {
        Ok(text) => serde_json::from_str::<TotpReplayState>(&text)
            .map_err(|err| Error::Totp(format!("corrupt TOTP replay state: {err}")))?,
        Err(err) if err.kind() == ErrorKind::NotFound => TotpReplayState::default(),
        Err(err) => {
            return Err(Error::Totp(format!("cannot read TOTP replay state: {err}")));
        }
    };

    let Some(matched_step) = verify_totp_step_at(secret, provided, now, window)? else {
        return Ok(false);
    };

    if state
        .last_used_step
        .is_some_and(|last_step| matched_step <= last_step)
    {
        return Ok(false);
    }

    state.last_used_step = Some(matched_step);
    let bytes = serde_json::to_vec(&state)
        .map_err(|err| Error::Totp(format!("failed to serialize TOTP replay state: {err}")))?;
    atomic_write_private(state_path, &bytes)?;
    Ok(true)
}

pub fn verify_totp_once(state_path: &Path, secret: &str, provided: &str) -> Result<bool> {
    verify_totp_once_at(
        state_path,
        secret,
        provided,
        Timestamp::now(),
        DEFAULT_WINDOW,
    )
}

pub fn reset_totp_replay_state(state_path: &Path) -> Result<()> {
    let _lock = FileLock::acquire(state_path)?;
    match fs::remove_file(state_path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

pub fn otpauth_uri(user: &str, host: &str, secret: &str) -> String {
    format!("otpauth://totp/{user}@{host}:oksudo?secret={secret}&issuer=oksudo")
}

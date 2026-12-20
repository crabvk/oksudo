use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};

use crate::fs_util::{FileLock, atomic_write_private};
use crate::{Error, Result};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RateLimitState {
    attempts: Vec<Timestamp>,
    lockout_until: Option<Timestamp>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RateLimitOutcome {
    Allowed,
    LockedOut { remaining_minutes: i64 },
    Exceeded { lockout_minutes: u64 },
}

pub fn check_and_record(
    path: &Path,
    max_attempts_per_hour: u32,
    lockout_minutes: u64,
    now: Timestamp,
) -> Result<RateLimitOutcome> {
    let _lock = FileLock::acquire(path)?;

    let mut state = match fs::read_to_string(path) {
        Ok(text) => serde_json::from_str::<RateLimitState>(&text)
            .map_err(|err| Error::RateLimit(format!("corrupt rate limit state: {err}")))?,
        Err(err) if err.kind() == ErrorKind::NotFound => RateLimitState::default(),
        Err(err) => {
            return Err(Error::RateLimit(format!(
                "cannot read rate limit state: {err}"
            )));
        }
    };

    if let Some(lockout_until) = state.lockout_until {
        if now < lockout_until {
            let remaining_secs = lockout_until.as_second() - now.as_second();
            let remaining_minutes = (remaining_secs + 59) / 60;
            return Ok(RateLimitOutcome::LockedOut {
                remaining_minutes: remaining_minutes.max(1),
            });
        }
        state.lockout_until = None;
    }

    let one_hour_ago = now
        .checked_sub(SignedDuration::from_hours(1))
        .map_err(|err| Error::RateLimit(format!("timestamp arithmetic failed: {err}")))?;

    state.attempts.retain(|ts| *ts > one_hour_ago);

    if state.attempts.len() >= usize::try_from(max_attempts_per_hour).unwrap_or(usize::MAX) {
        let lockout_secs = i64::try_from(lockout_minutes)
            .ok()
            .and_then(|m| m.checked_mul(60))
            .ok_or_else(|| Error::RateLimit("lockoutMinutes out of range".into()))?;
        let until = now
            .checked_add(SignedDuration::from_secs(lockout_secs))
            .map_err(|err| Error::RateLimit(format!("timestamp arithmetic failed: {err}")))?;
        state.lockout_until = Some(until);
        persist_state(path, &state)?;
        return Ok(RateLimitOutcome::Exceeded { lockout_minutes });
    }

    state.attempts.push(now);
    persist_state(path, &state)?;
    Ok(RateLimitOutcome::Allowed)
}

fn persist_state(path: &Path, state: &RateLimitState) -> Result<()> {
    let bytes = serde_json::to_vec(state)
        .map_err(|err| Error::RateLimit(format!("failed to serialize rate limit state: {err}")))?;
    atomic_write_private(path, &bytes)
}

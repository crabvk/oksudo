use std::path::Path;

use jiff::Timestamp;
use oksudo_core::AppPaths;
use oksudo_core::config::Config;
use oksudo_core::fs_util::path_is_allowed;
use oksudo_core::process::ProcessContext;
use oksudo_core::rate_limit::{RateLimitOutcome, check_and_record};

pub fn check_non_interactive_guards(
    paths: &AppPaths,
    config: &Config,
    proc_ctx: &ProcessContext,
    cwd: &Path,
    now: Timestamp,
) -> std::result::Result<(), String> {
    match check_and_record(
        &paths.rate_limit_file(),
        config.max_attempts_per_hour,
        config.lockout_minutes,
        now,
    ) {
        Ok(RateLimitOutcome::Allowed) => {}
        Ok(RateLimitOutcome::LockedOut { remaining_minutes }) => {
            return Err(format!(
                "rate limit lockout active ({remaining_minutes} min remaining)"
            ));
        }
        Ok(RateLimitOutcome::Exceeded { lockout_minutes }) => {
            return Err(format!(
                "rate limit exceeded; locked out for {lockout_minutes} min"
            ));
        }
        Err(err) => {
            return Err(format!("rate limit state invalid or unwritable: {err}"));
        }
    }

    if !path_is_allowed(cwd, &config.allowed_paths) {
        return Err(format!(
            "askpass called from unauthorized working directory: {}",
            cwd.display()
        ));
    }

    if !config
        .allowed_processes
        .iter()
        .any(|allowed| allowed == &proc_ctx.process_name)
    {
        return Err(format!(
            "askpass called by unauthorized process: {}",
            proc_ctx.process_name
        ));
    }

    Ok(())
}

#[cfg(feature = "gui")]
mod gui;
mod headless;
mod security;

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::process::ExitCode;

use jiff::Timestamp;
use oksudo_core::audit::{AuditEntry, AuditStatus, SyslogLevel, syslog, write_entry};
use oksudo_core::config::Config;
use oksudo_core::credentials::load_password;
use oksudo_core::crypto::CachedPrompt;
use oksudo_core::fs_util::check_binary_integrity;
use oksudo_core::process::{ProcessContext, current_user, hostname, inspect_parent};
use oksudo_core::{AppPaths, Error, Result};
use secrecy::ExposeSecret;

struct StdoutGuard {
    real_stdout: File,
}

impl StdoutGuard {
    fn isolate() -> Result<Self> {
        let saved: OwnedFd = rustix::io::fcntl_dupfd_cloexec(rustix::stdio::stdout(), 3)
            .map_err(|err| std::io::Error::from_raw_os_error(err.raw_os_error()))?;
        let dev_null = OpenOptions::new().write(true).open("/dev/null")?;
        rustix::stdio::dup2_stdout(&dev_null)
            .map_err(|err| std::io::Error::from_raw_os_error(err.raw_os_error()))?;
        Ok(Self {
            real_stdout: File::from(saved),
        })
    }

    fn write_password_line(&mut self, password: &str) -> Result<()> {
        self.real_stdout.write_all(password.as_bytes())?;
        self.real_stdout.write_all(b"\n")?;
        self.real_stdout.flush()?;
        Ok(())
    }
}

struct RequestContext {
    paths: AppPaths,
    proc_ctx: ProcessContext,
    user: String,
    host: String,
    cwd: PathBuf,
    now: Timestamp,
}

impl RequestContext {
    fn record_audit(&self, status: AuditStatus, reason: Option<String>) {
        let entry = AuditEntry {
            timestamp: self.now,
            pid: self.proc_ctx.ppid,
            process: self.proc_ctx.process_name.clone(),
            caller_chain: self.proc_ctx.caller_chain.clone(),
            target_user: self.proc_ctx.target_user.clone(),
            command: self.proc_ctx.command.clone(),
            user: self.user.clone(),
            cwd: self.cwd.display().to_string(),
            status,
            reason,
        };
        if let Err(err) = write_entry(&self.paths.audit_log_file(), &entry) {
            syslog(
                SyslogLevel::Warning,
                &format!("Could not write audit log: {err}"),
            );
        }
    }
}

fn main() -> ExitCode {
    let mut stdout_guard = match StdoutGuard::isolate() {
        Ok(guard) => guard,
        Err(err) => {
            eprintln!("Error: failed to isolate stdout: {err}");
            return ExitCode::FAILURE;
        }
    };

    match run(&mut stdout_guard) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(stdout_guard: &mut StdoutGuard) -> Result<()> {
    if let Err(err) = check_binary_integrity() {
        syslog(SyslogLevel::Crit, &err.to_string());
        return Err(err);
    }

    let paths = AppPaths::from_env_strict()?;
    let config = Config::load(&paths.config_file(), &paths.home)?;
    let ctx = RequestContext {
        paths,
        proc_ctx: inspect_parent(),
        user: current_user(),
        host: hostname(),
        cwd: std::env::current_dir()?,
        now: Timestamp::now(),
    };

    if let Err(reason) = security::check_non_interactive_guards(
        &ctx.paths,
        &config,
        &ctx.proc_ctx,
        &ctx.cwd,
        ctx.now,
    ) {
        ctx.record_audit(AuditStatus::Blocked, Some(reason.clone()));
        syslog(SyslogLevel::Warning, &reason);
        return Err(Error::Security(reason));
    }

    let prompt = authorize_and_get_prompt(&ctx, &config)?;

    let password = match load_password(&ctx.paths, config.expiration_hours, ctx.now, &prompt) {
        Ok(pw) => pw,
        Err(err) => {
            let reason = err.to_string();
            ctx.record_audit(AuditStatus::Blocked, Some(reason.clone()));
            syslog(
                SyslogLevel::Warning,
                &format!("Credential load failed: {reason}"),
            );
            return Err(err);
        }
    };

    ctx.record_audit(AuditStatus::Approved, None);
    syslog(
        SyslogLevel::Info,
        &format!(
            "Sudo access approved for {} (as {}): {}",
            ctx.user, ctx.proc_ctx.target_user, ctx.proc_ctx.command
        ),
    );
    stdout_guard.write_password_line(password.expose_secret())?;
    Ok(())
}

fn authorize_and_get_prompt(ctx: &RequestContext, config: &Config) -> Result<CachedPrompt> {
    #[cfg(feature = "gui")]
    if gui::has_gui_session() {
        let outcome = match gui::run_dialog(
            &ctx.paths,
            config,
            &ctx.proc_ctx,
            &ctx.user,
            &ctx.host,
            &ctx.cwd,
            ctx.now,
        ) {
            Ok(outcome) => outcome,
            Err(err) => {
                let reason = err.to_string();
                ctx.record_audit(AuditStatus::Blocked, Some(reason.clone()));
                syslog(SyslogLevel::Warning, &format!("GUI dialog error: {reason}"));
                return Err(err);
            }
        };
        return match outcome {
            gui::DialogOutcome::Denied(reason) => {
                ctx.record_audit(AuditStatus::Denied, Some(reason.clone()));
                syslog(
                    SyslogLevel::Warning,
                    &format!("Sudo access denied: {reason}"),
                );
                Err(Error::Security(reason))
            }
            gui::DialogOutcome::Error(err) => {
                let reason = err.to_string();
                ctx.record_audit(AuditStatus::Blocked, Some(reason.clone()));
                syslog(
                    SyslogLevel::Warning,
                    &format!("Credential check failed: {reason}"),
                );
                Err(err)
            }
            gui::DialogOutcome::Approved { passphrase } => Ok(match passphrase {
                Some(secret) => CachedPrompt::static_passphrase(secret),
                None => CachedPrompt::never(),
            }),
        };
    }

    let prompt = CachedPrompt::new(headless::prompt_tty_passphrase);

    if config.require_user_confirmation {
        match headless::prompt_totp(&ctx.paths, &prompt, &ctx.user, &ctx.host, &ctx.proc_ctx) {
            Ok(true) => {}
            Ok(false) => {
                let reason = "TOTP authorization denied or unavailable".to_string();
                ctx.record_audit(AuditStatus::Denied, Some(reason.clone()));
                syslog(SyslogLevel::Warning, &reason);
                return Err(Error::Security(reason));
            }
            Err(err) => {
                let reason = err.to_string();
                ctx.record_audit(AuditStatus::Blocked, Some(reason.clone()));
                syslog(
                    SyslogLevel::Warning,
                    &format!("TOTP authorization failed: {reason}"),
                );
                return Err(err);
            }
        }
    }

    Ok(prompt)
}

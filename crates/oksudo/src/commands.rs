use std::io::{self, BufRead, IsTerminal};

use jiff::Timestamp;
use oksudo_core::audit::read_recent;
use oksudo_core::config::Config;
use oksudo_core::credentials::{
    CredentialState, StoreTarget, has_totp_secret, inspect_password, load_totp_secret,
    revoke_password, save_totp_secret, store_password, validate_password,
};
use oksudo_core::crypto::{Backend, CachedPrompt, classify_identity_path, passphrase_requirement};
use oksudo_core::process::{current_user, format_caller_chain, hostname, sanitize_display};
use oksudo_core::totp::{generate_totp_secret, otpauth_uri, verify_totp_once};
use oksudo_core::{AppPaths, Error, Result};
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use crate::{ConfigArgs, EncryptTargetArgs};

fn prompt_tty_passphrase(description: &str) -> Option<SecretString> {
    rpassword::prompt_password(format!("Enter passphrase for {description}: "))
        .ok()
        .map(SecretString::from)
}

fn prompt_and_confirm(prompt_first: &str, prompt_confirm: &str) -> Result<SecretString> {
    let mut first = Zeroizing::new(
        rpassword::prompt_password(prompt_first)
            .map_err(|err| Error::Credential(format!("failed to read input: {err}")))?,
    );
    validate_password(&first)?;

    let second = Zeroizing::new(
        rpassword::prompt_password(prompt_confirm)
            .map_err(|err| Error::Credential(format!("failed to read confirmation: {err}")))?,
    );
    if first.as_str() != second.as_str() {
        return Err(Error::Credential("inputs do not match".into()));
    }
    Ok(SecretString::from(std::mem::take(&mut *first)))
}

fn resolve_store_target(args: &EncryptTargetArgs) -> Result<StoreTarget> {
    if args.passphrase {
        let pass = prompt_and_confirm(
            "Enter encryption passphrase: ",
            "Confirm encryption passphrase: ",
        )?;
        Ok(StoreTarget::Passphrase(pass))
    } else if let Some(identity) = &args.identity {
        // Validate identity path and permissions before asking for the sudo password.
        classify_identity_path(identity)?;
        Ok(StoreTarget::Identity(identity.clone()))
    } else {
        Ok(StoreTarget::DefaultAge)
    }
}

pub fn cmd_set(paths: &AppPaths, args: &EncryptTargetArgs) -> Result<bool> {
    let target = resolve_store_target(args)?;
    let password = prompt_and_confirm("Enter sudo password to store: ", "Confirm password: ")?;
    let record = store_password(paths, &password, target, Timestamp::now())?;
    match &record.identity {
        Some(id) => println!(
            "Password stored securely (backend={}, identity={})",
            record.backend,
            id.display()
        ),
        None => println!("Password stored securely (backend={})", record.backend),
    }

    match record.backend {
        Backend::Ssh => {
            if passphrase_requirement(record.backend, record.identity.as_deref())?.is_none()
                && let Some(id) = &record.identity
            {
                eprintln!(
                    "Warning: SSH key {} has no passphrase; use a passphrase-protected key or \
                     '--passphrase' for at-rest passphrase protection.",
                    id.display()
                );
            }
        }
        Backend::AgeIdentity => {
            eprintln!(
                "Note: this age key has no passphrase; approval dialog is your primary guard. \
                 Use '--passphrase' or a passphrase-protected '--identity' for at-rest passphrase protection."
            );
        }
        Backend::Passphrase | Backend::Empty => {}
    }
    Ok(true)
}

pub fn cmd_revoke(paths: &AppPaths) -> Result<bool> {
    revoke_password(paths)?;
    println!("Stored password revoked");
    Ok(true)
}

fn print_credential_meta(
    backend: Backend,
    identity: Option<&std::path::Path>,
    created_at: Option<Timestamp>,
) {
    println!("Backend:  {backend}");
    if let Some(id) = identity {
        println!("Identity: {}", id.display());
    }
    if let Some(ts) = created_at {
        println!("Created:  {ts}");
    }
}

pub fn cmd_status(paths: &AppPaths) -> Result<bool> {
    let config = Config::load(&paths.config_file(), &paths.home)?;
    let now = Timestamp::now();
    let state = inspect_password(paths, config.expiration_hours, now)?;
    let totp_enabled = has_totp_secret(paths)?;

    let is_stored = match state {
        CredentialState::Missing => {
            println!("Status:   missing (no password stored)");
            false
        }
        CredentialState::Expired {
            backend,
            identity,
            created_at,
        } => {
            println!("Status:   expired (run 'oksudo set')");
            print_credential_meta(backend, identity.as_deref(), created_at);
            false
        }
        CredentialState::Stored {
            backend,
            identity,
            created_at,
            expires_at,
        } => {
            println!("Status:   stored");
            print_credential_meta(backend, identity.as_deref(), created_at);
            match expires_at {
                Some(exp) => {
                    let remaining_secs = (exp.as_second() - now.as_second()).max(0);
                    let hours = remaining_secs / 3600;
                    let mins = (remaining_secs % 3600) / 60;
                    println!("Expires:  {exp} ({hours}h {mins}m remaining)");
                }
                None => println!("Expires:  never"),
            }
            true
        }
    };

    println!(
        "TOTP:     {}",
        if totp_enabled {
            "configured"
        } else {
            "not configured"
        }
    );
    Ok(is_stored)
}

pub fn cmd_totp_setup(paths: &AppPaths, args: &EncryptTargetArgs) -> Result<bool> {
    let secret = generate_totp_secret();
    let target = resolve_store_target(args)?;
    save_totp_secret(paths, &secret, target, Timestamp::now())?;

    let user = current_user();
    let host = hostname();
    let uri = otpauth_uri(&user, &host, secret.expose_secret());

    println!();
    println!("{}", "=".repeat(60));
    println!("TOTP Setup Complete");
    println!("{}", "=".repeat(60));
    println!("\nSecret: {}\n", secret.expose_secret());
    println!("Add to your authenticator app:");
    println!("  Account: {user}@{host} (oksudo)");
    println!("  Secret:  {}\n", secret.expose_secret());
    println!("Or scan this URL:");
    println!("  {uri}");
    println!("\n{}", "=".repeat(60));
    Ok(true)
}

pub fn cmd_totp_set_password(paths: &AppPaths, args: &EncryptTargetArgs) -> Result<bool> {
    let prompt = CachedPrompt::new(prompt_tty_passphrase);
    let Some(secret) = load_totp_secret(paths, &prompt)? else {
        eprintln!("Error: TOTP not configured. Run 'oksudo totp setup' first.");
        return Ok(false);
    };

    println!("TOTP-authenticated password entry (headless mode)");
    println!("{}", "-".repeat(50));

    let stdin = io::stdin();
    let is_tty = stdin.is_terminal();

    let mut lines = stdin.lock().lines();
    if is_tty {
        eprint!("Enter TOTP code: ");
    }
    let code = lines
        .next()
        .transpose()?
        .unwrap_or_default()
        .trim()
        .to_string();

    if !verify_totp_once(&paths.totp_state_file(), secret.expose_secret(), &code)? {
        eprintln!("Error: invalid or already-used TOTP code");
        return Ok(false);
    }
    println!("TOTP verified.");

    let password = if is_tty {
        drop(lines);
        prompt_and_confirm("Enter sudo password to store: ", "Confirm password: ")?
    } else {
        let mut first = Zeroizing::new(lines.next().transpose()?.unwrap_or_default());
        let second = Zeroizing::new(lines.next().transpose()?.unwrap_or_default());
        validate_password(&first)?;
        if first.as_str() != second.as_str() {
            return Err(Error::Credential("passwords do not match".into()));
        }
        SecretString::from(std::mem::take(&mut *first))
    };

    let target = resolve_store_target(args)?;
    store_password(paths, &password, target, Timestamp::now())?;
    println!("Password stored securely");
    Ok(true)
}

pub fn cmd_config(paths: &AppPaths, args: &ConfigArgs) -> Result<bool> {
    let mut config = Config::load(&paths.config_file(), &paths.home)?;

    if args.show {
        print!("{}", config.to_toml_string()?);
        return Ok(true);
    }

    if let Some(shell) = &args.default_shell {
        config.default_shell.clone_from(shell);
        config.save(&paths.config_file())?;
        println!("Default shell set to {shell}.");
        return Ok(true);
    }

    let new_value = if args.no_expire {
        0
    } else if let Some(hours) = args.expire_hours {
        hours
    } else {
        return Err(Error::Config(
            "specify --show, --no-expire, --expire-hours N, or --default-shell SHELL".into(),
        ));
    };

    config.expiration_hours = new_value;
    config.save(&paths.config_file())?;

    if new_value == 0 {
        println!("Expiration disabled. Stored password will not expire.");
    } else {
        println!("Expiration set to {new_value} hours.");
    }
    Ok(true)
}

pub fn cmd_audit(paths: &AppPaths, limit: usize) -> Result<bool> {
    let entries = read_recent(&paths.audit_log_file(), limit)?;
    if entries.is_empty() {
        println!("No audit entries found");
        return Ok(true);
    }

    println!("\nRecent askpass usage (last {} entries):", entries.len());
    println!("{}", "-".repeat(96));
    for entry in entries {
        let chain = format_caller_chain(&entry.caller_chain, &entry.process);
        let target_user = sanitize_display(&entry.target_user);
        let command = sanitize_display(&entry.command);
        let reason_part = entry
            .reason
            .as_deref()
            .map(|r| format!(" ({})", sanitize_display(r)))
            .unwrap_or_default();
        println!(
            "{} | {:8} | as={:<8} | {} | {}{}",
            entry.timestamp, entry.status, target_user, chain, command, reason_part
        );
    }
    println!("{}", "-".repeat(96));
    Ok(true)
}

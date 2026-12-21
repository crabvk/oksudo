use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use jiff::Timestamp;
use oksudo_core::config::Config;
use oksudo_core::credentials::{CredentialState, inspect_password};
use oksudo_core::{AppPaths, Result};

use crate::{locate_askpass, resolve_shell};

pub fn cmd_doctor(paths: &AppPaths, run_live_test: bool) -> Result<bool> {
    let mut all_ok = check_sudo_version();

    let askpass_path = check_askpass(&mut all_ok);
    let config = check_config(paths, &mut all_ok);

    let resolved_shell = if let Some(cfg) = &config {
        check_credential(paths, cfg, &mut all_ok);
        check_shell(cfg, &mut all_ok)
    } else {
        None
    };

    #[cfg(target_os = "linux")]
    check_linux_pam_advisory();

    if run_live_test {
        if let (Some(askpass), Some(shell)) = (askpass_path, resolved_shell) {
            println!(
                "\nRunning live test: sudo -k -A -- {} -c 'echo Success!'",
                shell.display()
            );
            let output = Command::new("sudo")
                .args(["-k", "-A", "--"])
                .arg(&shell)
                .args(["-c", "echo Success!"])
                .env("SUDO_ASKPASS", &askpass)
                .stdin(Stdio::null())
                .output()?;
            if output.status.success() {
                let msg = String::from_utf8_lossy(&output.stdout);
                println!("[OK]   live test: {}", msg.trim());
            } else {
                let err_msg = String::from_utf8_lossy(&output.stderr);
                println!("[FAIL] live test: {}", err_msg.trim());
                all_ok = false;
            }
        } else {
            all_ok = false;
        }
    }

    Ok(all_ok)
}

fn check_shell(cfg: &Config, all_ok: &mut bool) -> Option<PathBuf> {
    match resolve_shell(&cfg.default_shell, &cfg.allowed_shells) {
        Ok(path) => {
            println!("[OK]   shell: {} ({})", cfg.default_shell, path.display());
            Some(path)
        }
        Err(err) => {
            println!("[FAIL] shell: {err}");
            *all_ok = false;
            None
        }
    }
}

fn check_sudo_version() -> bool {
    match Command::new("sudo").arg("--version").output() {
        Ok(out) => {
            let text = String::from_utf8_lossy(&out.stdout);
            let first_line = text.lines().next().unwrap_or("").trim();
            if text.to_ascii_lowercase().contains("sudo-rs") {
                println!("[FAIL] sudo: {first_line} (sudo-rs does not support -A / SUDO_ASKPASS)");
                false
            } else {
                println!("[OK]   sudo: {first_line}");
                true
            }
        }
        Err(err) => {
            println!("[FAIL] sudo: not found ({err})");
            false
        }
    }
}

fn check_askpass(all_ok: &mut bool) -> Option<PathBuf> {
    match locate_askpass() {
        Ok(path) => {
            let mode = fs::metadata(&path).map_or(0, |m| m.permissions().mode() & 0o777);
            if mode & 0o002 != 0 {
                println!(
                    "[FAIL] askpass: {} is world-writable ({mode:o})",
                    path.display()
                );
                *all_ok = false;
            } else {
                println!("[OK]   askpass: {} (mode {mode:o})", path.display());
            }
            Some(path)
        }
        Err(err) => {
            println!("[FAIL] askpass: {err}");
            *all_ok = false;
            None
        }
    }
}

fn check_config(paths: &AppPaths, all_ok: &mut bool) -> Option<Config> {
    let config_file = paths.config_file();
    match Config::load(&config_file, &paths.home) {
        Ok(cfg) => {
            let source = if config_file.exists() {
                config_file.display().to_string()
            } else {
                "defaults".to_string()
            };
            println!("[OK]   config: valid ({source})");
            Some(cfg)
        }
        Err(err) => {
            println!("[FAIL] config: {err}");
            *all_ok = false;
            None
        }
    }
}

fn check_credential(paths: &AppPaths, cfg: &Config, all_ok: &mut bool) {
    match inspect_password(paths, cfg.expiration_hours, Timestamp::now()) {
        Ok(CredentialState::Stored {
            backend, identity, ..
        }) => {
            println!("[OK]   credential: stored (backend={backend})");
            if let Some(id_path) = identity {
                match fs::metadata(&id_path) {
                    Ok(meta) => {
                        let mode = meta.permissions().mode() & 0o777;
                        if mode & 0o077 != 0 {
                            println!(
                                "[FAIL] identity: {} has loose permissions ({mode:o}); run chmod 600",
                                id_path.display()
                            );
                            *all_ok = false;
                        } else {
                            println!("[OK]   identity: {} (mode {mode:o})", id_path.display());
                        }
                    }
                    Err(err) => {
                        println!("[FAIL] identity: {} ({err})", id_path.display());
                        *all_ok = false;
                    }
                }
            }
        }
        Ok(CredentialState::Expired { .. }) => {
            println!("[WARN] credential: expired; run 'oksudo set'");
            *all_ok = false;
        }
        Ok(CredentialState::Missing) => {
            println!("[WARN] credential: none stored; run 'oksudo set'");
            *all_ok = false;
        }
        Err(err) => {
            println!("[FAIL] credential: {err}");
            *all_ok = false;
        }
    }
}

#[cfg(target_os = "linux")]
fn check_linux_pam_advisory() {
    if let Ok(pam_sudo) = fs::read_to_string("/etc/pam.d/sudo")
        && (pam_sudo.contains("pam_fprintd") || pam_sudo.contains("pam_howdy"))
    {
        println!(
            "[WARN] PAM: /etc/pam.d/sudo references biometric auth; configure `pam_askpass_service` \
             in sudoers so biometrics cannot bypass oksudo approval dialogs"
        );
    }
}

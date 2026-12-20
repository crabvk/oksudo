use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use jiff::Timestamp;
use oksudo_core::AppPaths;
use oksudo_core::audit::{AuditStatus, read_recent};
use oksudo_core::config::Config;
use oksudo_core::credentials::{StoreTarget, save_totp_secret, store_password};
use oksudo_core::process::read_process_name;
use oksudo_core::totp::{DEFAULT_TIME_STEP, totp_code_at};
use secrecy::SecretString;
use serde_json::Value;
use tempfile::TempDir;

fn oksudo_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_oksudo"))
}

fn askpass_bin() -> PathBuf {
    let oksudo = oksudo_bin();
    let candidate = oksudo.with_file_name("oksudo-askpass");
    assert!(
        candidate.exists(),
        "oksudo-askpass binary must be built alongside oksudo (run `cargo build -p oksudo-askpass`)"
    );
    candidate
}

fn write_fake_sudo(dir: &Path) -> PathBuf {
    let sudo_path = dir.join("sudo");
    let script = r#"#!/usr/bin/env python3
import json, os, signal, sys
print(json.dumps({
    "args": sys.argv[1:],
    "pid": os.getpid(),
    "askpass": os.environ.get("SUDO_ASKPASS"),
    "input": sys.stdin.read(),
}), flush=True)
print("fixture stderr", file=sys.stderr)
if os.environ.get("FIXTURE_SIGNAL"):
    os.kill(os.getpid(), signal.SIGTERM)
sys.exit(23)
"#;
    fs::write(&sudo_path, script).expect("write fake sudo");
    fs::set_permissions(&sudo_path, fs::Permissions::from_mode(0o700)).expect("chmod sudo");
    sudo_path
}

#[test]
fn runner_delegates_args_env_stdio_exit_and_signals() {
    let dir = TempDir::new().unwrap();
    write_fake_sudo(dir.path());
    let expected_askpass = askpass_bin();

    // Ensure fake sudo is first on PATH (and python3 stays reachable)
    let path_env = format!(
        "{}:{}",
        dir.path().display(),
        std::env::var("PATH").unwrap_or_default()
    );

    let mut child = Command::new(oksudo_bin())
        .args(["printf", "%s", "two words", "$(literal)"])
        .env("HOME", dir.path())
        .env("PATH", &path_env)
        .env("SUDO_ASKPASS", "/wrong/askpass")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn oksudo");

    let child_pid = child.id();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"fixture input\n")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(23));

    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        report["args"],
        serde_json::json!(["-k", "-A", "printf", "%s", "two words", "$(literal)"])
    );
    assert_eq!(report["pid"].as_u64(), Some(u64::from(child_pid)));
    assert_eq!(report["input"], "fixture input\n");
    assert_eq!(
        report["askpass"].as_str(),
        Some(expected_askpass.to_str().unwrap())
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), "fixture stderr\n");

    // Forward sudo options (including `-h <host>`) and `--` disambiguation
    for (args, expected) in [
        (
            vec!["-u", "nobody", "id"],
            vec!["-k", "-A", "-u", "nobody", "id"],
        ),
        (
            vec!["-h", "myhost", "id"],
            vec!["-k", "-A", "-h", "myhost", "id"],
        ),
        (
            vec!["--", "status", "--flag"],
            vec!["-k", "-A", "--", "status", "--flag"],
        ),
        (vec!["clear"], vec!["-k", "-A", "clear"]),
    ] {
        let out = Command::new(oksudo_bin())
            .args(&args)
            .env("HOME", dir.path())
            .env("PATH", &path_env)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(23));
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["args"], serde_json::json!(expected));
    }

    // Signal preservation
    let sig_out = Command::new(oksudo_bin())
        .arg("id")
        .env("HOME", dir.path())
        .env("PATH", &path_env)
        .env("FIXTURE_SIGNAL", "1")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(sig_out.status.signal(), Some(15));

    // Bare `--` and `--help` do not execute sudo
    let bare = Command::new(oksudo_bin())
        .arg("--")
        .env("PATH", &path_env)
        .output()
        .unwrap();
    assert_eq!(bare.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&bare.stderr).contains("fixture stderr"));

    let help = Command::new(oksudo_bin())
        .arg("--help")
        .env("PATH", &path_env)
        .output()
        .unwrap();
    assert!(help.status.success());
    assert!(!String::from_utf8_lossy(&help.stderr).contains("fixture stderr"));
}

#[test]
fn runner_reports_missing_sudo() {
    let dir = TempDir::new().unwrap();
    let out = Command::new(oksudo_bin())
        .arg("id")
        .env("HOME", dir.path())
        .env("PATH", dir.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(out.stdout, b"");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("Error:"), "stderr: {stderr}");
    assert!(stderr.contains("sudo"), "stderr: {stderr}");
}

struct HeadlessEnv {
    dir: TempDir,
    home: PathBuf,
    config_base: PathBuf,
    state_base: PathBuf,
    paths: AppPaths,
}

impl HeadlessEnv {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let home = dir.path().join("home");
        let config_base = dir.path().join("xdg-config");
        let state_base = dir.path().join("xdg-state");
        fs::create_dir_all(home.join(".ssh")).unwrap();

        let paths = AppPaths::from_roots(
            home.clone(),
            config_base.join("oksudo"),
            state_base.join("oksudo"),
        );

        let key = home.join(".ssh").join("id_ed25519");
        let status = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&key)
            .status()
            .unwrap();
        assert!(status.success());

        let now = Timestamp::now();
        save_totp_secret(
            &paths,
            &SecretString::from("JBSWY3DPEHPK3PXP".to_string()),
            StoreTarget::Identity(key.clone()),
            now,
        )
        .unwrap();
        store_password(
            &paths,
            &SecretString::from(" fixture ".to_string()),
            StoreTarget::Identity(key),
            now,
        )
        .unwrap();

        let test_proc = read_process_name(std::process::id()).unwrap();
        let mut cfg = Config::default_for_home(&home);
        cfg.allowed_paths = vec![home.clone()];
        cfg.allowed_processes = vec![test_proc];
        cfg.save(&paths.config_file()).unwrap();

        Self {
            dir,
            home,
            config_base,
            state_base,
            paths,
        }
    }

    fn run(
        &self,
        bin: PathBuf,
        cwd: &Path,
        args: &[&str],
        totp: Option<&str>,
    ) -> std::process::Output {
        let mut cmd = Command::new(bin);
        cmd.args(args)
            .current_dir(cwd)
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", &self.config_base)
            .env("XDG_STATE_HOME", &self.state_base)
            .env("OKSUDO_HEADLESS", "1")
            .stdin(Stdio::null());
        if let Some(code) = totp {
            cmd.env("TOTP", code);
        }
        cmd.output().unwrap()
    }
}

#[test]
fn headless_askpass_totp_approval_denial_and_cli_management_flow() {
    let env = HeadlessEnv::new();

    // `oksudo status` succeeds
    let status_out = env.run(oksudo_bin(), &env.home, &["status"], None);
    assert!(status_out.status.success(), "{status_out:?}");
    assert!(String::from_utf8_lossy(&status_out.stdout).contains("Status:   stored"));

    // Approved via $TOTP
    let valid_code =
        totp_code_at("JBSWY3DPEHPK3PXP", Timestamp::now(), 0, DEFAULT_TIME_STEP).unwrap();
    let approved = env.run(askpass_bin(), &env.home, &[], Some(&valid_code));
    assert!(
        approved.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&approved.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&approved.stdout), " fixture \n");

    // Replaying the same $TOTP code must be denied
    let replayed = env.run(askpass_bin(), &env.home, &[], Some(&valid_code));
    assert!(!replayed.status.success());
    assert_eq!(replayed.stdout, b"");

    // Split XDG_CONFIG_HOME override (without XDG_STATE_HOME) is rejected by oksudo-askpass
    let split_out = Command::new(askpass_bin())
        .current_dir(&env.home)
        .env("HOME", &env.home)
        .env("XDG_CONFIG_HOME", env.dir.path().join("evil-config"))
        .env_remove("XDG_STATE_HOME")
        .env("OKSUDO_HEADLESS", "1")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!split_out.status.success());
    assert_eq!(split_out.stdout, b"");

    // Denied with invalid $TOTP -> empty stdout, audit logs denied
    let denied = env.run(askpass_bin(), &env.home, &[], Some("000000"));
    assert!(!denied.status.success());
    assert_eq!(denied.stdout, b"");

    // Blocked from unauthorized cwd -> empty stdout, audit logs blocked
    let outside = env.dir.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    let blocked = env.run(askpass_bin(), &outside, &[], Some(&valid_code));
    assert!(!blocked.status.success());
    assert_eq!(blocked.stdout, b"");

    // Audit log captured approved + replayed denied + invalid denied + blocked
    let entries = read_recent(&env.paths.audit_log_file(), 10).unwrap();
    assert_eq!(entries.len(), 4);
    assert_eq!(entries[0].status, AuditStatus::Approved);
    assert_eq!(entries[1].status, AuditStatus::Denied);
    assert_eq!(entries[2].status, AuditStatus::Denied);
    assert_eq!(entries[3].status, AuditStatus::Blocked);

    // `oksudo config --no-expire` & `--show`
    assert!(
        env.run(oksudo_bin(), &env.home, &["config", "--no-expire"], None)
            .status
            .success()
    );

    let show_out = env.run(oksudo_bin(), &env.home, &["config", "--show"], None);
    assert!(show_out.status.success());
    let parsed: Value = serde_json::from_slice(&show_out.stdout).unwrap();
    assert_eq!(parsed["expirationHours"], 0);

    // `oksudo revoke` removes credential
    assert!(
        env.run(oksudo_bin(), &env.home, &["revoke"], None)
            .status
            .success()
    );
    assert!(
        !env.run(oksudo_bin(), &env.home, &["status"], None)
            .status
            .success()
    );

    // Corrupt config never outputs password
    fs::write(env.paths.config_file(), r#"{"requireUserConfirmation": 0}"#).unwrap();
    let corrupt_out = env.run(askpass_bin(), &env.home, &[], None);
    assert!(!corrupt_out.status.success());
    assert_eq!(corrupt_out.stdout, b"");
    assert!(!String::from_utf8_lossy(&corrupt_out.stderr).contains("fixture"));
}

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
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

fn write_fake_shell(dir: &Path, name: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, "#!/bin/sh\nexit 0\n").expect("write fake shell");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("chmod shell");
    path
}

fn system_bash_canonical() -> PathBuf {
    for candidate in ["/usr/bin/bash", "/bin/bash"] {
        let p = Path::new(candidate);
        if p.is_file() {
            return fs::canonicalize(p).expect("canonicalize system bash");
        }
    }
    panic!("expected /usr/bin/bash or /bin/bash to exist on test host");
}

fn write_ignoring_broken_pipe(mut writer: impl Write, data: &[u8]) {
    if let Err(err) = writer.write_all(data)
        && err.kind() != io::ErrorKind::BrokenPipe
    {
        panic!("write to child stdin failed: {err}");
    }
}

struct RunFixture {
    dir: TempDir,
    config_base: PathBuf,
    system_bash: PathBuf,
    path_env: String,
}

impl RunFixture {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let config_base = dir.path().join("xdg-config");
        write_fake_sudo(dir.path());
        // Put a decoy `bash` first on PATH to prove `oksudo run` ignores caller PATH for shells
        write_fake_shell(dir.path(), "bash");
        let path_env = format!(
            "{}:{}",
            dir.path().display(),
            std::env::var("PATH").unwrap_or_default()
        );
        Self {
            dir,
            config_base,
            system_bash: system_bash_canonical(),
            path_env,
        }
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(oksudo_bin());
        cmd.args(args)
            .env("HOME", self.dir.path())
            .env("XDG_CONFIG_HOME", &self.config_base)
            .env("PATH", &self.path_env);
        cmd
    }

    fn run_with_stdin(&self, args: &[&str], input: &[u8]) -> std::process::Output {
        let mut child = self
            .cmd(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn oksudo");
        write_ignoring_broken_pipe(child.stdin.take().unwrap(), input);
        child.wait_with_output().unwrap()
    }
}

fn assert_rejected_before_sudo(out: &std::process::Output) {
    assert!(!out.status.success());
    assert!(!String::from_utf8_lossy(&out.stderr).contains("fixture stderr"));
}

#[test]
fn run_delegates_scripts_flags_env_stdio_exit_and_signals() {
    let fx = RunFixture::new();
    let expected_askpass = askpass_bin();

    // Inline `-c` script: resolves trusted system bash (ignoring PATH decoy), forces stdin=/dev/null
    let mut child = fx
        .cmd(&["run", "-c", "printf '%s' 'two words' '$(literal)'"])
        .env("SUDO_ASKPASS", "/wrong/askpass")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn oksudo");
    let child_pid = child.id();
    write_ignoring_broken_pipe(child.stdin.take().unwrap(), b"ignored stdin\n");
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(23));

    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        report["args"],
        serde_json::json!([
            "-k",
            "-A",
            "--",
            fx.system_bash.to_str().unwrap(),
            "-c",
            "printf '%s' 'two words' '$(literal)'"
        ])
    );
    assert_eq!(report["pid"].as_u64(), Some(u64::from(child_pid)));
    assert_eq!(report["input"], "");
    assert_eq!(
        report["askpass"].as_str(),
        Some(expected_askpass.to_str().unwrap())
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), "fixture stderr\n");

    // Stdin multiline script: full script moved to `-c`, sudo receives empty stdin, stdout preserved
    let multiline = "cmd1 <<'EOF'\nline 1\nline 2\nEOF\n";
    let stdin_out = fx.run_with_stdin(&["run"], multiline.as_bytes());
    assert_eq!(stdin_out.status.code(), Some(23));
    let stdin_report: Value = serde_json::from_slice(&stdin_out.stdout).unwrap();
    assert_eq!(
        stdin_report["args"],
        serde_json::json!([
            "-k",
            "-A",
            "--",
            fx.system_bash.to_str().unwrap(),
            "-c",
            multiline
        ])
    );
    assert_eq!(stdin_report["input"], "");
}

#[test]
fn run_forwards_shell_sudo_flags_and_signals() {
    let fx = RunFixture::new();
    let fake_fish = fs::canonicalize(write_fake_shell(fx.dir.path(), "fish")).unwrap();

    // Explicitly permit the fixture fish path in policy config
    let cfg_dir = fx.config_base.join("oksudo");
    fs::create_dir_all(&cfg_dir).unwrap();
    let mut cfg = Config::default_for_home(fx.dir.path());
    cfg.allowed_shells = vec!["bash".into(), fake_fish.to_str().unwrap().into()];
    cfg.save(&cfg_dir.join("config.toml")).unwrap();

    // Forward shell & sudo flags (`-s`, `-u`, `-g`, `-E`, `-D`)
    let flag_out = fx
        .cmd(&[
            "run", "-s", "fish", "-u", "nobody", "-g", "wheel", "-E", "-D", "/tmp", "-c", "echo 1",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(flag_out.status.code(), Some(23));
    let flag_report: Value = serde_json::from_slice(&flag_out.stdout).unwrap();
    assert_eq!(
        flag_report["args"],
        serde_json::json!([
            "-k",
            "-A",
            "-u",
            "nobody",
            "-g",
            "wheel",
            "-E",
            "-D",
            "/tmp",
            "--",
            fake_fish.to_str().unwrap(),
            "-c",
            "echo 1"
        ])
    );

    // Signal preservation
    let sig_out = fx
        .cmd(&["run", "-c", "id"])
        .env("FIXTURE_SIGNAL", "1")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(sig_out.status.signal(), Some(15));

    // Symlinked `sh` preserves its `sh` basename (`argv[0]`) and respects allowlist
    cfg.default_shell = "sh".into();
    cfg.allowed_shells = vec!["sh".into()];
    cfg.save(&cfg_dir.join("config.toml")).unwrap();

    let sh_out = fx
        .cmd(&["run", "-s", "sh", "-c", "echo 1"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(sh_out.status.code(), Some(23));
    let sh_report: Value = serde_json::from_slice(&sh_out.stdout).unwrap();
    let sh_exec = sh_report["args"][3].as_str().unwrap();
    assert_eq!(
        Path::new(sh_exec).file_name().and_then(|s| s.to_str()),
        Some("sh"),
        "expected resolved sh path to keep 'sh' basename, got {sh_exec}"
    );

    // Restricting allowlist to only `bash` must reject `-s sh` even if `/usr/bin/sh -> bash`
    cfg.default_shell = "bash".into();
    cfg.allowed_shells = vec!["bash".into()];
    cfg.save(&cfg_dir.join("config.toml")).unwrap();
    let denied_sh = fx
        .cmd(&["run", "-s", "sh", "-c", "echo 1"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_rejected_before_sudo(&denied_sh);
    assert!(
        String::from_utf8_lossy(&denied_sh.stderr).contains("shell.allowed"),
        "expected error to reference shell.allowed, got: {}",
        String::from_utf8_lossy(&denied_sh.stderr)
    );
}

#[test]
fn run_rejects_invalid_scripts_shells_and_legacy_syntax() {
    let fx = RunFixture::new();
    let untrusted_bash = fx.dir.path().join("bash");
    let symlink_bash = fx.dir.path().join("link-bash");
    symlink(&fx.system_bash, &symlink_bash).unwrap();

    // Disallowed shell, untrusted path, relative path, symlink outside trusted dir,
    // empty script, and legacy direct-command syntax are rejected before sudo
    for args in [
        &["run", "-s", "python3", "-c", "print(1)"][..],
        &["run", "-s", untrusted_bash.to_str().unwrap(), "-c", "id"][..],
        &["run", "-s", symlink_bash.to_str().unwrap(), "-c", "id"][..],
        &["run", "-s", "./bash", "-D", "/tmp", "-c", "id"][..],
        &["run", "-c", "   \n  "][..],
        &["id"][..],
    ] {
        let out = fx.cmd(args).stdin(Stdio::null()).output().unwrap();
        assert_rejected_before_sudo(&out);
    }

    // NUL byte and oversized script (> 64 KiB) on stdin are rejected before sudo
    assert_rejected_before_sudo(&fx.run_with_stdin(&["run"], b"echo hi\0bad"));
    assert_rejected_before_sudo(&fx.run_with_stdin(&["run"], &vec![b'a'; 65 * 1024]));

    let help = fx.cmd(&["--help"]).output().unwrap();
    assert!(help.status.success());
    assert!(!String::from_utf8_lossy(&help.stderr).contains("fixture stderr"));
}

#[test]
fn runner_reports_missing_sudo() {
    let dir = TempDir::new().unwrap();
    let out = Command::new(oksudo_bin())
        .args(["run", "-c", "id"])
        .env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", dir.path().join("xdg-config"))
        .env("PATH", dir.path())
        .stdin(Stdio::null())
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

    // `oksudo config --no-expire`, `--default-shell fish`, & `--show`
    assert!(
        env.run(oksudo_bin(), &env.home, &["config", "--no-expire"], None)
            .status
            .success()
    );
    assert!(
        env.run(
            oksudo_bin(),
            &env.home,
            &["config", "--default-shell", "fish"],
            None
        )
        .status
        .success()
    );

    let show_out = env.run(oksudo_bin(), &env.home, &["config", "--show"], None);
    assert!(show_out.status.success());
    let show_str = String::from_utf8(show_out.stdout).unwrap();
    let parsed = Config::parse_str(&show_str, &env.home).unwrap();
    assert_eq!(parsed.expiration_hours, 0);
    assert_eq!(parsed.default_shell, "fish");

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
    fs::write(
        env.paths.config_file(),
        "[policy]\nrequire_user_confirmation = 0\n",
    )
    .unwrap();
    let corrupt_out = env.run(askpass_bin(), &env.home, &[], None);
    assert!(!corrupt_out.status.success());
    assert_eq!(corrupt_out.stdout, b"");
    assert!(!String::from_utf8_lossy(&corrupt_out.stderr).contains("fixture"));
}

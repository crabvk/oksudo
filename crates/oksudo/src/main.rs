mod commands;
mod doctor;

use std::env;
use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, IsTerminal, Read};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use clap::{Args, Parser, Subcommand};
use oksudo_core::config::{
    Config, TRUSTED_SHELL_DIRS, is_valid_shell_spec, path_basename, shell_matches_allowed,
};
use oksudo_core::{AppPaths, Error, Result};

pub const MAX_SCRIPT_BYTES: usize = 64 * 1024;

#[derive(Debug, Parser)]
#[command(
    name = "oksudo",
    version,
    about = "Run privileged shell scripts with desktop approval or manage stored credentials."
)]
struct Cli {
    #[command(subcommand)]
    command: Subcommands,
}

#[derive(Debug, Subcommand)]
enum Subcommands {
    /// Run a shell script with sudo approval
    Run(RunArgs),
    /// Encrypt and store your sudo password
    Set(EncryptTargetArgs),
    /// Remove the stored sudo password
    Revoke,
    /// Check stored credential status, backend, expiry, and TOTP configuration
    Status,
    /// Configure or use TOTP for headless sessions
    Totp {
        #[command(subcommand)]
        command: TotpSubcommands,
    },
    /// View or modify oksudo policy configuration
    Config(ConfigArgs),
    /// Show recent askpass audit entries
    Audit {
        /// Number of recent entries to display
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Verify sudo, askpass helper, shell, policy, and key permissions
    Doctor {
        /// Run a live `sudo -k -A -- <shell> -c 'echo Success!'` test
        #[arg(long)]
        test: bool,
    },
}

#[derive(Debug, Args)]
pub struct RunArgs {
    /// Shell to execute (defaults to config `shell.default`, e.g. bash, fish)
    #[arg(short = 's', long = "shell", value_name = "SHELL")]
    pub shell: Option<String>,
    /// Inline script to execute (if omitted, reads script from stdin)
    #[arg(short = 'c', long = "command", value_name = "SCRIPT")]
    pub command: Option<String>,
    /// Run as target user (forwarded to `sudo -u`)
    #[arg(short = 'u', long = "user", value_name = "USER")]
    pub user: Option<String>,
    /// Run as target group (forwarded to `sudo -g`)
    #[arg(short = 'g', long = "group", value_name = "GROUP")]
    pub group: Option<String>,
    /// Preserve caller environment (forwarded to `sudo -E`)
    #[arg(short = 'E', long = "preserve-env")]
    pub preserve_env: bool,
    /// Change working directory before running (forwarded to `sudo -D`)
    #[arg(short = 'D', long = "chdir", value_name = "DIR")]
    pub chdir: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct EncryptTargetArgs {
    /// Path to an SSH private key or native age identity file
    #[arg(long, value_name = "PATH", conflicts_with = "passphrase")]
    pub identity: Option<PathBuf>,
    /// Encrypt using a passphrase (age scrypt) instead of an SSH/age key
    #[arg(long)]
    pub passphrase: bool,
}

#[derive(Debug, Subcommand)]
enum TotpSubcommands {
    /// Generate and store a new TOTP secret
    Setup(EncryptTargetArgs),
    /// Store sudo password with TOTP verification (headless mode)
    SetPassword(EncryptTargetArgs),
}

#[derive(Debug, Args)]
#[command(group(
    clap::ArgGroup::new("action")
        .required(true)
        .args(["show", "no_expire", "expire_hours", "default_shell"])
))]
pub struct ConfigArgs {
    /// Print validated policy as TOML
    #[arg(long)]
    pub show: bool,
    /// Disable password expiration (sets `policy.expiration_hours` = 0)
    #[arg(long)]
    pub no_expire: bool,
    /// Set password expiration in hours (0 disables expiration)
    #[arg(long, value_name = "N")]
    pub expire_hours: Option<u64>,
    /// Set default shell for `oksudo run` (must be permitted by `shell.allowed`)
    #[arg(long, value_name = "SHELL")]
    pub default_shell: Option<String>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let paths = match AppPaths::from_env() {
        Ok(paths) => paths,
        Err(err) => {
            eprintln!("Error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let result = match cli.command {
        Subcommands::Run(args) => exec_run(&paths, &args),
        Subcommands::Set(args) => commands::cmd_set(&paths, &args),
        Subcommands::Revoke => commands::cmd_revoke(&paths),
        Subcommands::Status => commands::cmd_status(&paths),
        Subcommands::Totp { command } => match command {
            TotpSubcommands::Setup(args) => commands::cmd_totp_setup(&paths, &args),
            TotpSubcommands::SetPassword(args) => commands::cmd_totp_set_password(&paths, &args),
        },
        Subcommands::Config(args) => commands::cmd_config(&paths, &args),
        Subcommands::Audit { limit } => commands::cmd_audit(&paths, limit),
        Subcommands::Doctor { test } => doctor::cmd_doctor(&paths, test),
    };

    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::FAILURE
        }
    }
}

pub fn locate_askpass() -> Result<PathBuf> {
    if let Ok(current_exe) = env::current_exe()
        && let Some(dir) = current_exe.parent()
    {
        let sibling = dir.join("oksudo-askpass");
        if is_executable(&sibling) {
            return Ok(sibling);
        }
    }

    if let Some(path_var) = env::var_os("PATH")
        && let Some(found) = find_executable_on_path(&path_var, "oksudo-askpass")
    {
        return Ok(found);
    }

    Err(Error::Config(
        "'oksudo-askpass' not found alongside oksudo or on PATH".into(),
    ))
}

fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.is_file() && std::fs::metadata(path).is_ok_and(|m| m.permissions().mode() & 0o111 != 0)
}

fn find_executable_on_path(path_var: &OsStr, name: &str) -> Option<PathBuf> {
    env::split_paths(path_var)
        .map(|dir| dir.join(name))
        .find(|candidate| is_executable(candidate))
}

pub fn resolve_shell(requested: &str, allowed_shells: &[String]) -> Result<PathBuf> {
    if !is_valid_shell_spec(requested) {
        return Err(Error::Config(format!(
            "invalid shell specification '{requested}' (use a shell name or absolute path)"
        )));
    }

    let candidate = if requested.starts_with('/') {
        let path = PathBuf::from(requested);
        if is_executable(&path) {
            path
        } else {
            return Err(Error::Config(format!(
                "shell '{}' is not an executable file",
                path.display()
            )));
        }
    } else {
        // First check explicit absolute paths in `shell.allowed` with matching basename
        // (e.g. NixOS `/run/current-system/sw/bin/fish`), then trusted system dirs.
        let from_allowed = allowed_shells
            .iter()
            .filter(|entry| entry.starts_with('/') && path_basename(entry) == Some(requested))
            .map(PathBuf::from)
            .find(|p| is_executable(p));

        from_allowed
            .or_else(|| {
                TRUSTED_SHELL_DIRS
                    .iter()
                    .map(|dir| Path::new(dir).join(requested))
                    .find(|p| is_executable(p))
            })
            .ok_or_else(|| {
                Error::Config(format!(
                    "shell '{requested}' not found in trusted system directories"
                ))
            })?
    };

    let canonical = std::fs::canonicalize(&candidate).map_err(|err| {
        Error::Config(format!(
            "cannot resolve shell '{}': {err}",
            candidate.display()
        ))
    })?;
    if !is_executable(&canonical) {
        return Err(Error::Config(format!(
            "shell '{}' is not an executable file",
            canonical.display()
        )));
    }

    if !shell_matches_allowed(&candidate, &canonical, allowed_shells) {
        return Err(Error::Security(format!(
            "shell '{}' ({}) is not permitted by shell.allowed",
            requested,
            canonical.display()
        )));
    }

    // Preserve the shell's symlink basename (e.g. `/usr/bin/sh` instead of `/usr/bin/bash`
    // or `/bin/busybox`) so `argv[0]` dispatch and approval dialog labels stay accurate,
    // while still canonicalizing the parent directory to prevent parent-symlink TOCTOU.
    let parent = candidate.parent().ok_or_else(|| {
        Error::Config(format!(
            "shell '{}' has no parent directory",
            candidate.display()
        ))
    })?;
    let file_name = candidate.file_name().ok_or_else(|| {
        Error::Config(format!("shell '{}' has no file name", candidate.display()))
    })?;
    let canonical_parent = std::fs::canonicalize(parent).map_err(|err| {
        Error::Config(format!(
            "cannot resolve shell directory '{}': {err}",
            parent.display()
        ))
    })?;

    Ok(canonical_parent.join(file_name))
}

fn validate_script_bytes(bytes: &[u8]) -> Result<()> {
    if bytes.len() > MAX_SCRIPT_BYTES {
        return Err(Error::Config(format!(
            "script exceeds maximum allowed size of {} KiB",
            MAX_SCRIPT_BYTES / 1024
        )));
    }
    if bytes.contains(&0) {
        return Err(Error::Config("script must not contain NUL bytes".into()));
    }
    Ok(())
}

fn read_script(args: &RunArgs) -> Result<String> {
    let script = if let Some(cmd) = &args.command {
        validate_script_bytes(cmd.as_bytes())?;
        cmd.clone()
    } else {
        let stdin = io::stdin();
        if stdin.is_terminal() {
            return Err(Error::Config(
                "no script provided; pass -c <script> or pipe a script on stdin".into(),
            ));
        }
        let mut buf = Vec::new();
        stdin
            .take((MAX_SCRIPT_BYTES + 1) as u64)
            .read_to_end(&mut buf)?;
        validate_script_bytes(&buf)?;
        String::from_utf8(buf)
            .map_err(|_| Error::Config("script on stdin must be valid UTF-8".into()))?
    };

    if script.trim().is_empty() {
        return Err(Error::Config("script must not be empty".into()));
    }

    Ok(script)
}

fn exec_run(paths: &AppPaths, args: &RunArgs) -> Result<bool> {
    let config = Config::load(&paths.config_file(), &paths.home)?;
    let shell_spec = args.shell.as_deref().unwrap_or(&config.default_shell);
    let shell_path = resolve_shell(shell_spec, &config.allowed_shells)?;
    let script = read_script(args)?;
    let askpass = locate_askpass()?;

    let mut cmd = Command::new("sudo");
    cmd.arg("-k").arg("-A");
    if let Some(user) = &args.user {
        cmd.arg("-u").arg(user);
    }
    if let Some(group) = &args.group {
        cmd.arg("-g").arg(group);
    }
    if args.preserve_env {
        cmd.arg("-E");
    }
    if let Some(chdir) = &args.chdir {
        cmd.arg("-D").arg(chdir);
    }
    cmd.arg("--").arg(&shell_path).arg("-c").arg(&script);
    cmd.env("SUDO_ASKPASS", &askpass);

    let dev_null = File::open("/dev/null")?;
    if dev_null.as_raw_fd() == 0 {
        rustix::io::fcntl_setfd(&dev_null, rustix::io::FdFlags::empty())
            .map_err(|err| io::Error::from_raw_os_error(err.raw_os_error()))?;
        std::mem::forget(dev_null);
    } else {
        rustix::stdio::dup2_stdin(&dev_null)
            .map_err(|err| io::Error::from_raw_os_error(err.raw_os_error()))?;
    }

    let err = cmd.exec();
    Err(Error::Io(io::Error::new(
        err.kind(),
        format!("failed to execute sudo: {err}"),
    )))
}

mod commands;
mod doctor;

use std::env;
use std::ffi::OsString;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use clap::{Args, Parser, Subcommand};
use oksudo_core::{AppPaths, Error, Result};

const MANAGEMENT_SUBCOMMANDS: &[&str] = &[
    "set",
    "revoke",
    "status",
    "totp",
    "config",
    "audit",
    "doctor",
    "help",
    "--help",
    "--version",
];

const STANDALONE_FLAGS: &[&str] = &["-h", "-V"];

#[derive(Debug, Parser)]
#[command(
    name = "oksudo",
    version,
    about = "Run commands with sudo approval or manage stored credentials.",
    after_help = "Run: oksudo [sudo options] <command> [args ...].\n\
                  Use `oksudo -- <command>` if the command name matches a management subcommand."
)]
struct Cli {
    #[command(subcommand)]
    command: Subcommands,
}

#[derive(Debug, Subcommand)]
enum Subcommands {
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
    /// Verify sudo, askpass helper, policy, and key permissions
    Doctor {
        /// Run a live `sudo -k -A echo Success!` test
        #[arg(long)]
        test: bool,
    },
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
        .args(["show", "no_expire", "expire_hours"])
))]
pub struct ConfigArgs {
    /// Print validated policy as JSON
    #[arg(long)]
    pub show: bool,
    /// Disable password expiration (sets expirationHours = 0)
    #[arg(long)]
    pub no_expire: bool,
    /// Set password expiration in hours (0 disables expiration)
    #[arg(long, value_name = "N")]
    pub expire_hours: Option<u64>,
}

fn main() -> ExitCode {
    let raw_args: Vec<OsString> = env::args_os().skip(1).collect();

    if let Some(first) = raw_args.first() {
        let is_management = first.to_str().is_some_and(|s| {
            MANAGEMENT_SUBCOMMANDS.contains(&s)
                || (raw_args.len() == 1 && STANDALONE_FLAGS.contains(&s))
        });

        if !is_management {
            if raw_args.len() == 1 && first == "--" {
                eprintln!("error: expected a command after `--`");
                eprintln!("Usage: oksudo -- <command> [args ...]");
                return ExitCode::from(2);
            }
            return exec_sudo(&raw_args);
        }
    }

    let cli = Cli::parse();
    let paths = match AppPaths::from_env() {
        Ok(paths) => paths,
        Err(err) => {
            eprintln!("Error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let result = match cli.command {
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

    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join("oksudo-askpass");
            if is_executable(&candidate) {
                return Ok(candidate);
            }
        }
    }

    Err(Error::Config(
        "'oksudo-askpass' not found alongside oksudo or on PATH".into(),
    ))
}

fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.is_file() && std::fs::metadata(path).is_ok_and(|m| m.permissions().mode() & 0o111 != 0)
}

fn exec_sudo(args: &[OsString]) -> ExitCode {
    let askpass = match locate_askpass() {
        Ok(path) => path,
        Err(err) => {
            eprintln!("Error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let mut cmd = Command::new("sudo");
    cmd.arg("-k").arg("-A").args(args);
    cmd.env("SUDO_ASKPASS", &askpass);

    let err = cmd.exec();
    eprintln!("Error: failed to execute sudo: {err}");
    ExitCode::FAILURE
}

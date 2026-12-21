use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::fs_util::atomic_write_private;
use crate::{Error, Result};

pub const MAX_EXPIRATION_HOURS: u64 = 876_000; // 100 years
pub const MAX_LOCKOUT_MINUTES: u64 = 525_600; // 1 year
pub const MAX_APPROVAL_TIMEOUT_SECONDS: u64 = 86_400; // 24 hours
pub const DEFAULT_SHELL: &str = "bash";
pub const DEFAULT_ALLOWED_SHELLS: &[&str] = &["bash", "sh", "zsh", "fish", "dash"];
pub const TRUSTED_SHELL_DIRS: &[&str] =
    &["/usr/bin", "/bin", "/usr/local/bin", "/opt/homebrew/bin"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub require_user_confirmation: bool,
    pub allowed_paths: Vec<PathBuf>,
    pub expiration_hours: u64,
    pub allowed_processes: Vec<String>,
    pub max_attempts_per_hour: u32,
    pub lockout_minutes: u64,
    pub approval_timeout_seconds: u64,
    pub default_shell: String,
    pub allowed_shells: Vec<String>,
    pub dialog_resizable: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default)]
    policy: RawPolicy,
    #[serde(default)]
    rate_limit: RawRateLimit,
    #[serde(default)]
    shell: RawShell,
    #[serde(default)]
    dialog: RawDialog,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicy {
    require_user_confirmation: Option<bool>,
    allowed_paths: Option<Vec<PathBuf>>,
    allowed_processes: Option<Vec<String>>,
    expiration_hours: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRateLimit {
    max_attempts_per_hour: Option<u32>,
    lockout_minutes: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawShell {
    default: Option<String>,
    allowed: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDialog {
    timeout_seconds: Option<u64>,
    resizable: Option<bool>,
}

#[derive(Serialize)]
struct TomlConfig<'a> {
    policy: TomlPolicy<'a>,
    rate_limit: TomlRateLimit,
    shell: TomlShell<'a>,
    dialog: TomlDialog,
}

#[derive(Serialize)]
struct TomlPolicy<'a> {
    require_user_confirmation: bool,
    allowed_paths: &'a [PathBuf],
    allowed_processes: &'a [String],
    expiration_hours: u64,
}

#[derive(Serialize)]
struct TomlRateLimit {
    max_attempts_per_hour: u32,
    lockout_minutes: u64,
}

#[derive(Serialize)]
struct TomlShell<'a> {
    default: &'a str,
    allowed: &'a [String],
}

#[derive(Serialize)]
struct TomlDialog {
    timeout_seconds: u64,
    resizable: bool,
}

impl<'a> From<&'a Config> for TomlConfig<'a> {
    fn from(config: &'a Config) -> Self {
        Self {
            policy: TomlPolicy {
                require_user_confirmation: config.require_user_confirmation,
                allowed_paths: &config.allowed_paths,
                allowed_processes: &config.allowed_processes,
                expiration_hours: config.expiration_hours,
            },
            rate_limit: TomlRateLimit {
                max_attempts_per_hour: config.max_attempts_per_hour,
                lockout_minutes: config.lockout_minutes,
            },
            shell: TomlShell {
                default: &config.default_shell,
                allowed: &config.allowed_shells,
            },
            dialog: TomlDialog {
                timeout_seconds: config.approval_timeout_seconds,
                resizable: config.dialog_resizable,
            },
        }
    }
}

pub fn is_valid_shell_spec(spec: &str) -> bool {
    if spec.is_empty() || spec.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    if spec.contains('/') {
        spec.starts_with('/')
            && !spec.ends_with('/')
            && path_basename(spec).is_some()
            && !spec.split('/').any(|seg| seg == "." || seg == "..")
    } else {
        spec != "." && spec != ".."
    }
}

pub fn path_basename(path: &str) -> Option<&str> {
    Path::new(path).file_name().and_then(|s| s.to_str())
}

pub fn is_in_trusted_shell_dir(path: &Path) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    TRUSTED_SHELL_DIRS.iter().any(|dir| parent == Path::new(dir))
}

pub fn is_trusted_shell_target(path: &Path) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    let canonical_parent = fs::canonicalize(parent).ok();
    let in_trusted_dir = TRUSTED_SHELL_DIRS.iter().any(|dir| {
        let trusted = Path::new(dir);
        parent == trusted
            || canonical_parent.as_deref().is_some_and(|cp| {
                cp == trusted || fs::canonicalize(trusted).is_ok_and(|ct| cp == ct)
            })
    });
    if in_trusted_dir {
        return true;
    }
    // Canonicalized Homebrew shell binaries on macOS (e.g. /opt/homebrew/Cellar/fish/3.7.1/bin/fish)
    parent.file_name().and_then(|s| s.to_str()) == Some("bin")
        && (parent.starts_with("/opt/homebrew/Cellar") || parent.starts_with("/usr/local/Cellar"))
}

fn normalized_parent_path(path: &Path) -> Option<PathBuf> {
    let parent = path.parent()?;
    let file_name = path.file_name()?;
    let canonical_parent = fs::canonicalize(parent).ok()?;
    Some(canonical_parent.join(file_name))
}

pub fn shell_matches_allowed(
    candidate: &Path,
    canonical: &Path,
    allowed_shells: &[String],
) -> bool {
    let candidate_basename = candidate.file_name().and_then(|s| s.to_str());
    let candidate_trusted =
        is_in_trusted_shell_dir(candidate) && is_trusted_shell_target(canonical);
    let candidate_norm = normalized_parent_path(candidate);

    allowed_shells.iter().any(|allowed| {
        if allowed.starts_with('/') {
            let allowed_path = Path::new(allowed);
            if candidate == allowed_path {
                return true;
            }
            if candidate_norm.is_some() && candidate_norm == normalized_parent_path(allowed_path) {
                return true;
            }
            let same_target = canonical == allowed_path
                || fs::canonicalize(allowed_path).is_ok_and(|c| c == canonical);
            same_target
                && (candidate == canonical || candidate.file_name() == allowed_path.file_name())
        } else {
            candidate_trusted && candidate_basename == Some(allowed.as_str())
        }
    })
}

fn default_shell_matches_allowed(default_shell: &str, allowed_shells: &[String]) -> bool {
    let default_basename = path_basename(default_shell);
    allowed_shells.iter().any(|allowed| {
        if allowed == default_shell {
            return true;
        }
        if !allowed.contains('/') {
            return default_basename == Some(allowed.as_str())
                && (!default_shell.contains('/')
                    || is_in_trusted_shell_dir(Path::new(default_shell)));
        }
        if !default_shell.contains('/') {
            return path_basename(allowed) == Some(default_shell);
        }
        fs::canonicalize(default_shell)
            .ok()
            .zip(fs::canonicalize(allowed).ok())
            .is_some_and(|(a, b)| a == b)
    })
}

impl Config {
    pub fn default_for_home(home: &Path) -> Self {
        Self {
            require_user_confirmation: true,
            allowed_paths: vec![home.to_path_buf(), PathBuf::from("/tmp")],
            expiration_hours: 168,
            allowed_processes: vec!["sudo".to_string()],
            max_attempts_per_hour: 30,
            lockout_minutes: 15,
            approval_timeout_seconds: 60,
            default_shell: DEFAULT_SHELL.to_string(),
            allowed_shells: DEFAULT_ALLOWED_SHELLS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            dialog_resizable: false,
        }
    }

    pub fn load(config_file: &Path, home: &Path) -> Result<Self> {
        let text = match fs::read_to_string(config_file) {
            Ok(text) => text,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Ok(Self::default_for_home(home));
            }
            Err(err) => {
                return Err(Error::Config(format!(
                    "cannot read policy at {}: {err}",
                    config_file.display()
                )));
            }
        };

        Self::parse_str(&text, home)
    }

    pub fn parse_str(text: &str, home: &Path) -> Result<Self> {
        let raw: RawConfig = toml::from_str(text)
            .map_err(|err| Error::Config(format!("invalid TOML policy: {err}")))?;

        let defaults = Self::default_for_home(home);
        let config = Self {
            require_user_confirmation: raw
                .policy
                .require_user_confirmation
                .unwrap_or(defaults.require_user_confirmation),
            allowed_paths: raw.policy.allowed_paths.unwrap_or(defaults.allowed_paths),
            expiration_hours: raw
                .policy
                .expiration_hours
                .unwrap_or(defaults.expiration_hours),
            allowed_processes: raw
                .policy
                .allowed_processes
                .unwrap_or(defaults.allowed_processes),
            max_attempts_per_hour: raw
                .rate_limit
                .max_attempts_per_hour
                .unwrap_or(defaults.max_attempts_per_hour),
            lockout_minutes: raw
                .rate_limit
                .lockout_minutes
                .unwrap_or(defaults.lockout_minutes),
            approval_timeout_seconds: raw
                .dialog
                .timeout_seconds
                .unwrap_or(defaults.approval_timeout_seconds),
            default_shell: raw.shell.default.unwrap_or(defaults.default_shell),
            allowed_shells: raw.shell.allowed.unwrap_or(defaults.allowed_shells),
            dialog_resizable: raw.dialog.resizable.unwrap_or(defaults.dialog_resizable),
        };

        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        if self.expiration_hours > MAX_EXPIRATION_HOURS {
            return Err(Error::Config(format!(
                "policy.expiration_hours must be <= {MAX_EXPIRATION_HOURS}"
            )));
        }
        if self.max_attempts_per_hour < 1 {
            return Err(Error::Config(
                "rate_limit.max_attempts_per_hour must be >= 1".into(),
            ));
        }
        if self.lockout_minutes < 1 || self.lockout_minutes > MAX_LOCKOUT_MINUTES {
            return Err(Error::Config(format!(
                "rate_limit.lockout_minutes must be between 1 and {MAX_LOCKOUT_MINUTES}"
            )));
        }
        if self.approval_timeout_seconds < 5
            || self.approval_timeout_seconds > MAX_APPROVAL_TIMEOUT_SECONDS
        {
            return Err(Error::Config(format!(
                "dialog.timeout_seconds must be between 5 and {MAX_APPROVAL_TIMEOUT_SECONDS}"
            )));
        }
        for path in &self.allowed_paths {
            if path.as_os_str().is_empty() || !path.is_absolute() {
                return Err(Error::Config(format!(
                    "policy.allowed_paths must contain nonempty absolute paths (got '{}')",
                    path.display()
                )));
            }
        }
        for proc_name in &self.allowed_processes {
            if proc_name.is_empty() {
                return Err(Error::Config(
                    "policy.allowed_processes must contain nonempty strings".into(),
                ));
            }
        }
        if self.allowed_shells.is_empty() {
            return Err(Error::Config(
                "shell.allowed must contain at least one shell".into(),
            ));
        }
        for shell in &self.allowed_shells {
            if !is_valid_shell_spec(shell) {
                return Err(Error::Config(format!(
                    "shell.allowed contains invalid shell entry '{shell}'"
                )));
            }
        }
        if !is_valid_shell_spec(&self.default_shell) {
            return Err(Error::Config(format!(
                "shell.default '{}' must be a nonempty shell name or path without whitespace",
                self.default_shell
            )));
        }
        if !default_shell_matches_allowed(&self.default_shell, &self.allowed_shells) {
            return Err(Error::Config(format!(
                "shell.default '{}' is not permitted by shell.allowed",
                self.default_shell
            )));
        }
        Ok(())
    }

    pub fn to_toml_string(&self) -> Result<String> {
        toml::to_string_pretty(&TomlConfig::from(self))
            .map_err(|err| Error::Config(format!("failed to serialize config: {err}")))
    }

    pub fn save(&self, config_file: &Path) -> Result<()> {
        self.validate()?;
        let mut content = self.to_toml_string()?;
        if !content.ends_with('\n') {
            content.push('\n');
        }
        atomic_write_private(config_file, content.as_bytes())
    }
}

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::fs_util::atomic_write_private;
use crate::{Error, Result};

pub const MAX_EXPIRATION_HOURS: u64 = 876_000; // 100 years
pub const MAX_LOCKOUT_MINUTES: u64 = 525_600; // 1 year
pub const MAX_APPROVAL_TIMEOUT_SECONDS: u64 = 86_400; // 24 hours

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Config {
    pub require_user_confirmation: bool,
    pub allowed_paths: Vec<PathBuf>,
    pub expiration_hours: u64,
    pub allowed_processes: Vec<String>,
    pub max_attempts_per_hour: u32,
    pub lockout_minutes: u64,
    pub approval_timeout_seconds: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawConfig {
    require_user_confirmation: Option<bool>,
    allowed_paths: Option<Vec<PathBuf>>,
    expiration_hours: Option<u64>,
    allowed_processes: Option<Vec<String>>,
    max_attempts_per_hour: Option<u32>,
    lockout_minutes: Option<u64>,
    approval_timeout_seconds: Option<u64>,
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
        let value: Value = serde_json::from_str(text)
            .map_err(|err| Error::Config(format!("invalid JSON policy: {err}")))?;

        let obj = value
            .as_object()
            .ok_or_else(|| Error::Config("config must be a JSON object".into()))?;

        for (key, field_val) in obj {
            if field_val.is_null() {
                return Err(Error::Config(format!("setting '{key}' must not be null")));
            }
        }

        let raw: RawConfig = serde_json::from_value(value)
            .map_err(|err| Error::Config(format!("invalid policy setting: {err}")))?;

        let defaults = Self::default_for_home(home);
        let config = Self {
            require_user_confirmation: raw
                .require_user_confirmation
                .unwrap_or(defaults.require_user_confirmation),
            allowed_paths: raw.allowed_paths.unwrap_or(defaults.allowed_paths),
            expiration_hours: raw.expiration_hours.unwrap_or(defaults.expiration_hours),
            allowed_processes: raw.allowed_processes.unwrap_or(defaults.allowed_processes),
            max_attempts_per_hour: raw
                .max_attempts_per_hour
                .unwrap_or(defaults.max_attempts_per_hour),
            lockout_minutes: raw.lockout_minutes.unwrap_or(defaults.lockout_minutes),
            approval_timeout_seconds: raw
                .approval_timeout_seconds
                .unwrap_or(defaults.approval_timeout_seconds),
        };

        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        if self.expiration_hours > MAX_EXPIRATION_HOURS {
            return Err(Error::Config(format!(
                "expirationHours must be <= {MAX_EXPIRATION_HOURS}"
            )));
        }
        if self.max_attempts_per_hour < 1 {
            return Err(Error::Config("maxAttemptsPerHour must be >= 1".into()));
        }
        if self.lockout_minutes < 1 || self.lockout_minutes > MAX_LOCKOUT_MINUTES {
            return Err(Error::Config(format!(
                "lockoutMinutes must be between 1 and {MAX_LOCKOUT_MINUTES}"
            )));
        }
        if self.approval_timeout_seconds < 5
            || self.approval_timeout_seconds > MAX_APPROVAL_TIMEOUT_SECONDS
        {
            return Err(Error::Config(format!(
                "approvalTimeoutSeconds must be between 5 and {MAX_APPROVAL_TIMEOUT_SECONDS}"
            )));
        }
        for path in &self.allowed_paths {
            if path.as_os_str().is_empty() || !path.is_absolute() {
                return Err(Error::Config(format!(
                    "allowedPaths must contain nonempty absolute paths (got '{}')",
                    path.display()
                )));
            }
        }
        for proc_name in &self.allowed_processes {
            if proc_name.is_empty() {
                return Err(Error::Config(
                    "allowedProcesses must contain nonempty strings".into(),
                ));
            }
        }
        Ok(())
    }

    pub fn save(&self, config_file: &Path) -> Result<()> {
        self.validate()?;
        let mut json = serde_json::to_string_pretty(self)
            .map_err(|err| Error::Config(format!("failed to serialize config: {err}")))?;
        json.push('\n');
        atomic_write_private(config_file, json.as_bytes())
    }
}

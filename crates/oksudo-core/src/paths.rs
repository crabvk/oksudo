use std::env;
use std::path::PathBuf;

use crate::{Error, Result};

const APP_DIR: &str = "oksudo";

#[derive(Debug, Clone)]
pub struct AppPaths {
    pub home: PathBuf,
    pub config_dir: PathBuf,
    pub state_dir: PathBuf,
}

impl AppPaths {
    pub fn from_env() -> Result<Self> {
        Self::from_env_impl(false)
    }

    /// Strict resolution for `oksudo-askpass`: prevents redirecting `config.json`
    /// via `XDG_CONFIG_HOME` independently of `XDG_STATE_HOME` (which would let a
    /// direct caller swap in a permissive policy while loading real state credentials).
    pub fn from_env_strict() -> Result<Self> {
        Self::from_env_impl(true)
    }

    fn from_env_impl(forbid_split_config_override: bool) -> Result<Self> {
        let home = env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| Error::Config("HOME environment variable is not set".into()))?;
        if !home.is_absolute() {
            return Err(Error::Config(
                "HOME environment variable must be an absolute path".into(),
            ));
        }

        let default_config_base = home.join(".config");
        let default_state_base = home.join(".local").join("state");

        // Per the XDG Base Directory Specification, relative paths must be ignored.
        let env_config = env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute());
        let env_state = env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute());

        if forbid_split_config_override
            && let Some(cfg_override) = &env_config
            && cfg_override != &default_config_base
            && env_state.as_ref().is_none_or(|s| s == &default_state_base)
        {
            return Err(Error::Security(
                "refusing custom XDG_CONFIG_HOME without matching XDG_STATE_HOME".into(),
            ));
        }

        let config_base = env_config.unwrap_or(default_config_base);
        let state_base = env_state.unwrap_or(default_state_base);

        Ok(Self {
            home,
            config_dir: config_base.join(APP_DIR),
            state_dir: state_base.join(APP_DIR),
        })
    }

    pub fn from_roots(home: PathBuf, config_dir: PathBuf, state_dir: PathBuf) -> Self {
        Self {
            home,
            config_dir,
            state_dir,
        }
    }

    pub fn config_file(&self) -> PathBuf {
        self.config_dir.join("config.json")
    }

    pub fn credential_file(&self) -> PathBuf {
        self.state_dir.join("credential.json")
    }

    pub fn totp_file(&self) -> PathBuf {
        self.state_dir.join("totp.json")
    }

    pub fn totp_state_file(&self) -> PathBuf {
        self.state_dir.join("totp-state.json")
    }

    pub fn rate_limit_file(&self) -> PathBuf {
        self.state_dir.join("rate-limit.json")
    }

    pub fn audit_log_file(&self) -> PathBuf {
        self.state_dir.join("audit.log")
    }

    pub fn age_identity_file(&self) -> PathBuf {
        self.state_dir.join("identity.age")
    }

    pub fn ssh_dir(&self) -> PathBuf {
        self.home.join(".ssh")
    }
}

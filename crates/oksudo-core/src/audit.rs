use std::ffi::CString;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::sync::Once;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::Result;
use crate::fs_util::append_private_line;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AuditStatus {
    Approved,
    Denied,
    Blocked,
}

impl std::fmt::Display for AuditStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Approved => f.write_str("approved"),
            Self::Denied => f.write_str("denied"),
            Self::Blocked => f.write_str("blocked"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEntry {
    pub timestamp: Timestamp,
    pub pid: u32,
    pub process: String,
    pub caller_chain: Vec<String>,
    pub target_user: String,
    pub command: String,
    pub user: String,
    pub cwd: String,
    pub status: AuditStatus,
    pub reason: Option<String>,
}

pub fn write_entry(path: &Path, entry: &AuditEntry) -> Result<()> {
    let line = serde_json::to_string(entry)
        .map_err(|err| std::io::Error::new(ErrorKind::InvalidData, err))?;
    append_private_line(path, &line)
}

pub fn read_recent(path: &Path, limit: usize) -> Result<Vec<AuditEntry>> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err.into()),
    };

    let mut entries: Vec<AuditEntry> = text
        .lines()
        .filter_map(|line| serde_json::from_str::<AuditEntry>(line).ok())
        .collect();

    if entries.len() <= limit {
        Ok(entries)
    } else {
        Ok(entries.split_off(entries.len() - limit))
    }
}

#[derive(Debug, Clone, Copy)]
pub enum SyslogLevel {
    Info,
    Warning,
    Err,
    Crit,
}

static OPENLOG_ONCE: Once = Once::new();

#[allow(unsafe_code)]
pub fn syslog(level: SyslogLevel, message: &str) {
    OPENLOG_ONCE.call_once(|| {
        let ident = c"oksudo";
        // SAFETY: `ident` is a static NUL-terminated C string valid for the entire process lifetime.
        unsafe {
            libc::openlog(ident.as_ptr(), libc::LOG_PID, libc::LOG_AUTHPRIV);
        }
    });

    let priority = match level {
        SyslogLevel::Info => libc::LOG_INFO,
        SyslogLevel::Warning => libc::LOG_WARNING,
        SyslogLevel::Err => libc::LOG_ERR,
        SyslogLevel::Crit => libc::LOG_CRIT,
    };

    let sanitized = message.replace('\0', " ");
    if let Ok(c_msg) = CString::new(sanitized) {
        // SAFETY: Format string is a static literal `%s` with a single valid C string argument.
        unsafe {
            libc::syslog(priority, c"%s".as_ptr(), c_msg.as_ptr());
        }
    }
}

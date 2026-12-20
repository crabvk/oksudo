use std::path::PathBuf;

use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("credential error: {0}")]
    Credential(String),

    #[error("no password stored; run 'oksudo set'")]
    MissingCredential,

    #[error("stored password expired; run 'oksudo set'")]
    ExpiredCredential,

    #[error("private key permissions must be 600 or stricter: {0}")]
    KeyPermissions(PathBuf),

    #[error("crypto error: {0}")]
    Crypto(String),

    #[error("passphrase entry cancelled")]
    PassphraseCancelled,

    #[error("rate limit error: {0}")]
    RateLimit(String),

    #[error("TOTP error: {0}")]
    Totp(String),

    #[error("security check failed: {0}")]
    Security(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

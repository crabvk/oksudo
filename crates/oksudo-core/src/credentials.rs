use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use jiff::{SignedDuration, Timestamp};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::{
    Backend, CachedPrompt, SelectedIdentity, classify_identity_path, decrypt_bytes,
    encrypt_for_identity, encrypt_with_passphrase, ensure_default_age_identity,
    passphrase_requirement,
};
use crate::fs_util::{FileLock, atomic_write_private};
use crate::totp::reset_totp_replay_state;
use crate::{AppPaths, Error, Result};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CredentialRecord {
    pub backend: Backend,
    pub payload: String,
    pub identity: Option<PathBuf>,
    pub created_at: Option<Timestamp>,
}

impl CredentialRecord {
    pub fn empty() -> Self {
        Self {
            backend: Backend::Empty,
            payload: String::new(),
            identity: None,
            created_at: None,
        }
    }

    pub fn validate(&self) -> Result<()> {
        match self.backend {
            Backend::Empty => {
                if self.identity.is_some() {
                    return Err(Error::Credential(
                        "empty credential must not have an identity".into(),
                    ));
                }
                return Ok(());
            }
            Backend::Ssh | Backend::AgeIdentity => {
                let Some(id) = &self.identity else {
                    return Err(Error::Credential("credential missing identity path".into()));
                };
                if !id.is_absolute() {
                    return Err(Error::Credential(
                        "credential identity path must be absolute".into(),
                    ));
                }
            }
            Backend::Passphrase => {
                if self.identity.is_some() {
                    return Err(Error::Credential(
                        "passphrase credential must not have an identity path".into(),
                    ));
                }
            }
        }

        BASE64
            .decode(&self.payload)
            .map_err(|_| Error::Credential("credential payload is not valid base64".into()))?;
        Ok(())
    }

    pub fn is_expired(&self, expiration_hours: u64, now: Timestamp) -> bool {
        if expiration_hours == 0 {
            return false;
        }
        // Fail closed when expiration is enabled and created_at is missing or overflows.
        self.expires_at(expiration_hours)
            .is_none_or(|deadline| now >= deadline)
    }

    pub fn expires_at(&self, expiration_hours: u64) -> Option<Timestamp> {
        if expiration_hours == 0 {
            return None;
        }
        let created_at = self.created_at?;
        let secs = i64::try_from(expiration_hours).ok()?.checked_mul(3600)?;
        created_at.checked_add(SignedDuration::from_secs(secs)).ok()
    }
}

#[derive(Debug, Clone)]
pub enum StoreTarget {
    DefaultAge,
    Identity(PathBuf),
    Passphrase(SecretString),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialState {
    Missing,
    Expired {
        backend: Backend,
        identity: Option<PathBuf>,
        created_at: Option<Timestamp>,
    },
    Stored {
        backend: Backend,
        identity: Option<PathBuf>,
        created_at: Option<Timestamp>,
        expires_at: Option<Timestamp>,
    },
}

pub fn validate_password(password: &str) -> Result<()> {
    if password.is_empty() || password.contains(['\n', '\r', '\0']) {
        return Err(Error::Credential(
            "password must be nonempty and contain no newline or NUL".into(),
        ));
    }
    Ok(())
}

pub fn store_password(
    paths: &AppPaths,
    password: &SecretString,
    target: StoreTarget,
    now: Timestamp,
) -> Result<CredentialRecord> {
    validate_password(password.expose_secret())?;
    let record = encrypt_record(paths, password.expose_secret().as_bytes(), target, now)?;
    let cred_path = paths.credential_file();
    let _lock = FileLock::acquire(&cred_path)?;
    write_record(&cred_path, &record)?;
    Ok(record)
}

pub fn inspect_password(
    paths: &AppPaths,
    expiration_hours: u64,
    now: Timestamp,
) -> Result<CredentialState> {
    let cred_path = paths.credential_file();
    let _lock = FileLock::acquire(&cred_path)?;
    let Some(record) = read_non_empty_record(&cred_path)? else {
        return Ok(CredentialState::Missing);
    };
    if record.is_expired(expiration_hours, now) {
        return Ok(CredentialState::Expired {
            backend: record.backend,
            identity: record.identity,
            created_at: record.created_at,
        });
    }
    let expires_at = record.expires_at(expiration_hours);
    Ok(CredentialState::Stored {
        backend: record.backend,
        identity: record.identity,
        created_at: record.created_at,
        expires_at,
    })
}

pub fn password_passphrase_requirement(
    paths: &AppPaths,
    expiration_hours: u64,
    now: Timestamp,
) -> Result<Option<String>> {
    let cred_path = paths.credential_file();
    let _lock = FileLock::acquire(&cred_path)?;
    let record = read_active_password_record(&cred_path, expiration_hours, now)?;
    passphrase_requirement(record.backend, record.identity.as_deref())
}

pub fn load_password(
    paths: &AppPaths,
    expiration_hours: u64,
    now: Timestamp,
    prompt: &CachedPrompt,
) -> Result<SecretString> {
    let record = {
        let cred_path = paths.credential_file();
        let _lock = FileLock::acquire(&cred_path)?;
        read_active_password_record(&cred_path, expiration_hours, now)?
    };
    decrypt_record_to_secret(
        &record,
        prompt,
        "credential-passphrase",
        "stored oksudo credential",
    )
}

pub fn revoke_password(paths: &AppPaths) -> Result<()> {
    let cred_path = paths.credential_file();
    let _lock = FileLock::acquire(&cred_path)?;
    write_record(&cred_path, &CredentialRecord::empty())
}

pub fn save_totp_secret(
    paths: &AppPaths,
    secret: &SecretString,
    target: StoreTarget,
    now: Timestamp,
) -> Result<CredentialRecord> {
    let record = encrypt_record(paths, secret.expose_secret().as_bytes(), target, now)?;
    let totp_path = paths.totp_file();
    {
        let _lock = FileLock::acquire(&totp_path)?;
        write_record(&totp_path, &record)?;
    }
    reset_totp_replay_state(&paths.totp_state_file())?;
    Ok(record)
}

pub fn has_totp_secret(paths: &AppPaths) -> Result<bool> {
    let totp_path = paths.totp_file();
    let _lock = FileLock::acquire(&totp_path)?;
    Ok(read_non_empty_record(&totp_path)?.is_some())
}

pub fn load_totp_secret(paths: &AppPaths, prompt: &CachedPrompt) -> Result<Option<SecretString>> {
    let record = {
        let totp_path = paths.totp_file();
        let _lock = FileLock::acquire(&totp_path)?;
        let Some(record) = read_non_empty_record(&totp_path)? else {
            return Ok(None);
        };
        record
    };
    let secret = decrypt_record_to_secret(
        &record,
        prompt,
        "totp-passphrase",
        "stored oksudo TOTP secret",
    )?;
    Ok(Some(secret))
}

fn read_active_password_record(
    cred_path: &Path,
    expiration_hours: u64,
    now: Timestamp,
) -> Result<CredentialRecord> {
    let record = read_non_empty_record(cred_path)?.ok_or(Error::MissingCredential)?;
    if record.is_expired(expiration_hours, now) {
        return Err(Error::ExpiredCredential);
    }
    Ok(record)
}

fn encrypt_record(
    paths: &AppPaths,
    plaintext: &[u8],
    target: StoreTarget,
    now: Timestamp,
) -> Result<CredentialRecord> {
    match target {
        StoreTarget::Passphrase(passphrase) => {
            let ciphertext = encrypt_with_passphrase(passphrase, plaintext)?;
            Ok(CredentialRecord {
                backend: Backend::Passphrase,
                payload: BASE64.encode(&ciphertext),
                identity: None,
                created_at: Some(now),
            })
        }
        StoreTarget::Identity(path) => {
            let selected = classify_identity_path(&path)?;
            encrypt_selected(&selected, plaintext, now)
        }
        StoreTarget::DefaultAge => {
            let (selected, _) = ensure_default_age_identity(&paths.age_identity_file())?;
            encrypt_selected(&selected, plaintext, now)
        }
    }
}

fn encrypt_selected(
    selected: &SelectedIdentity,
    plaintext: &[u8],
    now: Timestamp,
) -> Result<CredentialRecord> {
    let (backend, identity_path, ciphertext) = encrypt_for_identity(selected, plaintext)?;
    Ok(CredentialRecord {
        backend,
        payload: BASE64.encode(&ciphertext),
        identity: Some(identity_path),
        created_at: Some(now),
    })
}

fn decrypt_record_to_secret(
    record: &CredentialRecord,
    prompt: &CachedPrompt,
    passphrase_cache_key: &str,
    passphrase_description: &str,
) -> Result<SecretString> {
    let ciphertext = BASE64
        .decode(&record.payload)
        .map_err(|_| Error::Credential("stored payload is not valid base64".into()))?;
    let mut bytes = decrypt_bytes(
        record.backend,
        record.identity.as_deref(),
        &ciphertext,
        prompt,
        passphrase_cache_key,
        passphrase_description,
    )?;
    let raw = std::mem::take(&mut *bytes);
    let text = String::from_utf8(raw).map_err(|err| {
        let _zeroize_on_drop = Zeroizing::new(err.into_bytes());
        Error::Credential("decrypted credential is not valid UTF-8".into())
    })?;
    Ok(SecretString::from(text))
}

fn read_non_empty_record(path: &Path) -> Result<Option<CredentialRecord>> {
    Ok(read_record_optional(path)?.filter(|r| r.backend != Backend::Empty))
}

fn read_record_optional(path: &Path) -> Result<Option<CredentialRecord>> {
    let data = match fs::read(path) {
        Ok(data) => data,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    let record: CredentialRecord = serde_json::from_slice(&data).map_err(|_| {
        Error::Credential("invalid credential metadata; run 'oksudo set' to replace it".into())
    })?;
    record.validate()?;
    Ok(Some(record))
}

fn write_record(path: &Path, record: &CredentialRecord) -> Result<()> {
    let mut json = serde_json::to_string_pretty(record)
        .map_err(|err| Error::Credential(format!("failed to serialize credential: {err}")))?;
    json.push('\n');
    atomic_write_private(path, json.as_bytes())
}

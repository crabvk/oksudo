use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use age::secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::fs_util::{
    FileLock, atomic_write_private, canonicalize_best_effort, check_private_key_permissions,
};
use crate::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Backend {
    Ssh,
    AgeIdentity,
    Passphrase,
    Empty,
}

impl std::fmt::Display for Backend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ssh => f.write_str("ssh"),
            Self::AgeIdentity => f.write_str("ageIdentity"),
            Self::Passphrase => f.write_str("passphrase"),
            Self::Empty => f.write_str("empty"),
        }
    }
}

#[derive(Debug, Clone)]
pub enum SelectedIdentity {
    Ssh {
        private_key: PathBuf,
        public_key: Option<PathBuf>,
    },
    AgeIdentity(PathBuf),
}

pub type PromptFn = dyn Fn(&str) -> Option<SecretString> + Send + Sync;

/// Caches passphrases per prompt key for the lifetime of a single invocation.
#[derive(Clone)]
pub struct CachedPrompt {
    prompt: Arc<PromptFn>,
    cache: Arc<Mutex<HashMap<String, SecretString>>>,
}

impl CachedPrompt {
    pub fn new<F>(f: F) -> Self
    where
        F: Fn(&str) -> Option<SecretString> + Send + Sync + 'static,
    {
        Self {
            prompt: Arc::new(f),
            cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn static_passphrase(passphrase: SecretString) -> Self {
        Self::new(move |_| Some(passphrase.clone()))
    }

    pub fn never() -> Self {
        Self::new(|_| None)
    }

    pub fn get_passphrase(&self, key: &str, description: &str) -> Option<SecretString> {
        if let Ok(guard) = self.cache.lock()
            && let Some(cached) = guard.get(key)
        {
            return Some(cached.clone());
        }

        let answer = (self.prompt)(description)?;
        if let Ok(mut guard) = self.cache.lock() {
            guard.insert(key.to_string(), answer.clone());
        }
        Some(answer)
    }
}

impl age::Callbacks for CachedPrompt {
    fn display_message(&self, _message: &str) {}

    fn confirm(&self, _message: &str, _yes_string: &str, _no_string: Option<&str>) -> Option<bool> {
        None
    }

    fn request_public_string(&self, _description: &str) -> Option<String> {
        None
    }

    fn request_passphrase(&self, description: &str) -> Option<SecretString> {
        self.get_passphrase(description, description)
    }
}

pub fn ensure_default_age_identity(path: &Path) -> Result<(SelectedIdentity, bool)> {
    let _lock = FileLock::acquire(path)?;
    if path.exists() {
        let resolved = canonicalize_best_effort(path);
        let file = File::open(&resolved)?;
        check_private_key_permissions(&file, &resolved)?;
        return Ok((SelectedIdentity::AgeIdentity(resolved), false));
    }

    let identity = age::pq::Identity::generate();
    let pubkey = identity.to_public();
    let contents = Zeroizing::new(format!(
        "# created by oksudo\n# public key: {pubkey}\n{}\n",
        identity.to_string().expose_secret()
    ));
    atomic_write_private(path, contents.as_bytes())?;
    Ok((
        SelectedIdentity::AgeIdentity(canonicalize_best_effort(path)),
        true,
    ))
}

pub fn classify_identity_path(path: &Path) -> Result<SelectedIdentity> {
    if !path.exists() {
        return Err(Error::Crypto(format!(
            "identity file not found: {}",
            path.display()
        )));
    }
    let resolved = canonicalize_best_effort(path);
    let file = File::open(&resolved)?;
    check_private_key_permissions(&file, &resolved)?;

    let mut head = Zeroizing::new(String::new());
    file.take(1024).read_to_string(&mut head)?;

    if head.contains("AGE-SECRET-KEY-") {
        return Ok(SelectedIdentity::AgeIdentity(resolved));
    }

    // Validate SSH private key immediately so unsupported/corrupt keys fail before storing.
    if let age::ssh::Identity::Unsupported(unsupported) = load_ssh_identity(&resolved)? {
        return Err(Error::Crypto(format_unsupported_ssh_key(
            &unsupported,
            &resolved,
        )));
    }

    let pub_candidate = PathBuf::from(format!("{}.pub", resolved.display()));
    Ok(SelectedIdentity::Ssh {
        private_key: resolved,
        public_key: pub_candidate.exists().then_some(pub_candidate),
    })
}

#[allow(deprecated)]
pub fn encrypt_for_identity(
    identity: &SelectedIdentity,
    plaintext: &[u8],
) -> Result<(Backend, PathBuf, Vec<u8>)> {
    match identity {
        SelectedIdentity::Ssh {
            private_key,
            public_key,
        } => {
            let recipient = load_ssh_recipient(private_key, public_key.as_deref())?;
            let ciphertext = age::encrypt(&recipient, plaintext)
                .map_err(|err| Error::Crypto(format!("SSH age encryption failed: {err}")))?;
            Ok((Backend::Ssh, private_key.clone(), ciphertext))
        }
        SelectedIdentity::AgeIdentity(identity_path) => {
            let id_file = load_age_identity_file(identity_path)?;
            let recipients = id_file.to_recipients().map_err(|err| {
                Error::Crypto(format!(
                    "failed to derive recipients from {}: {err}",
                    identity_path.display()
                ))
            })?;
            let encryptor =
                age::Encryptor::with_recipients(recipients.iter().map(|r| r.as_ref() as _))
                    .map_err(|err| {
                        Error::Crypto(format!("no recipients in identity file: {err}"))
                    })?;

            let mut ciphertext = Vec::new();
            let mut writer = encryptor
                .wrap_output(&mut ciphertext)
                .map_err(|err| Error::Crypto(format!("age encryption failed: {err}")))?;
            writer.write_all(plaintext)?;
            writer.finish()?;
            Ok((Backend::AgeIdentity, identity_path.clone(), ciphertext))
        }
    }
}

pub fn encrypt_with_passphrase(passphrase: SecretString, plaintext: &[u8]) -> Result<Vec<u8>> {
    let recipient = age::scrypt::Recipient::new(passphrase);
    age::encrypt(&recipient, plaintext)
        .map_err(|err| Error::Crypto(format!("passphrase encryption failed: {err}")))
}

fn load_ssh_identity(path: &Path) -> Result<age::ssh::Identity> {
    let file = File::open(path)?;
    check_private_key_permissions(&file, path)?;
    age::ssh::Identity::from_buffer(BufReader::new(file), Some(path.display().to_string()))
        .map_err(|err| Error::Crypto(format!("failed to parse SSH key {}: {err}", path.display())))
}

fn load_age_identity_file(path: &Path) -> Result<age::IdentityFile<age::NoCallbacks>> {
    let file = File::open(path)?;
    check_private_key_permissions(&file, path)?;
    age::IdentityFile::from_buffer(BufReader::new(file)).map_err(|err| {
        Error::Crypto(format!(
            "failed to parse age identity {}: {err}",
            path.display()
        ))
    })
}

#[allow(deprecated)]
fn load_ssh_recipient(
    private_key: &Path,
    public_key: Option<&Path>,
) -> Result<age::ssh::Recipient> {
    let identity = load_ssh_identity(private_key)?;
    if let age::ssh::Identity::Unsupported(unsupported) = &identity {
        return Err(Error::Crypto(format_unsupported_ssh_key(
            unsupported,
            private_key,
        )));
    }

    if let Some(pub_path) = public_key {
        let pub_text = std::fs::read_to_string(pub_path)?;
        return pub_text
            .trim()
            .parse::<age::ssh::Recipient>()
            .map_err(|err| {
                Error::Crypto(format!(
                    "invalid SSH public key {}: {err:?}",
                    pub_path.display()
                ))
            });
    }

    age::ssh::Recipient::try_from(identity).map_err(|err| {
        Error::Crypto(format!(
            "cannot derive SSH recipient from {}: {err:?}",
            private_key.display()
        ))
    })
}

/// Checks whether decrypting with `backend` + `identity` will need a user passphrase.
/// Returns `Ok(Some(prompt_label))` if a passphrase is needed, `Ok(None)` if not.
pub fn passphrase_requirement(backend: Backend, identity: Option<&Path>) -> Result<Option<String>> {
    match backend {
        Backend::Empty | Backend::AgeIdentity => Ok(None),
        Backend::Passphrase => Ok(Some("stored oksudo credential".to_string())),
        Backend::Ssh => {
            let path =
                identity.ok_or_else(|| Error::Credential("missing SSH identity path".into()))?;
            match load_ssh_identity(path)? {
                age::ssh::Identity::Unencrypted(_) => Ok(None),
                age::ssh::Identity::Encrypted(_) => Ok(Some(path.display().to_string())),
                age::ssh::Identity::Unsupported(unsupported) => Err(Error::Crypto(
                    format_unsupported_ssh_key(&unsupported, path),
                )),
            }
        }
    }
}

pub fn decrypt_bytes(
    backend: Backend,
    identity_path: Option<&Path>,
    ciphertext: &[u8],
    prompt: &CachedPrompt,
    passphrase_cache_key: &str,
    passphrase_description: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    match backend {
        Backend::Empty => Err(Error::MissingCredential),
        Backend::Ssh => {
            let path = identity_path
                .ok_or_else(|| Error::Credential("missing SSH identity path".into()))?;
            let parsed = load_ssh_identity(path)?;

            match parsed {
                age::ssh::Identity::Unencrypted(_) => {
                    let decrypted = age::decrypt(&parsed, ciphertext)
                        .map_err(|err| Error::Crypto(format!("SSH decryption failed: {err}")))?;
                    Ok(Zeroizing::new(decrypted))
                }
                age::ssh::Identity::Encrypted(enc) => {
                    let key_label = path.display().to_string();
                    let passphrase = prompt
                        .get_passphrase(&key_label, &key_label)
                        .ok_or(Error::PassphraseCancelled)?;
                    let unlocked = enc.decrypt(passphrase).map_err(|_| {
                        Error::Crypto(format!("could not unlock SSH key {}", path.display()))
                    })?;
                    let identity = age::ssh::Identity::Unencrypted(unlocked);
                    let decrypted = age::decrypt(&identity, ciphertext)
                        .map_err(|err| Error::Crypto(format!("SSH decryption failed: {err}")))?;
                    Ok(Zeroizing::new(decrypted))
                }
                age::ssh::Identity::Unsupported(unsupported) => Err(Error::Crypto(
                    format_unsupported_ssh_key(&unsupported, path),
                )),
            }
        }
        Backend::AgeIdentity => {
            let path = identity_path
                .ok_or_else(|| Error::Credential("missing age identity path".into()))?;
            let id_file = load_age_identity_file(path)?.with_callbacks(prompt.clone());
            let identities = id_file
                .into_identities()
                .map_err(|err| Error::Crypto(format!("failed to load age identities: {err}")))?;

            let decryptor = age::Decryptor::new(ciphertext)
                .map_err(|err| Error::Crypto(format!("invalid age ciphertext: {err}")))?;
            let mut reader = decryptor
                .decrypt(identities.iter().map(|i| i.as_ref() as &dyn age::Identity))
                .map_err(|err| Error::Crypto(format!("age decryption failed: {err}")))?;

            let mut out = Zeroizing::new(Vec::new());
            reader.read_to_end(&mut out)?;
            Ok(out)
        }
        Backend::Passphrase => {
            let passphrase = prompt
                .get_passphrase(passphrase_cache_key, passphrase_description)
                .ok_or(Error::PassphraseCancelled)?;
            let identity = age::scrypt::Identity::new(passphrase);
            let decrypted = age::decrypt(&identity, ciphertext)
                .map_err(|_| Error::Crypto("passphrase decryption failed".into()))?;
            Ok(Zeroizing::new(decrypted))
        }
    }
}

fn format_unsupported_ssh_key(unsupported: &age::ssh::UnsupportedKey, path: &Path) -> String {
    match unsupported {
        age::ssh::UnsupportedKey::EncryptedPem => format!(
            "legacy encrypted PEM SSH key at {} is unsupported; convert to OpenSSH format with `ssh-keygen -o -p -f {}`",
            path.display(),
            path.display()
        ),
        other => format!("unsupported SSH key {}: {other:?}", path.display()),
    }
}

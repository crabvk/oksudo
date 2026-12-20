use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use rustix::fs::{FlockOperation, flock};

use crate::{Error, Result};

pub struct FileLock {
    _file: File,
}

impl FileLock {
    pub fn acquire(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            ensure_private_dir(parent)?;
        }
        let mut lock_os = path.as_os_str().to_os_string();
        lock_os.push(".lock");
        let lock_path = PathBuf::from(lock_os);

        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&lock_path)?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;

        flock(&file, FlockOperation::LockExclusive)
            .map_err(|err| std::io::Error::from_raw_os_error(err.raw_os_error()))?;

        Ok(Self { _file: file })
    }
}

pub fn ensure_private_dir(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(Error::Security(format!(
                    "refusing to use symlinked private directory: {}",
                    path.display()
                )));
            }
            if !meta.is_dir() {
                return Err(Error::Config(format!(
                    "expected directory at {}",
                    path.display()
                )));
            }
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
            Ok(())
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
                && !parent.exists()
            {
                fs::create_dir_all(parent)?;
            }
            DirBuilder::new().mode(0o700).create(path).or_else(|e| {
                if e.kind() == ErrorKind::AlreadyExists {
                    let meta = fs::symlink_metadata(path)?;
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return Err(e);
                    }
                    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                } else {
                    Err(e)
                }
            })?;
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

pub fn atomic_write_private(path: &Path, data: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| Error::Config(format!("invalid file path: {}", path.display())))?;
    ensure_private_dir(parent)?;

    let mut temp = tempfile::Builder::new()
        .prefix(".oksudo-")
        .permissions(fs::Permissions::from_mode(0o600))
        .tempfile_in(parent)?;

    temp.write_all(data)?;
    temp.as_file().sync_all()?;
    temp.persist(path).map_err(|err| err.error)?;
    Ok(())
}

pub fn append_private_line(path: &Path, line: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;

    let mut buf = Vec::with_capacity(line.len() + 1);
    buf.extend_from_slice(line.as_bytes());
    buf.push(b'\n');
    file.write_all(&buf)?;
    Ok(())
}

pub fn check_private_key_permissions(file: &File, path: &Path) -> Result<()> {
    let mode = file.metadata()?.permissions().mode();
    if mode & 0o077 != 0 {
        return Err(Error::KeyPermissions(path.to_path_buf()));
    }
    Ok(())
}

pub fn check_binary_integrity() -> Result<()> {
    let exe = std::env::current_exe()?;
    let mode = fs::metadata(&exe)?.permissions().mode();
    if mode & 0o002 != 0 {
        return Err(Error::Security(format!(
            "binary is world-writable ({mode:o}): {}",
            exe.display()
        )));
    }
    Ok(())
}

/// Canonicalizes `path` if it exists, or canonicalizes the longest existing
/// ancestor and lexically appends the remaining components.
pub fn canonicalize_best_effort(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }

    let normalized = normalize_lexical(path);
    if let Ok(canon) = fs::canonicalize(&normalized) {
        return canon;
    }

    let mut existing = normalized;
    let mut tail = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name() else {
            break;
        };
        tail.push(name.to_os_string());
        if !existing.pop() {
            break;
        }
    }

    let mut base = fs::canonicalize(&existing).unwrap_or(existing);
    for segment in tail.into_iter().rev() {
        base.push(segment);
    }
    normalize_lexical(&base)
}

pub fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

pub fn path_is_allowed(cwd: &Path, allowed_paths: &[PathBuf]) -> bool {
    let canonical_cwd = canonicalize_best_effort(cwd);
    allowed_paths
        .iter()
        .any(|allowed| canonical_cwd.starts_with(canonicalize_best_effort(allowed)))
}

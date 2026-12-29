use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use cap_std::ambient_authority;
use cap_std::fs::{Dir, FileType, OpenOptions};
use serde::{Deserialize, Serialize};

use crate::auth::{AuthTable, CredentialConfig, Role, random_token};
use crate::paths::{RelativePath, is_hidden_path, normalize_relative_path};
use crate::{CoreError, DEFAULT_MAX_UPLOAD_BYTES, DEFAULT_PORT, DEFAULT_RATE_LIMIT};

const TRANSFER_BUFFER_BYTES: usize = 64 * 1024;

fn default_host() -> String {
    "0.0.0.0".to_owned()
}

fn default_true() -> bool {
    true
}

/// Configuration supplied by the TypeScript control surface or a standalone
/// caller. Credentials require an explicit expiry string; the adapter maps a
/// user's omitted legacy value to `"long"` before crossing this boundary.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ShareConfig {
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    pub root: String,
    #[serde(default)]
    pub read_only: bool,
    pub token: Option<String>,
    #[serde(default = "default_rate_limit")]
    pub rate_limit_per_min: u32,
    #[serde(default = "default_true")]
    pub hide_sensitive: bool,
    #[serde(default)]
    pub allow_open_access: bool,
    #[serde(default)]
    pub credentials: Vec<CredentialConfig>,
    #[serde(default = "default_max_upload_bytes")]
    pub max_upload_bytes: usize,
}

fn default_port() -> u16 {
    DEFAULT_PORT
}

fn default_rate_limit() -> u32 {
    DEFAULT_RATE_LIMIT
}

fn default_max_upload_bytes() -> usize {
    DEFAULT_MAX_UPLOAD_BYTES
}

impl ShareConfig {
    pub(crate) fn validate(mut self) -> Result<PreparedConfig, CoreError> {
        if self.host.is_empty() || self.host.len() > 255 {
            return Err(CoreError::Config(
                "host must contain 1 to 255 bytes".to_owned(),
            ));
        }
        if !(1..=10_000).contains(&self.rate_limit_per_min) {
            return Err(CoreError::Config(
                "rateLimitPerMin must be between 1 and 10000".to_owned(),
            ));
        }
        if self.max_upload_bytes == 0 {
            return Err(CoreError::Config(
                "maxUploadBytes must be greater than zero".to_owned(),
            ));
        }

        let configured_root = PathBuf::from(&self.root);
        if !configured_root.is_absolute() {
            return Err(CoreError::Config(
                "share root must be an absolute path".to_owned(),
            ));
        }
        let root = configured_root.canonicalize().map_err(|_| {
            CoreError::Config("share root does not exist or cannot be accessed".to_owned())
        })?;
        if !root.is_dir() {
            return Err(CoreError::Config(
                "share root must be a directory".to_owned(),
            ));
        }

        let token = match self.token.take() {
            Some(token) => token,
            None => random_token()?,
        };
        let auth = AuthTable::build(&token, &self.credentials, self.allow_open_access)?;

        Ok(PreparedConfig {
            host: self.host,
            port: self.port,
            root,
            read_only: self.read_only,
            token,
            rate_limit_per_min: self.rate_limit_per_min,
            hide_sensitive: self.hide_sensitive,
            open: self.allow_open_access,
            max_upload_bytes: self.max_upload_bytes,
            auth,
        })
    }
}

pub(crate) struct PreparedConfig {
    pub host: String,
    pub port: u16,
    pub root: PathBuf,
    pub read_only: bool,
    pub token: String,
    pub rate_limit_per_min: u32,
    pub hide_sensitive: bool,
    pub open: bool,
    pub max_upload_bytes: usize,
    pub auth: AuthTable,
}

#[derive(Debug, Serialize)]
pub struct Entry {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub size: u64,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ShareStatus {
    pub file_count: u64,
    pub dir_count: u64,
}

pub struct ShareCore {
    root: PathBuf,
    root_dir: Dir,
    read_only: bool,
    hide_sensitive: bool,
    max_upload_bytes: usize,
}

impl ShareCore {
    pub fn new(
        root: PathBuf,
        read_only: bool,
        hide_sensitive: bool,
        max_upload_bytes: usize,
    ) -> Result<Self, CoreError> {
        if !root.is_absolute() || !root.is_dir() {
            return Err(CoreError::Config(
                "share root must be an absolute directory".to_owned(),
            ));
        }
        if max_upload_bytes == 0 {
            return Err(CoreError::Config(
                "maxUploadBytes must be greater than zero".to_owned(),
            ));
        }
        let canonical_root = root.canonicalize()?;
        let root_dir = Dir::open_ambient_dir(&canonical_root, ambient_authority())?;
        Ok(Self {
            root: canonical_root,
            root_dir,
            read_only,
            hide_sensitive,
            max_upload_bytes,
        })
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    #[must_use]
    pub fn max_upload_bytes(&self) -> usize {
        self.max_upload_bytes
    }

    #[must_use]
    pub fn read_only(&self) -> bool {
        self.read_only
    }

    pub fn ensure_allowed(&self, path: &RelativePath) -> Result<(), CoreError> {
        if is_hidden_path(path, self.hide_sensitive) {
            Err(CoreError::HiddenPath)
        } else {
            Ok(())
        }
    }

    pub fn ensure_writable(&self, role: Role) -> Result<(), CoreError> {
        if role != Role::Write || self.read_only {
            Err(CoreError::Forbidden)
        } else {
            Ok(())
        }
    }

    pub fn list(&self, path: &RelativePath) -> Result<Vec<Entry>, CoreError> {
        self.ensure_allowed(path)?;
        if !path.is_root() {
            self.reject_symlink_components(path)?;
        }
        let metadata = if path.is_root() {
            self.root_dir.dir_metadata()?
        } else {
            self.root_dir
                .symlink_metadata(path.as_path())?
                .tap_reject_symlink()?
        };
        if !metadata.is_dir() {
            return Err(CoreError::Conflict);
        }

        let mut entries = Vec::new();
        let items = if path.is_root() {
            self.root_dir.entries()?
        } else {
            self.root_dir.read_dir(path.as_path())?
        };
        for item in items {
            let item = item?;
            let file_type = item.file_type()?;
            if file_type.is_symlink() || !(file_type.is_file() || file_type.is_dir()) {
                continue;
            }
            let Some(name) = item.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let relative = child_path(path, &name)?;
            if is_hidden_path(&relative, self.hide_sensitive) {
                continue;
            }
            let size = if file_type.is_file() {
                item.metadata().map(|metadata| metadata.len()).unwrap_or(0)
            } else {
                0
            };
            entries.push(Entry {
                name,
                kind: if file_type.is_dir() { "dir" } else { "file" },
                size,
            });
        }
        entries.sort_by(|left, right| {
            (left.kind != "dir")
                .cmp(&(right.kind != "dir"))
                .then_with(|| left.name.to_lowercase().cmp(&right.name.to_lowercase()))
                .then_with(|| left.name.cmp(&right.name))
        });
        Ok(entries)
    }

    pub(crate) fn open_download(
        &self,
        path: &RelativePath,
    ) -> Result<(cap_std::fs::File, u64), CoreError> {
        self.ensure_allowed(path)?;
        self.reject_symlink_components(path)?;
        let file = self.root_dir.open(path.as_path()).map_err(map_missing)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(CoreError::Conflict);
        }
        Ok((file, metadata.len()))
    }

    pub fn upload(
        &self,
        path: &RelativePath,
        reader: &mut dyn Read,
        declared_length: Option<usize>,
    ) -> Result<u64, CoreError> {
        self.ensure_allowed(path)?;
        if path.is_root() {
            return Err(CoreError::InvalidPath);
        }
        if declared_length.is_some_and(|length| length > self.max_upload_bytes) {
            return Err(CoreError::UploadTooLarge);
        }

        match self.root_dir.symlink_metadata(path.as_path()) {
            Ok(metadata) => {
                metadata.file_type().reject_symlink()?;
                if metadata.is_dir() {
                    return Err(CoreError::Conflict);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }

        let parent_path = path.parent()?;
        self.ensure_parent_directories(&parent_path)?;
        let parent = if parent_path.is_root() {
            self.root_dir.try_clone()?
        } else {
            self.root_dir.open_dir(parent_path.as_path())?
        };
        let destination_name = path.file_name()?.to_os_string();
        let temporary_name = random_temporary_name()?;

        let mut temporary = parent.open_with(
            &temporary_name,
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .truncate(true),
        )?;
        let outcome =
            copy_bounded(reader, &mut temporary, self.max_upload_bytes).and_then(|total| {
                if declared_length.is_some_and(|length| total != length as u64) {
                    return Err(CoreError::UploadInterrupted);
                }
                temporary.flush()?;
                temporary.sync_all()?;
                Ok(total)
            });
        drop(temporary);

        match outcome {
            Ok(total) => match parent.rename(&temporary_name, &parent, destination_name) {
                Ok(()) => Ok(total),
                Err(error) => {
                    let _ = parent.remove_file(&temporary_name);
                    Err(error.into())
                }
            },
            Err(error) => {
                let _ = parent.remove_file(&temporary_name);
                Err(error)
            }
        }
    }

    pub fn remove(&self, path: &RelativePath) -> Result<(), CoreError> {
        self.ensure_allowed(path)?;
        if path.is_root() {
            return Err(CoreError::InvalidPath);
        }
        self.reject_symlink_components(path)?;
        let metadata = self
            .root_dir
            .symlink_metadata(path.as_path())
            .map_err(map_missing)?
            .tap_reject_symlink()?;
        if metadata.is_dir() {
            self.root_dir.remove_dir_all(path.as_path())?;
        } else {
            self.root_dir.remove_file(path.as_path())?;
        }
        Ok(())
    }

    pub fn move_entry(&self, from: &RelativePath, to: &RelativePath) -> Result<(), CoreError> {
        self.ensure_allowed(from)?;
        self.ensure_allowed(to)?;
        if from.is_root() || to.is_root() {
            return Err(CoreError::InvalidPath);
        }
        self.reject_symlink_components(from)?;
        self.reject_existing_parent_components(&to.parent()?)?;
        match self.root_dir.symlink_metadata(to.as_path()) {
            Ok(metadata) => metadata.file_type().reject_symlink()?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        self.root_dir
            .rename(from.as_path(), &self.root_dir, to.as_path())
            .map_err(|error| match error.kind() {
                io::ErrorKind::NotFound => CoreError::NotFound,
                io::ErrorKind::AlreadyExists => CoreError::Conflict,
                _ => CoreError::Io(error),
            })
    }

    pub fn count_files(&self) -> ShareStatus {
        let mut status = ShareStatus {
            file_count: 0,
            dir_count: 0,
        };
        self.count_dir(&self.root_dir, &RelativePath::root(), 0, &mut status);
        status
    }

    fn count_dir(&self, dir: &Dir, prefix: &RelativePath, depth: usize, status: &mut ShareStatus) {
        let Ok(entries) = dir.entries() else {
            return;
        };
        for item in entries.flatten() {
            let Ok(file_type) = item.file_type() else {
                continue;
            };
            if file_type.is_symlink() {
                continue;
            }
            let Some(name) = item.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Ok(relative) = child_path(prefix, &name) else {
                continue;
            };
            if is_hidden_path(&relative, self.hide_sensitive) {
                continue;
            }
            if file_type.is_file() {
                status.file_count = status.file_count.saturating_add(1);
            } else if file_type.is_dir() {
                status.dir_count = status.dir_count.saturating_add(1);
                if depth < 4
                    && let Ok(child) = dir.open_dir(&name)
                {
                    self.count_dir(&child, &relative, depth + 1, status);
                }
            }
        }
    }

    fn ensure_parent_directories(&self, parent: &RelativePath) -> Result<(), CoreError> {
        let mut current = PathBuf::new();
        for component in parent.components() {
            current.push(component);
            match self.root_dir.symlink_metadata(&current) {
                Ok(metadata) => {
                    metadata.file_type().reject_symlink()?;
                    if !metadata.is_dir() {
                        return Err(CoreError::Conflict);
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    match self.root_dir.create_dir(&current) {
                        Ok(()) => {}
                        Err(create_error)
                            if create_error.kind() == io::ErrorKind::AlreadyExists =>
                        {
                            let metadata = self.root_dir.symlink_metadata(&current)?;
                            metadata.file_type().reject_symlink()?;
                            if !metadata.is_dir() {
                                return Err(CoreError::Conflict);
                            }
                        }
                        Err(create_error) => return Err(create_error.into()),
                    }
                }
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    fn reject_symlink_components(&self, path: &RelativePath) -> Result<(), CoreError> {
        let mut current = PathBuf::new();
        for component in path.components() {
            current.push(component);
            let metadata = self
                .root_dir
                .symlink_metadata(&current)
                .map_err(map_missing)?;
            metadata.file_type().reject_symlink()?;
        }
        Ok(())
    }

    fn reject_existing_parent_components(&self, parent: &RelativePath) -> Result<(), CoreError> {
        let mut current = PathBuf::new();
        for component in parent.components() {
            current.push(component);
            match self.root_dir.symlink_metadata(&current) {
                Ok(metadata) => {
                    metadata.file_type().reject_symlink()?;
                    if !metadata.is_dir() {
                        return Err(CoreError::Conflict);
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }
}

trait FileTypePolicy {
    fn reject_symlink(&self) -> Result<(), CoreError>;
}

impl FileTypePolicy for FileType {
    fn reject_symlink(&self) -> Result<(), CoreError> {
        if self.is_symlink() {
            Err(CoreError::InvalidPath)
        } else {
            Ok(())
        }
    }
}

trait MetadataPolicy: Sized {
    fn tap_reject_symlink(self) -> Result<Self, CoreError>;
}

impl MetadataPolicy for cap_std::fs::Metadata {
    fn tap_reject_symlink(self) -> Result<Self, CoreError> {
        self.file_type().reject_symlink()?;
        Ok(self)
    }
}

fn child_path(parent: &RelativePath, name: &str) -> Result<RelativePath, CoreError> {
    let joined = if parent.is_root() {
        name.to_owned()
    } else {
        format!("{}/{name}", parent.display())
    };
    normalize_relative_path(&joined)
}

fn random_temporary_name() -> Result<String, CoreError> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|_| CoreError::Config("operating-system randomness is unavailable".to_owned()))?;
    Ok(format!(
        ".dsh-upload-{}.tmp",
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    ))
}

fn copy_bounded(
    reader: &mut dyn Read,
    writer: &mut cap_std::fs::File,
    limit: usize,
) -> Result<u64, CoreError> {
    let mut buffer = vec![0_u8; TRANSFER_BUFFER_BYTES.min(limit.max(1))];
    let mut total = 0_u64;
    loop {
        let count = match reader.read(&mut buffer) {
            Ok(0) => return Ok(total),
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(CoreError::UploadInterrupted),
        };
        let next = usize::try_from(total)
            .ok()
            .and_then(|total| total.checked_add(count))
            .ok_or(CoreError::UploadTooLarge)?;
        if next > limit {
            return Err(CoreError::UploadTooLarge);
        }
        writer.write_all(&buffer[..count])?;
        total = next as u64;
    }
}

fn map_missing(error: io::Error) -> CoreError {
    match error.kind() {
        io::ErrorKind::NotFound => CoreError::NotFound,
        _ => CoreError::Io(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn lists_the_share_root_without_treating_the_empty_relative_path_as_a_file() {
        let temp = TempDir::new().unwrap();
        std::fs::write(temp.path().join("visible.txt"), b"visible").unwrap();
        let core = ShareCore::new(temp.path().to_path_buf(), false, true, 1024).unwrap();
        let entries = core.list(&RelativePath::root()).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "visible.txt");
    }
}

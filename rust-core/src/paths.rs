use std::path::{Component, Path, PathBuf};

use crate::CoreError;

const MAX_RELATIVE_PATH_BYTES: usize = 4096;

const SENSITIVE_NAMES: &[&str] = &[
    ".env",
    ".credentials.yaml",
    "credentials.yaml",
    ".netrc",
    "id_rsa",
    "id_ed25519",
    ".dsh-mem.db",
    ".dsh-mem.db-wal",
    ".dsh-mem.db-shm",
    ".dsh-mem.db-journal",
];

const SENSITIVE_EXTENSIONS: &[&str] = &[".pem", ".key", ".pfx", ".p12"];

const HIDDEN_DIRS: &[&str] = &[
    "node_modules",
    ".git",
    ".dsh",
    "__pycache__",
    ".venv",
    "venv",
];

/// A validated, platform-neutral path relative to the share root.
///
/// Query strings use `/` on every platform. Backslashes and drive prefixes
/// are rejected so Windows and Unix cannot disagree about separator semantics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelativePath(PathBuf);

impl RelativePath {
    pub(crate) fn root() -> Self {
        Self(PathBuf::new())
    }

    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.0
    }

    #[must_use]
    pub fn is_root(&self) -> bool {
        self.0.as_os_str().is_empty()
    }

    #[must_use]
    pub fn display(&self) -> String {
        let value = self.0.to_string_lossy().replace('\\', "/");
        if value.is_empty() {
            ".".to_owned()
        } else {
            value
        }
    }

    pub fn components(&self) -> impl Iterator<Item = &std::ffi::OsStr> {
        self.0.iter()
    }

    pub(crate) fn file_name(&self) -> Result<&std::ffi::OsStr, CoreError> {
        self.0.file_name().ok_or(CoreError::InvalidPath)
    }

    pub(crate) fn parent(&self) -> Result<RelativePath, CoreError> {
        let parent = self.0.parent().unwrap_or_else(|| Path::new(""));
        Ok(RelativePath(parent.to_path_buf()))
    }
}

/// Normalize a share-relative path and reject any escape-shaped input.
pub fn normalize_relative_path(input: &str) -> Result<RelativePath, CoreError> {
    if input.len() > MAX_RELATIVE_PATH_BYTES || input.contains('\0') || input.contains('\\') {
        return Err(CoreError::InvalidPath);
    }
    if input.starts_with('/') || input.contains(':') {
        return Err(CoreError::InvalidPath);
    }

    let mut normalized = PathBuf::new();
    for segment in input.split('/') {
        match segment {
            "" | "." => {}
            ".." => return Err(CoreError::InvalidPath),
            segment => normalized.push(segment),
        }
    }

    if normalized.is_absolute()
        || normalized.components().any(|component| {
            matches!(
                component,
                Component::Prefix(_) | Component::RootDir | Component::ParentDir
            )
        })
    {
        return Err(CoreError::InvalidPath);
    }

    Ok(RelativePath(normalized))
}

/// Return true when a path must not be listed or accessed under this policy.
#[must_use]
pub fn is_hidden_path(path: &RelativePath, hide_sensitive: bool) -> bool {
    path.components().any(|component| {
        let name = component.to_string_lossy().to_ascii_lowercase();
        if HIDDEN_DIRS.contains(&name.as_str())
            || (name.starts_with(".dsh-upload-") && name.ends_with(".tmp"))
        {
            return true;
        }
        hide_sensitive
            && (SENSITIVE_NAMES.contains(&name.as_str())
                || SENSITIVE_EXTENSIONS
                    .iter()
                    .any(|extension| name.ends_with(extension)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalization_collapses_only_current_directory_segments() {
        let path = normalize_relative_path("./sub//./file.txt").unwrap();
        assert_eq!(path.as_path(), Path::new("sub/file.txt"));
    }

    #[test]
    fn normalization_stays_case_insensitive_for_sensitive_extensions() {
        let path = normalize_relative_path("secret.KEY").unwrap();
        assert!(is_hidden_path(&path, true));
    }
}

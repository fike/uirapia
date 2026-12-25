// SPDX-License-Identifier: Apache-2.0

//! Zero-dependency typed error enum for `uirapia-core`.

use std::error::Error;
use std::fmt;

/// Typed error returned by `uirapia-core` validation, filesystem, configuration, and `Git` APIs.
///
/// Enables programmatic exit-code and error-class routing without matching English error text.
///
/// # Examples
///
/// ```
/// use uirapia_core::CoreError;
///
/// let err = CoreError::InvalidInput("bad git ref".to_string());
/// assert!(err.is_config_or_input());
/// assert_eq!(err.to_string(), "bad git ref");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CoreError {
    /// Invalid config/TOML, baseline/`OpenVEX` JSON, Git ref, plugin name, fingerprint, or missing target.
    InvalidInput(String),
    /// Symlinked file, directory, or path component rejected by no-symlink guards.
    SymlinkRejected(String),
    /// Path escape outside root, non-regular file/directory, concurrent replacement, or size limit exceeded.
    PathPolicy(String),
    /// Non-zero exit returned by a `git` subprocess (`git diff` or `git ls-files`).
    GitCommand(String),
    /// Underlying OS I/O, canonicalization, CWD, or subprocess spawn failure.
    Io(String),
}

impl CoreError {
    /// Returns `true` when this error represents caller input, config, or path-policy rejection
    /// (typically mapped to CLI exit code `2`) rather than an unexpected OS/engine failure.
    #[must_use]
    pub const fn is_config_or_input(&self) -> bool {
        matches!(
            self,
            Self::InvalidInput(_)
                | Self::SymlinkRejected(_)
                | Self::PathPolicy(_)
                | Self::GitCommand(_)
        )
    }

    /// Borrows the underlying diagnostic message.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::InvalidInput(msg)
            | Self::SymlinkRejected(msg)
            | Self::PathPolicy(msg)
            | Self::GitCommand(msg)
            | Self::Io(msg) => msg.as_str(),
        }
    }
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Error for CoreError {}

impl From<CoreError> for String {
    fn from(err: CoreError) -> Self {
        err.to_string()
    }
}

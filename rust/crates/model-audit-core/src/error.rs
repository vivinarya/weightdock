//! Error types for `model-audit-core`.

use std::path::PathBuf;
use thiserror::Error;

/// Unified error type returned by fallible `model-audit-core` operations.
#[derive(Debug, Error)]
pub enum AuditError {
    /// Filesystem I/O failure associated with a specific path.
    #[error("i/o error at {path}: {source}")]
    Io {
        /// Path where the failure occurred.
        path: PathBuf,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },

    /// JSON serialization or deserialization error.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    /// YAML serialization or deserialization error.
    #[error("yaml error: {0}")]
    Yaml(#[from] serde_yaml::Error),

    /// ZIP archive reading error.
    #[error("zip error: {0}")]
    Zip(#[from] zip::result::ZipError),

    /// Directory traversal error.
    #[error("directory walk error: {0}")]
    WalkDir(#[from] walkdir::Error),

    /// Malformed or unsupported `.safetensors` file.
    #[error("invalid safetensors file: {0}")]
    Safetensors(String),

    /// Malformed `.gguf` file header.
    #[error("invalid gguf file: {0}")]
    Gguf(String),

    /// Invalid or nonexistent filesystem path argument.
    #[error("invalid path: {0}")]
    InvalidPath(String),

    /// Invalid policy configuration.
    #[error("invalid policy: {0}")]
    InvalidPolicy(String),

    /// Cryptographic key or attestation error.
    #[error("attestation error: {0}")]
    Crypto(String),

    /// Python bridge execution or parsing error.
    #[error("python bridge error: {0}")]
    Bridge(String),
}

impl AuditError {
    /// Builds an [`AuditError::Io`] carrying the failing path.
    pub(crate) fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}

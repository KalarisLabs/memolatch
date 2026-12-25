use thiserror::Error;

use crate::types::SanitizeViolation;

/// Convenience result alias for all `memolatch-core` operations.
pub type Result<T> = std::result::Result<T, MemolatchError>;

/// Structured error type shared across the MemoLatch core library and CLI.
#[derive(Debug, Error)]
pub enum MemolatchError {
    /// Filesystem or OS I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Bundled SQLite / FTS5 storage error.
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    /// Deterministic sanitizer rejected the write (prompt injection, smuggling, etc.).
    #[error("Write blocked by sanitizer ({} violation(s))", violations.len())]
    SanitizeBlocked {
        /// Structured violations that triggered the block.
        violations: Vec<SanitizeViolation>,
    },

    /// Caller supplied malformed arguments, invalid IDs, or out-of-range inputs.
    #[error("Invalid input: {0}")]
    InvalidInput(String),

    /// Attempted to create a cyclic `SUPERSEDES` / dependency lineage edge.
    #[error("Lineage cycle detected: {0}")]
    CycleDetected(String),

    /// Requested memory entry, evidence ref, project, or file does not exist.
    #[error("Not found: {0}")]
    NotFound(String),

    /// Path escaped the vault or managed skill root (`..` or symlink traversal).
    #[error("Path traversal rejected: {0}")]
    PathTraversal(String),

    /// Invalid or unreadable `.latch/config.toml` or harness configuration file.
    #[error("Configuration error: {0}")]
    Config(String),

    /// JSON, TOML, or Markdown frontmatter serialization/deserialization error.
    #[error("Serialization error: {0}")]
    Serialization(String),
}

impl MemolatchError {
    /// Maps an error variant to a stable CLI exit code.
    ///
    /// - `2`: Write blocked by sanitizer (security policy refusal)
    /// - `3`: Requested resource not found
    /// - `4`: Invalid input, path traversal, or lineage cycle
    /// - `1`: General I/O, database, config, or serialization failure
    pub const fn exit_code(&self) -> i32 {
        match self {
            Self::SanitizeBlocked { .. } => 2,
            Self::NotFound(_) => 3,
            Self::InvalidInput(_) | Self::PathTraversal(_) | Self::CycleDetected(_) => 4,
            Self::Io(_) | Self::Sqlite(_) | Self::Config(_) | Self::Serialization(_) => 1,
        }
    }
}

impl From<serde_json::Error> for MemolatchError {
    fn from(err: serde_json::Error) -> Self {
        Self::Serialization(err.to_string())
    }
}

impl From<toml::de::Error> for MemolatchError {
    fn from(err: toml::de::Error) -> Self {
        Self::Config(err.to_string())
    }
}

impl From<toml::ser::Error> for MemolatchError {
    fn from(err: toml::ser::Error) -> Self {
        Self::Serialization(err.to_string())
    }
}

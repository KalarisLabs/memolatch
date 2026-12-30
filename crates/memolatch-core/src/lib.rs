#![forbid(unsafe_code)]

//! Core engine for MemoLatch — a local, zero-LLM, Obsidian-compatible memory
//! vault shared across coding agents and multi-agent orchestrators.

pub mod db;
pub mod error;
pub mod git;
pub mod harness;
pub mod hooks;
pub mod markdown;
pub mod sanitize;
pub mod time;
pub mod types;
pub mod vault;

/// Canonical universal Agent Skill (`skills/memolatch/SKILL.md`, synced into
/// `crates/memolatch-core/assets/SKILL.md`), embedded into the binary so
/// `memolatch init` and `memolatch connect` require no external assets or
/// network access.
pub const SKILL_MD: &str = include_str!("../assets/SKILL.md");

/// Current on-disk vault & SQLite schema version.
pub const SCHEMA_VERSION: u32 = 1;

pub use error::{MemolatchError, Result};
pub use types::{
    AuditLedgerEntry, ContextBundle, DoctorCheck, DoctorReport, DoctorStatus, EntryKind,
    EntryStatus, EvidenceRef, FileAnchor, Freshness, HarnessId, HookEvent, HookInput, HookOutput,
    Lane, LineageEdge, LineageRelation, ManagedFileEntry, ManagedKind, ManagedManifest,
    MemoryEntry, ProjectIdentity, RecallHit, RecallQuery, Role, SanitizeAction, SanitizeCategory,
    SanitizeOutcome, SanitizeViolation, Scope, SourceSystem, TrustTier, VaultConfig, VaultStatus,
};

//! Bundled SQLite WAL + external-content FTS5 BM25 index, bi-temporal lineage
//! DAG, SHA-256 hash-chained `audit_ledger`, and event dedup ring.
//!
//! # Concurrency Contract
//! - Read paths (`context`, `recall`, `status`, `read-ref`, `doctor`) MUST use
//!   [`IndexDb::open_read_only`], which opens with `SQLITE_OPEN_READ_ONLY`,
//!   `PRAGMA query_only = ON`, and `PRAGMA busy_timeout = 15000`.
//! - Write paths MUST use [`IndexDb::open_read_write`], which sets
//!   `PRAGMA busy_timeout = 15000` **before** `PRAGMA journal_mode = WAL`, and
//!   executes every mutation inside `TransactionBehavior::Immediate`
//!   (`BEGIN IMMEDIATE`), never `BEGIN DEFERRED`.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::path::Path;
use std::str::FromStr;

use rusqlite::types::Value as SqlValue;
use rusqlite::{Connection, OpenFlags, OptionalExtension, Row, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::SCHEMA_VERSION;
use crate::error::{MemolatchError, Result};
use crate::types::{
    AuditLedgerEntry, EntryKind, EntryStatus, EvidenceRef, FileAnchor, Freshness, Lane,
    LineageEdge, LineageRelation, MemoryEntry, RecallHit, RecallQuery, Role, Scope, SourceSystem,
    TrustTier,
};

/// Genesis `prev_hash` for the first entry (`seq == 1`) in `audit_ledger`.
pub const GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Maximum number of recent deduplication keys retained in `hook_dedup`.
pub const HOOK_DEDUP_MAX_ROWS: usize = 256;

/// Maximum number of FTS5 tokens extracted from a single recall query.
const MAX_FTS_TOKENS: usize = 32;

/// Maximum byte length of a single FTS5 token extracted from a recall query.
const MAX_FTS_TOKEN_LEN: usize = 128;

/// Maximum number of recall hits returned by a single query.
const MAX_RECALL_LIMIT: usize = 256;

/// Current disposable SQLite index & FTS5 schema version.
///
/// Bumping this version causes older `.latch/index.sqlite` files to drop and
/// recreate their derived `memories`, `memories_fts`, and `vault_files` tables
/// cleanly while preserving `audit_ledger`, `evidence_refs`, `harness_state`,
/// and `hook_dedup`, and while keeping [`SCHEMA_VERSION`] (the Obsidian vault
/// Markdown/config format version) stable.
pub const INDEX_SCHEMA_VERSION: u32 = 2;

/// Maximum traversal depth for lineage cycle checks and recursive descendant queries.
const MAX_LINEAGE_DEPTH: usize = 64;

/// Trivial English stopwords skipped when falling back from strict `AND` to `OR`
/// matching so natural-language queries do not return stopword noise.
const FTS_OR_STOPWORDS: &[&str] = &[
    "a", "an", "the", "is", "are", "to", "of", "in", "for", "on", "at", "by", "how", "does", "do",
    "what", "why", "with", "from", "that", "this",
];

/// Match strategy for a single FTS5 query pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FtsQueryMode {
    /// Require every extracted query token to match.
    And,
    /// Match any non-stopword query token (used as fallback when `And` yields 0 usable hits).
    Or,
}

/// Cached metadata for a single Obsidian Markdown file in the vault, enabling
/// stat-first incremental sync without re-hashing unchanged files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultFileRecord {
    /// Vault-relative normalized POSIX path (e.g., `global/rules.md`).
    pub rel_path: String,
    /// BLAKE3 lower-hex digest of the file's contents.
    pub blake3_hex: String,
    /// Filesystem modification timestamp in nanoseconds since Unix epoch.
    pub mtime_ns: i64,
    /// File size in bytes.
    pub byte_len: u64,
    /// UTC Unix epoch milliseconds when this file was last indexed.
    pub last_synced_ms: i64,
}

/// Persisted wiring state for a connected coding-agent harness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessStateRecord {
    /// Canonical harness identifier (e.g., `"claude-code"`, `"codex"`).
    pub harness_id: String,
    /// Absolute or normalized path to the wired harness configuration file.
    pub config_path: String,
    /// Wiring mode (e.g., `"hooks+skill"`, `"skill+rules"`, `"policy"`).
    pub wired_mode: String,
    /// BLAKE3 lower-hex digest of the installed skill/hook artifact.
    pub installed_blake3: String,
    /// RFC-3339 UTC timestamp when the harness was last wired.
    pub wired_at: String,
}

/// Detailed status count breakdown across the vault or a single project.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DetailedStatusCounts {
    /// Total memories indexed (active + superseded + invalidated).
    pub total_entries: usize,
    /// Active memories in scope.
    pub active_entries: usize,
    /// Active global memories.
    pub global_count: usize,
    /// Active project memories (for the requested project, or all projects if `None`).
    pub project_count: usize,
    /// Active Lane A facts.
    pub lane_a_count: usize,
    /// Active Lane B human rules/decisions.
    pub lane_b_count: usize,
    /// Active Lane C entries (confirmed + advisory).
    pub lane_c_count: usize,
    /// Active Lane C confirmed lessons.
    pub lane_c_confirmed_count: usize,
    /// Active Lane C unconfirmed advisories.
    pub lane_c_advisory_count: usize,
    /// Active entries with `Freshness::Fresh`.
    pub fresh_count: usize,
    /// Active entries with `Freshness::Stale`.
    pub stale_count: usize,
    /// Active entries with `Freshness::Expired`.
    pub expired_count: usize,
    /// Historical entries with `EntryStatus::Superseded`.
    pub superseded_count: usize,
    /// Total immutable evidence receipts in `evidence_refs`.
    pub evidence_ref_count: usize,
    /// Distinct non-null `project_id`s present in `memories`.
    pub distinct_projects: usize,
}

/// Bi-temporal lifecycle status transition tuple:
/// `(entry_id, status, freshness, valid_to, superseded_at)`.
pub type MemoryStatusUpdate = (
    String,
    EntryStatus,
    Freshness,
    Option<String>,
    Option<String>,
);

/// Atomic batch of SQLite index updates committed together inside a single
/// `BEGIN IMMEDIATE` transaction after Markdown writes succeed (ensuring zero
/// ghost DB rows if disk persistence fails).
#[derive(Debug, Default)]
pub struct VaultMutation<'a> {
    /// Memory entries to upsert into `memories` + `memories_fts`.
    pub upsert_memories: Vec<&'a MemoryEntry>,
    /// Lifecycle updates `(id, status, freshness, valid_to, superseded_at)`.
    pub status_updates: Vec<MemoryStatusUpdate>,
    /// Directed lineage edges to cycle-check and insert atomically.
    pub lineage_edges: Vec<LineageEdge>,
    /// Distinct session confirmations `(entry_id, session_id, confirmed_at)` to record.
    pub confirmations: Vec<(String, String, String)>,
    /// Updated `vault_files` stat/hash cache entries.
    pub vault_files: Vec<VaultFileRecord>,
    /// Optional tamper-evident audit event `(timestamp_utc, event_type, harness, payload)`.
    pub audit_event: Option<(String, String, String, serde_json::Value)>,
}

/// High-speed bundled SQLite WAL + FTS5 index handle for MemoLatch.
#[derive(Debug)]
pub struct IndexDb {
    conn: Connection,
    read_only: bool,
}

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS vault_files (
    rel_path       TEXT PRIMARY KEY,
    blake3_hex     TEXT NOT NULL,
    mtime_ns       INTEGER NOT NULL,
    byte_len       INTEGER NOT NULL,
    last_synced_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence_refs (
    ref_id           TEXT PRIMARY KEY,
    project_id       TEXT,
    repo_slug        TEXT,
    harness          TEXT NOT NULL,
    source_system    TEXT NOT NULL,
    role             TEXT NOT NULL,
    content_sha256   TEXT NOT NULL,
    inbox_rel_path   TEXT NOT NULL,
    git_commit       TEXT,
    observed_at      TEXT NOT NULL,
    observed_ms      INTEGER NOT NULL,
    stale_after_ms   INTEGER,
    expired_after_ms INTEGER,
    revoked_at       TEXT,
    revoke_reason    TEXT,
    orchestrator     TEXT,
    session_id       TEXT,
    command          TEXT,
    exit_code        INTEGER,
    content_blake3   TEXT NOT NULL DEFAULT '',
    byte_len         INTEGER NOT NULL DEFAULT 0,
    excerpt          TEXT
);

CREATE INDEX IF NOT EXISTS idx_evidence_refs_project
    ON evidence_refs(project_id, observed_ms DESC);

CREATE TABLE IF NOT EXISTS memories (
    rowid                   INTEGER PRIMARY KEY AUTOINCREMENT,
    id                      TEXT UNIQUE NOT NULL,
    scope                   TEXT NOT NULL,
    project_id              TEXT,
    repo_slug               TEXT,
    lane                    TEXT NOT NULL,
    kind                    TEXT NOT NULL,
    trust_tier              TEXT NOT NULL,
    status                  TEXT NOT NULL,
    freshness               TEXT NOT NULL,
    title                   TEXT NOT NULL,
    body                    TEXT NOT NULL,
    tags_json               TEXT NOT NULL,
    anchors_json            TEXT NOT NULL,
    source_refs_json        TEXT NOT NULL,
    created_by              TEXT NOT NULL,
    orchestrator            TEXT,
    session_id              TEXT,
    worktree_branch         TEXT,
    confirm_count           INTEGER NOT NULL DEFAULT 1,
    valid_from              TEXT NOT NULL,
    valid_to                TEXT,
    ingested_at             TEXT NOT NULL,
    superseded_at           TEXT,
    md_rel_path             TEXT NOT NULL,
    entry_blake3            TEXT NOT NULL,
    wikilinks_json          TEXT NOT NULL DEFAULT '[]',
    source_system           TEXT NOT NULL DEFAULT 'cli',
    worktree_head_sha       TEXT,
    supersedes_id           TEXT,
    superseded_by_id        TEXT,
    confirmed_sessions_json TEXT NOT NULL DEFAULT '[]',
    ttl_seconds             INTEGER,
    verified_at             TEXT,
    tags_text               TEXT NOT NULL DEFAULT '',
    anchors_text            TEXT NOT NULL DEFAULT '',
    fts_expanded            TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_memories_scope_proj_status_lane
    ON memories(scope, project_id, status, lane);

CREATE INDEX IF NOT EXISTS idx_memories_md_rel_path
    ON memories(md_rel_path);

CREATE VIRTUAL TABLE IF NOT EXISTS memories_fts USING fts5(
    title,
    tags_text,
    body,
    anchors_text,
    fts_expanded,
    content='memories',
    content_rowid='rowid',
    tokenize="porter unicode61 tokenchars '-_./:'"
);

CREATE TRIGGER IF NOT EXISTS memories_ai AFTER INSERT ON memories BEGIN
    INSERT INTO memories_fts(rowid, title, tags_text, body, anchors_text, fts_expanded)
    VALUES (new.rowid, new.title, new.tags_text, new.body, new.anchors_text, new.fts_expanded);
END;

CREATE TRIGGER IF NOT EXISTS memories_ad AFTER DELETE ON memories BEGIN
    INSERT INTO memories_fts(memories_fts, rowid, title, tags_text, body, anchors_text, fts_expanded)
    VALUES ('delete', old.rowid, old.title, old.tags_text, old.body, old.anchors_text, old.fts_expanded);
END;

CREATE TRIGGER IF NOT EXISTS memories_au AFTER UPDATE ON memories BEGIN
    INSERT INTO memories_fts(memories_fts, rowid, title, tags_text, body, anchors_text, fts_expanded)
    VALUES ('delete', old.rowid, old.title, old.tags_text, old.body, old.anchors_text, old.fts_expanded);
    INSERT INTO memories_fts(rowid, title, tags_text, body, anchors_text, fts_expanded)
    VALUES (new.rowid, new.title, new.tags_text, new.body, new.anchors_text, new.fts_expanded);
END;

CREATE TABLE IF NOT EXISTS lineage_edges (
    from_id    TEXT NOT NULL,
    to_id      TEXT NOT NULL,
    relation   TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (from_id, to_id, relation)
);

CREATE INDEX IF NOT EXISTS idx_lineage_from ON lineage_edges(from_id);
CREATE INDEX IF NOT EXISTS idx_lineage_to   ON lineage_edges(to_id);

CREATE TABLE IF NOT EXISTS audit_ledger (
    seq            INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_utc  TEXT NOT NULL,
    event_type     TEXT NOT NULL,
    harness        TEXT NOT NULL,
    payload_json   TEXT NOT NULL,
    prev_hash      TEXT NOT NULL,
    entry_hash     TEXT NOT NULL,
    target_id      TEXT NOT NULL DEFAULT '',
    orchestrator   TEXT,
    session_id     TEXT,
    payload_sha256 TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS harness_state (
    harness_id       TEXT PRIMARY KEY,
    config_path      TEXT NOT NULL,
    wired_mode       TEXT NOT NULL,
    installed_blake3 TEXT NOT NULL,
    wired_at         TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hook_dedup (
    dedup_key TEXT PRIMARY KEY,
    seen_ms   INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_hook_dedup_seen_ms
    ON hook_dedup(seen_ms DESC);

CREATE TABLE IF NOT EXISTS entry_confirmations (
    entry_id     TEXT NOT NULL,
    session_id   TEXT NOT NULL,
    confirmed_at TEXT NOT NULL,
    PRIMARY KEY (entry_id, session_id)
);

CREATE INDEX IF NOT EXISTS idx_entry_confirmations_entry
    ON entry_confirmations(entry_id);
"#;

const MEMORY_SELECT_COLS: &str = "\
    m.id, m.scope, m.project_id, m.repo_slug, m.lane, m.kind, m.trust_tier, \
    m.status, m.freshness, m.title, m.body, m.tags_json, m.anchors_json, \
    m.source_refs_json, m.created_by, m.orchestrator, m.session_id, \
    m.worktree_branch, m.confirm_count, m.valid_from, \
    m.valid_to, m.ingested_at, m.superseded_at, m.md_rel_path, m.entry_blake3, \
    m.wikilinks_json, m.source_system, m.worktree_head_sha, m.supersedes_id, \
    m.superseded_by_id, m.confirmed_sessions_json, m.ttl_seconds, m.verified_at";

const UPSERT_MEMORY_SQL: &str = "\
    INSERT INTO memories (
        id, scope, project_id, repo_slug, lane, kind, trust_tier, status,
        freshness, title, body, tags_json, anchors_json, source_refs_json,
        created_by, orchestrator, session_id, worktree_branch, confirm_count,
        valid_from, valid_to, ingested_at, superseded_at,
        md_rel_path, entry_blake3, wikilinks_json, source_system,
        worktree_head_sha, supersedes_id, superseded_by_id,
        confirmed_sessions_json, ttl_seconds, verified_at,
        tags_text, anchors_text, fts_expanded
    ) VALUES (
        ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8,
        ?9, ?10, ?11, ?12, ?13, ?14,
        ?15, ?16, ?17, ?18, ?19,
        ?20, ?21, ?22, ?23,
        ?24, ?25, ?26, ?27,
        ?28, ?29, ?30,
        ?31, ?32, ?33,
        ?34, ?35, ?36
    )
    ON CONFLICT(id) DO UPDATE SET
        scope                   = excluded.scope,
        project_id              = excluded.project_id,
        repo_slug               = excluded.repo_slug,
        lane                    = excluded.lane,
        kind                    = excluded.kind,
        trust_tier              = excluded.trust_tier,
        status                  = excluded.status,
        freshness               = excluded.freshness,
        title                   = excluded.title,
        body                    = excluded.body,
        tags_json               = excluded.tags_json,
        anchors_json            = excluded.anchors_json,
        source_refs_json        = excluded.source_refs_json,
        created_by              = excluded.created_by,
        orchestrator            = excluded.orchestrator,
        session_id              = excluded.session_id,
        worktree_branch         = excluded.worktree_branch,
        confirm_count           = MAX(memories.confirm_count, excluded.confirm_count),
        valid_from              = excluded.valid_from,
        valid_to                = excluded.valid_to,
        ingested_at             = excluded.ingested_at,
        superseded_at           = COALESCE(excluded.superseded_at, memories.superseded_at),
        md_rel_path             = excluded.md_rel_path,
        entry_blake3            = excluded.entry_blake3,
        wikilinks_json          = excluded.wikilinks_json,
        source_system           = excluded.source_system,
        worktree_head_sha       = excluded.worktree_head_sha,
        supersedes_id           = excluded.supersedes_id,
        superseded_by_id        = excluded.superseded_by_id,
        confirmed_sessions_json = excluded.confirmed_sessions_json,
        ttl_seconds             = excluded.ttl_seconds,
        verified_at             = excluded.verified_at,
        tags_text               = excluded.tags_text,
        anchors_text            = excluded.anchors_text,
        fts_expanded            = excluded.fts_expanded";

impl IndexDb {
    /// Opens an existing SQLite index in strict read-only mode (`SQLITE_OPEN_READ_ONLY`,
    /// `PRAGMA query_only = ON`, `PRAGMA busy_timeout = 15000`).
    ///
    /// On 64-bit Unix targets, enables a 64 MiB read-only `mmap_size`; on Windows
    /// and 32-bit platforms, memory mapping is intentionally omitted so atomic
    /// database replacement is never blocked by OS file mappings.
    pub fn open_read_only(db_path: &Path) -> Result<Self> {
        let conn = Connection::open_with_flags(
            db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.execute_batch(
            "PRAGMA busy_timeout = 15000;
             PRAGMA query_only = ON;
             PRAGMA temp_store = MEMORY;
             PRAGMA cache_size = -16000;",
        )?;
        #[cfg(all(unix, target_pointer_width = "64"))]
        {
            conn.execute_batch("PRAGMA mmap_size = 67108864;")?;
        }
        Ok(Self {
            conn,
            read_only: true,
        })
    }

    /// Opens or creates the SQLite index in WAL read-write mode, setting
    /// `PRAGMA busy_timeout = 15000` **before** any `PRAGMA journal_mode = WAL`
    /// transition, and initializes the complete v1 schema only when missing or
    /// outdated (zero write transactions on already-initialized databases).
    pub fn open_read_write(db_path: &Path) -> Result<Self> {
        if let Some(parent) = db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            crate::git::create_dir_all_secure(parent)?;
        }
        let conn = Connection::open_with_flags(
            db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        crate::git::set_file_mode_0600(db_path)?;
        // ORDER MATTERS: busy_timeout MUST precede any journal_mode = WAL write.
        conn.execute_batch(
            "PRAGMA busy_timeout = 15000;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA temp_store = MEMORY;
             PRAGMA cache_size = -16000;
             PRAGMA wal_autocheckpoint = 1000;
             PRAGMA journal_size_limit = 16777216;",
        )?;

        let current_mode: String = conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
        if !current_mode.eq_ignore_ascii_case("wal") {
            conn.execute_batch("PRAGMA journal_mode = WAL;")?;
        }
        for suffix in ["-wal", "-shm"] {
            let mut sidecar = db_path.as_os_str().to_os_string();
            sidecar.push(suffix);
            let _ = crate::git::set_file_mode_0600(Path::new(&sidecar));
        }

        let mut db = Self {
            conn,
            read_only: false,
        };
        if !db.is_index_schema_current() {
            db.init_schema()?;
        }
        Ok(db)
    }

    /// Returns `true` if this handle was opened via [`Self::open_read_only`].
    pub const fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// Returns a shared reference to the underlying `rusqlite::Connection`.
    pub const fn connection(&self) -> &Connection {
        &self.conn
    }

    /// Returns `true` when the SQLite index matches the current vault
    /// [`SCHEMA_VERSION`] and [`INDEX_SCHEMA_VERSION`] with all required tables
    /// and FTS5 columns.
    pub fn is_index_schema_current(&self) -> bool {
        let version_ok = self
            .conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'schema_version'",
                [],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .ok()
            .flatten()
            .and_then(|v| v.parse::<u32>().ok())
            == Some(SCHEMA_VERSION);
        let index_version_ok = version_ok
            && self
                .conn
                .query_row(
                    "SELECT value FROM meta WHERE key = 'index_schema_version'",
                    [],
                    |row| row.get::<_, String>(0),
                )
                .optional()
                .ok()
                .flatten()
                .and_then(|v| v.parse::<u32>().ok())
                == Some(INDEX_SCHEMA_VERSION);
        let tables_ok = index_version_ok
            && self
                .conn
                .query_row(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'entry_confirmations'",
                    [],
                    |_| Ok(()),
                )
                .optional()
                .ok()
                .flatten()
                .is_some();
        tables_ok
            && self
                .conn
                .query_row(
                    "SELECT 1 FROM pragma_table_info('memories') WHERE name = 'fts_expanded'",
                    [],
                    |_| Ok(()),
                )
                .optional()
                .ok()
                .flatten()
                .is_some()
    }

    /// Returns `true` when the SQLite index is on an older schema version OR
    /// was upgraded in-place (clearing derived tables) and still requires a
    /// deterministic full `Vault::rebuild()` from Markdown before incremental
    /// sync or mutations.
    pub fn needs_full_rebuild(&self) -> Result<bool> {
        if !self.is_index_schema_current() {
            return Ok(true);
        }
        Ok(self.get_meta("needs_full_rebuild")?.as_deref() == Some("1"))
    }

    /// Marks the index as requiring a full rebuild from Markdown (set during
    /// schema upgrades and at the start of a rebuild for crash safety).
    pub fn mark_needs_full_rebuild(&mut self) -> Result<()> {
        self.set_meta("needs_full_rebuild", "1")
    }

    /// Clears the `needs_full_rebuild` flag in `meta` once a full rebuild from
    /// Markdown has completed cleanly.
    pub fn clear_needs_full_rebuild(&mut self) -> Result<()> {
        self.set_meta("needs_full_rebuild", "0")
    }

    /// Starts a write transaction using `BEGIN IMMEDIATE` (`TransactionBehavior::Immediate`),
    /// avoiding WAL deferred-upgrade `SQLITE_BUSY` failures.
    fn begin_immediate(&mut self) -> Result<Transaction<'_>> {
        Ok(self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?)
    }

    /// Idempotently creates (or upgrades) all tables, indexes, external-content
    /// FTS5 virtual table, and sync triggers inside a single `BEGIN IMMEDIATE`
    /// transaction, recording `schema_version` and `index_schema_version` in `meta`.
    ///
    /// When an older `.latch/index.sqlite` is opened (`index_schema_version`
    /// missing or outdated), derived tables (`memories_fts`, sync triggers,
    /// `memories`, `vault_files`) are dropped and recreated cleanly while
    /// preserving `audit_ledger`, `evidence_refs`, `harness_state`, `hook_dedup`,
    /// `lineage_edges`, and `entry_confirmations`, and `needs_full_rebuild = '1'`
    /// is recorded so the next vault operation runs a full `Vault::rebuild()`
    /// instead of misclassifying existing Markdown entries as human edits.
    pub fn init_schema(&mut self) -> Result<()> {
        let tx = self.begin_immediate()?;
        let had_prior_tables = tx
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name IN ('memories', 'vault_files', 'meta')",
                [],
                |_| Ok(()),
            )
            .optional()
            .ok()
            .flatten()
            .is_some();
        let existing_index_version = tx
            .query_row(
                "SELECT value FROM meta WHERE key = 'index_schema_version'",
                [],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .ok()
            .flatten()
            .and_then(|v| v.parse::<u32>().ok());
        let has_fts_expanded = tx
            .query_row(
                "SELECT 1 FROM pragma_table_info('memories') WHERE name = 'fts_expanded'",
                [],
                |_| Ok(()),
            )
            .optional()
            .ok()
            .flatten()
            .is_some();
        let needs_recreate = existing_index_version != Some(INDEX_SCHEMA_VERSION)
            || (had_prior_tables && !has_fts_expanded);
        if needs_recreate {
            tx.execute_batch(
                "DROP TRIGGER IF EXISTS memories_ai;
                 DROP TRIGGER IF EXISTS memories_ad;
                 DROP TRIGGER IF EXISTS memories_au;
                 DROP TABLE IF EXISTS memories_fts;
                 DROP TABLE IF EXISTS memories;
                 DROP TABLE IF EXISTS vault_files;",
            )?;
        }
        tx.execute_batch(SCHEMA_SQL)?;
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('schema_version', ?1)",
            [SCHEMA_VERSION.to_string()],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('index_schema_version', ?1)",
            [INDEX_SCHEMA_VERSION.to_string()],
        )?;
        if had_prior_tables && needs_recreate {
            tx.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('needs_full_rebuild', '1')",
                [],
            )?;
        } else {
            tx.execute(
                "INSERT OR IGNORE INTO meta (key, value) VALUES ('needs_full_rebuild', '0')",
                [],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Reads the recorded vault `schema_version` from `meta`.
    pub fn schema_version(&self) -> Result<u32> {
        let raw = self.get_meta("schema_version")?.ok_or_else(|| {
            MemolatchError::Config("missing schema_version in SQLite meta table".to_string())
        })?;
        raw.parse::<u32>()
            .map_err(|err| MemolatchError::Config(format!("invalid schema_version '{raw}': {err}")))
    }

    /// Reads the recorded SQLite `index_schema_version` from `meta`, falling
    /// back to `schema_version` for pre-v2 indexes.
    pub fn index_schema_version(&self) -> Result<u32> {
        if let Some(raw) = self.get_meta("index_schema_version")? {
            return raw.parse::<u32>().map_err(|err| {
                MemolatchError::Config(format!("invalid index_schema_version '{raw}': {err}"))
            });
        }
        self.schema_version()
    }

    /// Fetches a metadata value by key from `meta`.
    pub fn get_meta(&self, key: &str) -> Result<Option<String>> {
        let val = self
            .conn
            .query_row("SELECT value FROM meta WHERE key = ?1", [key], |row| {
                row.get::<_, String>(0)
            })
            .optional()?;
        Ok(val)
    }

    /// Inserts or updates a metadata key/value pair inside `BEGIN IMMEDIATE`.
    pub fn set_meta(&mut self, key: &str, value: &str) -> Result<()> {
        let tx = self.begin_immediate()?;
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)",
            rusqlite::params![key, value],
        )?;
        tx.commit()?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Vault file stat/hash cache (`vault_files`)
    // -------------------------------------------------------------------------

    /// Inserts or updates a vault Markdown file cache record.
    pub fn upsert_vault_file(&mut self, file: &VaultFileRecord) -> Result<()> {
        let byte_len = i64::try_from(file.byte_len).map_err(|_| {
            MemolatchError::InvalidInput(format!("byte_len exceeds i64 range: {}", file.byte_len))
        })?;
        let tx = self.begin_immediate()?;
        tx.execute(
            "INSERT INTO vault_files (rel_path, blake3_hex, mtime_ns, byte_len, last_synced_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(rel_path) DO UPDATE SET
                 blake3_hex     = excluded.blake3_hex,
                 mtime_ns       = excluded.mtime_ns,
                 byte_len       = excluded.byte_len,
                 last_synced_ms = excluded.last_synced_ms",
            rusqlite::params![
                file.rel_path,
                file.blake3_hex,
                file.mtime_ns,
                byte_len,
                file.last_synced_ms,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Retrieves a cached vault file record by vault-relative path.
    pub fn get_vault_file(&self, rel_path: &str) -> Result<Option<VaultFileRecord>> {
        let record = self
            .conn
            .query_row(
                "SELECT rel_path, blake3_hex, mtime_ns, byte_len, last_synced_ms
                 FROM vault_files WHERE rel_path = ?1",
                [rel_path],
                row_to_vault_file,
            )
            .optional()?;
        Ok(record)
    }

    /// Lists all cached vault file records ordered deterministically by `rel_path`.
    pub fn list_vault_files(&self) -> Result<Vec<VaultFileRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT rel_path, blake3_hex, mtime_ns, byte_len, last_synced_ms
             FROM vault_files ORDER BY rel_path ASC",
        )?;
        let rows = stmt.query_map([], row_to_vault_file)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Deletes a vault file cache record; returns `true` if a row was removed.
    pub fn delete_vault_file(&mut self, rel_path: &str) -> Result<bool> {
        let tx = self.begin_immediate()?;
        let affected = tx.execute("DELETE FROM vault_files WHERE rel_path = ?1", [rel_path])?;
        tx.commit()?;
        Ok(affected > 0)
    }

    // -------------------------------------------------------------------------
    // Immutable evidence receipts (`evidence_refs`)
    // -------------------------------------------------------------------------

    /// Inserts (or idempotently updates) an immutable evidence receipt record.
    pub fn insert_evidence_ref(&mut self, evidence: &EvidenceRef) -> Result<()> {
        let byte_len = i64::try_from(evidence.byte_len).map_err(|_| {
            MemolatchError::InvalidInput(format!(
                "evidence byte_len exceeds i64 range: {}",
                evidence.byte_len
            ))
        })?;
        let observed_ms = crate::time::parse_rfc3339_utc(&evidence.created_at).unwrap_or(0);
        let harness = evidence.actor_harness.as_deref().unwrap_or("");
        let tx = self.begin_immediate()?;
        tx.execute(
            "INSERT INTO evidence_refs (
                 ref_id, project_id, repo_slug, harness, source_system, role,
                 content_sha256, inbox_rel_path, git_commit, observed_at,
                 observed_ms, stale_after_ms, expired_after_ms, revoked_at,
                 revoke_reason, orchestrator, session_id, command, exit_code,
                 content_blake3, byte_len, excerpt
             ) VALUES (
                 ?1, ?2, NULL, ?3, ?4, ?5,
                 ?6, ?7, NULL, ?8,
                 ?9, NULL, NULL, NULL,
                 NULL, ?10, ?11, ?12, ?13,
                 ?14, ?15, ?16
             )
             ON CONFLICT(ref_id) DO UPDATE SET
                 project_id     = excluded.project_id,
                 harness        = excluded.harness,
                 source_system  = excluded.source_system,
                 role           = excluded.role,
                 content_sha256 = excluded.content_sha256,
                 inbox_rel_path = excluded.inbox_rel_path,
                 observed_at    = excluded.observed_at,
                 observed_ms    = excluded.observed_ms,
                 orchestrator   = excluded.orchestrator,
                 session_id     = excluded.session_id,
                 command        = excluded.command,
                 exit_code      = excluded.exit_code,
                 content_blake3 = excluded.content_blake3,
                 byte_len       = excluded.byte_len,
                 excerpt        = excluded.excerpt",
            rusqlite::params![
                evidence.ref_id,
                evidence.project_id,
                harness,
                evidence.source_system.as_str(),
                evidence.role.as_str(),
                evidence.sha256,
                evidence.inbox_path,
                evidence.created_at,
                observed_ms,
                evidence.orchestrator,
                evidence.session_id,
                evidence.command,
                evidence.exit_code,
                evidence.blake3,
                byte_len,
                evidence.excerpt,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Retrieves an evidence receipt by `ref_id`.
    pub fn get_evidence_ref(&self, ref_id: &str) -> Result<Option<EvidenceRef>> {
        let row_opt = self
            .conn
            .query_row(
                "SELECT ref_id, role, source_system, project_id, harness,
                        orchestrator, session_id, command, exit_code,
                        inbox_rel_path, content_sha256, content_blake3,
                        byte_len, observed_at, excerpt
                 FROM evidence_refs WHERE ref_id = ?1",
                [ref_id],
                row_to_evidence_ref,
            )
            .optional()?;
        match row_opt {
            Some(parsed) => Ok(Some(parsed?)),
            None => Ok(None),
        }
    }

    /// Marks an evidence receipt as revoked with a timestamp and reason.
    pub fn revoke_evidence_ref(
        &mut self,
        ref_id: &str,
        revoked_at: &str,
        reason: &str,
    ) -> Result<()> {
        let tx = self.begin_immediate()?;
        let affected = tx.execute(
            "UPDATE evidence_refs
             SET revoked_at = ?1, revoke_reason = ?2
             WHERE ref_id = ?3",
            rusqlite::params![revoked_at, reason, ref_id],
        )?;
        if affected == 0 {
            return Err(MemolatchError::NotFound(format!(
                "evidence_ref '{ref_id}' not found"
            )));
        }
        tx.commit()?;
        Ok(())
    }

    /// Returns `Some((revoked_at, revoke_reason))` if the evidence receipt has been revoked.
    pub fn get_evidence_revocation(&self, ref_id: &str) -> Result<Option<(String, String)>> {
        let row = self
            .conn
            .query_row(
                "SELECT revoked_at, revoke_reason FROM evidence_refs WHERE ref_id = ?1",
                [ref_id],
                |r| {
                    let at: Option<String> = r.get(0)?;
                    let reason: Option<String> = r.get(1)?;
                    Ok((at, reason))
                },
            )
            .optional()?;
        Ok(match row {
            Some((Some(at), reason)) => Some((at, reason.unwrap_or_default())),
            _ => None,
        })
    }

    /// Returns total number of stored evidence receipts.
    pub fn count_evidence_refs(&self) -> Result<usize> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM evidence_refs", [], |r| r.get(0))?;
        Ok(usize::try_from(count).unwrap_or(0))
    }

    // -------------------------------------------------------------------------
    // Memories & FTS5 synchronized index (`memories` + `memories_fts`)
    // -------------------------------------------------------------------------

    /// Inserts or updates a single memory entry (keeping `memories_fts` and
    /// `entry_confirmations` in sync inside `BEGIN IMMEDIATE`).
    pub fn upsert_memory(&mut self, entry: &MemoryEntry) -> Result<()> {
        let tx = self.begin_immediate()?;
        {
            let mut stmt = tx.prepare(UPSERT_MEMORY_SQL)?;
            execute_upsert_memory(&mut stmt, entry)?;
            seed_entry_confirmations(&tx, entry)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Bulk-upserts multiple memory entries inside a single `BEGIN IMMEDIATE`
    /// transaction while reusing one prepared statement (fast rebuild path).
    pub fn upsert_memories_batch(&mut self, entries: &[MemoryEntry]) -> Result<usize> {
        if entries.is_empty() {
            return Ok(0);
        }
        let tx = self.begin_immediate()?;
        {
            let mut stmt = tx.prepare(UPSERT_MEMORY_SQL)?;
            for entry in entries {
                execute_upsert_memory(&mut stmt, entry)?;
                seed_entry_confirmations(&tx, entry)?;
            }
        }
        tx.commit()?;
        Ok(entries.len())
    }

    /// Retrieves a single memory entry by its unique `id`.
    pub fn get_memory(&self, id: &str) -> Result<Option<MemoryEntry>> {
        let sql = format!("SELECT {MEMORY_SELECT_COLS} FROM memories m WHERE m.id = ?1");
        let parsed = self
            .conn
            .query_row(&sql, [id], row_to_memory_entry)
            .optional()?;
        match parsed {
            Some(entry) => Ok(Some(entry?)),
            None => Ok(None),
        }
    }

    /// Returns `confirm_count` for a memory entry if it exists.
    pub fn get_confirm_count(&self, id: &str) -> Result<Option<u64>> {
        let count = self
            .conn
            .query_row(
                "SELECT confirm_count FROM memories WHERE id = ?1",
                [id],
                |row| {
                    let c: i64 = row.get(0)?;
                    Ok(u64::try_from(c).unwrap_or(0))
                },
            )
            .optional()?;
        Ok(count)
    }

    /// Lists all `active` memories matching the optional `scope` and `project_id`,
    /// ordered deterministically for prompt-cache-safe context rendering.
    pub fn list_active_memories(
        &self,
        scope: Option<Scope>,
        project_id: Option<&str>,
    ) -> Result<Vec<MemoryEntry>> {
        let mut sql =
            format!("SELECT {MEMORY_SELECT_COLS} FROM memories m WHERE m.status = 'active'");
        let mut params: Vec<SqlValue> = Vec::new();

        match (scope, project_id) {
            (Some(Scope::Global), _) => {
                sql.push_str(" AND m.scope = 'global'");
            }
            (Some(Scope::Project), Some(pid)) => {
                sql.push_str(" AND m.scope = 'project' AND m.project_id = ?");
                params.push(SqlValue::Text(pid.to_string()));
            }
            (Some(Scope::Project), None) => {
                sql.push_str(" AND m.scope = 'project'");
            }
            (None, Some(pid)) => {
                sql.push_str(
                    " AND (m.scope = 'global' OR (m.scope = 'project' AND m.project_id = ?))",
                );
                params.push(SqlValue::Text(pid.to_string()));
            }
            (None, None) => {}
        }

        sql.push_str(" ORDER BY m.lane ASC, m.valid_from DESC, m.id ASC");

        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(params), row_to_memory_entry)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// Lists all memories (active, superseded, and invalidated) belonging to a
    /// specific vault-relative Markdown file in a single batch query, ordered
    /// deterministically by `(valid_from ASC, id ASC)`.
    pub fn list_memories_by_file(&self, md_rel_path: &str) -> Result<Vec<MemoryEntry>> {
        let sql = format!(
            "SELECT {MEMORY_SELECT_COLS}
             FROM memories m
             WHERE m.md_rel_path = ?1
             ORDER BY m.valid_from ASC, m.id ASC"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map([md_rel_path], row_to_memory_entry)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// Deletes all memories originating from a specific vault-relative Markdown file.
    pub fn delete_memories_by_file(&mut self, md_rel_path: &str) -> Result<usize> {
        let tx = self.begin_immediate()?;
        let affected = tx.execute("DELETE FROM memories WHERE md_rel_path = ?1", [md_rel_path])?;
        tx.commit()?;
        Ok(affected)
    }

    /// Updates a memory entry's bi-temporal lifecycle status and freshness,
    /// normalizing `valid_to` to canonical UTC `YYYY-MM-DDTHH:MM:SSZ` when valid RFC-3339.
    pub fn mark_memory_status(
        &mut self,
        id: &str,
        status: EntryStatus,
        freshness: Freshness,
        valid_to: Option<&str>,
        superseded_at: Option<&str>,
    ) -> Result<()> {
        let norm_valid_to = valid_to.map(normalize_timestamp_lossless);
        let tx = self.begin_immediate()?;
        let affected = tx.execute(
            "UPDATE memories
             SET status        = ?1,
                 freshness     = ?2,
                 valid_to      = COALESCE(?3, valid_to),
                 superseded_at = COALESCE(?4, superseded_at)
             WHERE id = ?5",
            rusqlite::params![
                status.as_str(),
                freshness.as_str(),
                norm_valid_to,
                superseded_at,
                id,
            ],
        )?;
        if affected == 0 {
            return Err(MemolatchError::NotFound(format!(
                "memory entry '{id}' not found"
            )));
        }
        tx.commit()?;
        Ok(())
    }

    /// Increments `confirm_count` for a memory entry and optionally promotes a
    /// Lane C advisory to `TrustTier::AgentConfirmed` / `EntryKind::Lesson`.
    ///
    /// Returns the updated `confirm_count`.
    pub fn increment_confirm(&mut self, id: &str, promote_to_confirmed: bool) -> Result<u64> {
        let tx = self.begin_immediate()?;
        let affected = if promote_to_confirmed {
            tx.execute(
                "UPDATE memories
                 SET confirm_count = confirm_count + 1,
                     trust_tier    = 'agent_confirmed',
                     kind          = CASE WHEN kind = 'advisory' THEN 'lesson' ELSE kind END
                 WHERE id = ?1",
                [id],
            )?
        } else {
            tx.execute(
                "UPDATE memories
                 SET confirm_count = confirm_count + 1
                 WHERE id = ?1",
                [id],
            )?
        };
        if affected == 0 {
            return Err(MemolatchError::NotFound(format!(
                "memory entry '{id}' not found"
            )));
        }
        let count: i64 = tx.query_row(
            "SELECT confirm_count FROM memories WHERE id = ?1",
            [id],
            |r| r.get(0),
        )?;
        tx.commit()?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    /// Read-only inspection of recorded session confirmations for `entry_id`.
    ///
    /// Returns `(already_confirmed_by_session, sorted_session_ids)`.
    pub fn check_session_confirmation(
        &self,
        entry_id: &str,
        session_id: &str,
    ) -> Result<(bool, Vec<String>)> {
        let mut stmt = self.conn.prepare(
            "SELECT session_id FROM entry_confirmations
             WHERE entry_id = ?1
             ORDER BY session_id ASC",
        )?;
        let rows = stmt.query_map([entry_id], |row| row.get::<_, String>(0))?;
        let mut sessions = Vec::new();
        let mut already_present = false;
        for row in rows {
            let sid = row?;
            if sid == session_id {
                already_present = true;
            }
            sessions.push(sid);
        }
        Ok((already_present, sessions))
    }

    /// Records a session-scoped confirmation in `entry_confirmations` inside
    /// `BEGIN IMMEDIATE`, syncing `memories.confirm_count` to the distinct
    /// session count and promoting a Lane C advisory when
    /// `force_promote || distinct_count >= required_sessions`.
    ///
    /// Repeated confirmations from the same `session_id` are idempotent and do
    /// NOT increment `confirm_count` or trigger cross-session promotion.
    ///
    /// Returns `(distinct_confirm_count, was_new_session, promoted)`.
    pub fn record_session_confirmation(
        &mut self,
        entry_id: &str,
        session_id: &str,
        confirmed_at: &str,
        required_sessions: usize,
        force_promote: bool,
    ) -> Result<(u64, bool, bool)> {
        let tx = self.begin_immediate()?;
        let exists_lane: Option<String> = tx
            .query_row(
                "SELECT lane FROM memories WHERE id = ?1",
                [entry_id],
                |row| row.get(0),
            )
            .optional()?;
        let Some(lane_str) = exists_lane else {
            return Err(MemolatchError::NotFound(format!(
                "memory entry '{entry_id}' not found"
            )));
        };

        let inserted = tx.execute(
            "INSERT OR IGNORE INTO entry_confirmations (entry_id, session_id, confirmed_at)
             VALUES (?1, ?2, ?3)",
            rusqlite::params![entry_id, session_id, confirmed_at],
        )?;
        let was_new = inserted > 0;

        let distinct_i64: i64 = tx.query_row(
            "SELECT COUNT(*) FROM entry_confirmations WHERE entry_id = ?1",
            [entry_id],
            |r| r.get(0),
        )?;
        let distinct_count = u64::try_from(distinct_i64.max(1)).unwrap_or(1);
        let required_u64 = u64::try_from(required_sessions.max(1)).unwrap_or(2);
        let promote = lane_str == "C" && (force_promote || distinct_count >= required_u64);

        if promote {
            tx.execute(
                "UPDATE memories
                 SET confirm_count = ?1,
                     trust_tier    = 'agent_confirmed',
                     kind          = CASE WHEN kind = 'advisory' THEN 'lesson' ELSE kind END
                 WHERE id = ?2",
                rusqlite::params![i64::try_from(distinct_count).unwrap_or(1), entry_id],
            )?;
        } else {
            tx.execute(
                "UPDATE memories
                 SET confirm_count = ?1
                 WHERE id = ?2",
                rusqlite::params![i64::try_from(distinct_count).unwrap_or(1), entry_id],
            )?;
        }
        tx.commit()?;
        Ok((distinct_count, was_new, promote))
    }

    /// Atomically applies a full [`VaultMutation`] (lineage cycle checks +
    /// inserts, memory upserts, status updates, distinct session confirmations,
    /// `vault_files` stat cache updates, and SHA-256 hash-chained `audit_ledger`
    /// append) inside a single `BEGIN IMMEDIATE` transaction.
    pub fn commit_vault_mutation(
        &mut self,
        mutation: &VaultMutation<'_>,
    ) -> Result<Option<AuditLedgerEntry>> {
        let tx = self.begin_immediate()?;

        // 1. Validate and insert all lineage edges first.
        for edge in &mutation.lineage_edges {
            validate_single_edge_in_conn(&tx, edge, &[])?;
            tx.execute(
                "INSERT OR IGNORE INTO lineage_edges (from_id, to_id, relation, created_at)
                 VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![
                    edge.from_id,
                    edge.to_id,
                    edge.relation.as_str(),
                    edge.created_at,
                ],
            )?;
        }

        // 2. Upsert memories and seed `entry_confirmations`.
        if !mutation.upsert_memories.is_empty() {
            let mut stmt = tx.prepare(UPSERT_MEMORY_SQL)?;
            for entry in &mutation.upsert_memories {
                execute_upsert_memory(&mut stmt, entry)?;
                seed_entry_confirmations(&tx, entry)?;
            }
        }

        // 3. Apply explicit status / freshness / bi-temporal transitions.
        for (id, status, freshness, valid_to, superseded_at) in &mutation.status_updates {
            let norm_valid_to = valid_to.as_deref().map(normalize_timestamp_lossless);
            let affected = tx.execute(
                "UPDATE memories
                 SET status        = ?1,
                     freshness     = ?2,
                     valid_to      = COALESCE(?3, valid_to),
                     superseded_at = COALESCE(?4, superseded_at)
                 WHERE id = ?5",
                rusqlite::params![
                    status.as_str(),
                    freshness.as_str(),
                    norm_valid_to,
                    superseded_at,
                    id,
                ],
            )?;
            if affected == 0 {
                return Err(MemolatchError::NotFound(format!(
                    "memory entry '{id}' not found"
                )));
            }
        }

        // 4. Record distinct session confirmations and sync `confirm_count`.
        for (entry_id, session_id, confirmed_at) in &mutation.confirmations {
            tx.execute(
                "INSERT OR IGNORE INTO entry_confirmations (entry_id, session_id, confirmed_at)
                 VALUES (?1, ?2, ?3)",
                rusqlite::params![entry_id, session_id, confirmed_at],
            )?;
            let count: i64 = tx.query_row(
                "SELECT COUNT(*) FROM entry_confirmations WHERE entry_id = ?1",
                [entry_id],
                |r| r.get(0),
            )?;
            tx.execute(
                "UPDATE memories SET confirm_count = ?1 WHERE id = ?2",
                rusqlite::params![count.max(1), entry_id],
            )?;
        }

        // 5. Upsert `vault_files` stat/hash records.
        for file in &mutation.vault_files {
            let byte_len = i64::try_from(file.byte_len).map_err(|_| {
                MemolatchError::InvalidInput(format!(
                    "byte_len exceeds i64 range: {}",
                    file.byte_len
                ))
            })?;
            tx.execute(
                "INSERT INTO vault_files (rel_path, blake3_hex, mtime_ns, byte_len, last_synced_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(rel_path) DO UPDATE SET
                     blake3_hex     = excluded.blake3_hex,
                     mtime_ns       = excluded.mtime_ns,
                     byte_len       = excluded.byte_len,
                     last_synced_ms = excluded.last_synced_ms",
                rusqlite::params![
                    file.rel_path,
                    file.blake3_hex,
                    file.mtime_ns,
                    byte_len,
                    file.last_synced_ms,
                ],
            )?;
        }

        // 6. Append tamper-evident audit ledger record atomically inside the same tx.
        let audit_entry = if let Some((ts, event_type, harness, payload)) = &mutation.audit_event {
            Some(append_audit_in_tx(&tx, ts, event_type, harness, payload)?)
        } else {
            None
        };

        tx.commit()?;
        Ok(audit_entry)
    }

    // -------------------------------------------------------------------------
    // Acyclic bi-temporal lineage DAG (`lineage_edges`)
    // -------------------------------------------------------------------------

    /// Read-only pre-flight cycle check for a batch of candidate lineage edges
    /// (checks self-loops, cycles against existing `lineage_edges`, and cycles
    /// formed within `edges` themselves without mutating SQLite).
    pub fn validate_lineage_edges(&self, edges: &[LineageEdge]) -> Result<()> {
        for (idx, edge) in edges.iter().enumerate() {
            validate_single_edge_in_conn(&self.conn, edge, &edges[..idx])?;
        }
        Ok(())
    }

    /// Inserts a directed lineage edge `(from_id -> to_id)` after verifying
    /// via BFS reachability inside `BEGIN IMMEDIATE` that the edge introduces
    /// neither a self-loop nor a multi-node cycle.
    ///
    /// Edge orientation follows Subject-Verb-Object triples from `types.rs`:
    /// - `ev_1 --grounds--> mem_A` (evidence grounds a memory)
    /// - `mem_B --derived_from--> mem_A` (`mem_B` depends on `mem_A`)
    /// - `mem_new --supersedes--> mem_old`
    /// - `actor_or_mem --confirms--> mem_advisory`
    pub fn add_lineage_edge(&mut self, edge: &LineageEdge) -> Result<()> {
        let tx = self.begin_immediate()?;
        validate_single_edge_in_conn(&tx, edge, &[])?;
        tx.execute(
            "INSERT OR IGNORE INTO lineage_edges (from_id, to_id, relation, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![
                edge.from_id,
                edge.to_id,
                edge.relation.as_str(),
                edge.created_at,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Lists all lineage edges incident to `node_id` (either as `from_id` or `to_id`).
    pub fn list_lineage_edges(&self, node_id: &str) -> Result<Vec<LineageEdge>> {
        let mut stmt = self.conn.prepare(
            "SELECT from_id, to_id, relation, created_at
             FROM lineage_edges
             WHERE from_id = ?1 OR to_id = ?1
             ORDER BY created_at ASC, from_id ASC, to_id ASC, relation ASC",
        )?;
        let rows = stmt.query_map([node_id], |row| {
            let from_id: String = row.get(0)?;
            let to_id: String = row.get(1)?;
            let rel_str: String = row.get(2)?;
            let created_at: String = row.get(3)?;
            Ok((from_id, to_id, rel_str, created_at))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (from_id, to_id, rel_str, created_at) = row?;
            let relation = LineageRelation::from_str(&rel_str)?;
            out.push(LineageEdge {
                from_id,
                to_id,
                relation,
                created_at,
            });
        }
        Ok(out)
    }

    /// Returns all transitive downstream dependents of `start_id` using SQLite
    /// `WITH RECURSIVE` over `grounds` (`from_id -> to_id`) and `derived_from`
    /// (`to_id -> from_id`, where child `from_id` is derived from parent `to_id`).
    ///
    /// Excludes `start_id` itself and returns deduplicated IDs sorted ascending.
    pub fn get_descendants_recursive(&self, start_id: &str) -> Result<Vec<String>> {
        get_descendants_with_conn(&self.conn, start_id)
    }

    /// Atomically marks active `Fresh` memories in `root_ids` and all of their
    /// transitive `grounds` / `derived_from` dependents as `Freshness::Stale`
    /// inside a single `BEGIN IMMEDIATE` transaction, appending a hash-chained
    /// `stale_cascade` audit record when one or more entries transition.
    ///
    /// Returns the sorted list of memory IDs newly marked `STALE`.
    pub fn mark_stale_cascade(
        &mut self,
        root_ids: &[String],
        reason: &str,
        harness: &str,
        now_rfc3339: &str,
    ) -> Result<Vec<String>> {
        if root_ids.is_empty() {
            return Ok(Vec::new());
        }

        let tx = self.begin_immediate()?;
        let mut affected: BTreeSet<String> = BTreeSet::new();
        for root in root_ids {
            affected.insert(root.clone());
            for desc in get_descendants_with_conn(&tx, root)? {
                affected.insert(desc);
            }
        }

        let mut marked_stale: Vec<String> = Vec::new();
        {
            let mut update_stmt = tx.prepare(
                "UPDATE memories
                 SET freshness = 'stale', ingested_at = ?1
                 WHERE id = ?2 AND status = 'active' AND freshness = 'fresh'",
            )?;
            for id in &affected {
                let changed = update_stmt.execute(rusqlite::params![now_rfc3339, id])?;
                if changed > 0 {
                    marked_stale.push(id.clone());
                }
            }
        }

        if !marked_stale.is_empty() {
            let payload = serde_json::json!({
                "target_id": root_ids.first().cloned().unwrap_or_default(),
                "root_ids": root_ids,
                "marked_stale": marked_stale,
                "reason": reason,
            });
            append_audit_in_tx(&tx, now_rfc3339, "stale_cascade", harness, &payload)?;
        }

        tx.commit()?;
        Ok(marked_stale)
    }

    // -------------------------------------------------------------------------
    // Read-only multi-signal FTS5 search (`search_fts`)
    // -------------------------------------------------------------------------

    /// Performs read-only multi-signal FTS5 BM25 recall with safe query escaping,
    /// weighted `bm25(memories_fts, 10.0, 5.0, 2.0, 1.0)`, scope/lane/freshness
    /// weighting, stopword-filtered `OR` fallback, and empty-query top-active fallback.
    pub fn search_fts(&self, query: &RecallQuery) -> Result<Vec<RecallHit>> {
        if query.limit == 0 {
            return Ok(Vec::new());
        }

        if query.query.trim().is_empty() {
            return self.search_empty_fallback(query);
        }

        let hits = self.search_fts_mode(query, FtsQueryMode::And)?;
        if !hits.is_empty() {
            return Ok(hits);
        }

        self.search_fts_mode(query, FtsQueryMode::Or)
    }

    /// Executes a single FTS5 search pass using either strict `AND` matching or
    /// stopword-filtered `OR` fallback matching.
    pub(crate) fn search_fts_mode(
        &self,
        query: &RecallQuery,
        mode: FtsQueryMode,
    ) -> Result<Vec<RecallHit>> {
        if query.limit == 0 {
            return Ok(Vec::new());
        }

        let trimmed = query.query.trim();
        if trimmed.is_empty() {
            return match mode {
                FtsQueryMode::And => self.search_empty_fallback(query),
                FtsQueryMode::Or => Ok(Vec::new()),
            };
        }

        let tokens = extract_fts_tokens(trimmed);
        if tokens.is_empty() {
            // Query contained only punctuation / non-indexable characters: never crash.
            return Ok(Vec::new());
        }

        match mode {
            FtsQueryMode::And => {
                let and_expr = format_fts_expr(&tokens, " AND ");
                self.run_fts_query(query, &and_expr)
            }
            FtsQueryMode::Or => {
                if tokens.len() <= 1 {
                    return Ok(Vec::new());
                }
                let or_tokens: Vec<String> = tokens
                    .into_iter()
                    .filter(|t| !is_fts_or_stopword(t))
                    .collect();
                if or_tokens.is_empty() {
                    return Ok(Vec::new());
                }
                let or_expr = format_fts_expr(&or_tokens, " OR ");
                self.run_fts_query(query, &or_expr)
            }
        }
    }

    fn run_fts_query(&self, query: &RecallQuery, fts_expr: &str) -> Result<Vec<RecallHit>> {
        let capped_limit = query.limit.min(MAX_RECALL_LIMIT);
        let mut sql = format!(
            "SELECT {MEMORY_SELECT_COLS},
                    bm25(memories_fts, 10.0, 5.0, 2.0, 1.5, 1.0) AS rank_bm25,
                    snippet(memories_fts, 2, '[', ']', '...', 16) AS body_snippet
             FROM memories_fts
             JOIN memories m ON m.rowid = memories_fts.rowid
             WHERE memories_fts MATCH ?"
        );
        let mut params: Vec<SqlValue> = vec![SqlValue::Text(fts_expr.to_string())];
        append_recall_filters(&mut sql, &mut params, query);

        let fetch_limit = i64::try_from(capped_limit.saturating_mul(4).max(64)).unwrap_or(64);
        sql.push_str(" ORDER BY rank_bm25 ASC, m.ingested_at DESC, m.id ASC LIMIT ?");
        params.push(SqlValue::Integer(fetch_limit));

        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(params), |row| {
            let entry_res = row_to_memory_entry(row)?;
            let bm25_raw: f64 = row.get(33)?;
            let snippet_raw: Option<String> = row.get(34)?;
            Ok((entry_res, bm25_raw, snippet_raw))
        })?;

        let now_ms = crate::time::now_utc_ms();
        let mut scored: Vec<RecallHit> = Vec::new();
        for row in rows {
            let (entry_res, bm25_raw, snippet_raw) = row?;
            let entry = entry_res?;
            let (effective_freshness, freshness_note) = effective_freshness_for_ttl(&entry, now_ms);
            let bm25_pos = (-bm25_raw).max(0.0) + 1.0;
            let score = compute_recall_score(
                bm25_pos,
                &entry,
                effective_freshness,
                query.project_id.as_deref(),
            );
            let snippet = snippet_raw
                .filter(|s| !s.trim().is_empty())
                .or_else(|| build_body_excerpt(&entry.body, 160));
            scored.push(RecallHit {
                entry,
                effective_freshness,
                freshness_note,
                score,
                snippet,
            });
        }

        sort_and_truncate_hits(&mut scored, capped_limit);
        Ok(scored)
    }

    fn search_empty_fallback(&self, query: &RecallQuery) -> Result<Vec<RecallHit>> {
        let capped_limit = query.limit.min(MAX_RECALL_LIMIT);
        let mut sql = format!("SELECT {MEMORY_SELECT_COLS} FROM memories m WHERE 1 = 1");
        let mut params: Vec<SqlValue> = Vec::new();
        append_recall_filters(&mut sql, &mut params, query);

        let fetch_limit = i64::try_from(capped_limit.saturating_mul(4).max(64)).unwrap_or(64);
        sql.push_str(" ORDER BY m.ingested_at DESC, m.id ASC LIMIT ?");
        params.push(SqlValue::Integer(fetch_limit));

        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(params), row_to_memory_entry)?;

        let now_ms = crate::time::now_utc_ms();
        let mut scored: Vec<RecallHit> = Vec::new();
        for row in rows {
            let entry = row??;
            let (effective_freshness, freshness_note) = effective_freshness_for_ttl(&entry, now_ms);
            let score = compute_recall_score(
                1.0,
                &entry,
                effective_freshness,
                query.project_id.as_deref(),
            );
            scored.push(RecallHit {
                entry,
                effective_freshness,
                freshness_note,
                score,
                snippet: None,
            });
        }

        sort_and_truncate_hits(&mut scored, capped_limit);
        Ok(scored)
    }

    // -------------------------------------------------------------------------
    // Tamper-evident SHA-256 hash-chained audit ledger (`audit_ledger`)
    // -------------------------------------------------------------------------

    /// Appends a tamper-evident entry to `audit_ledger` inside `BEGIN IMMEDIATE`,
    /// canonicalizing `payload` with sorted JSON keys and computing
    /// [`compute_audit_entry_hash`] over `(seq, timestamp_utc, event_type,
    /// harness, prev_hash, payload_json)`.
    pub fn append_audit(
        &mut self,
        timestamp_utc: &str,
        event_type: &str,
        harness: &str,
        payload: &serde_json::Value,
    ) -> Result<AuditLedgerEntry> {
        let tx = self.begin_immediate()?;
        let entry = append_audit_in_tx(&tx, timestamp_utc, event_type, harness, payload)?;
        tx.commit()?;
        Ok(entry)
    }

    /// Walks the entire `audit_ledger` ordered by `seq ASC` and verifies:
    /// - contiguous sequence numbers (`1, 2, ...`)
    /// - `prev_hash` linkage from [`GENESIS_PREV_HASH`]
    /// - every row's [`compute_audit_entry_hash`] covering `(seq, timestamp_utc,
    ///   event_type, harness, prev_hash, payload_json, target_id, orchestrator,
    ///   session_id)`
    /// - every row's non-empty `payload_sha256` digest
    ///
    /// Returns `(entry_count, chain_valid)`.
    pub fn verify_audit_chain(&self) -> Result<(usize, bool)> {
        let mut stmt = self.conn.prepare(
            "SELECT seq, timestamp_utc, event_type, harness, payload_json,
                    prev_hash, entry_hash, payload_sha256,
                    target_id, orchestrator, session_id
             FROM audit_ledger
             ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let seq: i64 = row.get(0)?;
            let timestamp_utc: String = row.get(1)?;
            let event_type: String = row.get(2)?;
            let harness: String = row.get(3)?;
            let payload_json: String = row.get(4)?;
            let prev_hash: String = row.get(5)?;
            let entry_hash: String = row.get(6)?;
            let payload_sha256: String = row.get(7)?;
            let target_id: String = row.get(8)?;
            let orchestrator: Option<String> = row.get(9)?;
            let session_id: Option<String> = row.get(10)?;
            Ok((
                seq,
                timestamp_utc,
                event_type,
                harness,
                payload_json,
                prev_hash,
                entry_hash,
                payload_sha256,
                target_id,
                orchestrator,
                session_id,
            ))
        })?;

        let mut count: usize = 0;
        let mut expected_seq: i64 = 1;
        let mut expected_prev = GENESIS_PREV_HASH.to_string();
        let mut valid = true;

        for row in rows {
            let (
                seq,
                timestamp_utc,
                event_type,
                harness,
                payload_json,
                prev_hash,
                entry_hash,
                payload_sha256,
                target_id,
                orchestrator,
                session_id,
            ) = row?;
            count += 1;
            if seq != expected_seq || prev_hash != expected_prev {
                valid = false;
            }
            let computed_entry_hash = compute_audit_entry_hash(
                seq,
                &timestamp_utc,
                &event_type,
                &harness,
                &prev_hash,
                &payload_json,
                &target_id,
                orchestrator.as_deref(),
                session_id.as_deref(),
            );
            if computed_entry_hash != entry_hash {
                valid = false;
            }
            if payload_sha256.is_empty() || sha256_hex(payload_json.as_bytes()) != payload_sha256 {
                valid = false;
            }
            expected_prev = entry_hash;
            expected_seq = expected_seq.saturating_add(1);
        }

        Ok((count, valid))
    }

    /// Lists up to `limit` most recent audit ledger entries ordered newest-first (`seq DESC`).
    pub fn list_audit_entries(&self, limit: usize) -> Result<Vec<AuditLedgerEntry>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let lim = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut stmt = self.conn.prepare(
            "SELECT seq, event_type, target_id, harness, orchestrator, session_id,
                    payload_sha256, payload_json, prev_hash, entry_hash, timestamp_utc
             FROM audit_ledger
             ORDER BY seq DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map([lim], |row| {
            let seq: i64 = row.get(0)?;
            let action: String = row.get(1)?;
            let target_id: String = row.get(2)?;
            let harness: String = row.get(3)?;
            let orchestrator: Option<String> = row.get(4)?;
            let session_id: Option<String> = row.get(5)?;
            let payload_sha256_col: String = row.get(6)?;
            let payload_json: String = row.get(7)?;
            let prev_hash: String = row.get(8)?;
            let entry_hash: String = row.get(9)?;
            let created_at: String = row.get(10)?;
            let payload_sha256 = if payload_sha256_col.is_empty() {
                sha256_hex(payload_json.as_bytes())
            } else {
                payload_sha256_col
            };
            Ok(AuditLedgerEntry {
                seq,
                action,
                target_id,
                actor_harness: non_empty_opt(harness),
                orchestrator,
                session_id,
                payload_sha256,
                prev_hash,
                entry_hash,
                created_at,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    // -------------------------------------------------------------------------
    // Hook deduplication ring (`hook_dedup`) & harness state (`harness_state`)
    // -------------------------------------------------------------------------

    /// Checks whether `key` was already recorded in `hook_dedup`.
    ///
    /// - Returns `Ok(true)` if `key` was already seen (refreshing `seen_ms`).
    /// - Returns `Ok(false)` if `key` is fresh, recording it and pruning the
    ///   ring to retain at most [`HOOK_DEDUP_MAX_ROWS`] (256) most recent keys.
    pub fn check_and_record_dedup(&mut self, key: &str, now_ms: i64) -> Result<bool> {
        let tx = self.begin_immediate()?;
        let exists: bool = tx
            .query_row(
                "SELECT 1 FROM hook_dedup WHERE dedup_key = ?1",
                [key],
                |_| Ok(()),
            )
            .optional()?
            .is_some();

        if exists {
            tx.execute(
                "UPDATE hook_dedup SET seen_ms = ?1 WHERE dedup_key = ?2",
                rusqlite::params![now_ms, key],
            )?;
            tx.commit()?;
            return Ok(true);
        }

        tx.execute(
            "INSERT INTO hook_dedup (dedup_key, seen_ms) VALUES (?1, ?2)",
            rusqlite::params![key, now_ms],
        )?;
        let keep = i64::try_from(HOOK_DEDUP_MAX_ROWS).unwrap_or(256);
        tx.execute(
            "DELETE FROM hook_dedup
             WHERE dedup_key NOT IN (
                 SELECT dedup_key FROM hook_dedup
                 ORDER BY seen_ms DESC, dedup_key DESC
                 LIMIT ?1
             )",
            [keep],
        )?;
        tx.commit()?;
        Ok(false)
    }

    /// Returns the current number of entries in `hook_dedup`.
    pub fn count_dedup_rows(&self) -> Result<usize> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM hook_dedup", [], |r| r.get(0))?;
        Ok(usize::try_from(count).unwrap_or(0))
    }

    /// Inserts or updates a connected harness wiring record.
    pub fn upsert_harness_state(&mut self, state: &HarnessStateRecord) -> Result<()> {
        let tx = self.begin_immediate()?;
        tx.execute(
            "INSERT INTO harness_state (
                 harness_id, config_path, wired_mode, installed_blake3, wired_at
             ) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(harness_id) DO UPDATE SET
                 config_path      = excluded.config_path,
                 wired_mode       = excluded.wired_mode,
                 installed_blake3 = excluded.installed_blake3,
                 wired_at         = excluded.wired_at",
            rusqlite::params![
                state.harness_id,
                state.config_path,
                state.wired_mode,
                state.installed_blake3,
                state.wired_at,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Lists all wired harness state records ordered deterministically by `harness_id`.
    pub fn list_harness_states(&self) -> Result<Vec<HarnessStateRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT harness_id, config_path, wired_mode, installed_blake3, wired_at
             FROM harness_state
             ORDER BY harness_id ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(HarnessStateRecord {
                harness_id: row.get(0)?,
                config_path: row.get(1)?,
                wired_mode: row.get(2)?,
                installed_blake3: row.get(3)?,
                wired_at: row.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Removes a harness wiring record; returns `true` if a row was deleted.
    pub fn delete_harness_state(&mut self, harness_id: &str) -> Result<bool> {
        let tx = self.begin_immediate()?;
        let affected = tx.execute(
            "DELETE FROM harness_state WHERE harness_id = ?1",
            [harness_id],
        )?;
        tx.commit()?;
        Ok(affected > 0)
    }

    // -------------------------------------------------------------------------
    // Atomic full rebuild helper
    // -------------------------------------------------------------------------

    /// Atomically clears all Markdown-derived index tables (`memories`,
    /// `memories_fts`, `vault_files`, `lineage_edges`, `entry_confirmations`)
    /// inside a single `BEGIN IMMEDIATE` transaction while preserving `meta`,
    /// `audit_ledger`, `evidence_refs`, `harness_state`, and `hook_dedup`.
    pub fn clear_derived_tables(&mut self) -> Result<()> {
        let tx = self.begin_immediate()?;
        tx.execute("DELETE FROM memories", [])?;
        tx.execute(
            "INSERT INTO memories_fts(memories_fts) VALUES('rebuild')",
            [],
        )?;
        tx.execute("DELETE FROM vault_files", [])?;
        tx.execute("DELETE FROM lineage_edges", [])?;
        tx.execute("DELETE FROM entry_confirmations", [])?;
        tx.commit()?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Status counts & statistics
    // -------------------------------------------------------------------------

    /// Computes summary counts of active memories as the 7-tuple:
    /// `(global, project, lane_a, lane_b, lane_c, fresh, stale)`.
    ///
    /// When `project_id` is `Some(pid)`, project-scoped counts are restricted to
    /// `pid` alongside all global entries.
    pub fn compute_status_counts(
        &self,
        project_id: Option<&str>,
    ) -> Result<(usize, usize, usize, usize, usize, usize, usize)> {
        let d = self.compute_detailed_counts(project_id)?;
        Ok((
            d.global_count,
            d.project_count,
            d.lane_a_count,
            d.lane_b_count,
            d.lane_c_count,
            d.fresh_count,
            d.stale_count,
        ))
    }

    /// Computes a full breakdown of vault/project memory and evidence statistics
    /// suitable for populating [`crate::types::VaultStatus`].
    pub fn compute_detailed_counts(
        &self,
        project_id: Option<&str>,
    ) -> Result<DetailedStatusCounts> {
        let (where_clause, params): (&str, Vec<SqlValue>) = match project_id {
            Some(pid) => (
                "WHERE scope = 'global' OR (scope = 'project' AND project_id = ?1)",
                vec![SqlValue::Text(pid.to_string())],
            ),
            None => ("", Vec::new()),
        };

        let sql = format!(
            "SELECT
                COUNT(*),
                COALESCE(SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'active' AND scope = 'global' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'active' AND scope = 'project' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'active' AND lane = 'A' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'active' AND lane = 'B' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'active' AND lane = 'C' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'active' AND lane = 'C' AND (trust_tier = 'agent_confirmed' OR kind = 'lesson') THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'active' AND lane = 'C' AND NOT (trust_tier = 'agent_confirmed' OR kind = 'lesson') THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'active' AND freshness = 'fresh' AND (valid_to IS NULL OR valid_to > strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'active' AND freshness = 'stale' AND (valid_to IS NULL OR valid_to > strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'active' AND (freshness = 'expired' OR (valid_to IS NOT NULL AND valid_to <= strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))) THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'superseded' THEN 1 ELSE 0 END), 0)
             FROM memories {where_clause}"
        );

        let mut counts = self
            .conn
            .query_row(&sql, rusqlite::params_from_iter(params), |row| {
                let get_u = |idx: usize| -> rusqlite::Result<usize> {
                    let v: i64 = row.get(idx)?;
                    Ok(usize::try_from(v).unwrap_or(0))
                };
                Ok(DetailedStatusCounts {
                    total_entries: get_u(0)?,
                    active_entries: get_u(1)?,
                    global_count: get_u(2)?,
                    project_count: get_u(3)?,
                    lane_a_count: get_u(4)?,
                    lane_b_count: get_u(5)?,
                    lane_c_count: get_u(6)?,
                    lane_c_confirmed_count: get_u(7)?,
                    lane_c_advisory_count: get_u(8)?,
                    fresh_count: get_u(9)?,
                    stale_count: get_u(10)?,
                    expired_count: get_u(11)?,
                    superseded_count: get_u(12)?,
                    evidence_ref_count: 0,
                    distinct_projects: 0,
                })
            })?;

        counts.evidence_ref_count = self.count_evidence_refs()?;
        let proj_count: i64 = self.conn.query_row(
            "SELECT COUNT(DISTINCT project_id) FROM memories WHERE project_id IS NOT NULL AND project_id != ''",
            [],
            |r| r.get(0),
        )?;
        counts.distinct_projects = usize::try_from(proj_count).unwrap_or(0);
        Ok(counts)
    }
}

// =============================================================================
// Internal helpers
// =============================================================================

fn execute_upsert_memory(stmt: &mut rusqlite::Statement<'_>, entry: &MemoryEntry) -> Result<()> {
    let tags_json = serde_json::to_string(&entry.tags)?;
    let anchors_json = serde_json::to_string(&entry.anchors)?;
    let source_refs_json = serde_json::to_string(&entry.evidence_refs)?;
    let wikilinks_json = serde_json::to_string(&entry.wikilinks)?;
    let confirmed_sessions_json = serde_json::to_string(&entry.confirmed_sessions)?;
    let confirm_count = i64::try_from(entry.confirmed_sessions.len().max(1)).unwrap_or(1);
    let ttl_seconds = entry
        .ttl_seconds
        .map(|v| {
            i64::try_from(v).map_err(|_| {
                MemolatchError::InvalidInput(format!("ttl_seconds exceeds i64 range: {v}"))
            })
        })
        .transpose()?;
    let normalized_expires_at = entry
        .expires_at
        .as_deref()
        .map(normalize_timestamp_lossless);
    let superseded_at = if entry.status == EntryStatus::Superseded {
        Some(entry.updated_at.as_str())
    } else {
        None
    };
    let tags_text = build_tags_text(&entry.tags);
    let anchors_text = build_anchors_text(&entry.anchors);
    let fts_expanded =
        collect_code_subtokens_for_fts(&[&entry.title, &tags_text, &entry.body, &anchors_text]);

    stmt.execute(rusqlite::params![
        entry.id,
        entry.scope.as_str(),
        entry.project_id,
        entry.project_slug,
        entry.lane.as_str(),
        entry.kind.as_str(),
        entry.trust_tier.as_str(),
        entry.status.as_str(),
        entry.freshness.as_str(),
        entry.title,
        entry.body,
        tags_json,
        anchors_json,
        source_refs_json,
        entry.actor_harness.as_deref().unwrap_or(""),
        entry.orchestrator,
        entry.session_id,
        entry.worktree_branch,
        confirm_count,
        entry.created_at,
        normalized_expires_at,
        entry.updated_at,
        superseded_at,
        entry.source_file.as_deref().unwrap_or(""),
        entry.content_blake3.as_deref().unwrap_or(""),
        wikilinks_json,
        entry.source_system.as_str(),
        entry.worktree_head_sha,
        entry.supersedes_id,
        entry.superseded_by_id,
        confirmed_sessions_json,
        ttl_seconds,
        entry.verified_at,
        tags_text,
        anchors_text,
        fts_expanded,
    ])?;
    Ok(())
}

fn seed_entry_confirmations(tx: &Transaction<'_>, entry: &MemoryEntry) -> Result<()> {
    for sid in &entry.confirmed_sessions {
        let trimmed = sid.trim();
        if trimmed.is_empty() {
            continue;
        }
        tx.execute(
            "INSERT OR IGNORE INTO entry_confirmations (entry_id, session_id, confirmed_at)
             VALUES (?1, ?2, ?3)",
            rusqlite::params![entry.id, trimmed, entry.created_at],
        )?;
    }
    Ok(())
}

fn validate_single_edge_in_conn(
    conn: &Connection,
    edge: &LineageEdge,
    extra_edges: &[LineageEdge],
) -> Result<()> {
    if edge.from_id.is_empty() || edge.to_id.is_empty() {
        return Err(MemolatchError::InvalidInput(
            "lineage edge endpoints must be non-empty".to_string(),
        ));
    }
    if edge.from_id == edge.to_id {
        return Err(MemolatchError::CycleDetected(format!(
            "self-loop rejected on node '{}'",
            edge.from_id
        )));
    }

    let mut visited: HashSet<String> = HashSet::new();
    let mut queue: VecDeque<(String, usize)> = VecDeque::new();
    visited.insert(edge.to_id.clone());
    queue.push_back((edge.to_id.clone(), 1));

    let mut stmt = conn.prepare("SELECT to_id FROM lineage_edges WHERE from_id = ?1")?;
    while let Some((current, depth)) = queue.pop_front() {
        if depth >= MAX_LINEAGE_DEPTH {
            continue;
        }
        let neighbors = stmt.query_map([&current], |row| row.get::<_, String>(0))?;
        for next_res in neighbors {
            let next = next_res?;
            if next == edge.from_id {
                return Err(MemolatchError::CycleDetected(format!(
                    "edge '{}' -> '{}' ({}) creates a lineage cycle",
                    edge.from_id, edge.to_id, edge.relation
                )));
            }
            if visited.insert(next.clone()) {
                queue.push_back((next, depth + 1));
            }
        }
        for pending in extra_edges {
            if pending.from_id == current {
                if pending.to_id == edge.from_id {
                    return Err(MemolatchError::CycleDetected(format!(
                        "edge '{}' -> '{}' ({}) creates a lineage cycle",
                        edge.from_id, edge.to_id, edge.relation
                    )));
                }
                if visited.insert(pending.to_id.clone()) {
                    queue.push_back((pending.to_id.clone(), depth + 1));
                }
            }
        }
    }
    Ok(())
}

fn normalize_timestamp_lossless(raw: &str) -> String {
    crate::time::normalize_rfc3339_utc(raw).unwrap_or_else(|_| raw.to_string())
}

fn row_to_vault_file(row: &Row<'_>) -> rusqlite::Result<VaultFileRecord> {
    let byte_len_i64: i64 = row.get(3)?;
    Ok(VaultFileRecord {
        rel_path: row.get(0)?,
        blake3_hex: row.get(1)?,
        mtime_ns: row.get(2)?,
        byte_len: u64::try_from(byte_len_i64).unwrap_or(0),
        last_synced_ms: row.get(4)?,
    })
}

fn row_to_evidence_ref(row: &Row<'_>) -> rusqlite::Result<Result<EvidenceRef>> {
    let ref_id: String = row.get(0)?;
    let role_str: String = row.get(1)?;
    let source_system_str: String = row.get(2)?;
    let project_id: Option<String> = row.get(3)?;
    let harness: String = row.get(4)?;
    let orchestrator: Option<String> = row.get(5)?;
    let session_id: Option<String> = row.get(6)?;
    let command: Option<String> = row.get(7)?;
    let exit_code: Option<i32> = row.get(8)?;
    let inbox_path: String = row.get(9)?;
    let sha256: String = row.get(10)?;
    let blake3: String = row.get(11)?;
    let byte_len_i64: i64 = row.get(12)?;
    let created_at: String = row.get(13)?;
    let excerpt: Option<String> = row.get(14)?;

    let parsed = (|| -> Result<EvidenceRef> {
        Ok(EvidenceRef {
            ref_id,
            role: Role::from_str(&role_str)?,
            source_system: SourceSystem::from_str(&source_system_str)?,
            project_id,
            actor_harness: non_empty_opt(harness),
            orchestrator,
            session_id,
            command,
            exit_code,
            inbox_path,
            sha256,
            blake3,
            byte_len: u64::try_from(byte_len_i64).unwrap_or(0),
            created_at,
            excerpt,
        })
    })();

    Ok(parsed)
}

fn row_to_memory_entry(row: &Row<'_>) -> rusqlite::Result<Result<MemoryEntry>> {
    let id: String = row.get(0)?;
    let scope_str: String = row.get(1)?;
    let project_id: Option<String> = row.get(2)?;
    let project_slug: Option<String> = row.get(3)?;
    let lane_str: String = row.get(4)?;
    let kind_str: String = row.get(5)?;
    let trust_str: String = row.get(6)?;
    let status_str: String = row.get(7)?;
    let freshness_str: String = row.get(8)?;
    let title: String = row.get(9)?;
    let body: String = row.get(10)?;
    let tags_json: String = row.get(11)?;
    let anchors_json: String = row.get(12)?;
    let source_refs_json: String = row.get(13)?;
    let created_by: String = row.get(14)?;
    let orchestrator: Option<String> = row.get(15)?;
    let session_id: Option<String> = row.get(16)?;
    let worktree_branch: Option<String> = row.get(17)?;
    // 18 = confirm_count
    let valid_from: String = row.get(19)?;
    let valid_to: Option<String> = row.get(20)?;
    let ingested_at: String = row.get(21)?;
    // 22 = superseded_at
    let md_rel_path: String = row.get(23)?;
    let entry_blake3: String = row.get(24)?;
    let wikilinks_json: String = row.get(25)?;
    let source_system_str: String = row.get(26)?;
    let worktree_head_sha: Option<String> = row.get(27)?;
    let supersedes_id: Option<String> = row.get(28)?;
    let superseded_by_id: Option<String> = row.get(29)?;
    let confirmed_sessions_json: String = row.get(30)?;
    let ttl_seconds_i64: Option<i64> = row.get(31)?;
    let verified_at: Option<String> = row.get(32)?;

    let parsed = (|| -> Result<MemoryEntry> {
        let tags: Vec<String> = serde_json::from_str(&tags_json)?;
        let anchors: Vec<FileAnchor> = serde_json::from_str(&anchors_json)?;
        let evidence_refs: Vec<String> = serde_json::from_str(&source_refs_json)?;
        let wikilinks: Vec<String> = serde_json::from_str(&wikilinks_json)?;
        let confirmed_sessions: Vec<String> = serde_json::from_str(&confirmed_sessions_json)?;

        Ok(MemoryEntry {
            id,
            lane: Lane::from_str(&lane_str)?,
            kind: EntryKind::from_str(&kind_str)?,
            scope: Scope::from_str(&scope_str)?,
            project_id,
            project_slug,
            title,
            body,
            tags,
            wikilinks,
            trust_tier: TrustTier::from_str(&trust_str)?,
            status: EntryStatus::from_str(&status_str)?,
            freshness: Freshness::from_str(&freshness_str)?,
            source_system: SourceSystem::from_str(&source_system_str)?,
            actor_harness: non_empty_opt(created_by),
            orchestrator,
            session_id,
            worktree_branch,
            worktree_head_sha,
            anchors,
            evidence_refs,
            supersedes_id,
            superseded_by_id,
            confirmed_sessions,
            ttl_seconds: ttl_seconds_i64.and_then(|v| u64::try_from(v).ok()),
            created_at: valid_from,
            updated_at: ingested_at,
            verified_at,
            expires_at: valid_to,
            source_file: non_empty_opt(md_rel_path),
            content_blake3: non_empty_opt(entry_blake3),
        })
    })();

    Ok(parsed)
}

fn get_descendants_with_conn(conn: &Connection, start_id: &str) -> Result<Vec<String>> {
    let max_depth = i64::try_from(MAX_LINEAGE_DEPTH).unwrap_or(64);
    let mut stmt = conn.prepare(
        "WITH RECURSIVE descendants(id, depth) AS (
             SELECT CASE
                        WHEN relation = 'grounds' AND from_id = ?1 THEN to_id
                        WHEN relation = 'derived_from' AND to_id = ?1 THEN from_id
                    END,
                    1
             FROM lineage_edges
             WHERE (relation = 'grounds' AND from_id = ?1)
                OR (relation = 'derived_from' AND to_id = ?1)
             UNION
             SELECT CASE
                        WHEN e.relation = 'grounds' AND e.from_id = d.id THEN e.to_id
                        WHEN e.relation = 'derived_from' AND e.to_id = d.id THEN e.from_id
                    END,
                    d.depth + 1
             FROM lineage_edges e
             JOIN descendants d
               ON (e.relation = 'grounds' AND e.from_id = d.id)
               OR (e.relation = 'derived_from' AND e.to_id = d.id)
             WHERE d.depth < ?2
         )
         SELECT DISTINCT id FROM descendants
         WHERE id IS NOT NULL AND id != ?1
         ORDER BY id ASC",
    )?;
    let rows = stmt.query_map(rusqlite::params![start_id, max_depth], |row| {
        row.get::<_, String>(0)
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

pub(crate) fn canonicalize_json_string(value: &serde_json::Value) -> Result<String> {
    let canonical = canonicalize_json(value);
    Ok(serde_json::to_string(&canonical)?)
}

pub(crate) fn extract_audit_fields(
    payload: &serde_json::Value,
) -> (String, Option<String>, Option<String>) {
    let target_id = payload
        .get("target_id")
        .or_else(|| payload.get("id"))
        .or_else(|| payload.get("ref_id"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_string();
    let orchestrator = payload
        .get("orchestrator")
        .and_then(serde_json::Value::as_str)
        .map(ToString::to_string);
    let session_id = payload
        .get("session_id")
        .and_then(serde_json::Value::as_str)
        .map(ToString::to_string);
    (target_id, orchestrator, session_id)
}

fn append_audit_in_tx(
    tx: &Transaction<'_>,
    timestamp_utc: &str,
    event_type: &str,
    harness: &str,
    payload: &serde_json::Value,
) -> Result<AuditLedgerEntry> {
    let payload_json = canonicalize_json_string(payload)?;
    let payload_sha256 = sha256_hex(payload_json.as_bytes());
    let (target_id, orchestrator, session_id) = extract_audit_fields(payload);

    let (seq, prev_hash) = match tx
        .query_row(
            "SELECT seq, entry_hash FROM audit_ledger ORDER BY seq DESC LIMIT 1",
            [],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()?
    {
        Some((last_seq, last_hash)) => (last_seq.saturating_add(1), last_hash),
        None => (1, GENESIS_PREV_HASH.to_string()),
    };

    let entry_hash = compute_audit_entry_hash(
        seq,
        timestamp_utc,
        event_type,
        harness,
        &prev_hash,
        &payload_json,
        &target_id,
        orchestrator.as_deref(),
        session_id.as_deref(),
    );

    tx.execute(
        "INSERT INTO audit_ledger (
             seq, timestamp_utc, event_type, harness, payload_json, prev_hash,
             entry_hash, target_id, orchestrator, session_id, payload_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        rusqlite::params![
            seq,
            timestamp_utc,
            event_type,
            harness,
            payload_json,
            prev_hash,
            entry_hash,
            target_id,
            orchestrator,
            session_id,
            payload_sha256,
        ],
    )?;

    Ok(AuditLedgerEntry {
        seq,
        action: event_type.to_string(),
        target_id,
        actor_harness: non_empty_opt(harness.to_string()),
        orchestrator,
        session_id,
        payload_sha256,
        prev_hash,
        entry_hash,
        created_at: timestamp_utc.to_string(),
    })
}

fn append_recall_filters(sql: &mut String, params: &mut Vec<SqlValue>, query: &RecallQuery) {
    match (query.scope, query.project_id.as_deref()) {
        (Some(Scope::Global), _) => {
            sql.push_str(" AND m.scope = 'global'");
        }
        (Some(Scope::Project), Some(pid)) => {
            sql.push_str(" AND m.scope = 'project' AND m.project_id = ?");
            params.push(SqlValue::Text(pid.to_string()));
        }
        (Some(Scope::Project), None) => {
            sql.push_str(" AND m.scope = 'project'");
        }
        (None, Some(pid)) => {
            sql.push_str(" AND (m.scope = 'global' OR (m.scope = 'project' AND m.project_id = ?))");
            params.push(SqlValue::Text(pid.to_string()));
        }
        (None, None) => {}
    }

    if !query.lanes.is_empty() {
        sql.push_str(" AND m.lane IN (");
        for (idx, lane) in query.lanes.iter().enumerate() {
            if idx > 0 {
                sql.push_str(", ");
            }
            sql.push('?');
            params.push(SqlValue::Text(lane.as_str().to_string()));
        }
        sql.push(')');
    }

    if !query.include_history {
        sql.push_str(
            " AND m.status = 'active' AND m.freshness != 'expired' \
              AND (m.valid_to IS NULL OR m.valid_to > strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))",
        );
    }

    if !query.include_stale {
        sql.push_str(" AND m.freshness != 'stale'");
    }

    if let Some(since) = &query.since {
        sql.push_str(" AND m.valid_from >= ?");
        params.push(SqlValue::Text(since.clone()));
    }

    if let Some(until) = &query.until {
        sql.push_str(" AND m.valid_from <= ?");
        params.push(SqlValue::Text(until.clone()));
    }
}

fn effective_freshness_for_ttl(entry: &MemoryEntry, now_ms: i64) -> (Freshness, Option<String>) {
    if entry.freshness == Freshness::Expired {
        return (Freshness::Expired, None);
    }
    if let Some(ref expires_str) = entry.expires_at
        && let Ok(exp_ms) = crate::time::parse_rfc3339_utc(expires_str)
        && exp_ms <= now_ms
    {
        return (
            Freshness::Expired,
            Some(format!("EXPIRED at {expires_str}")),
        );
    }
    (entry.freshness, None)
}

/// Deterministically expands code identifiers and file paths into searchable
/// sub-tokens for FTS5 while preserving the original text (including exact
/// compound tokens such as `src/auth/jwt.ts`, `SQLITE_BUSY`, `cargo-deny`,
/// `Vault::save`, `VaultMutation`, `handleHook`, and `HTTPSClient`).
///
/// Appends unique lowercased sub-tokens in deterministic encounter order split
/// across leading/trailing punctuation, path (`/`) and namespace (`:`)
/// boundaries (preserving basenames such as `jwt.ts`), dot (`.`), hyphen (`-`),
/// underscore (`_`), and `camelCase`/`PascalCase`/acronym boundaries.
pub fn expand_code_tokens_for_fts(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    let extra = collect_code_subtokens_for_fts(&[text]);
    if extra.is_empty() {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len() + 1 + extra.len());
    out.push_str(text);
    out.push(' ');
    out.push_str(&extra);
    out
}

/// Extracts only newly derived code sub-tokens across `texts` (omitting raw
/// tokens already present verbatim in `texts`) for the dedicated `fts_expanded`
/// FTS5 column so `snippet()` over real `body` never displays synthetic tails.
fn collect_code_subtokens_for_fts(texts: &[&str]) -> String {
    let mut raw_tokens: Vec<&str> = Vec::new();
    for text in texts {
        if !text.is_empty() {
            raw_tokens.extend(scan_raw_code_tokens(text));
        }
    }
    if raw_tokens.is_empty() {
        return String::new();
    }

    // Seed `seen` with lowercased raw tokens already present verbatim so only
    // genuinely new sub-tokens are placed into `fts_expanded`.
    let mut seen: HashSet<String> = HashSet::with_capacity(raw_tokens.len() * 2);
    for tok in &raw_tokens {
        seen.insert(tok.to_lowercase());
    }

    let mut extra: Vec<String> = Vec::new();
    let mut push_sub = |candidate: &str| {
        let cleaned = trim_fts_query_token(candidate);
        if cleaned.is_empty() || !cleaned.chars().any(char::is_alphanumeric) {
            return;
        }
        let lowered = cleaned.to_lowercase();
        if seen.insert(lowered.clone()) {
            extra.push(lowered);
        }
    };

    for raw_tok in &raw_tokens {
        let trimmed = trim_fts_query_token(raw_tok);
        if trimmed.is_empty() {
            continue;
        }
        // 1. Trimmed compound form (e.g., `./src/auth.rs` -> `src/auth.rs`, `--max-tokens` -> `max-tokens`).
        push_sub(trimmed);

        // 2. Path segments split on `/` (e.g., `src/auth/jwt.ts` -> `src`, `auth`, `jwt.ts`).
        for slash_seg in trimmed.split('/') {
            if slash_seg.is_empty() {
                continue;
            }
            push_sub(slash_seg);

            // 3. Namespace segments split on `:` (e.g., `Vault::save` -> `vault`, `save`).
            for colon_seg in slash_seg.split(':') {
                if colon_seg.is_empty() {
                    continue;
                }
                push_sub(colon_seg);

                // 4. Dot segments split on `.` (e.g., `jwt.ts` -> `jwt`, `ts`).
                for dot_seg in colon_seg.split('.') {
                    if dot_seg.is_empty() {
                        continue;
                    }
                    push_sub(dot_seg);

                    // 5. Hyphen/underscore segments (`SQLITE_BUSY` -> `sqlite`, `busy`; `cargo-deny` -> `cargo`, `deny`).
                    for sep_seg in dot_seg.split(['-', '_']) {
                        if sep_seg.is_empty() {
                            continue;
                        }
                        push_sub(sep_seg);

                        // 6. camelCase / PascalCase / acronym splits on original-case segment.
                        let parts = split_camel_case_parts(sep_seg);
                        if parts.len() > 1 {
                            for part in parts {
                                push_sub(part);
                            }
                        }
                    }
                }
            }
        }
    }

    extra.join(" ")
}

fn scan_raw_code_tokens(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start: Option<usize> = None;
    for (idx, ch) in text.char_indices() {
        let is_tok_char = ch.is_alphanumeric() || matches!(ch, '-' | '_' | '.' | '/' | ':');
        if is_tok_char {
            if start.is_none() {
                start = Some(idx);
            }
        } else if let Some(s) = start.take() {
            out.push(&text[s..idx]);
        }
    }
    if let Some(s) = start {
        out.push(&text[s..]);
    }
    out
}

fn split_camel_case_parts(segment: &str) -> Vec<&str> {
    let chars: Vec<(usize, char)> = segment.char_indices().collect();
    if chars.len() <= 1 {
        return vec![segment];
    }
    let mut parts: Vec<&str> = Vec::new();
    let mut start_byte = 0usize;
    for i in 1..chars.len() {
        let prev = chars[i - 1].1;
        let (curr_byte, curr) = chars[i];
        let next = chars.get(i + 1).map(|&(_, c)| c);
        let boundary = ((prev.is_lowercase() || prev.is_ascii_digit()) && curr.is_uppercase())
            || (prev.is_uppercase() && curr.is_uppercase() && next.is_some_and(char::is_lowercase));
        if boundary && curr_byte > start_byte {
            parts.push(&segment[start_byte..curr_byte]);
            start_byte = curr_byte;
        }
    }
    if start_byte < segment.len() {
        parts.push(&segment[start_byte..]);
    }
    parts
}

fn build_tags_text(tags: &[String]) -> String {
    tags.iter()
        .map(|t| t.trim())
        .filter(|t| !t.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Builds clean FTS5 anchor text from anchor paths/symbols only (omitting JSON
/// field names like `"kind"`, `"file"`, `"path"`, `"blake3"`, `"commit"` and
/// raw 64-char hex digests).
fn build_anchors_text(anchors: &[FileAnchor]) -> String {
    anchors
        .iter()
        .map(|a| a.path.trim())
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Builds a clean single-line truncated excerpt of real `body` text used as a
/// snippet fallback when the FTS5 match occurred outside the `body` column.
fn build_body_excerpt(body: &str, max_bytes: usize) -> Option<String> {
    let single = body.replace(['\r', '\n'], " ");
    let trimmed = single.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() <= max_bytes {
        return Some(trimmed.to_owned());
    }
    let mut end = max_bytes;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    Some(format!("{}...", &trimmed[..end]))
}

/// Trims leading `./`, `/`, `-`, and `:` (preserving leading `.` on dotfiles
/// such as `.env` or `.latch/config.toml`) alongside trailing `.` and `:`.
fn trim_fts_query_token(mut s: &str) -> &str {
    loop {
        let next = if let Some(rest) = s.strip_prefix("./") {
            rest
        } else {
            s.trim_start_matches(['/', '-', ':'])
        };
        if next.len() == s.len() {
            break;
        }
        s = next;
    }
    s.trim_end_matches(['.', ':'])
}

fn is_fts_or_stopword(token: &str) -> bool {
    let lowered = token.to_ascii_lowercase();
    FTS_OR_STOPWORDS.contains(&lowered.as_str())
}

/// Extracts FTS5-safe tokens compatible with `porter unicode61 tokenchars '-_./:'`.
///
/// Trims leading `./`, `/`, `--`, `-`, `:` and trailing `.`, `:`, strips
/// non-token punctuation (`"`, `+`, `*`, `(`, `)`, `^`, etc.), and drops purely
/// non-alphanumeric separator runs so arbitrary user/code inputs never cause an
/// FTS5 syntax error.
fn extract_fts_tokens(raw: &str) -> Vec<String> {
    let mut tokens: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut current = String::new();

    let flush = |buf: &mut String, out: &mut Vec<String>, seen_set: &mut HashSet<String>| {
        let trimmed = trim_fts_query_token(buf);
        if !trimmed.is_empty()
            && trimmed.chars().any(char::is_alphanumeric)
            && out.len() < MAX_FTS_TOKENS
        {
            let lowered = trimmed.to_lowercase();
            if seen_set.insert(lowered) {
                out.push(trimmed.to_string());
            }
        }
        buf.clear();
    };

    for ch in raw.chars() {
        if ch.is_alphanumeric() || matches!(ch, '-' | '_' | '.' | '/' | ':') {
            if current.len().saturating_add(ch.len_utf8()) <= MAX_FTS_TOKEN_LEN {
                current.push(ch);
            }
        } else if !current.is_empty() {
            flush(&mut current, &mut tokens, &mut seen);
            if tokens.len() >= MAX_FTS_TOKENS {
                break;
            }
        }
    }
    if !current.is_empty() && tokens.len() < MAX_FTS_TOKENS {
        flush(&mut current, &mut tokens, &mut seen);
    }

    tokens
}

/// Quotes every token for FTS5 phrase matching with prefix expansion so
/// symbols (`cargo-deny`, `src/auth.rs`, `SD-01`, `foo::bar`) and reserved
/// keywords (`AND`, `OR`, `NOT`, `NEAR`) never trigger FTS5 syntax errors.
fn format_fts_expr(tokens: &[String], joiner: &str) -> String {
    let mut expr = String::new();
    for (idx, token) in tokens.iter().enumerate() {
        if idx > 0 {
            expr.push_str(joiner);
        }
        let escaped = token.replace('"', "\"\"");
        expr.push('"');
        expr.push_str(&escaped);
        expr.push_str("\"*");
    }
    expr
}

/// Deterministic trust-lane and freshness multiplier shared between SQLite
/// scoring and read-time worktree freshness overlays.
pub(crate) const fn lane_freshness_weight(
    lane: Lane,
    trust_tier: TrustTier,
    effective_freshness: Freshness,
) -> f64 {
    match (lane, trust_tier, effective_freshness) {
        (Lane::B, _, Freshness::Fresh) => 1.25,
        (Lane::B, _, Freshness::Stale) => 0.90,
        (Lane::B, _, Freshness::Expired) => 0.50,
        (Lane::A, _, Freshness::Fresh) => 1.15,
        (Lane::A, _, Freshness::Stale) => 0.65,
        (Lane::A, _, Freshness::Expired) => 0.35,
        (Lane::C, TrustTier::AgentConfirmed, Freshness::Fresh) => 1.10,
        (Lane::C, TrustTier::AgentConfirmed, Freshness::Stale) => 0.75,
        (Lane::C, TrustTier::AgentConfirmed, Freshness::Expired) => 0.40,
        (Lane::C, _, Freshness::Fresh) => 0.80,
        (Lane::C, _, Freshness::Stale) => 0.55,
        (Lane::C, _, Freshness::Expired) => 0.30,
    }
}

fn compute_recall_score(
    base_bm25: f64,
    entry: &MemoryEntry,
    effective_freshness: Freshness,
    active_project_id: Option<&str>,
) -> f64 {
    let lfw = lane_freshness_weight(entry.lane, entry.trust_tier, effective_freshness);

    let status_weight = match entry.status {
        EntryStatus::Active => 1.0,
        EntryStatus::Superseded | EntryStatus::Invalidated => 0.45,
    };

    let scope_weight = match (active_project_id, entry.scope, entry.project_id.as_deref()) {
        (Some(active_pid), Scope::Project, Some(entry_pid)) if active_pid == entry_pid => 1.15,
        _ => 1.0,
    };

    base_bm25 * lfw * status_weight * scope_weight
}

fn sort_and_truncate_hits(hits: &mut Vec<RecallHit>, limit: usize) {
    hits.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| b.entry.updated_at.cmp(&a.entry.updated_at))
            .then_with(|| a.entry.id.cmp(&b.entry.id))
    });
    hits.truncate(limit);
}

fn canonicalize_json(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let mut sorted: BTreeMap<&str, serde_json::Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.as_str(), canonicalize_json(v));
            }
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k.to_string(), v);
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(canonicalize_json).collect())
        }
        other => other.clone(),
    }
}

/// Computes the canonical tamper-evident SHA-256 digest for an `audit_ledger` row.
///
/// Uses unambiguous length-prefixed framing over all immutable ledger fields:
/// `memolatch:audit:v1\0` followed by `<byte_len>:<utf8_bytes>\n` for each of
/// `seq`, `timestamp_utc`, `event_type`, `harness`, `prev_hash`, `payload_json`,
/// `target_id`, `orchestrator`, and `session_id`.
#[allow(clippy::too_many_arguments)]
pub fn compute_audit_entry_hash(
    seq: i64,
    timestamp_utc: &str,
    event_type: &str,
    harness: &str,
    prev_hash: &str,
    payload_json: &str,
    target_id: &str,
    orchestrator: Option<&str>,
    session_id: Option<&str>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"memolatch:audit:v1\0");
    let seq_str = seq.to_string();
    let orch_str = orchestrator.unwrap_or("");
    let sess_str = session_id.unwrap_or("");
    for field in [
        seq_str.as_str(),
        timestamp_utc,
        event_type,
        harness,
        prev_hash,
        payload_json,
        target_id,
        orch_str,
        sess_str,
    ] {
        let len_str = field.len().to_string();
        hasher.update(len_str.as_bytes());
        hasher.update(b":");
        hasher.update(field.as_bytes());
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn non_empty_opt(s: String) -> Option<String> {
    if s.is_empty() { None } else { Some(s) }
}

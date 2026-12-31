//! High-level Obsidian vault manager: atomic Markdown persistence, `write.lock`
//! coordination, bidirectional Obsidian edit sync, worktree-scoped freshness
//! overlay, 3-lane epistemic gates, prompt-cache-safe context builder, and
//! deterministic index rebuilds.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::SCHEMA_VERSION;
use crate::db::{FtsQueryMode, IndexDb, VaultFileRecord, VaultMutation};
use crate::error::{MemolatchError, Result};
use crate::git;
use crate::markdown::{self, ParsedSection, VaultFrontmatterMeta};
use crate::sanitize;
use crate::time;
use crate::types::{
    AuditLedgerEntry, ContextBundle, EntryKind, EntryStatus, EvidenceRef, FileAnchor, Freshness,
    HarnessId, Lane, LineageEdge, LineageRelation, MemoryEntry, ProjectIdentity, RecallHit,
    RecallQuery, Role, Scope, SourceSystem, TrustTier, VaultConfig, VaultStatus,
};

/// Maximum file size (16 MiB) allowed when reading vault Markdown, inbox JSON,
/// config, or audit JSONL files.
const MAX_VAULT_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Process-local per-vault mutex table paired with OS-level `File::lock()`
/// (`flock(2)` / `LockFileEx`) so both intra-process threads and independent OS
/// processes serialize cleanly on `.latch/write.lock`.
static PROCESS_VAULT_LOCKS: LazyLock<Mutex<BTreeMap<PathBuf, Arc<Mutex<()>>>>> =
    LazyLock::new(|| Mutex::new(BTreeMap::new()));

const STARTER_OBSIDIAN_GRAPH_JSON: &str = r#"{
  "collapse-filter": false,
  "search": "",
  "showTags": true,
  "showAttachments": false,
  "hideUnresolved": false,
  "showOrphans": true,
  "colorGroups": [
    { "query": "path:global", "color": { "a": 1, "rgb": 4485828 } },
    { "query": "path:projects", "color": { "a": 1, "rgb": 3447003 } },
    { "query": "path:inbox", "color": { "a": 1, "rgb": 10066329 } }
  ]
}
"#;

/// Structured request for persisting a memory entry via [`Vault::save`] or
/// [`Vault::supersede`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaveRequest {
    /// Visibility scope (`global` or `project`).
    pub scope: Scope,
    /// Trust lane (`A`, `B`, or `C`).
    pub lane: Lane,
    /// Semantic kind (`fact`, `decision`, `preference`, `lesson`, `advisory`).
    pub kind: EntryKind,
    /// Short scannable title.
    pub title: String,
    /// Markdown body text (sanitized before acquiring locks).
    pub body: String,
    /// Optional tags (normalized lowercase & deduplicated).
    #[serde(default)]
    pub tags: Vec<String>,
    /// Optional repository file/commit anchors (Lane A file anchors are auto-hashed).
    #[serde(default)]
    pub anchors: Vec<FileAnchor>,
    /// Optional linked immutable `inbox/` evidence reference IDs (`ev_<ulid>`).
    #[serde(default)]
    pub source_refs: Vec<String>,
    /// Deterministic provenance source system.
    pub source_system: SourceSystem,
    /// Author role associated with this write.
    pub role: Role,
    /// Originating coding-agent harness ID (e.g., `"claude-code"`, `"cli"`).
    pub harness: String,
    /// Optional originating multi-agent orchestrator (e.g., `"t3-code"`, `"paseo"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub orchestrator: Option<String>,
    /// Optional originating session or agent ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Repository/worktree directory (required for `Scope::Project`; also used for Lane A hashing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_dir: Option<PathBuf>,
    /// Prior entry ID explicitly superseded by this save.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes: Option<String>,
    /// Upstream memory IDs this entry depends on (`LineageRelation::DerivedFrom`).
    #[serde(default)]
    pub derived_from: Vec<String>,
    /// Optional explicit TTL in seconds (overrides lane default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u64>,
}

impl Default for SaveRequest {
    fn default() -> Self {
        Self {
            scope: Scope::Global,
            lane: Lane::B,
            kind: EntryKind::Decision,
            title: String::new(),
            body: String::new(),
            tags: Vec::new(),
            anchors: Vec::new(),
            source_refs: Vec::new(),
            source_system: SourceSystem::Cli,
            role: Role::User,
            harness: "cli".to_string(),
            orchestrator: None,
            session_id: None,
            repo_dir: None,
            supersedes: None,
            derived_from: Vec::new(),
            ttl_seconds: None,
        }
    }
}

/// Structured request for recording an immutable `inbox/` evidence receipt via
/// [`Vault::record_evidence`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordEvidenceRequest {
    /// Author/tool role that produced the raw content.
    pub role: Role,
    /// Deterministic source system.
    pub source_system: SourceSystem,
    /// Optional canonical project ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    /// Optional originating coding-agent harness ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_harness: Option<String>,
    /// Optional originating orchestrator ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub orchestrator: Option<String>,
    /// Optional session or agent run ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Optional executed command (for shell/test receipts).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// Optional command exit code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// Raw text payload to sanitize and persist immutably in `inbox/`.
    pub raw_content: String,
}

/// On-disk JSON representation stored in `inbox/<YYYY-MM>/<ref_id>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct InboxReceiptFile {
    evidence: EvidenceRef,
    content: String,
}

/// Canonical JSONL record mirrored into `.latch/audit.jsonl` so the tamper-evident
/// SHA-256 audit chain survives deletion of `.latch/index.sqlite`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct AuditJsonlRecord {
    seq: i64,
    timestamp_utc: String,
    event_type: String,
    harness: String,
    payload: serde_json::Value,
    prev_hash: String,
    entry_hash: String,
}

/// High-level handle to a local, Obsidian-compatible MemoLatch vault.
#[derive(Debug, Clone)]
pub struct Vault {
    root: PathBuf,
    config: VaultConfig,
}

/// Resolves the MemoLatch vault root directory using strict precedence:
/// `override_path` (`--vault`) -> `MEMOLATCH_VAULT` env var -> `$HOME/.memolatch`.
///
/// Rejects NUL bytes and `..` parent-directory path traversal components.
pub fn resolve_vault_root(override_path: Option<&Path>) -> Result<PathBuf> {
    let candidate = if let Some(explicit) = override_path {
        explicit.to_path_buf()
    } else if let Some(env_val) = std::env::var_os("MEMOLATCH_VAULT")
        && !env_val.is_empty()
    {
        PathBuf::from(env_val)
    } else {
        let home = std::env::home_dir().ok_or_else(|| {
            MemolatchError::Config(
                "could not resolve user home directory; set --vault or MEMOLATCH_VAULT".to_string(),
            )
        })?;
        home.join(".memolatch")
    };

    validate_vault_root_path(&candidate)?;

    if candidate.is_absolute() {
        Ok(candidate)
    } else {
        Ok(std::env::current_dir()?.join(candidate))
    }
}

impl Vault {
    /// Idempotently initializes a MemoLatch vault at `root`:
    /// - creates `{global, projects, inbox, .latch, .obsidian}`
    /// - writes `.obsidian/graph.json` starter only if absent
    /// - writes `.latch/config.toml` only if absent
    /// - writes `INDEX.md` and `global/{preferences,decisions,lessons}.md` only if absent
    /// - initializes `.latch/index.sqlite` and `.latch/audit.jsonl`
    /// - appends a `vault_init` audit record
    pub fn init(root: PathBuf, config: Option<VaultConfig>) -> Result<Self> {
        validate_vault_root_path(&root)?;
        let abs_root = if root.is_absolute() {
            root
        } else {
            std::env::current_dir()?.join(root)
        };

        git::create_dir_all_secure(&abs_root)?;
        for sub in ["global", "projects", "inbox", ".latch", ".obsidian"] {
            git::create_dir_all_secure(&abs_root.join(sub))?;
        }

        let vault_shell = Self {
            root: abs_root.clone(),
            config: config.clone().unwrap_or_default(),
        };

        let final_config = vault_shell.with_write_lock(|| {
            let graph_path = abs_root.join(".obsidian").join("graph.json");
            if !graph_path.exists() {
                git::atomic_write_file(&graph_path, STARTER_OBSIDIAN_GRAPH_JSON.as_bytes())?;
            }

            let cfg_path = abs_root.join(".latch").join("config.toml");
            let active_cfg = if cfg_path.exists() {
                load_config_from_disk(&cfg_path)?
            } else {
                let cfg_to_write = config.unwrap_or_default();
                write_config_to_disk(&cfg_path, &cfg_to_write)?;
                cfg_to_write
            };

            let audit_jsonl = abs_root.join(".latch").join("audit.jsonl");
            reject_symlink(&audit_jsonl, "audit.jsonl")?;
            if !audit_jsonl.exists() {
                git::open_options_secure()
                    .create(true)
                    .append(true)
                    .open(&audit_jsonl)?;
            }

            let now = time::now_rfc3339_utc();
            let now_ms = time::now_utc_ms();

            let mut db = IndexDb::open_read_write(&vault_shell.db_path())?;

            let starter_files: [(&str, &str, Lane, &str); 3] = [
                (
                    "global/preferences.md",
                    "preferences",
                    Lane::B,
                    "Global Preferences",
                ),
                (
                    "global/decisions.md",
                    "decisions",
                    Lane::B,
                    "Global Decisions",
                ),
                ("global/lessons.md", "lessons", Lane::C, "Global Lessons"),
            ];

            for (rel, file_kind, lane, heading) in starter_files {
                let abs = abs_root.join(rel);
                if !abs.exists() {
                    let meta = VaultFrontmatterMeta {
                        schema_version: SCHEMA_VERSION,
                        scope: Some(Scope::Global),
                        project_id: None,
                        project_slug: None,
                        file_kind: Some(file_kind.to_string()),
                        lane: Some(lane),
                        updated_at: Some(now.clone()),
                        tags: vec!["memolatch".to_string(), "global".to_string()],
                        extra_lines: Vec::new(),
                    };
                    let rendered = markdown::render_vault_markdown(&meta, heading, &[]);
                    git::atomic_write_file(&abs, rendered.as_bytes())?;
                    record_vault_file_stat(&mut db, &abs, rel, rendered.as_bytes(), now_ms)?;
                }
            }

            let index_md = abs_root.join("INDEX.md");
            if !index_md.exists() {
                let rendered_index = render_index_markdown(&active_cfg, &now);
                git::atomic_write_file(&index_md, rendered_index.as_bytes())?;
            }

            let payload = serde_json::json!({
                "target_id": "vault",
                "vault_root": abs_root.to_string_lossy(),
                "schema_version": SCHEMA_VERSION,
            });
            append_audit_mirrored(&mut db, &audit_jsonl, &now, "vault_init", "cli", &payload)?;

            Ok(active_cfg)
        })?;

        Ok(Self {
            root: abs_root,
            config: final_config,
        })
    }

    /// Opens an existing MemoLatch vault, loading `.latch/config.toml` and
    /// verifying that the vault has been initialized.
    pub fn open(root: PathBuf) -> Result<Self> {
        validate_vault_root_path(&root)?;
        let abs_root = if root.is_absolute() {
            root
        } else {
            std::env::current_dir()?.join(root)
        };

        let latch_dir = abs_root.join(".latch");
        let cfg_path = latch_dir.join("config.toml");
        if !abs_root.is_dir() || !latch_dir.is_dir() || !cfg_path.is_file() {
            return Err(MemolatchError::NotFound(format!(
                "MemoLatch vault not initialized at '{}' (run `memolatch init` first)",
                abs_root.display()
            )));
        }

        let config = load_config_from_disk(&cfg_path)?;
        Ok(Self {
            root: abs_root,
            config,
        })
    }

    /// Returns the canonical root directory of this vault.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Returns the path to `.latch/index.sqlite`.
    pub fn db_path(&self) -> PathBuf {
        self.root.join(".latch").join("index.sqlite")
    }

    /// Returns the path to `.latch/config.toml`.
    pub fn config_path(&self) -> PathBuf {
        self.root.join(".latch").join("config.toml")
    }

    /// Returns the path to `.latch/audit.jsonl`.
    pub fn audit_jsonl_path(&self) -> PathBuf {
        self.root.join(".latch").join("audit.jsonl")
    }

    /// Returns the vault configuration loaded when this handle was opened/initialized.
    pub const fn config(&self) -> &VaultConfig {
        &self.config
    }

    /// Acquires both the process-local per-vault mutex and the OS advisory
    /// `File::lock()` on `.latch/write.lock` for the duration of `f`, releasing
    /// both locks immediately when `f` returns.
    fn with_write_lock<F, T>(&self, f: F) -> Result<T>
    where
        F: FnOnce() -> Result<T>,
    {
        let lock_key = git::normalize_nfc_path(&self.root);
        let proc_mutex = {
            let mut map = PROCESS_VAULT_LOCKS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Arc::clone(
                map.entry(lock_key)
                    .or_insert_with(|| Arc::new(Mutex::new(()))),
            )
        };
        let _proc_guard = proc_mutex
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let latch_dir = self.root.join(".latch");
        git::create_dir_all_secure(&latch_dir)?;
        let lock_path = latch_dir.join("write.lock");
        reject_symlink(&lock_path, "write.lock")?;
        let lock_file = git::open_options_secure()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)?;
        lock_file.lock()?;

        let result = f();

        // Explicit drop order: release OS file lock before process mutex.
        drop(lock_file);
        result
    }

    // -------------------------------------------------------------------------
    // Obsidian bidirectional edit sync (`sync_dirty_markdown`)
    // -------------------------------------------------------------------------

    /// Performs a fast `stat()`-first check (`mtime_ns`, `byte_len`) across
    /// `global/*.md` and `projects/<slug>/*.md`.
    ///
    /// - On a clean vault, acquires **ZERO** write locks and returns `Ok(0)`.
    /// - When a file has been edited, added, or deleted externally in Obsidian,
    ///   acquires `write.lock` with double-checked stat/BLAKE3 verification,
    ///   promotes human edits and freehand `### Heading` sections to Lane B
    ///   (`human_verified`), marks deleted entries `invalidated`
    ///   (`human_deleted_in_vault`), updates SQLite + FTS5 + `vault_files`,
    ///   re-renders cleanly while preserving unknown Obsidian frontmatter
    ///   `extra_lines`, and logs `human_vault_edit`.
    ///
    /// Returns the number of dirty/deleted files synchronized.
    pub fn sync_dirty_markdown(&self) -> Result<usize> {
        let db_path = self.db_path();
        if !db_path.is_file() {
            return Ok(0);
        }

        let disk_files = discover_entry_markdown_files(&self.root);
        let (cached_map, needs_rebuild): (BTreeMap<String, VaultFileRecord>, bool) = {
            let ro = IndexDb::open_read_only(&db_path)?;
            if ro.needs_full_rebuild()? {
                (BTreeMap::new(), true)
            } else {
                let files = ro
                    .list_vault_files()?
                    .into_iter()
                    .map(|r| (r.rel_path.clone(), r))
                    .collect();
                (files, false)
            }
        };
        if needs_rebuild {
            return self.with_write_lock(|| self.rebuild_locked().map(|(_entries, files)| files));
        }

        let mut dirty_paths: Vec<String> = Vec::new();
        let mut seen_rel: BTreeSet<String> = BTreeSet::new();

        for (rel, abs) in &disk_files {
            seen_rel.insert(rel.clone());
            let Ok(meta) = fs::metadata(abs) else {
                continue;
            };
            let mtime_ns = file_mtime_ns(&meta);
            let byte_len = meta.len();
            match cached_map.get(rel) {
                Some(rec) if rec.mtime_ns == mtime_ns && rec.byte_len == byte_len => {}
                _ => dirty_paths.push(rel.clone()),
            }
        }

        let mut deleted_paths: Vec<String> = Vec::new();
        for cached_rel in cached_map.keys() {
            if !seen_rel.contains(cached_rel) && is_entry_markdown_rel(cached_rel) {
                deleted_paths.push(cached_rel.clone());
            }
        }

        if dirty_paths.is_empty() && deleted_paths.is_empty() {
            return Ok(0);
        }

        self.with_write_lock(|| {
            if self.needs_full_rebuild_locked() {
                return self.rebuild_locked().map(|(_entries, files)| files);
            }
            let cfg =
                load_config_from_disk(&self.config_path()).unwrap_or_else(|_| self.config.clone());
            let mut db = IndexDb::open_read_write(&db_path)?;
            let audit_jsonl = self.audit_jsonl_path();
            let now = time::now_rfc3339_utc();
            let now_ms = time::now_utc_ms();

            let mut synced_count = 0usize;

            for rel in &dirty_paths {
                let abs = git::ensure_within_root(&self.root, Path::new(rel))?;
                let Ok(meta) = fs::metadata(&abs) else {
                    continue;
                };
                let mtime_ns = file_mtime_ns(&meta);
                let byte_len = meta.len();

                // Double-check under write.lock so concurrent writers never cause
                // spurious Obsidian edit events.
                if let Some(latest_rec) = db.get_vault_file(rel)?
                    && latest_rec.mtime_ns == mtime_ns
                    && latest_rec.byte_len == byte_len
                {
                    continue;
                }

                let bytes = read_bounded_bytes(&abs, MAX_VAULT_FILE_BYTES)?;
                let actual_blake3 = git::blake3_bytes(&bytes);
                if let Some(latest_rec) = db.get_vault_file(rel)?
                    && latest_rec.blake3_hex == actual_blake3
                {
                    record_vault_file_stat(&mut db, &abs, rel, &bytes, now_ms)?;
                    continue;
                }

                let content = String::from_utf8(bytes).map_err(|err| {
                    MemolatchError::Serialization(format!(
                        "vault Markdown file '{rel}' is not valid UTF-8: {err}"
                    ))
                })?;

                Self::reconcile_dirty_file_locked(
                    &mut db,
                    &cfg,
                    &audit_jsonl,
                    rel,
                    &abs,
                    &content,
                    &now,
                    now_ms,
                )?;
                synced_count += 1;
            }

            for rel in &deleted_paths {
                let abs = self.root.join(rel);
                if abs.exists() {
                    continue;
                }
                let deleted_ids = invalidate_entries_for_file(&mut db, rel, &now)?;
                db.delete_vault_file(rel)?;
                let payload = serde_json::json!({
                    "target_id": rel,
                    "rel_path": rel,
                    "deleted_ids": deleted_ids,
                    "reason": "human_deleted_in_vault",
                });
                append_audit_mirrored(
                    &mut db,
                    &audit_jsonl,
                    &now,
                    "human_vault_edit",
                    "obsidian",
                    &payload,
                )?;
                synced_count += 1;
            }

            Ok(synced_count)
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn reconcile_dirty_file_locked(
        db: &mut IndexDb,
        cfg: &VaultConfig,
        audit_jsonl: &Path,
        rel: &str,
        abs: &Path,
        content: &str,
        now: &str,
        now_ms: i64,
    ) -> Result<()> {
        let parsed = markdown::parse_vault_markdown(content)?;
        let (scope, project_id, project_slug, file_kind, default_lane, default_heading) =
            infer_file_context(rel, &parsed.frontmatter, cfg);

        let heading = parsed
            .heading
            .clone()
            .filter(|h| !h.is_empty())
            .unwrap_or(default_heading);
        let preamble = parsed.preamble.clone();
        let trailing_notes = parsed.trailing_notes.clone();
        let extra_lines: Vec<String> = parsed
            .frontmatter
            .extra_lines
            .iter()
            .map(|l| (*l).to_string())
            .collect();
        let existing_doc_tags: Vec<String> = parsed
            .frontmatter
            .get_list("tags")
            .map(|items| items.iter().map(ToString::to_string).collect())
            .unwrap_or_default();

        // Check if spoofed frontmatter disagreed with the authoritative directory context;
        // if so, re-render canonically so on-disk frontmatter matches authoritative path metadata.
        let fm_scope_mismatch = parsed
            .frontmatter
            .get_str("scope")
            .is_some_and(|s| s != scope.as_str());
        let fm_slug_mismatch = parsed
            .frontmatter
            .get_str("project_slug")
            .is_some_and(|s| Some(s) != project_slug.as_deref());
        let fm_pid_mismatch = parsed
            .frontmatter
            .get_str("project_id")
            .is_some_and(|s| Some(s) != project_id.as_deref());

        // Snapshot existing active entries belonging to this file in a single batch query.
        let existing_for_file: BTreeMap<String, MemoryEntry> = db
            .list_memories_by_file(rel)?
            .into_iter()
            .filter(|m| m.status == EntryStatus::Active)
            .map(|m| (m.id.clone(), m))
            .collect();

        let mut seen_ids: BTreeSet<String> = BTreeSet::new();
        let mut final_entries: Vec<MemoryEntry> = Vec::new();
        let mut edited_ids: Vec<String> = Vec::new();
        let mut promoted_ids: Vec<String> = Vec::new();
        let mut needs_rerender = fm_scope_mismatch || fm_slug_mismatch || fm_pid_mismatch;

        for section in parsed.sections {
            match section {
                ParsedSection::Entry(block) => {
                    let mut entry = block.into_memory_entry(
                        scope,
                        project_id.clone(),
                        project_slug.clone(),
                        Some(rel.to_string()),
                    );
                    if let Some(ref raw_exp) = entry.expires_at
                        && let Ok(norm_exp) = time::normalize_rfc3339_utc(raw_exp)
                        && norm_exp != *raw_exp
                    {
                        entry.expires_at = Some(norm_exp);
                        needs_rerender = true;
                    }
                    seen_ids.insert(entry.id.clone());

                    let unchanged = existing_for_file
                        .get(&entry.id)
                        .is_some_and(|old| old.content_blake3 == entry.content_blake3);

                    if !unchanged {
                        let norm_title = single_line(&entry.title);
                        let clean_title = sanitize::sanitize_for_write(&norm_title)?;
                        let clean_body = sanitize::sanitize_for_write(&entry.body)?;
                        entry.title = clean_title.sanitized_text;
                        entry.body = clean_body.sanitized_text;

                        let mut clean_tags: Vec<String> = Vec::with_capacity(entry.tags.len());
                        for raw_tag in &entry.tags {
                            let tag_single = single_line(raw_tag);
                            let clean_tag = sanitize::sanitize_for_write(&tag_single)?
                                .sanitized_text
                                .trim()
                                .to_ascii_lowercase();
                            if !clean_tag.is_empty() {
                                clean_tags.push(clean_tag);
                            }
                        }
                        clean_tags.sort();
                        clean_tags.dedup();
                        entry.tags = clean_tags;

                        for anchor in &mut entry.anchors {
                            let norm_path = normalize_rel_path(&single_line(&anchor.path));
                            anchor.path = sanitize::sanitize_for_write(&norm_path)?.sanitized_text;
                        }

                        entry.wikilinks = markdown::extract_wikilinks(&format!(
                            "{}\n{}",
                            entry.title, entry.body
                        ));

                        // Human edits inside Obsidian promote the entry to Lane B human_verified.
                        entry.lane = Lane::B;
                        entry.trust_tier = TrustTier::HumanVerified;
                        entry.source_system = SourceSystem::Obsidian;
                        if entry.status == EntryStatus::Active {
                            entry.freshness = Freshness::Fresh;
                        }
                        entry.updated_at = now.to_string();
                        entry.verified_at = Some(now.to_string());
                        entry.content_blake3 = Some(git::blake3_bytes(
                            markdown::render_entry_block(&entry).as_bytes(),
                        ));

                        edited_ids.push(entry.id.clone());
                        needs_rerender = true;
                    }

                    final_entries.push(entry);
                }
                ParsedSection::HumanFreehand { title, body } => {
                    let norm_title = single_line(&title);
                    let clean_title = sanitize::sanitize_for_write(&norm_title)?;
                    let clean_body = sanitize::sanitize_for_write(&body)?;
                    let kind = if file_kind == "preferences" {
                        EntryKind::Preference
                    } else {
                        EntryKind::Decision
                    };
                    let id = time::new_entry_id();
                    let wikilinks = markdown::extract_wikilinks(&format!(
                        "{}\n{}",
                        clean_title.sanitized_text, clean_body.sanitized_text
                    ));
                    let mut entry = MemoryEntry {
                        id: id.clone(),
                        lane: Lane::B,
                        kind,
                        scope,
                        project_id: project_id.clone(),
                        project_slug: project_slug.clone(),
                        title: clean_title.sanitized_text,
                        body: clean_body.sanitized_text,
                        tags: Vec::new(),
                        wikilinks,
                        trust_tier: TrustTier::HumanVerified,
                        status: EntryStatus::Active,
                        freshness: Freshness::Fresh,
                        source_system: SourceSystem::Obsidian,
                        actor_harness: Some("obsidian".to_string()),
                        orchestrator: None,
                        session_id: None,
                        worktree_branch: None,
                        worktree_head_sha: None,
                        anchors: Vec::new(),
                        evidence_refs: Vec::new(),
                        supersedes_id: None,
                        superseded_by_id: None,
                        confirmed_sessions: Vec::new(),
                        ttl_seconds: None,
                        created_at: now.to_string(),
                        updated_at: now.to_string(),
                        verified_at: Some(now.to_string()),
                        expires_at: None,
                        source_file: Some(rel.to_string()),
                        content_blake3: None,
                    };
                    entry.content_blake3 = Some(git::blake3_bytes(
                        markdown::render_entry_block(&entry).as_bytes(),
                    ));
                    seen_ids.insert(id.clone());
                    promoted_ids.push(id);
                    final_entries.push(entry);
                    needs_rerender = true;
                }
            }
        }

        // Any active entry previously in this file that disappeared was deleted by the human.
        let mut deleted_ids: Vec<String> = Vec::new();
        let mut status_updates = Vec::new();
        for old_id in existing_for_file.keys() {
            if !seen_ids.contains(old_id) {
                status_updates.push((
                    old_id.clone(),
                    EntryStatus::Invalidated,
                    Freshness::Stale,
                    Some(now.to_string()),
                    None,
                ));
                deleted_ids.push(old_id.clone());
            }
        }

        // Markdown-first: write canonical re-rendered file BEFORE committing SQLite.
        let vault_file_rec = if needs_rerender {
            let meta = VaultFrontmatterMeta {
                schema_version: SCHEMA_VERSION,
                scope: Some(scope),
                project_id,
                project_slug,
                file_kind: Some(file_kind),
                lane: Some(default_lane),
                updated_at: Some(now.to_string()),
                tags: existing_doc_tags,
                extra_lines,
            };
            let rendered = markdown::render_vault_markdown_with_notes(
                &meta,
                &heading,
                &preamble,
                &trailing_notes,
                &final_entries,
            );
            git::atomic_write_file(abs, rendered.as_bytes())?;
            build_vault_file_stat(abs, rel, rendered.as_bytes(), now_ms)?
        } else {
            build_vault_file_stat(abs, rel, content.as_bytes(), now_ms)?
        };

        let reason = if !deleted_ids.is_empty() && edited_ids.is_empty() && promoted_ids.is_empty()
        {
            "human_deleted_in_vault"
        } else {
            "human_obsidian_edit"
        };
        let payload = serde_json::json!({
            "target_id": rel,
            "rel_path": rel,
            "edited_ids": edited_ids,
            "promoted_ids": promoted_ids,
            "deleted_ids": deleted_ids,
            "reason": reason,
        });

        let mutation = VaultMutation {
            upsert_memories: final_entries.iter().collect(),
            status_updates,
            lineage_edges: Vec::new(),
            confirmations: Vec::new(),
            vault_files: vec![vault_file_rec],
            audit_event: Some((
                now.to_string(),
                "human_vault_edit".to_string(),
                "obsidian".to_string(),
                payload.clone(),
            )),
        };
        if let Some(audit_entry) = db.commit_vault_mutation(&mutation)? {
            append_audit_jsonl_line(audit_jsonl, &audit_entry, &payload)?;
        }
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Core Vault Write Operations
    // -------------------------------------------------------------------------

    /// Persists a memory entry into the Obsidian Markdown vault and SQLite FTS5
    /// index while enforcing L1 sanitization, 3-lane trust tiers, lineage DAG
    /// cycle checks, atomic Markdown rewrites, and hash-chained auditing.
    pub fn save(&self, req: SaveRequest) -> Result<MemoryEntry> {
        let normalized_title = single_line(&req.title);
        if normalized_title.is_empty() {
            return Err(MemolatchError::InvalidInput(
                "memory title must not be empty".to_string(),
            ));
        }
        if req.scope == Scope::Project && req.repo_dir.is_none() {
            return Err(MemolatchError::InvalidInput(
                "project-scoped save requires repo_dir".to_string(),
            ));
        }
        if let Some(ref sid) = req.session_id {
            validate_session_id_chars(sid)?;
        }

        // Stage 1: Run deterministic L1 sanitizer BEFORE acquiring write.lock!
        let clean_title = match sanitize::sanitize_for_write(&normalized_title) {
            Ok(out) => out.sanitized_text,
            Err(MemolatchError::SanitizeBlocked { violations }) => {
                self.log_security_blocked(&req.harness, "save_title", &violations)?;
                return Err(MemolatchError::SanitizeBlocked { violations });
            }
            Err(other) => return Err(other),
        };
        let clean_body = match sanitize::sanitize_for_write(&req.body) {
            Ok(out) => out.sanitized_text,
            Err(MemolatchError::SanitizeBlocked { violations }) => {
                self.log_security_blocked(&req.harness, "save_body", &violations)?;
                return Err(MemolatchError::SanitizeBlocked { violations });
            }
            Err(other) => return Err(other),
        };

        let mut normalized_tags: Vec<String> = Vec::with_capacity(req.tags.len());
        for raw_tag in &req.tags {
            let tag_single = single_line(raw_tag);
            let clean_tag = match sanitize::sanitize_for_write(&tag_single) {
                Ok(out) => out.sanitized_text.trim().to_ascii_lowercase(),
                Err(MemolatchError::SanitizeBlocked { violations }) => {
                    self.log_security_blocked(&req.harness, "save_tag", &violations)?;
                    return Err(MemolatchError::SanitizeBlocked { violations });
                }
                Err(other) => return Err(other),
            };
            if !clean_tag.is_empty() {
                normalized_tags.push(clean_tag);
            }
        }
        normalized_tags.sort();
        normalized_tags.dedup();

        let mut prepared_anchors = req.anchors;
        for anchor in &mut prepared_anchors {
            let norm_path = normalize_rel_path(&single_line(&anchor.path));
            anchor.path = match sanitize::sanitize_for_write(&norm_path) {
                Ok(out) => out.sanitized_text,
                Err(MemolatchError::SanitizeBlocked { violations }) => {
                    self.log_security_blocked(&req.harness, "save_anchor", &violations)?;
                    return Err(MemolatchError::SanitizeBlocked { violations });
                }
                Err(other) => return Err(other),
            };
        }

        // Stage 2: Resolve project identity and auto-hash Lane A file anchors outside lock.
        let project = req
            .repo_dir
            .as_deref()
            .map(git::resolve_project)
            .transpose()?;

        if let Some(ref repo_dir) = req.repo_dir {
            for anchor in &mut prepared_anchors {
                if anchor.kind.eq_ignore_ascii_case("file") {
                    let resolved = git::ensure_within_root(repo_dir, Path::new(&anchor.path))?;
                    if anchor.blake3.is_none() && resolved.is_file() {
                        anchor.blake3 = Some(git::blake3_file(&resolved)?);
                    }
                }
                if anchor.commit.is_none()
                    && let Some(ref proj) = project
                {
                    anchor.commit.clone_from(&proj.worktree_head_sha);
                }
            }
        }

        let wikilinks = markdown::extract_wikilinks(&format!("{clean_title}\n{clean_body}"));
        let now_ms = time::now_utc_ms();
        let now = time::format_rfc3339_utc(now_ms);
        let entry_id = time::new_entry_id();

        let orchestrator = req.orchestrator.filter(|s| !s.is_empty());
        let session_id = req.session_id.filter(|s| !s.is_empty());
        let source_refs = req.source_refs;
        let supersedes = req.supersedes;
        let derived_from = req.derived_from;
        let harness = req.harness;

        // Stage 3: Execute coordinated write under write.lock.
        self.with_write_lock(|| {
            self.ensure_index_schema_current_locked()?;
            let mut cfg =
                load_config_from_disk(&self.config_path()).unwrap_or_else(|_| self.config.clone());
            let mut db = IndexDb::open_read_write(&self.db_path())?;
            let audit_jsonl = self.audit_jsonl_path();

            let (project_id, project_slug, config_changed) = match (req.scope, project.as_ref()) {
                (Scope::Project, Some(proj)) => {
                    let (slug, newly_registered) = register_project_slug(&mut cfg, proj);
                    (Some(proj.project_id.clone()), Some(slug), newly_registered)
                }
                _ => (None, None, false),
            };

            let (trust_tier, ttl_seconds) = match req.lane {
                Lane::A => (
                    TrustTier::ToolGrounded,
                    req.ttl_seconds.or(Some(cfg.default_lane_a_ttl_seconds)),
                ),
                Lane::B => (TrustTier::HumanVerified, req.ttl_seconds),
                Lane::C => {
                    let human_lesson = req.kind == EntryKind::Lesson
                        && matches!(
                            req.source_system,
                            SourceSystem::User | SourceSystem::Obsidian
                        );
                    if human_lesson {
                        (TrustTier::AgentConfirmed, req.ttl_seconds)
                    } else {
                        (
                            TrustTier::AgentAdvisory,
                            req.ttl_seconds.or(Some(cfg.default_advisory_ttl_seconds)),
                        )
                    }
                }
            };

            let expires_at = ttl_seconds
                .map(|secs| time::add_seconds_rfc3339(&now, secs))
                .transpose()?;

            let rel_path = target_rel_path(req.scope, project_slug.as_deref(), req.lane, req.kind);
            let confirmed_sessions = session_id.iter().cloned().collect();

            let mut entry = MemoryEntry {
                id: entry_id.clone(),
                lane: req.lane,
                kind: req.kind,
                scope: req.scope,
                project_id: project_id.clone(),
                project_slug: project_slug.clone(),
                title: clean_title,
                body: clean_body,
                tags: normalized_tags,
                wikilinks,
                trust_tier,
                status: EntryStatus::Active,
                freshness: Freshness::Fresh,
                source_system: req.source_system,
                actor_harness: non_empty_str(&harness),
                orchestrator,
                session_id,
                worktree_branch: project.as_ref().and_then(|p| p.worktree_branch.clone()),
                worktree_head_sha: project.as_ref().and_then(|p| p.worktree_head_sha.clone()),
                anchors: prepared_anchors,
                evidence_refs: source_refs.clone(),
                supersedes_id: supersedes.clone(),
                superseded_by_id: None,
                confirmed_sessions,
                ttl_seconds,
                created_at: now.clone(),
                updated_at: now.clone(),
                verified_at: Some(now.clone()),
                expires_at,
                source_file: Some(rel_path.clone()),
                content_blake3: None,
            };
            entry.content_blake3 = Some(git::blake3_bytes(
                markdown::render_entry_block(&entry).as_bytes(),
            ));

            // Phase 1 (Read-Only): Validate supersedes target & lineage edges BEFORE mutating disk or DB.
            let mut candidate_edges: Vec<LineageEdge> = Vec::new();
            let old_entry_opt = if let Some(ref old_id) = supersedes {
                let mut old = db.get_memory(old_id)?.ok_or_else(|| {
                    MemolatchError::NotFound(format!(
                        "cannot supersede missing memory entry '{old_id}'"
                    ))
                })?;
                candidate_edges.push(LineageEdge {
                    from_id: entry.id.clone(),
                    to_id: old_id.clone(),
                    relation: LineageRelation::Supersedes,
                    created_at: now.clone(),
                });
                old.status = EntryStatus::Superseded;
                old.superseded_by_id = Some(entry.id.clone());
                old.expires_at = Some(now.clone());
                old.updated_at.clone_from(&now);
                old.content_blake3 = Some(git::blake3_bytes(
                    markdown::render_entry_block(&old).as_bytes(),
                ));
                Some(old)
            } else {
                None
            };

            for parent_id in &derived_from {
                candidate_edges.push(LineageEdge {
                    from_id: entry.id.clone(),
                    to_id: parent_id.clone(),
                    relation: LineageRelation::DerivedFrom,
                    created_at: now.clone(),
                });
            }

            for ref_id in &source_refs {
                candidate_edges.push(LineageEdge {
                    from_id: ref_id.clone(),
                    to_id: entry.id.clone(),
                    relation: LineageRelation::Grounds,
                    created_at: now.clone(),
                });
            }

            db.validate_lineage_edges(&candidate_edges)?;

            // Plan Markdown updates in memory per touched file.
            let mut planned_by_file: BTreeMap<String, Vec<MemoryEntry>> = BTreeMap::new();
            let mut files_to_render: BTreeSet<String> = BTreeSet::new();
            files_to_render.insert(rel_path.clone());
            if let Some(ref old_entry) = old_entry_opt
                && let Some(ref old_rel) = old_entry.source_file
            {
                files_to_render.insert(old_rel.clone());
            }

            for file_rel in &files_to_render {
                let mut file_entries = db.list_memories_by_file(file_rel)?;
                if let Some(ref old_entry) = old_entry_opt
                    && old_entry.source_file.as_deref() == Some(file_rel.as_str())
                {
                    upsert_entry_in_vec(&mut file_entries, old_entry.clone());
                }
                if file_rel == &rel_path {
                    upsert_entry_in_vec(&mut file_entries, entry.clone());
                }
                planned_by_file.insert(file_rel.clone(), file_entries);
            }

            // Phase 2 (Markdown FIRST — source of truth): atomically write Markdown before SQLite.
            let mut written_files: Vec<VaultFileRecord> = Vec::with_capacity(planned_by_file.len());
            for (file_rel, file_entries) in &planned_by_file {
                let rec = write_planned_markdown_file(
                    &self.root,
                    &cfg,
                    file_rel,
                    file_entries,
                    &now,
                    now_ms,
                )?;
                written_files.push(rec);
            }

            if config_changed {
                write_config_to_disk(&self.config_path(), &cfg)?;
            }

            // Phase 3 (Single Atomic SQLite `BEGIN IMMEDIATE` Commit).
            let mut upsert_memories: Vec<&MemoryEntry> = Vec::with_capacity(2);
            let mut status_updates = Vec::new();
            if let Some(ref old_entry) = old_entry_opt {
                upsert_memories.push(old_entry);
                status_updates.push((
                    old_entry.id.clone(),
                    EntryStatus::Superseded,
                    old_entry.freshness,
                    Some(now.clone()),
                    Some(now.clone()),
                ));
            }
            upsert_memories.push(&entry);

            let event_type = if supersedes.is_some() {
                "supersede"
            } else {
                "save"
            };
            let payload = serde_json::json!({
                "target_id": entry.id,
                "scope": entry.scope.as_str(),
                "project_id": entry.project_id,
                "lane": entry.lane.as_str(),
                "kind": entry.kind.as_str(),
                "role": req.role.as_str(),
                "source_system": req.source_system.as_str(),
                "orchestrator": entry.orchestrator,
                "session_id": entry.session_id,
                "supersedes": entry.supersedes_id,
                "derived_from": derived_from,
                "source_file": entry.source_file,
            });

            let mutation = VaultMutation {
                upsert_memories,
                status_updates,
                lineage_edges: candidate_edges,
                confirmations: Vec::new(),
                vault_files: written_files,
                audit_event: Some((
                    now.clone(),
                    event_type.to_string(),
                    harness.clone(),
                    payload.clone(),
                )),
            };
            if let Some(audit_entry) = db.commit_vault_mutation(&mutation)? {
                append_audit_jsonl_line(&audit_jsonl, &audit_entry, &payload)?;
            }

            // Phase 4 (Derived MOC summaries): update OVERVIEW.md / INDEX.md after commit.
            if let (Some(pid), Some(slug)) = (project_id.as_deref(), project_slug.as_deref()) {
                self.rewrite_project_overview_locked(&db, pid, slug, &now)?;
            }
            let index_path = self.root.join("INDEX.md");
            if config_changed || !index_path.is_file() {
                let rendered_index = render_index_markdown(&cfg, &now);
                git::atomic_write_file(&index_path, rendered_index.as_bytes())?;
            }

            Ok(entry)
        })
    }

    /// Sanitizes and stores an immutable raw evidence receipt under
    /// `inbox/<YYYY-MM>/<ref_id>.json`, indexing it in `evidence_refs`.
    pub fn record_evidence(&self, req: RecordEvidenceRequest) -> Result<EvidenceRef> {
        let harness_label = req
            .actor_harness
            .clone()
            .unwrap_or_else(|| "cli".to_string());
        let clean_content = match sanitize::sanitize_for_write(&req.raw_content) {
            Ok(out) => out.sanitized_text,
            Err(MemolatchError::SanitizeBlocked { violations }) => {
                self.log_security_blocked(&harness_label, "record_evidence", &violations)?;
                return Err(MemolatchError::SanitizeBlocked { violations });
            }
            Err(other) => return Err(other),
        };
        let clean_command = match req.command {
            Some(raw_cmd) => match sanitize::sanitize_for_write(&raw_cmd) {
                Ok(out) => Some(out.sanitized_text),
                Err(MemolatchError::SanitizeBlocked { violations }) => {
                    self.log_security_blocked(
                        &harness_label,
                        "record_evidence_command",
                        &violations,
                    )?;
                    return Err(MemolatchError::SanitizeBlocked { violations });
                }
                Err(other) => return Err(other),
            },
            None => None,
        };

        let now_ms = time::now_utc_ms();
        let created_at = time::format_rfc3339_utc(now_ms);
        let ym = time::year_month_utc(now_ms);
        let ref_id = time::new_ref_id();
        let inbox_path = format!("inbox/{ym}/{ref_id}.json");
        let sha256 = git::sha256_bytes(clean_content.as_bytes());
        let blake3 = git::blake3_bytes(clean_content.as_bytes());
        let byte_len = u64::try_from(clean_content.len()).unwrap_or(u64::MAX);
        let excerpt = build_excerpt(&clean_content, 200);

        let evidence = EvidenceRef {
            ref_id: ref_id.clone(),
            role: req.role,
            source_system: req.source_system,
            project_id: req.project_id,
            actor_harness: req.actor_harness,
            orchestrator: req.orchestrator,
            session_id: req.session_id,
            command: clean_command,
            exit_code: req.exit_code,
            inbox_path: inbox_path.clone(),
            sha256,
            blake3,
            byte_len,
            created_at: created_at.clone(),
            excerpt,
        };

        let receipt = InboxReceiptFile {
            evidence: evidence.clone(),
            content: clean_content,
        };
        let serialized = serde_json::to_string_pretty(&receipt)?;

        self.with_write_lock(|| {
            let abs = resolve_inbox_path(&self.root, &inbox_path)?;
            git::atomic_write_file(&abs, serialized.as_bytes())?;

            let mut db = IndexDb::open_read_write(&self.db_path())?;
            db.insert_evidence_ref(&evidence)?;

            let payload = serde_json::json!({
                "target_id": evidence.ref_id,
                "inbox_path": evidence.inbox_path,
                "sha256": evidence.sha256,
                "project_id": evidence.project_id,
                "orchestrator": evidence.orchestrator,
                "session_id": evidence.session_id,
            });
            append_audit_mirrored(
                &mut db,
                &self.audit_jsonl_path(),
                &created_at,
                "record_evidence",
                &harness_label,
                &payload,
            )?;
            Ok(evidence)
        })
    }

    /// Reads an immutable `inbox/` evidence receipt and its raw sanitized
    /// content using a strict read-only DB handle and `ensure_within_root`
    /// confinement strictly scoped to `<vault>/inbox`.
    pub fn read_ref(&self, ref_id: &str) -> Result<(EvidenceRef, String)> {
        if ref_id.is_empty()
            || ref_id.contains('/')
            || ref_id.contains('\\')
            || ref_id.contains("..")
            || ref_id.contains('\0')
        {
            return Err(MemolatchError::PathTraversal(format!(
                "invalid evidence ref_id '{ref_id}'"
            )));
        }

        let ro = IndexDb::open_read_only(&self.db_path())?;
        let evidence = ro.get_evidence_ref(ref_id)?.ok_or_else(|| {
            MemolatchError::NotFound(format!("evidence ref '{ref_id}' not found"))
        })?;

        let abs = resolve_inbox_path(&self.root, &evidence.inbox_path)?;
        let raw = read_bounded_string(&abs, MAX_VAULT_FILE_BYTES)?;
        if let Ok(parsed) = serde_json::from_str::<InboxReceiptFile>(&raw) {
            Ok((evidence, parsed.content))
        } else {
            Ok((evidence, raw))
        }
    }

    /// Confirms an existing memory entry, tracking distinct `(entry_id, session_id)`
    /// confirmations in `entry_confirmations` so repeated confirmations from the
    /// same session are idempotent and CANNOT bypass cross-session promotion.
    ///
    /// Promotes Lane C advisories to `EntryKind::Lesson` /
    /// `TrustTier::AgentConfirmed` once confirmed across `>= confirm_sessions_required`
    /// distinct sessions (or explicitly by a human).
    pub fn confirm(
        &self,
        entry_id: &str,
        harness: &str,
        session_id: Option<&str>,
    ) -> Result<MemoryEntry> {
        if let Some(sid) = session_id {
            validate_session_id_chars(sid)?;
        }
        let now_ms = time::now_utc_ms();
        let now = time::format_rfc3339_utc(now_ms);
        let norm_session = normalize_confirm_session_id(harness, session_id);
        validate_session_id_chars(&norm_session)?;
        let human_confirmed = matches!(
            harness.trim().to_ascii_lowercase().as_str(),
            "user" | "human" | "obsidian"
        );

        self.with_write_lock(|| {
            self.ensure_index_schema_current_locked()?;
            let cfg =
                load_config_from_disk(&self.config_path()).unwrap_or_else(|_| self.config.clone());
            let mut db = IndexDb::open_read_write(&self.db_path())?;
            let mut entry = db.get_memory(entry_id)?.ok_or_else(|| {
                MemolatchError::NotFound(format!("memory entry '{entry_id}' not found"))
            })?;

            let (already_in_db, db_sessions) =
                db.check_session_confirmation(entry_id, &norm_session)?;

            let mut distinct_sessions: BTreeSet<String> = db_sessions.into_iter().collect();
            for existing in &entry.confirmed_sessions {
                let trimmed = existing.trim();
                if !trimmed.is_empty() {
                    distinct_sessions.insert(trimmed.to_string());
                }
            }

            let already_confirmed = already_in_db || distinct_sessions.contains(&norm_session);
            let will_newly_promote = entry.lane == Lane::C
                && entry.trust_tier != TrustTier::AgentConfirmed
                && (human_confirmed
                    || (!already_confirmed
                        && distinct_sessions.len().saturating_add(1)
                            >= cfg.confirm_sessions_required.max(1)));

            // Idempotent no-op when the same session confirms again and no promotion occurs.
            if already_confirmed && !will_newly_promote {
                return Ok(entry);
            }

            distinct_sessions.insert(norm_session.clone());
            let new_count = u64::try_from(distinct_sessions.len().max(1)).unwrap_or(1);
            let promote = entry.lane == Lane::C
                && (human_confirmed
                    || distinct_sessions.len() >= cfg.confirm_sessions_required.max(1));

            entry.confirmed_sessions = distinct_sessions.into_iter().collect();
            if promote {
                entry.trust_tier = TrustTier::AgentConfirmed;
                if entry.kind == EntryKind::Advisory {
                    entry.kind = EntryKind::Lesson;
                }
                entry.expires_at = None;
            }
            entry.updated_at.clone_from(&now);
            entry.verified_at = Some(now.clone());
            entry.content_blake3 = Some(git::blake3_bytes(
                markdown::render_entry_block(&entry).as_bytes(),
            ));

            // Markdown FIRST: write updated Markdown before committing SQLite.
            let mut written_files = Vec::new();
            if let Some(ref rel) = entry.source_file {
                let mut file_entries = db.list_memories_by_file(rel)?;
                upsert_entry_in_vec(&mut file_entries, entry.clone());
                let rec = write_planned_markdown_file(
                    &self.root,
                    &cfg,
                    rel,
                    &file_entries,
                    &now,
                    now_ms,
                )?;
                written_files.push(rec);
            }

            let payload = serde_json::json!({
                "target_id": entry.id,
                "confirm_count": new_count,
                "promoted": promote,
                "session_id": session_id,
                "normalized_session_id": norm_session,
            });
            let mutation = VaultMutation {
                upsert_memories: vec![&entry],
                status_updates: Vec::new(),
                lineage_edges: Vec::new(),
                confirmations: vec![(entry.id.clone(), norm_session, now.clone())],
                vault_files: written_files,
                audit_event: Some((
                    now.clone(),
                    "confirm".to_string(),
                    harness.to_string(),
                    payload.clone(),
                )),
            };
            if let Some(audit_entry) = db.commit_vault_mutation(&mutation)? {
                append_audit_jsonl_line(&self.audit_jsonl_path(), &audit_entry, &payload)?;
            }

            if let (Some(pid), Some(slug)) =
                (entry.project_id.as_deref(), entry.project_slug.as_deref())
            {
                self.rewrite_project_overview_locked(&db, pid, slug, &now)?;
            }

            Ok(entry)
        })
    }

    /// Convenience wrapper around [`Self::save`] that sets `req.supersedes = Some(old_id)`.
    pub fn supersede(&self, old_id: &str, mut req: SaveRequest) -> Result<MemoryEntry> {
        req.supersedes = Some(old_id.to_string());
        self.save(req)
    }

    /// Finds active Lane A entries anchored to `file_path` and/or `commit_sha`,
    /// marks them and all transitive `grounds`/`derived_from` dependents `STALE`
    /// (writing Markdown badges first, then committing SQLite atomically), and
    /// returns the affected entry IDs.
    pub fn invalidate(
        &self,
        project_dir: Option<&Path>,
        file_path: Option<&str>,
        commit_sha: Option<&str>,
        harness: &str,
    ) -> Result<Vec<String>> {
        if file_path.is_none() && commit_sha.is_none() {
            return Err(MemolatchError::InvalidInput(
                "invalidate requires at least one of file_path or commit_sha".to_string(),
            ));
        }

        let project = project_dir.map(git::resolve_project).transpose()?;
        let norm_file = file_path.map(normalize_rel_path);
        let norm_sha = commit_sha.map(|s| s.trim().to_ascii_lowercase());
        let now_ms = time::now_utc_ms();
        let now = time::format_rfc3339_utc(now_ms);

        self.with_write_lock(|| {
            self.ensure_index_schema_current_locked()?;
            let cfg =
                load_config_from_disk(&self.config_path()).unwrap_or_else(|_| self.config.clone());
            let mut db = IndexDb::open_read_write(&self.db_path())?;
            let scope_filter = if project.is_some() {
                Some(Scope::Project)
            } else {
                None
            };
            let active = db.list_active_memories(
                scope_filter,
                project.as_ref().map(|p| p.project_id.as_str()),
            )?;

            let mut root_ids: Vec<String> = Vec::new();
            for entry in &active {
                if entry.lane != Lane::A {
                    continue;
                }
                let file_match = norm_file.as_deref().is_none_or(|target| {
                    entry
                        .anchors
                        .iter()
                        .any(|a| normalize_rel_path(&a.path) == target)
                });
                let commit_match = norm_sha.as_deref().is_none_or(|sha| {
                    let head_matches = entry
                        .worktree_head_sha
                        .as_deref()
                        .is_some_and(|h| h.to_ascii_lowercase().starts_with(sha));
                    let anchor_matches = entry.anchors.iter().any(|a| {
                        a.commit
                            .as_deref()
                            .is_some_and(|c| c.to_ascii_lowercase().starts_with(sha))
                    });
                    head_matches || anchor_matches
                });
                if file_match && commit_match {
                    root_ids.push(entry.id.clone());
                }
            }

            if root_ids.is_empty() {
                return Ok(Vec::new());
            }

            // Phase 1 (Read-Only): compute transitive `grounds`/`derived_from` dependents.
            let mut affected_ids: BTreeSet<String> = BTreeSet::new();
            for root in &root_ids {
                affected_ids.insert(root.clone());
                for desc in db.get_descendants_recursive(root)? {
                    affected_ids.insert(desc);
                }
            }

            let mut updated_entries: Vec<MemoryEntry> = Vec::new();
            let mut marked: Vec<String> = Vec::new();
            let mut touched_files: BTreeSet<String> = BTreeSet::new();
            let mut touched_projects: BTreeMap<String, String> = BTreeMap::new();

            for id in &affected_ids {
                if let Some(mut entry) = db.get_memory(id)?
                    && entry.status == EntryStatus::Active
                    && entry.freshness == Freshness::Fresh
                {
                    entry.freshness = Freshness::Stale;
                    entry.updated_at.clone_from(&now);
                    entry.content_blake3 = Some(git::blake3_bytes(
                        markdown::render_entry_block(&entry).as_bytes(),
                    ));
                    marked.push(entry.id.clone());
                    if let Some(ref rel) = entry.source_file {
                        touched_files.insert(rel.clone());
                    }
                    if let (Some(pid), Some(slug)) =
                        (entry.project_id.clone(), entry.project_slug.clone())
                    {
                        touched_projects.insert(pid, slug);
                    }
                    updated_entries.push(entry);
                }
            }

            if marked.is_empty() {
                return Ok(Vec::new());
            }

            let reason = match (&norm_file, &norm_sha) {
                (Some(f), Some(c)) => format!("invalidated file '{f}' at commit '{c}'"),
                (Some(f), None) => format!("invalidated file '{f}'"),
                (None, Some(c)) => format!("invalidated commit '{c}'"),
                (None, None) => "invalidated".to_string(),
            };

            // Phase 2 (Markdown FIRST): update freshness badges on disk before committing SQLite.
            let mut written_files: Vec<VaultFileRecord> = Vec::with_capacity(touched_files.len());
            for rel in &touched_files {
                let mut file_entries = db.list_memories_by_file(rel)?;
                for updated in &updated_entries {
                    if updated.source_file.as_deref() == Some(rel.as_str()) {
                        upsert_entry_in_vec(&mut file_entries, updated.clone());
                    }
                }
                let rec = write_planned_markdown_file(
                    &self.root,
                    &cfg,
                    rel,
                    &file_entries,
                    &now,
                    now_ms,
                )?;
                written_files.push(rec);
            }

            // Phase 3 (Single Atomic SQLite `BEGIN IMMEDIATE` Commit).
            let cascade_payload = serde_json::json!({
                "target_id": root_ids.first().cloned().unwrap_or_default(),
                "root_ids": root_ids,
                "marked_stale": marked,
                "reason": reason,
            });
            let mutation = VaultMutation {
                upsert_memories: updated_entries.iter().collect(),
                status_updates: Vec::new(),
                lineage_edges: Vec::new(),
                confirmations: Vec::new(),
                vault_files: written_files,
                audit_event: Some((
                    now.clone(),
                    "stale_cascade".to_string(),
                    harness.to_string(),
                    cascade_payload.clone(),
                )),
            };
            if let Some(audit_entry) = db.commit_vault_mutation(&mutation)? {
                append_audit_jsonl_line(&self.audit_jsonl_path(), &audit_entry, &cascade_payload)?;
            }

            for (pid, slug) in &touched_projects {
                self.rewrite_project_overview_locked(&db, pid, slug, &now)?;
            }

            Ok(marked)
        })
    }

    // -------------------------------------------------------------------------
    // Read-Only Recall, Prompt-Cache-Safe Context, Status, Rebuild, Doctor
    // -------------------------------------------------------------------------

    /// Executes read-only multi-signal FTS5 recall with read-time
    /// worktree-scoped freshness overlay (never mutates SQLite when another
    /// branch/worktree has a different file hash).
    ///
    /// Runs strict `AND` matching first; only falls back to stopword-filtered
    /// `OR` matching when the post-worktree-staleness/TTL-filtered `AND` result
    /// set is empty.
    pub fn recall(&self, query: &RecallQuery, repo_dir: Option<&Path>) -> Result<Vec<RecallHit>> {
        if query.limit == 0 {
            return Ok(Vec::new());
        }
        self.sync_dirty_markdown()?;

        let project = repo_dir.map(git::resolve_project).transpose()?;
        let mut effective_query = query.clone();
        if effective_query.project_id.is_none() {
            effective_query.project_id = project.as_ref().map(|p| p.project_id.clone());
        }

        // Fetch extra candidates from SQLite before read-time worktree staleness
        // filtering so stale hits do not prematurely crowd out fresh ones.
        let mut db_query = effective_query.clone();
        db_query.limit = effective_query.limit.saturating_mul(4).clamp(64, 256);

        let ro = IndexDb::open_read_only(&self.db_path())?;
        let now_ms = time::now_utc_ms();
        let mut hash_cache: HashMap<String, Option<String>> = HashMap::new();

        if effective_query.query.trim().is_empty() {
            let raw_hits = ro.search_fts(&db_query)?;
            return Ok(apply_worktree_overlay_and_filter(
                raw_hits,
                repo_dir,
                &effective_query,
                now_ms,
                &mut hash_cache,
            ));
        }

        let and_raw = ro.search_fts_mode(&db_query, FtsQueryMode::And)?;
        let and_hits = apply_worktree_overlay_and_filter(
            and_raw,
            repo_dir,
            &effective_query,
            now_ms,
            &mut hash_cache,
        );
        if !and_hits.is_empty() {
            return Ok(and_hits);
        }

        let or_raw = ro.search_fts_mode(&db_query, FtsQueryMode::Or)?;
        Ok(apply_worktree_overlay_and_filter(
            or_raw,
            repo_dir,
            &effective_query,
            now_ms,
            &mut hash_cache,
        ))
    }

    /// Builds a deterministic, prompt-cache-safe L0/L1 session context bundle
    /// within `max_tokens` (strictly read-only on a clean vault).
    ///
    /// Preserves `created_at ASC` ordering within each section for prompt-cache
    /// prefix stability while allocating deterministic per-section token quotas
    /// with unused-budget spillover so large global rule sets cannot starve
    /// project decisions, Lane A facts, or Lane C lessons.
    pub fn context(
        &self,
        repo_dir: Option<&Path>,
        max_tokens: Option<usize>,
    ) -> Result<ContextBundle> {
        self.sync_dirty_markdown()?;

        let cfg =
            load_config_from_disk(&self.config_path()).unwrap_or_else(|_| self.config.clone());
        let budget = max_tokens.unwrap_or(cfg.max_context_tokens);

        let project = repo_dir.map(git::resolve_project).transpose()?;
        let ro = IndexDb::open_read_only(&self.db_path())?;

        let mut global_active = ro.list_active_memories(Some(Scope::Global), None)?;
        let mut project_active = if let Some(ref proj) = project {
            ro.list_active_memories(Some(Scope::Project), Some(&proj.project_id))?
        } else {
            Vec::new()
        };

        // Stable append-only prefix ordering (`created_at ASC, id ASC`) keeps
        // LLM prompt prefix caches warm across turns and identical across rebuilds.
        let stable_cmp = |a: &MemoryEntry, b: &MemoryEntry| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.id.cmp(&b.id))
        };
        global_active.sort_by(stable_cmp);
        project_active.sort_by(stable_cmp);

        let now_ms = time::now_utc_ms();

        let all_global_rules: Vec<MemoryEntry> = global_active
            .iter()
            .filter(|e| e.lane == Lane::B && !is_entry_expired(e, now_ms))
            .cloned()
            .collect();
        let all_global_lessons: Vec<MemoryEntry> = global_active
            .iter()
            .filter(|e| {
                e.lane == Lane::C
                    && (e.trust_tier == TrustTier::AgentConfirmed || e.kind == EntryKind::Lesson)
                    && !is_entry_expired(e, now_ms)
            })
            .cloned()
            .collect();

        let mut hash_cache: HashMap<String, Option<String>> = HashMap::new();
        let mut all_project_decisions: Vec<(MemoryEntry, Freshness, Option<String>)> = Vec::new();
        for entry in project_active.iter().filter(|e| e.lane == Lane::B) {
            let (eff, note) =
                evaluate_effective_freshness(entry, repo_dir, now_ms, &mut hash_cache);
            if eff != Freshness::Expired {
                all_project_decisions.push((entry.clone(), eff, note));
            }
        }

        let mut fresh_facts: Vec<(MemoryEntry, Freshness, Option<String>)> = Vec::new();
        let mut stale_facts: Vec<(MemoryEntry, Freshness, Option<String>)> = Vec::new();
        for entry in project_active.iter().filter(|e| e.lane == Lane::A) {
            let (eff, note) =
                evaluate_effective_freshness(entry, repo_dir, now_ms, &mut hash_cache);
            if eff == Freshness::Fresh {
                fresh_facts.push((entry.clone(), eff, note));
            } else if eff == Freshness::Stale {
                stale_facts.push((entry.clone(), eff, note));
            }
        }
        let mut all_project_facts = fresh_facts;
        all_project_facts.extend(stale_facts);

        let mut all_project_advisories: Vec<MemoryEntry> = project_active
            .iter()
            .filter(|e| e.lane == Lane::C && !is_entry_expired(e, now_ms))
            .cloned()
            .collect();
        all_project_advisories.sort_by(|a, b| {
            let rank = |e: &MemoryEntry| {
                u8::from(
                    !(e.trust_tier == TrustTier::AgentConfirmed || e.kind == EntryKind::Lesson),
                )
            };
            rank(a)
                .cmp(&rank(b))
                .then_with(|| a.created_at.cmp(&b.created_at))
                .then_with(|| a.id.cmp(&b.id))
        });

        let mut rendered = String::with_capacity(1024);
        rendered.push_str("# MemoLatch Context\n");
        if let Some(ref proj) = project {
            let raw_slug = cfg
                .projects
                .get(&proj.project_id)
                .map_or(proj.slug.as_str(), String::as_str);
            let safe_slug = sanitize_context_inline(raw_slug);
            let _ = write!(rendered, "\nProject: `{safe_slug}` (`{}`)", proj.project_id);
            if let Some(ref branch) = proj.worktree_branch {
                let safe_branch = sanitize_context_inline(branch);
                let _ = write!(rendered, " · branch `{safe_branch}`");
            }
            rendered.push('\n');
        }

        // Per-section quota weights (sum = 100 when all groups are active):
        // Global Rules 25%, Project Decisions 30%, Project Facts 25%,
        // Lessons/Advisories 20% (split 8%/12% when both global & project exist).
        let (global_lessons_weight, project_advisories_weight) = match (
            !all_global_lessons.is_empty(),
            !all_project_advisories.is_empty(),
        ) {
            (true, true) => (8usize, 12usize),
            (true, false) => (20usize, 0usize),
            (false, true) => (0usize, 20usize),
            (false, false) => (0usize, 0usize),
        };

        let global_rules_lines: Vec<String> = all_global_rules
            .iter()
            .map(|e| {
                format!(
                    "- **{}**: {}\n",
                    single_line(&e.title),
                    compact_body(&e.body)
                )
            })
            .collect();
        let global_lessons_lines: Vec<String> = all_global_lessons
            .iter()
            .map(|e| {
                format!(
                    "- **{}**: {}\n",
                    single_line(&e.title),
                    compact_body(&e.body)
                )
            })
            .collect();
        let (project_decision_entries, project_decision_lines): (Vec<MemoryEntry>, Vec<String>) =
            all_project_decisions
                .into_iter()
                .map(|(entry, eff, note)| {
                    let line = if eff == Freshness::Stale {
                        let badge = note.as_deref().unwrap_or("STALE");
                        format!(
                            "- [{badge}] **{}**: {}\n",
                            single_line(&entry.title),
                            compact_body(&entry.body)
                        )
                    } else {
                        format!(
                            "- **{}**: {}\n",
                            single_line(&entry.title),
                            compact_body(&entry.body)
                        )
                    };
                    (entry, line)
                })
                .unzip();
        let (project_fact_entries, project_fact_lines): (Vec<MemoryEntry>, Vec<String>) =
            all_project_facts
                .into_iter()
                .map(|(entry, eff, note)| {
                    let badge = match (eff, note.as_deref()) {
                        (_, Some(n)) => format!("[{n}]"),
                        (Freshness::Stale, None) => "[STALE]".to_string(),
                        _ => "[FRESH]".to_string(),
                    };
                    let line = format!(
                        "- {badge} **{}**: {}\n",
                        single_line(&entry.title),
                        compact_body(&entry.body)
                    );
                    (entry, line)
                })
                .unzip();
        let project_advisory_lines: Vec<String> = all_project_advisories
            .iter()
            .map(|e| {
                let tag =
                    if e.trust_tier == TrustTier::AgentConfirmed || e.kind == EntryKind::Lesson {
                        "[confirmed]"
                    } else {
                        "[advisory]"
                    };
                format!(
                    "- {tag} **{}**: {}\n",
                    single_line(&e.title),
                    compact_body(&e.body)
                )
            })
            .collect();

        let mut plans = [
            ContextSectionPlan::new(
                "\n## Global Rules & Preferences\n",
                25,
                all_global_rules,
                global_rules_lines,
            ),
            ContextSectionPlan::new(
                "\n## Global Confirmed Lessons\n",
                global_lessons_weight,
                all_global_lessons,
                global_lessons_lines,
            ),
            ContextSectionPlan::new(
                "\n## Project Decisions\n",
                30,
                project_decision_entries,
                project_decision_lines,
            ),
            ContextSectionPlan::new(
                "\n## Project Facts (Lane A)\n",
                25,
                project_fact_entries,
                project_fact_lines,
            ),
            ContextSectionPlan::new(
                "\n## Project Lessons & Advisories (Lane C)\n",
                project_advisories_weight,
                all_project_advisories,
                project_advisory_lines,
            ),
        ];

        let omitted = allocate_context_sections(&mut plans, rendered.len(), budget);

        for plan in &plans {
            if plan.taken > 0 {
                rendered.push_str(plan.header);
                for line in &plan.lines[..plan.taken] {
                    rendered.push_str(line);
                }
            }
        }
        let budget_bytes = budget.saturating_mul(4);
        if omitted > 0 {
            let footer = format!("\n(+{omitted} omitted; run memolatch recall \"<query>\")\n");
            if rendered.len().saturating_add(footer.len()) <= budget_bytes {
                rendered.push_str(&footer);
            }
        }

        let [
            global_rules_plan,
            global_lessons_plan,
            project_decisions_plan,
            project_facts_plan,
            project_advisories_plan,
        ] = plans;
        let global_rules = global_rules_plan.into_included_entries();
        let global_lessons = global_lessons_plan.into_included_entries();
        let project_decisions = project_decisions_plan.into_included_entries();
        let project_facts = project_facts_plan.into_included_entries();
        let project_advisories = project_advisories_plan.into_included_entries();

        let estimated_tokens = markdown::estimate_tokens(&rendered);
        let content_blake3 = git::blake3_bytes(rendered.as_bytes());

        Ok(ContextBundle {
            vault_path: self.root.clone(),
            project,
            global_rules,
            global_lessons,
            project_decisions,
            project_facts,
            project_advisories,
            rendered_markdown: rendered,
            estimated_tokens,
            content_blake3,
        })
    }

    /// Computes a read-only health and entry-count snapshot for `memolatch status`.
    pub fn status(&self, repo_dir: Option<&Path>) -> Result<VaultStatus> {
        self.sync_dirty_markdown()?;

        let cfg =
            load_config_from_disk(&self.config_path()).unwrap_or_else(|_| self.config.clone());
        let project = repo_dir.map(git::resolve_project).transpose()?;
        let ro = IndexDb::open_read_only(&self.db_path())?;
        let counts = ro.compute_detailed_counts(project.as_ref().map(|p| p.project_id.as_str()))?;
        let (audit_ledger_entries, audit_chain_valid) = ro.verify_audit_chain()?;

        let mut harnesses: BTreeSet<HarnessId> = cfg.connected_harnesses.into_iter().collect();
        for hs in ro.list_harness_states()? {
            if let Ok(hid) = hs.harness_id.parse::<HarnessId>() {
                harnesses.insert(hid);
            }
        }

        Ok(VaultStatus {
            vault_path: self.root.clone(),
            schema_version: ro.schema_version().unwrap_or(SCHEMA_VERSION),
            project,
            total_entries: counts.total_entries,
            active_entries: counts.active_entries,
            fresh_count: counts.fresh_count,
            stale_count: counts.stale_count,
            expired_count: counts.expired_count,
            lane_a_count: counts.lane_a_count,
            lane_b_count: counts.lane_b_count,
            lane_c_confirmed_count: counts.lane_c_confirmed_count,
            lane_c_advisory_count: counts.lane_c_advisory_count,
            superseded_count: counts.superseded_count,
            evidence_ref_count: counts.evidence_ref_count,
            audit_ledger_entries,
            audit_chain_valid,
            project_count: counts.distinct_projects.max(cfg.projects.len()),
            connected_harnesses: harnesses.into_iter().collect(),
        })
    }

    /// Deterministically wipes and rebuilds `.latch/index.sqlite` from all
    /// Markdown files in `global/` and `projects/`, immutable `inbox/` JSON
    /// receipts, and `.latch/audit.jsonl`.
    ///
    /// Deleting `.latch/index.sqlite` and calling `rebuild()` loses zero data
    /// and yields bit-identical `context()` and `recall()` outputs.
    pub fn rebuild(&self) -> Result<usize> {
        self.with_write_lock(|| self.rebuild_locked().map(|(entries, _files)| entries))
    }

    fn needs_full_rebuild_locked(&self) -> bool {
        let db_path = self.db_path();
        db_path.is_file()
            && IndexDb::open_read_only(&db_path)
                .is_ok_and(|ro| ro.needs_full_rebuild().unwrap_or(true))
    }

    fn ensure_index_schema_current_locked(&self) -> Result<()> {
        if self.needs_full_rebuild_locked() {
            let _ = self.rebuild_locked()?;
        }
        Ok(())
    }

    fn rebuild_locked(&self) -> Result<(usize, usize)> {
        let cfg =
            load_config_from_disk(&self.config_path()).unwrap_or_else(|_| self.config.clone());
        let mut db = IndexDb::open_read_write(&self.db_path())?;
        db.mark_needs_full_rebuild()?;
        db.clear_derived_tables()?;

        // 1. Restore SHA-256 audit_ledger from `.latch/audit.jsonl` if needed,
        //    capturing historical `derived_from` edges and `confirm` session records.
        let mut audit_derived_edges: Vec<LineageEdge> = Vec::new();
        let mut audit_confirmations: Vec<(String, String, String)> = Vec::new();
        replay_audit_jsonl_into_db(
            &mut db,
            &self.audit_jsonl_path(),
            &mut audit_derived_edges,
            &mut audit_confirmations,
        )?;

        // 2. Restore immutable evidence receipts from `inbox/`.
        for top in ["global", "projects", "inbox"] {
            reject_symlink(&self.root.join(top), top)?;
        }
        let inbox_dir = self.root.join("inbox");
        if inbox_dir.is_dir() {
            let mut inbox_files: Vec<PathBuf> = WalkDir::new(&inbox_dir)
                .follow_links(false)
                .into_iter()
                .filter_map(std::result::Result::ok)
                .filter(|e| e.file_type().is_file())
                .map(walkdir::DirEntry::into_path)
                .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
                .collect();
            inbox_files.sort();
            for path in inbox_files {
                git::ensure_within_root(&inbox_dir, &path)?;
                let raw = read_bounded_string(&path, MAX_VAULT_FILE_BYTES)?;
                if let Ok(receipt) = serde_json::from_str::<InboxReceiptFile>(&raw) {
                    // Reject receipts whose `inbox_path` escapes `<vault>/inbox`.
                    if resolve_inbox_path(&self.root, &receipt.evidence.inbox_path).is_err() {
                        continue;
                    }
                    db.insert_evidence_ref(&receipt.evidence)?;
                }
            }
        }

        // 3. Re-index all entry Markdown files under `global/` and `projects/`.
        let md_files = discover_entry_markdown_files(&self.root);
        let now_ms = time::now_utc_ms();

        let mut all_entries: Vec<MemoryEntry> = Vec::new();
        let mut edges_to_restore: Vec<LineageEdge> = Vec::new();

        for (rel, abs) in &md_files {
            git::ensure_within_root(&self.root, abs)?;
            let bytes = read_bounded_bytes(abs, MAX_VAULT_FILE_BYTES)?;
            let content = String::from_utf8(bytes.clone()).map_err(|err| {
                MemolatchError::Serialization(format!(
                    "vault Markdown file '{rel}' is not valid UTF-8: {err}"
                ))
            })?;
            let parsed = markdown::parse_vault_markdown(&content)?;
            let (scope, project_id, project_slug, file_kind, _, _) =
                infer_file_context(rel, &parsed.frontmatter, &cfg);

            // Deterministic timestamp for untagged freehand sections so consecutive
            // rebuild() calls produce byte-identical output without mutating disk.
            let file_meta = fs::metadata(abs)?;
            let deterministic_ts = parsed
                .frontmatter
                .get_str("updated_at")
                .filter(|ts| time::parse_rfc3339_utc(ts).is_ok())
                .map_or_else(
                    || time::format_rfc3339_utc(file_mtime_ns(&file_meta) / 1_000_000),
                    ToString::to_string,
                );
            let mut freehand_occurrences: HashMap<String, usize> = HashMap::new();

            for section in parsed.sections {
                match section {
                    ParsedSection::Entry(block) => {
                        let mut entry = block.into_memory_entry(
                            scope,
                            project_id.clone(),
                            project_slug.clone(),
                            Some(rel.clone()),
                        );
                        let norm_title = single_line(&entry.title);
                        let Ok(clean_title) = sanitize::sanitize_for_write(&norm_title) else {
                            continue;
                        };
                        let Ok(clean_body) = sanitize::sanitize_for_write(&entry.body) else {
                            continue;
                        };
                        let mut dirty_entry = clean_title.redacted_count > 0
                            || clean_title.stripped_count > 0
                            || clean_title.sanitized_text != entry.title
                            || clean_body.redacted_count > 0
                            || clean_body.stripped_count > 0;
                        if dirty_entry {
                            entry.title = clean_title.sanitized_text;
                            entry.body = clean_body.sanitized_text;
                            entry.wikilinks = markdown::extract_wikilinks(&format!(
                                "{}\n{}",
                                entry.title, entry.body
                            ));
                        }

                        let mut tags_ok = true;
                        let mut clean_tags: Vec<String> = Vec::with_capacity(entry.tags.len());
                        for raw_tag in &entry.tags {
                            if let Ok(out) = sanitize::sanitize_for_write(raw_tag) {
                                if out.redacted_count > 0 || out.stripped_count > 0 {
                                    dirty_entry = true;
                                }
                                clean_tags.push(out.sanitized_text);
                            } else {
                                tags_ok = false;
                                break;
                            }
                        }
                        if !tags_ok {
                            continue;
                        }
                        entry.tags = clean_tags;

                        let mut anchors_ok = true;
                        for anchor in &mut entry.anchors {
                            if let Ok(out) = sanitize::sanitize_for_write(&anchor.path) {
                                if out.redacted_count > 0 || out.stripped_count > 0 {
                                    dirty_entry = true;
                                }
                                anchor.path = out.sanitized_text;
                            } else {
                                anchors_ok = false;
                                break;
                            }
                        }
                        if !anchors_ok {
                            continue;
                        }
                        if dirty_entry {
                            entry.content_blake3 = Some(git::blake3_bytes(
                                markdown::render_entry_block(&entry).as_bytes(),
                            ));
                        }
                        if let Some(ref sup) = entry.supersedes_id {
                            edges_to_restore.push(LineageEdge {
                                from_id: entry.id.clone(),
                                to_id: sup.clone(),
                                relation: LineageRelation::Supersedes,
                                created_at: entry.created_at.clone(),
                            });
                        }
                        for ev_id in &entry.evidence_refs {
                            edges_to_restore.push(LineageEdge {
                                from_id: ev_id.clone(),
                                to_id: entry.id.clone(),
                                relation: LineageRelation::Grounds,
                                created_at: entry.created_at.clone(),
                            });
                        }
                        all_entries.push(entry);
                    }
                    ParsedSection::HumanFreehand { title, body } => {
                        let norm_title = single_line(&title);
                        let Ok(clean_title_out) = sanitize::sanitize_for_write(&norm_title) else {
                            // Quarantine/skip blocked freehand injection without mutating Markdown.
                            continue;
                        };
                        let Ok(clean_body_out) = sanitize::sanitize_for_write(&body) else {
                            continue;
                        };
                        let clean_title = clean_title_out.sanitized_text;
                        let clean_body = clean_body_out.sanitized_text;
                        let occ = freehand_occurrences.entry(clean_title.clone()).or_insert(0);
                        let occurrence_index = *occ;
                        *occ = occ.saturating_add(1);

                        let stable_id =
                            deterministic_freehand_id(rel, &clean_title, occurrence_index);
                        let kind = if file_kind == "preferences" {
                            EntryKind::Preference
                        } else {
                            EntryKind::Decision
                        };
                        let wikilinks =
                            markdown::extract_wikilinks(&format!("{clean_title}\n{clean_body}"));
                        let mut entry = MemoryEntry {
                            id: stable_id,
                            lane: Lane::B,
                            kind,
                            scope,
                            project_id: project_id.clone(),
                            project_slug: project_slug.clone(),
                            title: clean_title,
                            body: clean_body,
                            tags: Vec::new(),
                            wikilinks,
                            trust_tier: TrustTier::HumanVerified,
                            status: EntryStatus::Active,
                            freshness: Freshness::Fresh,
                            source_system: SourceSystem::Obsidian,
                            actor_harness: Some("obsidian".to_string()),
                            orchestrator: None,
                            session_id: None,
                            worktree_branch: None,
                            worktree_head_sha: None,
                            anchors: Vec::new(),
                            evidence_refs: Vec::new(),
                            supersedes_id: None,
                            superseded_by_id: None,
                            confirmed_sessions: Vec::new(),
                            ttl_seconds: None,
                            created_at: deterministic_ts.clone(),
                            updated_at: deterministic_ts.clone(),
                            verified_at: Some(deterministic_ts.clone()),
                            expires_at: None,
                            source_file: Some(rel.clone()),
                            content_blake3: None,
                        };
                        entry.content_blake3 = Some(git::blake3_bytes(
                            markdown::render_entry_block(&entry).as_bytes(),
                        ));
                        all_entries.push(entry);
                    }
                }
            }

            record_vault_file_stat(&mut db, abs, rel, &bytes, now_ms)?;
        }

        let count = db.upsert_memories_batch(&all_entries)?;

        if !audit_confirmations.is_empty() {
            let confirm_mutation = VaultMutation {
                confirmations: audit_confirmations,
                ..VaultMutation::default()
            };
            let _ = db.commit_vault_mutation(&confirm_mutation);
        }

        edges_to_restore.extend(audit_derived_edges);
        for edge in &edges_to_restore {
            let _ = db.add_lineage_edge(edge);
        }

        db.clear_needs_full_rebuild()?;
        Ok((count, md_files.len()))
    }

    /// Runs `memolatch doctor`'s live storage integrity check: verifies the
    /// SHA-256 `audit_ledger` hash chain and performs a dual-connection WAL
    /// read/write smoke probe.
    ///
    /// Returns `(audit_entry_count, audit_chain_valid, wal_rw_probe_ok)`.
    pub fn verify_wal_and_audit(&self) -> Result<(usize, bool, bool)> {
        let db_path = self.db_path();
        let (audit_count, audit_valid) = {
            let ro = IndexDb::open_read_only(&db_path)?;
            ro.verify_audit_chain()?
        };

        let wal_ok = self.with_write_lock(|| {
            let mut rw = IndexDb::open_read_write(&db_path)?;
            let ro = IndexDb::open_read_only(&db_path)?;

            let journal_mode: String =
                rw.connection()
                    .query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
            let probe_val = time::now_utc_ms().to_string();
            rw.set_meta("last_doctor_probe_ms", &probe_val)?;
            let seen = ro.get_meta("last_doctor_probe_ms")?;

            Ok(journal_mode.eq_ignore_ascii_case("wal")
                && seen.as_deref() == Some(probe_val.as_str()))
        })?;

        Ok((audit_count, audit_valid, wal_ok))
    }

    // -------------------------------------------------------------------------
    // Internal locked helpers
    // -------------------------------------------------------------------------

    fn log_security_blocked(
        &self,
        harness: &str,
        stage: &str,
        violations: &[crate::types::SanitizeViolation],
    ) -> Result<()> {
        let rule_ids: Vec<&str> = violations.iter().map(|v| v.rule_id.as_str()).collect();
        let categories: Vec<crate::types::SanitizeCategory> =
            violations.iter().map(|v| v.category).collect();
        let now = time::now_rfc3339_utc();
        let payload = serde_json::json!({
            "target_id": stage,
            "stage": stage,
            "rule_ids": rule_ids,
            "categories": categories,
            "violation_count": violations.len(),
        });
        self.with_write_lock(|| {
            let mut db = IndexDb::open_read_write(&self.db_path())?;
            append_audit_mirrored(
                &mut db,
                &self.audit_jsonl_path(),
                &now,
                "security_blocked",
                harness,
                &payload,
            )?;
            Ok(())
        })
    }

    fn rewrite_project_overview_locked(
        &self,
        db: &IndexDb,
        project_id: &str,
        slug: &str,
        now: &str,
    ) -> Result<()> {
        let active = db.list_active_memories(Some(Scope::Project), Some(project_id))?;
        let decisions: Vec<&MemoryEntry> = active.iter().filter(|e| e.lane == Lane::B).collect();
        let facts: Vec<&MemoryEntry> = active.iter().filter(|e| e.lane == Lane::A).collect();
        let lessons: Vec<&MemoryEntry> = active.iter().filter(|e| e.lane == Lane::C).collect();

        let mut out = String::with_capacity(512);
        let _ = writeln!(out, "---");
        let _ = writeln!(out, "memolatch_schema: {SCHEMA_VERSION}");
        let _ = writeln!(out, "scope: project");
        let _ = writeln!(out, "project_id: {project_id}");
        let _ = writeln!(out, "project_slug: {slug}");
        let _ = writeln!(out, "file_kind: overview");
        let _ = writeln!(out, "updated_at: \"{now}\"");
        let _ = writeln!(out, "tags: [memolatch, overview, {slug}]");
        let _ = writeln!(out, "---\n");
        let _ = writeln!(out, "# Project Overview: {slug}\n");
        let _ = writeln!(
            out,
            "- Decisions: [[projects/{slug}/decisions]] ({})",
            decisions.len()
        );
        let _ = writeln!(out, "- Facts: [[projects/{slug}/facts]] ({})", facts.len());
        let _ = writeln!(
            out,
            "- Lessons & Advisories: [[projects/{slug}/lessons]] ({})",
            lessons.len()
        );

        if !decisions.is_empty() {
            out.push_str("\n## Key Decisions\n");
            for d in decisions.iter().take(10) {
                let _ = writeln!(out, "- {}", single_line(&d.title));
            }
        }
        if !facts.is_empty() {
            out.push_str("\n## Active Facts\n");
            for f in facts.iter().take(10) {
                let _ = writeln!(
                    out,
                    "- [{}] {}",
                    f.freshness.as_str().to_uppercase(),
                    single_line(&f.title)
                );
            }
        }

        let rel = format!("projects/{slug}/OVERVIEW.md");
        let abs = git::ensure_within_root(&self.root, Path::new(&rel))?;
        git::atomic_write_file(&abs, out.as_bytes())?;
        Ok(())
    }
}

// =============================================================================
// Private Helpers
// =============================================================================

fn validate_vault_root_path(path: &Path) -> Result<()> {
    if path.as_os_str().is_empty() {
        return Err(MemolatchError::InvalidInput(
            "vault root path must not be empty".to_string(),
        ));
    }
    if path.to_string_lossy().contains('\0') {
        return Err(MemolatchError::PathTraversal(
            "vault root path contains NUL byte".to_string(),
        ));
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(MemolatchError::PathTraversal(format!(
                "vault root path '{}' must not contain '..'",
                path.display()
            )));
        }
    }
    Ok(())
}

fn load_config_from_disk(path: &Path) -> Result<VaultConfig> {
    let raw = read_bounded_string(path, MAX_VAULT_FILE_BYTES)?;
    let cfg: VaultConfig = toml::from_str(&raw)?;
    Ok(cfg)
}

fn write_config_to_disk(path: &Path, cfg: &VaultConfig) -> Result<()> {
    let serialized = toml::to_string_pretty(cfg)?;
    git::atomic_write_file(path, serialized.as_bytes())
}

fn register_project_slug(cfg: &mut VaultConfig, proj: &ProjectIdentity) -> (String, bool) {
    if let Some(existing) = cfg.projects.get(&proj.project_id) {
        return (existing.clone(), false);
    }
    let slug_taken = cfg.projects.values().any(|s| s == &proj.slug);
    let chosen = if slug_taken {
        git::disambiguate_slug(&proj.slug, &proj.project_id)
    } else {
        proj.slug.clone()
    };
    cfg.projects.insert(proj.project_id.clone(), chosen.clone());
    (chosen, true)
}

fn target_rel_path(
    scope: Scope,
    project_slug: Option<&str>,
    lane: Lane,
    kind: EntryKind,
) -> String {
    match scope {
        Scope::Global => match (lane, kind) {
            (Lane::B, EntryKind::Preference) => "global/preferences.md".to_string(),
            (Lane::B, _) => "global/decisions.md".to_string(),
            (Lane::A, _) => "global/facts.md".to_string(),
            (Lane::C, _) => "global/lessons.md".to_string(),
        },
        Scope::Project => {
            let slug = project_slug.unwrap_or("project");
            match lane {
                Lane::A => format!("projects/{slug}/facts.md"),
                Lane::B => format!("projects/{slug}/decisions.md"),
                Lane::C => format!("projects/{slug}/lessons.md"),
            }
        }
    }
}

fn render_index_markdown(cfg: &VaultConfig, now: &str) -> String {
    let mut out = String::with_capacity(512);
    let _ = writeln!(out, "---");
    let _ = writeln!(out, "memolatch_schema: {SCHEMA_VERSION}");
    let _ = writeln!(out, "scope: global");
    let _ = writeln!(out, "file_kind: index");
    let _ = writeln!(out, "updated_at: \"{now}\"");
    let _ = writeln!(out, "tags: [memolatch, index]");
    let _ = writeln!(out, "---\n");
    out.push_str("# MemoLatch Vault Index\n\n");
    out.push_str("## Global Memory\n");
    out.push_str("- [[global/preferences|Global Preferences]]\n");
    out.push_str("- [[global/decisions|Global Decisions]]\n");
    out.push_str("- [[global/lessons|Global Confirmed Lessons]]\n");

    if !cfg.projects.is_empty() {
        out.push_str("\n## Projects\n");
        let mut slugs: Vec<&str> = cfg.projects.values().map(String::as_str).collect();
        slugs.sort_unstable();
        slugs.dedup();
        for slug in slugs {
            let _ = writeln!(out, "- [[projects/{slug}/OVERVIEW|{slug}]]");
        }
    }
    out
}

fn discover_entry_markdown_files(vault_root: &Path) -> Vec<(String, PathBuf)> {
    let mut out: Vec<(String, PathBuf)> = Vec::new();
    for top in ["global", "projects"] {
        let dir = vault_root.join(top);
        if !dir.is_dir() {
            continue;
        }
        for entry in WalkDir::new(&dir)
            .into_iter()
            .filter_map(std::result::Result::ok)
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.into_path();
            if path.extension().and_then(|e| e.to_str()) != Some("md") {
                continue;
            }
            let Ok(rel_os) = path.strip_prefix(vault_root) else {
                continue;
            };
            let rel = normalize_rel_path(&rel_os.to_string_lossy());
            if !is_entry_markdown_rel(&rel) {
                continue;
            }
            out.push((rel, path));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn is_entry_markdown_rel(rel: &str) -> bool {
    if !Path::new(rel)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
    {
        return false;
    }
    if rel == "INDEX.md" || rel.ends_with("/OVERVIEW.md") {
        return false;
    }
    rel.starts_with("global/") || rel.starts_with("projects/")
}

/// Derives authoritative `(scope, project_id, project_slug, file_kind, lane, heading)`
/// from a file's vault-relative directory path.
///
/// The directory location (`global/` vs `projects/<slug>/`) is strictly
/// authoritative for `scope`, `project_slug`, and `project_id`: frontmatter
/// edited inside `projects/<slug>/` can NEVER escalate an entry to `Scope::Global`
/// or spoof another registered project's `project_id`.
fn infer_file_context(
    rel: &str,
    fm: &markdown::ParsedFrontmatter<'_>,
    cfg: &VaultConfig,
) -> (Scope, Option<String>, Option<String>, String, Lane, String) {
    let parts: Vec<&str> = rel.split('/').collect();
    let is_project_path = parts.first().copied() == Some("projects") && parts.len() >= 3;

    let scope = if is_project_path {
        Scope::Project
    } else {
        Scope::Global
    };

    let project_slug = if is_project_path {
        parts.get(1).map(|s| (*s).to_string())
    } else {
        None
    };

    let project_id = if let Some(ref slug) = project_slug {
        // Authoritative lookup from `.latch/config.toml` by directory `<slug>`.
        cfg.projects
            .iter()
            .find(|(_, registered_slug)| registered_slug.as_str() == slug.as_str())
            .map(|(pid, _)| pid.clone())
            .or_else(|| {
                // Only fall back to frontmatter `project_id` if `<slug>` is unregistered
                // AND the claimed `project_id` does not belong to any other registered project.
                fm.get_str("project_id")
                    .filter(|pid| !pid.is_empty() && !cfg.projects.contains_key(*pid))
                    .map(ToString::to_string)
            })
    } else {
        None
    };

    let stem = Path::new(rel)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("notes")
        .to_ascii_lowercase();
    let file_kind = fm
        .get_str("file_kind")
        .filter(|s| !s.is_empty())
        .map_or_else(|| stem.clone(), ToString::to_string);

    let default_lane = fm
        .get_str("lane")
        .and_then(|l| l.parse::<Lane>().ok())
        .unwrap_or(match file_kind.as_str() {
            "facts" => Lane::A,
            "lessons" | "advisories" => Lane::C,
            _ => Lane::B,
        });

    let default_heading = match (scope, file_kind.as_str()) {
        (Scope::Global, "preferences") => "Global Preferences".to_string(),
        (Scope::Global, "decisions") => "Global Decisions".to_string(),
        (Scope::Global, "lessons") => "Global Lessons".to_string(),
        (Scope::Global, "facts") => "Global Facts".to_string(),
        (Scope::Project, "decisions") => "Project Decisions".to_string(),
        (Scope::Project, "facts") => "Project Facts".to_string(),
        (Scope::Project, "lessons") => "Project Lessons & Advisories".to_string(),
        _ => format!("MemoLatch: {file_kind}"),
    };

    (
        scope,
        project_id,
        project_slug,
        file_kind,
        default_lane,
        default_heading,
    )
}

/// Renders `entries` canonically for `rel_path` (preserving user-authored
/// frontmatter `extra_lines`, `# Heading`, `preamble`, and `trailing_notes`
/// prose), atomically writes the file to disk, and returns its new
/// [`VaultFileRecord`] without touching SQLite.
fn write_planned_markdown_file(
    vault_root: &Path,
    cfg: &VaultConfig,
    rel_path: &str,
    entries: &[MemoryEntry],
    now: &str,
    now_ms: i64,
) -> Result<VaultFileRecord> {
    let abs = git::ensure_within_root(vault_root, Path::new(rel_path))?;

    let (
        existing_extra_lines,
        existing_heading,
        existing_preamble,
        existing_trailing_notes,
        existing_tags,
    ) = if abs.is_file() {
        let existing_raw = read_bounded_string(&abs, MAX_VAULT_FILE_BYTES)?;
        match markdown::parse_vault_markdown(&existing_raw) {
            Ok(parsed) => {
                let extras = parsed
                    .frontmatter
                    .extra_lines
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect();
                let tags = parsed
                    .frontmatter
                    .get_list("tags")
                    .map(|items| items.iter().map(ToString::to_string).collect())
                    .unwrap_or_default();
                (
                    extras,
                    parsed.heading,
                    parsed.preamble,
                    parsed.trailing_notes,
                    tags,
                )
            }
            Err(_) => (Vec::new(), None, String::new(), String::new(), Vec::new()),
        }
    } else {
        (Vec::new(), None, String::new(), String::new(), Vec::new())
    };

    let empty_fm = markdown::ParsedFrontmatter {
        has_frontmatter: false,
        fields: BTreeMap::new(),
        extra_lines: Vec::new(),
        body: "",
    };
    let (scope, project_id, project_slug, file_kind, default_lane, default_heading) =
        infer_file_context(rel_path, &empty_fm, cfg);

    let mut doc_tags = existing_tags;
    if doc_tags.is_empty() {
        doc_tags.push("memolatch".to_string());
        doc_tags.push(scope.as_str().to_string());
        if let Some(ref slug) = project_slug {
            doc_tags.push(slug.clone());
        }
    }

    let meta = VaultFrontmatterMeta {
        schema_version: SCHEMA_VERSION,
        scope: Some(scope),
        project_id,
        project_slug,
        file_kind: Some(file_kind),
        lane: Some(default_lane),
        updated_at: Some(now.to_string()),
        tags: doc_tags,
        extra_lines: existing_extra_lines,
    };
    let heading = existing_heading
        .filter(|h| !h.is_empty())
        .unwrap_or(default_heading);
    let rendered = markdown::render_vault_markdown_with_notes(
        &meta,
        &heading,
        &existing_preamble,
        &existing_trailing_notes,
        entries,
    );
    git::atomic_write_file(&abs, rendered.as_bytes())?;
    build_vault_file_stat(&abs, rel_path, rendered.as_bytes(), now_ms)
}

fn upsert_entry_in_vec(entries: &mut Vec<MemoryEntry>, updated: MemoryEntry) {
    if let Some(existing) = entries.iter_mut().find(|e| e.id == updated.id) {
        *existing = updated;
    } else {
        entries.push(updated);
    }
}

fn normalize_confirm_session_id(harness: &str, session_id: Option<&str>) -> String {
    if let Some(sid) = session_id {
        let trimmed = sid.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    let norm_harness = harness.trim().to_ascii_lowercase();
    if norm_harness.is_empty() {
        "harness:cli".to_string()
    } else {
        format!("harness:{norm_harness}")
    }
}

fn invalidate_entries_for_file(db: &mut IndexDb, rel_path: &str, now: &str) -> Result<Vec<String>> {
    let active: Vec<String> = db
        .list_memories_by_file(rel_path)?
        .into_iter()
        .filter(|m| m.status == EntryStatus::Active)
        .map(|m| m.id)
        .collect();
    for id in &active {
        db.mark_memory_status(
            id,
            EntryStatus::Invalidated,
            Freshness::Stale,
            Some(now),
            None,
        )?;
    }
    Ok(active)
}

fn build_vault_file_stat(
    abs: &Path,
    rel: &str,
    bytes: &[u8],
    synced_ms: i64,
) -> Result<VaultFileRecord> {
    let meta = fs::metadata(abs)?;
    Ok(VaultFileRecord {
        rel_path: rel.to_string(),
        blake3_hex: git::blake3_bytes(bytes),
        mtime_ns: file_mtime_ns(&meta),
        byte_len: meta.len(),
        last_synced_ms: synced_ms,
    })
}

fn record_vault_file_stat(
    db: &mut IndexDb,
    abs: &Path,
    rel: &str,
    bytes: &[u8],
    synced_ms: i64,
) -> Result<()> {
    let rec = build_vault_file_stat(abs, rel, bytes, synced_ms)?;
    db.upsert_vault_file(&rec)
}

fn file_mtime_ns(meta: &fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_nanos()).ok())
        .unwrap_or(0)
}

fn append_audit_mirrored(
    db: &mut IndexDb,
    audit_jsonl_path: &Path,
    timestamp_utc: &str,
    event_type: &str,
    harness: &str,
    payload: &serde_json::Value,
) -> Result<AuditLedgerEntry> {
    let entry = db.append_audit(timestamp_utc, event_type, harness, payload)?;
    append_audit_jsonl_line(audit_jsonl_path, &entry, payload)?;
    Ok(entry)
}

fn append_audit_jsonl_line(
    audit_jsonl_path: &Path,
    entry: &AuditLedgerEntry,
    payload: &serde_json::Value,
) -> Result<()> {
    if let Some(parent) = audit_jsonl_path.parent() {
        git::create_dir_all_secure(parent)?;
    }
    reject_symlink(audit_jsonl_path, "audit.jsonl")?;
    let record = AuditJsonlRecord {
        seq: entry.seq,
        timestamp_utc: entry.created_at.clone(),
        event_type: entry.action.clone(),
        harness: entry.actor_harness.clone().unwrap_or_default(),
        payload: payload.clone(),
        prev_hash: entry.prev_hash.clone(),
        entry_hash: entry.entry_hash.clone(),
    };
    let mut line = serde_json::to_string(&record)?;
    line.push('\n');

    let mut file = git::open_options_secure()
        .create(true)
        .append(true)
        .open(audit_jsonl_path)?;
    file.write_all(line.as_bytes())?;
    file.flush()?;
    file.sync_all()?;
    git::set_file_mode_0600(audit_jsonl_path)?;
    Ok(())
}

fn replay_audit_jsonl_into_db(
    db: &mut IndexDb,
    audit_jsonl_path: &Path,
    derived_edges_out: &mut Vec<LineageEdge>,
    confirmations_out: &mut Vec<(String, String, String)>,
) -> Result<()> {
    reject_symlink(audit_jsonl_path, "audit.jsonl")?;
    if !audit_jsonl_path.is_file() {
        return Ok(());
    }
    let (existing_count, existing_valid) = db.verify_audit_chain()?;
    if !existing_valid {
        return Err(MemolatchError::Config(
            "existing SQLite audit_ledger failed hash chain verification".to_string(),
        ));
    }
    let existing_i64 = i64::try_from(existing_count).unwrap_or(0);

    let raw = read_bounded_string(audit_jsonl_path, MAX_VAULT_FILE_BYTES)?;

    // Pass 1: verify the ENTIRE JSONL hash chain from seq 1 BEFORE trusting any
    // `confirm` / `derived_from` payload extracted from it.
    let mut records: Vec<AuditJsonlRecord> = Vec::new();
    let mut expected_seq: i64 = 1;
    let mut expected_prev = crate::db::GENESIS_PREV_HASH.to_string();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let rec: AuditJsonlRecord = serde_json::from_str(trimmed)?;
        let payload_json = crate::db::canonicalize_json_string(&rec.payload)?;
        let (target_id, orchestrator, session_id) = crate::db::extract_audit_fields(&rec.payload);
        let computed = crate::db::compute_audit_entry_hash(
            rec.seq,
            &rec.timestamp_utc,
            &rec.event_type,
            &rec.harness,
            &rec.prev_hash,
            &payload_json,
            &target_id,
            orchestrator.as_deref(),
            session_id.as_deref(),
        );
        if rec.seq != expected_seq || rec.prev_hash != expected_prev || computed != rec.entry_hash {
            return Err(MemolatchError::Config(format!(
                "audit.jsonl hash chain broken at seq {}",
                rec.seq
            )));
        }
        expected_prev.clone_from(&rec.entry_hash);
        expected_seq = expected_seq.saturating_add(1);
        records.push(rec);
    }

    for rec in records {
        // Collect any `derived_from` edges from historical save/supersede events.
        if let Some(target_id) = rec
            .payload
            .get("target_id")
            .and_then(serde_json::Value::as_str)
        {
            if let Some(arr) = rec
                .payload
                .get("derived_from")
                .and_then(serde_json::Value::as_array)
            {
                for parent in arr.iter().filter_map(serde_json::Value::as_str) {
                    derived_edges_out.push(LineageEdge {
                        from_id: target_id.to_string(),
                        to_id: parent.to_string(),
                        relation: LineageRelation::DerivedFrom,
                        created_at: rec.timestamp_utc.clone(),
                    });
                }
            }
            if rec.event_type == "confirm" {
                let raw_sid = rec
                    .payload
                    .get("normalized_session_id")
                    .or_else(|| rec.payload.get("session_id"))
                    .and_then(serde_json::Value::as_str);
                let norm_sid = normalize_confirm_session_id(&rec.harness, raw_sid);
                confirmations_out.push((
                    target_id.to_string(),
                    norm_sid,
                    rec.timestamp_utc.clone(),
                ));
            }
        }

        if rec.seq > existing_i64 {
            let replayed = db.append_audit(
                &rec.timestamp_utc,
                &rec.event_type,
                &rec.harness,
                &rec.payload,
            )?;
            if replayed.seq != rec.seq
                || replayed.entry_hash != rec.entry_hash
                || replayed.prev_hash != rec.prev_hash
            {
                return Err(MemolatchError::Config(format!(
                    "audit.jsonl hash mismatch at seq {}: expected {}, got {}",
                    rec.seq, rec.entry_hash, replayed.entry_hash
                )));
            }
        }
    }
    Ok(())
}

/// Returns `true` if `entry` is persisted `Expired` or its `expires_at` TTL
/// timestamp has elapsed (`expires_at <= now_ms`).
fn is_entry_expired(entry: &MemoryEntry, now_ms: i64) -> bool {
    if entry.freshness == Freshness::Expired {
        return true;
    }
    entry
        .expires_at
        .as_deref()
        .and_then(|s| time::parse_rfc3339_utc(s).ok())
        .is_some_and(|exp_ms| exp_ms <= now_ms)
}

/// Applies read-time worktree freshness overlay and TTL/staleness filtering to
/// candidate FTS5 hits, rescaling scores accurately by lane weight and sorting
/// deterministically before truncating to `query.limit`.
fn apply_worktree_overlay_and_filter(
    mut hits: Vec<RecallHit>,
    repo_dir: Option<&Path>,
    query: &RecallQuery,
    now_ms: i64,
    hash_cache: &mut HashMap<String, Option<String>>,
) -> Vec<RecallHit> {
    for hit in &mut hits {
        let (eff_freshness, note) =
            evaluate_effective_freshness(&hit.entry, repo_dir, now_ms, hash_cache);
        if eff_freshness != hit.effective_freshness {
            let old_w = crate::db::lane_freshness_weight(
                hit.entry.lane,
                hit.entry.trust_tier,
                hit.effective_freshness,
            );
            let new_w = crate::db::lane_freshness_weight(
                hit.entry.lane,
                hit.entry.trust_tier,
                eff_freshness,
            );
            if old_w > 0.0 {
                hit.score *= new_w / old_w;
            }
            hit.effective_freshness = eff_freshness;
            if note.is_some() {
                hit.freshness_note = note;
            }
        } else if hit.freshness_note.is_none() && note.is_some() {
            hit.freshness_note = note;
        }
    }

    if !query.include_history {
        hits.retain(|h| h.effective_freshness != Freshness::Expired);
    }

    if !query.include_stale && !query.include_history {
        hits.retain(|h| h.effective_freshness != Freshness::Stale);
    }

    hits.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| b.entry.updated_at.cmp(&a.entry.updated_at))
            .then_with(|| a.entry.id.cmp(&b.entry.id))
    });
    hits.truncate(query.limit);
    hits
}

/// Evaluates read-time TTL expiration and worktree-scoped freshness for an
/// entry purely in memory without mutating SQLite (Mechanism 3).
///
/// Continues evaluating any non-empty BLAKE3 file anchors even if a `facts.md`
/// entry was promoted to `Lane::B` by a human edit in Obsidian.
fn evaluate_effective_freshness(
    entry: &MemoryEntry,
    repo_dir: Option<&Path>,
    now_ms: i64,
    hash_cache: &mut HashMap<String, Option<String>>,
) -> (Freshness, Option<String>) {
    if entry.freshness == Freshness::Expired {
        return (Freshness::Expired, None);
    }

    if let Some(ref expires_str) = entry.expires_at
        && let Ok(exp_ms) = time::parse_rfc3339_utc(expires_str)
        && exp_ms <= now_ms
    {
        return (
            Freshness::Expired,
            Some(format!("EXPIRED at {expires_str}")),
        );
    }

    if entry.freshness != Freshness::Fresh {
        return (entry.freshness, None);
    }

    let Some(wt_dir) = repo_dir else {
        return (Freshness::Fresh, None);
    };

    for anchor in &entry.anchors {
        if !anchor.kind.eq_ignore_ascii_case("file") {
            continue;
        }
        let Some(ref expected_b3) = anchor.blake3 else {
            continue;
        };
        if expected_b3.is_empty() {
            continue;
        }
        let norm = normalize_rel_path(&anchor.path);
        let actual = hash_cache
            .entry(norm.clone())
            .or_insert_with(|| {
                let resolved = git::ensure_within_root(wt_dir, Path::new(&norm)).ok()?;
                if !resolved.is_file() {
                    return None;
                }
                git::blake3_file(&resolved).ok()
            })
            .as_deref();

        if actual != Some(expected_b3.as_str()) {
            let branch =
                sanitize_context_inline(entry.worktree_branch.as_deref().unwrap_or("unknown"));
            let short_sha = sanitize_context_inline(
                entry
                    .worktree_head_sha
                    .as_deref()
                    .map_or("unknown", |s| s.get(..s.len().min(7)).unwrap_or("unknown")),
            );
            let safe_norm = sanitize_context_inline(&norm);
            let note = format!(
                "STALE in this worktree · verified on {branch}@{short_sha} (anchor '{safe_norm}' differs)"
            );
            return (Freshness::Stale, Some(note));
        }
    }

    (Freshness::Fresh, None)
}

/// Derives a deterministic 26-character Crockford Base32 entry ID
/// (`mem_<26-char-crockford-base32>`) from
/// `blake3("memolatch:freehand:v1\0" + rel_path + "\0" + heading + "\0" + occurrence_index)`.
fn deterministic_freehand_id(rel_path: &str, heading: &str, occurrence_index: usize) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"memolatch:freehand:v1\0");
    hasher.update(rel_path.as_bytes());
    hasher.update(b"\0");
    hasher.update(heading.as_bytes());
    hasher.update(b"\0");
    hasher.update(occurrence_index.to_string().as_bytes());
    let digest = hasher.finalize();
    let bytes = digest.as_bytes();
    let mut hi_128 = [0u8; 16];
    hi_128.copy_from_slice(&bytes[..16]);
    let val = u128::from_be_bytes(hi_128);
    format!("mem_{}", encode_crockford_u128(val))
}

fn encode_crockford_u128(mut val: u128) -> String {
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let mut buf = [b'0'; 26];
    for slot in buf.iter_mut().rev() {
        let idx = usize::try_from(val & 0x1F).unwrap_or(0);
        *slot = ALPHABET[idx];
        val >>= 5;
    }
    String::from_utf8_lossy(&buf).into_owned()
}

struct ContextSectionPlan {
    header: &'static str,
    weight: usize,
    entries: Vec<MemoryEntry>,
    lines: Vec<String>,
    taken: usize,
    used_bytes: usize,
}

impl ContextSectionPlan {
    const fn new(
        header: &'static str,
        weight: usize,
        entries: Vec<MemoryEntry>,
        lines: Vec<String>,
    ) -> Self {
        Self {
            header,
            weight,
            entries,
            lines,
            taken: 0,
            used_bytes: 0,
        }
    }

    fn next_cost(&self) -> Option<usize> {
        let line = self.lines.get(self.taken)?;
        if self.taken == 0 {
            Some(self.header.len().saturating_add(line.len()))
        } else {
            Some(line.len())
        }
    }

    fn take_one(&mut self) -> Option<usize> {
        let cost = self.next_cost()?;
        self.taken = self.taken.saturating_add(1);
        self.used_bytes = self.used_bytes.saturating_add(cost);
        Some(cost)
    }

    fn full_bytes(&self) -> usize {
        if self.lines.is_empty() {
            0
        } else {
            self.header
                .len()
                .saturating_add(self.lines.iter().map(String::len).sum::<usize>())
        }
    }

    fn into_included_entries(mut self) -> Vec<MemoryEntry> {
        self.entries.truncate(self.taken);
        self.entries
    }
}

/// Allocates deterministic per-section byte quotas out of `budget` tokens
/// (`budget * 4` bytes, matching `markdown::estimate_tokens`) with unused-budget
/// spillover across sections, returning the count of omitted active entries.
fn allocate_context_sections(
    plans: &mut [ContextSectionPlan],
    header_bytes: usize,
    budget_tokens: usize,
) -> usize {
    let budget_bytes = budget_tokens.saturating_mul(4);
    let total_candidates: usize = plans.iter().map(|p| p.entries.len()).sum();
    if total_candidates == 0 {
        return 0;
    }

    let total_needed_bytes = header_bytes.saturating_add(
        plans
            .iter()
            .map(ContextSectionPlan::full_bytes)
            .sum::<usize>(),
    );
    if total_needed_bytes <= budget_bytes {
        for plan in plans.iter_mut() {
            plan.taken = plan.entries.len();
            plan.used_bytes = plan.full_bytes();
        }
        return 0;
    }

    let max_footer_bytes =
        format!("\n(+{total_candidates} omitted; run memolatch recall \"<query>\")\n").len();
    let sections_budget = budget_bytes
        .saturating_sub(header_bytes)
        .saturating_sub(max_footer_bytes);
    let mut remaining = sections_budget;

    // Pass 1: Guaranteed weighted per-section quotas in `created_at ASC` order.
    let active_weight_sum: usize = plans
        .iter()
        .filter(|p| !p.entries.is_empty())
        .map(|p| p.weight)
        .sum();
    if active_weight_sum > 0 {
        for plan in plans.iter_mut() {
            if plan.entries.is_empty() || plan.weight == 0 {
                continue;
            }
            let quota = scaled_quota(sections_budget, plan.weight, active_weight_sum);
            while let Some(cost) = plan.next_cost() {
                if plan.used_bytes.saturating_add(cost) <= quota && cost <= remaining {
                    plan.take_one();
                    remaining = remaining.saturating_sub(cost);
                } else {
                    break;
                }
            }
        }
    }

    // Pass 1.5: Zero-starvation floor — ensure any non-empty section whose base
    // quota was slightly smaller than `header + first_entry` gets its first entry
    // before already-populated sections absorb spillover budget.
    for plan in plans.iter_mut() {
        if !plan.entries.is_empty()
            && plan.taken == 0
            && let Some(cost) = plan.next_cost()
            && cost <= remaining
        {
            plan.take_one();
            remaining = remaining.saturating_sub(cost);
        }
    }

    // Pass 2: Proportional unused-budget spillover rounds across unsaturated sections.
    while remaining > 0 {
        let spill_weight_sum: usize = plans
            .iter()
            .filter(|p| p.taken < p.entries.len() && p.weight > 0)
            .map(|p| p.weight)
            .sum();
        if spill_weight_sum == 0 {
            break;
        }
        let round_remaining = remaining;
        let mut made_progress = false;
        for plan in plans.iter_mut() {
            if plan.taken >= plan.entries.len() || plan.weight == 0 {
                continue;
            }
            let extra_quota = scaled_quota(round_remaining, plan.weight, spill_weight_sum);
            let mut spent_this_round = 0usize;
            while let Some(cost) = plan.next_cost() {
                if spent_this_round.saturating_add(cost) <= extra_quota && cost <= remaining {
                    plan.take_one();
                    spent_this_round = spent_this_round.saturating_add(cost);
                    remaining = remaining.saturating_sub(cost);
                    made_progress = true;
                } else {
                    break;
                }
            }
        }
        if !made_progress {
            break;
        }
    }

    // Pass 3: Deterministic tail spillover for residual bytes smaller than a split.
    while remaining > 0 {
        let mut made_progress = false;
        for plan in plans.iter_mut() {
            if let Some(cost) = plan.next_cost()
                && cost <= remaining
            {
                plan.take_one();
                remaining = remaining.saturating_sub(cost);
                made_progress = true;
            }
        }
        if !made_progress {
            break;
        }
    }

    let included: usize = plans.iter().map(|p| p.taken).sum();
    total_candidates.saturating_sub(included)
}

fn scaled_quota(total: usize, weight: usize, weight_sum: usize) -> usize {
    if weight_sum == 0 {
        return 0;
    }
    let num = u128::try_from(total)
        .unwrap_or(0)
        .saturating_mul(u128::try_from(weight).unwrap_or(0));
    let den = u128::try_from(weight_sum).unwrap_or(1);
    usize::try_from(num / den).unwrap_or(usize::MAX)
}

fn normalize_rel_path(raw: &str) -> String {
    let replaced = raw.trim().replace('\\', "/");
    let trimmed = replaced.trim_start_matches("./");
    trimmed.trim_start_matches('/').to_string()
}

fn non_empty_str(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

/// Rejects `path` if it exists and is a symlink (never follow links for vault
/// control files such as `write.lock` and `audit.jsonl`).
fn reject_symlink(path: &Path, label: &str) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(MemolatchError::PathTraversal(format!(
            "symlinked vault path rejected for {label}: '{}'",
            path.display()
        )));
    }
    Ok(())
}

/// Resolves a vault-relative `inbox/...` path and guarantees it stays strictly
/// within `<vault>/inbox`.
fn resolve_inbox_path(vault_root: &Path, inbox_rel: &str) -> Result<PathBuf> {
    let norm = normalize_rel_path(inbox_rel);
    if !norm.starts_with("inbox/") {
        return Err(MemolatchError::PathTraversal(format!(
            "evidence path '{inbox_rel}' is outside inbox/"
        )));
    }
    let inbox_root = vault_root.join("inbox");
    let sub = norm.trim_start_matches("inbox/");
    git::ensure_within_root(&inbox_root, Path::new(sub))
}

/// Reads at most `max` bytes from `path`, erroring if the file is larger.
fn read_bounded_bytes(path: &Path, max: u64) -> Result<Vec<u8>> {
    let file = File::open(path)?;
    let mut buf = Vec::new();
    file.take(max.saturating_add(1)).read_to_end(&mut buf)?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max {
        return Err(MemolatchError::InvalidInput(format!(
            "file '{}' exceeds {} byte safety limit",
            path.display(),
            max
        )));
    }
    Ok(buf)
}

fn read_bounded_string(path: &Path, max: u64) -> Result<String> {
    let bytes = read_bounded_bytes(path, max)?;
    String::from_utf8(bytes).map_err(|err| {
        MemolatchError::Serialization(format!(
            "file '{}' is not valid UTF-8: {err}",
            path.display()
        ))
    })
}

/// Rejects session identifiers containing CSV delimiters, control characters,
/// or excessive length (they are serialized comma-joined in Markdown).
fn validate_session_id_chars(sid: &str) -> Result<()> {
    if sid.len() > 256 || sid.chars().any(|c| c == ',' || c.is_control()) {
        return Err(MemolatchError::InvalidInput(
            "session_id must be <= 256 bytes and contain no commas or control characters"
                .to_string(),
        ));
    }
    Ok(())
}

/// Flattens untrusted inline metadata (branch names, slugs, paths) for safe
/// interpolation into `ContextBundle.rendered_markdown`.
fn sanitize_context_inline(s: &str) -> String {
    let flat: String = s
        .chars()
        .map(|c| if c.is_control() || c == '`' { ' ' } else { c })
        .collect();
    let trimmed = flat.trim();
    let mut out: String = trimmed.chars().take(200).collect();
    if let Ok(clean) = sanitize::sanitize_for_write(&out) {
        out = clean.sanitized_text;
    } else {
        out = "[blocked]".to_string();
    }
    out.replace(['\r', '\n', '`'], " ")
}

fn single_line(s: &str) -> String {
    s.replace(['\r', '\n'], " ").trim().to_string()
}

fn compact_body(s: &str) -> String {
    let single = single_line(s);
    if single.len() <= 240 {
        return single;
    }
    let mut end = 240;
    while end > 0 && !single.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &single[..end])
}

fn build_excerpt(s: &str, max_bytes: usize) -> Option<String> {
    let clean = single_line(s);
    if clean.is_empty() {
        return None;
    }
    if clean.len() <= max_bytes {
        return Some(clean);
    }
    let mut end = max_bytes;
    while end > 0 && !clean.is_char_boundary(end) {
        end -= 1;
    }
    Some(format!("{}...", &clean[..end]))
}

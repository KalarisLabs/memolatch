use crate::model::{
    extract_wikilinks, generate_record_id, Freshness, Lane, MemoryRecord, RecallHit, VaultStatus,
};
use crate::sanitizer::{sanitize_write, SanitizeOutcome};
use crate::vault;
use anyhow::{bail, Context, Result};
use rusqlite::{params, Connection};
use sha2::{Digest, Sha256};
use std::path::Path;

pub struct VaultIndex {
    conn: Connection,
}

#[derive(Debug, Clone)]
pub struct SaveResult {
    pub record: MemoryRecord,
    pub promoted_to_lesson: bool,
    pub redacted_secrets: Vec<String>,
}

impl VaultIndex {
    /// Open (or lazily initialize) `.latch/index.sqlite` in WAL mode with FTS5 + audit ledger.
    pub fn open(root: &Path) -> Result<Self> {
        vault::ensure_vault(root)?;
        let db_path = root.join(".latch").join("index.sqlite");
        let conn = Connection::open(&db_path)
            .with_context(|| format!("Failed to open SQLite index at {}", db_path.display()))?;

        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA busy_timeout = 15000;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS memories (
                id TEXT PRIMARY KEY,
                lane TEXT NOT NULL,
                freshness TEXT NOT NULL,
                scope TEXT NOT NULL,
                text TEXT NOT NULL,
                source_file TEXT NOT NULL,
                ref_id TEXT,
                anchors_json TEXT NOT NULL DEFAULT '[]',
                links_json TEXT NOT NULL DEFAULT '[]',
                supersedes TEXT,
                superseded_by TEXT,
                confirmations INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                content_hash TEXT NOT NULL
            );

            CREATE VIRTUAL TABLE IF NOT EXISTS memories_fts USING fts5(
                id UNINDEXED,
                scope,
                lane,
                text,
                anchors,
                links,
                tokenize='porter unicode61'
            );

            CREATE TABLE IF NOT EXISTS edges (
                from_id TEXT NOT NULL,
                to_id TEXT NOT NULL,
                edge_type TEXT NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (from_id, to_id, edge_type)
            );

            CREATE TABLE IF NOT EXISTS audit_log (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                action TEXT NOT NULL,
                record_id TEXT,
                detail TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_memories_scope_freshness
                ON memories(scope, freshness);
            CREATE INDEX IF NOT EXISTS idx_memories_lane
                ON memories(lane);
            "#,
        )?;

        Ok(Self { conn })
    }

    /// Upsert a MemoryRecord into `memories`, `memories_fts`, and `edges`.
    pub fn upsert_record(&self, rec: &MemoryRecord) -> Result<()> {
        let anchors_json = serde_json::to_string(&rec.anchors)?;
        let links_json = serde_json::to_string(&rec.links)?;
        let anchors_flat = rec.anchors.join(" ");
        let links_flat = rec.links.join(" ");

        self.conn.execute(
            r#"
            INSERT INTO memories (
                id, lane, freshness, scope, text, source_file, ref_id,
                anchors_json, links_json, supersedes, superseded_by,
                confirmations, created_at, updated_at, content_hash
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
            ON CONFLICT(id) DO UPDATE SET
                lane = excluded.lane,
                freshness = excluded.freshness,
                scope = excluded.scope,
                text = excluded.text,
                source_file = excluded.source_file,
                ref_id = excluded.ref_id,
                anchors_json = excluded.anchors_json,
                links_json = excluded.links_json,
                supersedes = excluded.supersedes,
                superseded_by = excluded.superseded_by,
                confirmations = excluded.confirmations,
                updated_at = excluded.updated_at,
                content_hash = excluded.content_hash
            "#,
            params![
                rec.id,
                rec.lane.as_str(),
                rec.freshness.as_str(),
                rec.scope,
                rec.text,
                rec.source_file,
                rec.ref_id,
                anchors_json,
                links_json,
                rec.supersedes,
                rec.superseded_by,
                rec.confirmations,
                rec.created_at,
                rec.updated_at,
                rec.content_hash,
            ],
        )?;

        self.conn
            .execute("DELETE FROM memories_fts WHERE id = ?1", params![rec.id])?;
        self.conn.execute(
            "INSERT INTO memories_fts (id, scope, lane, text, anchors, links) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                rec.id,
                rec.scope,
                rec.lane.as_str(),
                rec.text,
                anchors_flat,
                links_flat,
            ],
        )?;

        self.conn
            .execute("DELETE FROM edges WHERE from_id = ?1", params![rec.id])?;
        if let Some(ref sup) = rec.supersedes {
            self.conn.execute(
                "INSERT OR IGNORE INTO edges (from_id, to_id, edge_type, created_at) VALUES (?1, ?2, 'SUPERSEDES', ?3)",
                params![rec.id, sup, rec.updated_at],
            )?;
        }
        for link in &rec.links {
            self.conn.execute(
                "INSERT OR IGNORE INTO edges (from_id, to_id, edge_type, created_at) VALUES (?1, ?2, 'LINK', ?3)",
                params![rec.id, link, rec.updated_at],
            )?;
        }
        for anchor in &rec.anchors {
            self.conn.execute(
                "INSERT OR IGNORE INTO edges (from_id, to_id, edge_type, created_at) VALUES (?1, ?2, 'ANCHOR', ?3)",
                params![rec.id, anchor, rec.updated_at],
            )?;
        }

        Ok(())
    }

    /// Append a tamper-evident entry to the SHA-256 hash-chained audit ledger.
    pub fn append_audit(&self, action: &str, record_id: Option<&str>, detail: &str) -> Result<()> {
        let prev_hash: String = self
            .conn
            .query_row(
                "SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .unwrap_or_else(|_| "GENESIS".to_string());

        let ts = chrono::Utc::now().to_rfc3339();
        let mut hasher = Sha256::new();
        hasher.update(prev_hash.as_bytes());
        hasher.update(b"|");
        hasher.update(ts.as_bytes());
        hasher.update(b"|");
        hasher.update(action.as_bytes());
        hasher.update(b"|");
        hasher.update(record_id.unwrap_or("").as_bytes());
        hasher.update(b"|");
        hasher.update(detail.as_bytes());
        let entry_hash = format!("{:x}", hasher.finalize());

        self.conn.execute(
            "INSERT INTO audit_log (timestamp, action, record_id, detail, prev_hash, entry_hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![ts, action, record_id, detail, prev_hash, entry_hash],
        )?;
        Ok(())
    }

    /// Save a new memory: L1 sanitize, evidence-gate / promote confirmed advisories,
    /// write canonical Markdown atomically, index in FTS5/BM25, and update L0/L1 overviews.
    #[allow(clippy::too_many_arguments)]
    pub fn save_memory(
        &self,
        root: &Path,
        lane: Lane,
        scope: &str,
        raw_text: &str,
        ref_id: Option<String>,
        anchors: Vec<String>,
        supersedes: Option<String>,
    ) -> Result<SaveResult> {
        let SanitizeOutcome {
            cleaned_text,
            redacted_secrets,
        } = sanitize_write(raw_text)?;

        let now = chrono::Utc::now().to_rfc3339();

        // Cross-session confirmation promotion for Lane C (Advisory -> Lesson):
        // If an identical advisory already exists, increment confirmations and promote to global lesson.
        if lane == Lane::Advisory {
            if let Some(mut existing) = self.find_exact_advisory(&cleaned_text)? {
                existing.confirmations += 1;
                existing.updated_at = now.clone();
                if existing.confirmations >= 2 {
                    let promoted = MemoryRecord {
                        id: generate_record_id(&cleaned_text),
                        lane: Lane::Lesson,
                        freshness: Freshness::Fresh,
                        scope: "global".to_string(),
                        text: cleaned_text.clone(),
                        source_file: vault::target_markdown_file("global", Lane::Lesson),
                        ref_id: ref_id.or(existing.ref_id.clone()),
                        anchors: if anchors.is_empty() {
                            existing.anchors.clone()
                        } else {
                            anchors
                        },
                        links: extract_wikilinks(&cleaned_text),
                        supersedes: Some(existing.id.clone()),
                        superseded_by: None,
                        confirmations: existing.confirmations,
                        created_at: now.clone(),
                        updated_at: now.clone(),
                        content_hash: String::new(),
                    };
                    let mut promoted = promoted;
                    promoted.content_hash = promoted.compute_hash();

                    existing.freshness = Freshness::Superseded;
                    existing.superseded_by = Some(promoted.id.clone());
                    existing.content_hash = existing.compute_hash();
                    vault::update_record_in_markdown(root, &existing)?;
                    self.upsert_record(&existing)?;

                    vault::append_record_to_markdown(root, &promoted)?;
                    self.upsert_record(&promoted)?;
                    self.append_audit(
                        "promote",
                        Some(&promoted.id),
                        &format!("Promoted advisory {} to durable global lesson", existing.id),
                    )?;

                    let all = self.all_records()?;
                    let proj = if scope == "global" { None } else { Some(scope) };
                    vault::refresh_overviews(root, &all, proj)?;

                    return Ok(SaveResult {
                        record: promoted,
                        promoted_to_lesson: true,
                        redacted_secrets,
                    });
                }
            }
        }

        let source_file = vault::target_markdown_file(scope, lane);
        let links = extract_wikilinks(&cleaned_text);
        let mut record = MemoryRecord {
            id: generate_record_id(&cleaned_text),
            lane,
            freshness: Freshness::Fresh,
            scope: scope.to_string(),
            text: cleaned_text,
            source_file,
            ref_id,
            anchors,
            links,
            supersedes,
            superseded_by: None,
            confirmations: 1,
            created_at: now.clone(),
            updated_at: now,
            content_hash: String::new(),
        };
        record.content_hash = record.compute_hash();

        vault::append_record_to_markdown(root, &record)?;
        self.upsert_record(&record)?;
        self.append_audit(
            "save",
            Some(&record.id),
            &format!("lane={} scope={}", record.lane.as_str(), record.scope),
        )?;

        let all = self.all_records()?;
        let proj = if scope == "global" { None } else { Some(scope) };
        vault::refresh_overviews(root, &all, proj)?;

        Ok(SaveResult {
            record,
            promoted_to_lesson: false,
            redacted_secrets,
        })
    }

    fn find_exact_advisory(&self, text: &str) -> Result<Option<MemoryRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, lane, freshness, scope, text, source_file, ref_id, anchors_json, links_json, supersedes, superseded_by, confirmations, created_at, updated_at, content_hash
             FROM memories
             WHERE lane = 'advisory' AND freshness = 'FRESH' AND lower(trim(text)) = lower(trim(?1))
             LIMIT 1",
        )?;
        let mut rows = stmt.query(params![text])?;
        if let Some(row) = rows.next()? {
            Ok(Some(row_to_record(row)?))
        } else {
            Ok(None)
        }
    }

    /// Supersede an existing record with a new revision while preserving append-only lineage.
    pub fn supersede(&self, root: &Path, old_id: &str, new_text: &str) -> Result<MemoryRecord> {
        let mut old = self
            .get_by_id(old_id)?
            .with_context(|| format!("Memory record '{}' not found", old_id))?;

        let saved = self.save_memory(
            root,
            old.lane,
            &old.scope,
            new_text,
            old.ref_id.clone(),
            old.anchors.clone(),
            Some(old.id.clone()),
        )?;

        old.freshness = Freshness::Superseded;
        old.superseded_by = Some(saved.record.id.clone());
        old.updated_at = chrono::Utc::now().to_rfc3339();
        old.content_hash = old.compute_hash();

        vault::update_record_in_markdown(root, &old)?;
        self.upsert_record(&old)?;
        self.append_audit(
            "supersede",
            Some(&saved.record.id),
            &format!("{} superseded {}", saved.record.id, old.id),
        )?;

        let all = self.all_records()?;
        let proj = if old.scope == "global" {
            None
        } else {
            Some(old.scope.as_str())
        };
        vault::refresh_overviews(root, &all, proj)?;

        Ok(saved.record)
    }

    /// Deterministically flip affected Lane-A (`fact`) records to `STALE` when a commit or file changes.
    pub fn invalidate(&self, root: &Path, needle: &str) -> Result<Vec<String>> {
        let needle_norm = needle.trim().to_ascii_lowercase();
        if needle_norm.is_empty() {
            bail!("Must specify a non-empty commit SHA or file path to invalidate");
        }

        let records = self.all_records()?;
        let mut invalidated_ids = Vec::new();
        let mut touched_projects = Vec::new();

        for mut rec in records {
            if rec.lane != Lane::Fact || rec.freshness != Freshness::Fresh {
                continue;
            }
            let anchor_match = rec
                .anchors
                .iter()
                .any(|a| a.to_ascii_lowercase().contains(&needle_norm));
            let text_match = rec.text.to_ascii_lowercase().contains(&needle_norm);

            if anchor_match || text_match {
                rec.freshness = Freshness::Stale;
                rec.updated_at = chrono::Utc::now().to_rfc3339();
                rec.content_hash = rec.compute_hash();
                vault::update_record_in_markdown(root, &rec)?;
                self.upsert_record(&rec)?;
                self.append_audit(
                    "invalidate",
                    Some(&rec.id),
                    &format!("Marked STALE due to change in '{}'", needle),
                )?;
                if rec.scope != "global" && !touched_projects.contains(&rec.scope) {
                    touched_projects.push(rec.scope.clone());
                }
                invalidated_ids.push(rec.id);
            }
        }

        if !invalidated_ids.is_empty() {
            let all = self.all_records()?;
            for proj in &touched_projects {
                vault::refresh_overviews(root, &all, Some(proj))?;
            }
            if touched_projects.is_empty() {
                vault::refresh_overviews(root, &all, None)?;
            }
        }

        Ok(invalidated_ids)
    }

    /// Read-only FTS5/BM25 recall with deterministic ontology, scope, lane, and freshness boosts.
    pub fn recall(
        &self,
        query: &str,
        scope_mode: &str,
        current_project: Option<&str>,
        limit: usize,
        include_stale: bool,
    ) -> Result<Vec<RecallHit>> {
        let fts_query = build_safe_fts5_query(query);
        if fts_query.is_empty() {
            return Ok(Vec::new());
        }

        let mut stmt = self.conn.prepare(
            r#"
            SELECT
                m.id, m.lane, m.freshness, m.scope, m.text, m.source_file, m.ref_id,
                m.anchors_json, m.links_json, m.supersedes, m.superseded_by,
                m.confirmations, m.created_at, m.updated_at, m.content_hash,
                bm25(memories_fts, 0.5, 0.5, 2.0, 1.5, 1.2) AS bm25_score
            FROM memories_fts
            JOIN memories m ON m.id = memories_fts.id
            WHERE memories_fts MATCH ?1
            LIMIT 64
            "#,
        )?;

        let mut hits = Vec::new();
        let mut rows = stmt.query(params![fts_query])?;
        while let Some(row) = rows.next()? {
            let rec = row_to_record(row)?;
            let bm25_raw: f64 = row.get(15)?;

            // Scope filtering
            match scope_mode {
                "global" if rec.scope != "global" => continue,
                "project" => {
                    if let Some(proj) = current_project {
                        if rec.scope != proj {
                            continue;
                        }
                    } else if rec.scope == "global" {
                        continue;
                    }
                }
                _ => {}
            }

            // Freshness filtering
            if !include_stale
                && matches!(
                    rec.freshness,
                    Freshness::Expired | Freshness::Superseded
                )
            {
                continue;
            }

            // SQLite bm25() returns more negative values for better matches.
            let base_rel = (-bm25_raw).max(0.0) + 1.0;
            let scope_boost = match current_project {
                Some(proj) if rec.scope == proj => 1.45,
                _ if rec.scope == "global" => 1.10,
                _ => 0.85,
            };
            let score = base_rel * scope_boost * rec.lane.rank_boost() * rec.freshness.rank_boost();

            hits.push(RecallHit {
                record: rec,
                score,
                bm25_raw,
            });
        }

        hits.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        hits.truncate(limit);
        Ok(hits)
    }

    /// Reconstruct `.latch/index.sqlite` cleanly from canonical Markdown files (honoring Obsidian edits).
    pub fn rebuild(&self, root: &Path) -> Result<usize> {
        let records = vault::scan_all_markdown_records(root)?;
        self.conn.execute_batch(
            "DELETE FROM memories; DELETE FROM memories_fts; DELETE FROM edges;",
        )?;
        for rec in &records {
            self.upsert_record(rec)?;
        }
        self.append_audit(
            "rebuild",
            None,
            &format!("Rebuilt SQLite FTS5 index from {} Markdown entries", records.len()),
        )?;

        let mut projects: Vec<String> = records
            .iter()
            .filter(|r| r.scope != "global")
            .map(|r| r.scope.clone())
            .collect();
        projects.sort();
        projects.dedup();
        for p in &projects {
            vault::refresh_overviews(root, &records, Some(p))?;
        }
        if projects.is_empty() {
            vault::refresh_overviews(root, &records, None)?;
        }

        Ok(records.len())
    }

    pub fn get_by_id(&self, id: &str) -> Result<Option<MemoryRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, lane, freshness, scope, text, source_file, ref_id, anchors_json, links_json, supersedes, superseded_by, confirmations, created_at, updated_at, content_hash
             FROM memories WHERE id = ?1",
        )?;
        let mut rows = stmt.query(params![id])?;
        if let Some(row) = rows.next()? {
            Ok(Some(row_to_record(row)?))
        } else {
            Ok(None)
        }
    }

    pub fn all_records(&self) -> Result<Vec<MemoryRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, lane, freshness, scope, text, source_file, ref_id, anchors_json, links_json, supersedes, superseded_by, confirmations, created_at, updated_at, content_hash
             FROM memories ORDER BY updated_at DESC",
        )?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(row_to_record(row)?);
        }
        Ok(out)
    }

    pub fn status(&self, root: &Path, project: Option<&str>) -> Result<VaultStatus> {
        let records = self.all_records()?;
        let filtered: Vec<&MemoryRecord> = match project {
            Some(p) => records
                .iter()
                .filter(|r| r.scope == "global" || r.scope == p)
                .collect(),
            None => records.iter().collect(),
        };

        let audit_entries: usize = self
            .conn
            .query_row("SELECT COUNT(*) FROM audit_log", [], |r| r.get(0))
            .unwrap_or(0);

        Ok(VaultStatus {
            vault_root: root.display().to_string(),
            project: project.map(str::to_string),
            total: filtered.len(),
            fresh: filtered
                .iter()
                .filter(|r| r.freshness == Freshness::Fresh)
                .count(),
            stale: filtered
                .iter()
                .filter(|r| r.freshness == Freshness::Stale)
                .count(),
            expired: filtered
                .iter()
                .filter(|r| r.freshness == Freshness::Expired)
                .count(),
            superseded: filtered
                .iter()
                .filter(|r| r.freshness == Freshness::Superseded)
                .count(),
            facts: filtered.iter().filter(|r| r.lane == Lane::Fact).count(),
            decisions: filtered.iter().filter(|r| r.lane == Lane::Decision).count(),
            advisory: filtered.iter().filter(|r| r.lane == Lane::Advisory).count(),
            lessons: filtered.iter().filter(|r| r.lane == Lane::Lesson).count(),
            inbox_refs: vault::count_inbox_refs(root),
            audit_entries,
        })
    }

    /// Build a compact, prompt-cache-stable L0/L1 context brief (global + current project).
    pub fn build_context_brief(
        &self,
        root: &Path,
        project: Option<&str>,
        max_chars: usize,
    ) -> Result<String> {
        let records = self.all_records()?;
        let mut out = String::new();
        out.push_str("# MemoLatch Context (L0/L1)\n");
        out.push_str(&format!("vault: {}\n", root.display()));
        if let Some(p) = project {
            out.push_str(&format!("project: {}\n", p));
        }

        let global_recs: Vec<&MemoryRecord> = records
            .iter()
            .filter(|r| r.scope == "global" && r.freshness == Freshness::Fresh)
            .take(8)
            .collect();

        if !global_recs.is_empty() {
            out.push_str("\n## Global Rules & Confirmed Lessons\n");
            for r in global_recs {
                out.push_str(&format!(
                    "- [{}|{}] {}\n",
                    r.lane.as_str(),
                    r.id,
                    r.text.lines().next().unwrap_or("")
                ));
            }
        }

        if let Some(proj) = project {
            let proj_recs: Vec<&MemoryRecord> = records
                .iter()
                .filter(|r| r.scope == proj && r.freshness == Freshness::Fresh)
                .take(12)
                .collect();

            if !proj_recs.is_empty() {
                out.push_str(&format!("\n## Project `{}` Active Memory\n", proj));
                for r in proj_recs {
                    let prefix = if r.lane == Lane::Advisory {
                        "[advisory - verify against live code] "
                    } else {
                        ""
                    };
                    out.push_str(&format!(
                        "- [{}|{}] {}{}\n",
                        r.lane.as_str(),
                        r.id,
                        prefix,
                        r.text.lines().next().unwrap_or("")
                    ));
                }
            }
        }

        out.push_str(
            "\n_Use `memolatch recall \"<query>\"` for BM25/FTS5 search or `memolatch read-ref <ref_id>` for raw evidence._\n",
        );

        if out.chars().count() > max_chars {
            let truncated: String = out.chars().take(max_chars.saturating_sub(32)).collect();
            return Ok(format!(
                "{}\n...(truncated; run `memolatch recall` for details)\n",
                truncated
            ));
        }
        Ok(out)
    }
}

fn row_to_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<MemoryRecord> {
    let lane_s: String = row.get(1)?;
    let fresh_s: String = row.get(2)?;
    let anchors_s: String = row.get(7)?;
    let links_s: String = row.get(8)?;

    Ok(MemoryRecord {
        id: row.get(0)?,
        lane: Lane::from_str_lossy(&lane_s).unwrap_or(Lane::Decision),
        freshness: Freshness::from_str_lossy(&fresh_s),
        scope: row.get(3)?,
        text: row.get(4)?,
        source_file: row.get(5)?,
        ref_id: row.get(6)?,
        anchors: serde_json::from_str(&anchors_s).unwrap_or_default(),
        links: serde_json::from_str(&links_s).unwrap_or_default(),
        supersedes: row.get(9)?,
        superseded_by: row.get(10)?,
        confirmations: row.get(11)?,
        created_at: row.get(12)?,
        updated_at: row.get(13)?,
        content_hash: row.get(14)?,
    })
}

/// Convert arbitrary user/agent search text into a safe SQLite FTS5 query
/// using quoted OR-joined terms so special punctuation never causes FTS5 syntax errors.
pub fn build_safe_fts5_query(input: &str) -> String {
    let tokens: Vec<String> = input
        .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-')
        .map(|t| t.trim_matches('-'))
        .filter(|t| !t.is_empty())
        .map(|t| format!("\"{}\"*", t.replace('"', "")))
        .collect();
    tokens.join(" OR ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn save_recall_supersede_invalidate_and_rebuild() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        let idx = VaultIndex::open(root).unwrap();

        let fact = idx
            .save_memory(
                root,
                Lane::Fact,
                "acme-payments",
                "Integration tests require --test-threads=1 in src/db.rs",
                None,
                vec!["src/db.rs".to_string()],
                None,
            )
            .unwrap();
        assert_eq!(fact.record.lane, Lane::Fact);

        let dec = idx
            .save_memory(
                root,
                Lane::Decision,
                "acme-payments",
                "Use SQLite WAL mode instead of Postgres for [[local-storage]]",
                None,
                vec![],
                None,
            )
            .unwrap();
        assert_eq!(dec.record.links, vec!["local-storage".to_string()]);

        // Recall with BM25/FTS5
        let hits = idx
            .recall("SQLite WAL Postgres", "all", Some("acme-payments"), 5, false)
            .unwrap();
        assert!(!hits.is_empty());
        assert_eq!(hits[0].record.id, dec.record.id);

        // Supersede decision
        let dec2 = idx
            .supersede(
                root,
                &dec.record.id,
                "Use SQLite WAL mode with FTS5 BM25 ranking",
            )
            .unwrap();
        assert_eq!(dec2.supersedes.as_deref(), Some(dec.record.id.as_str()));
        let old = idx.get_by_id(&dec.record.id).unwrap().unwrap();
        assert_eq!(old.freshness, Freshness::Superseded);

        // Invalidate fact by file anchor
        let stale_ids = idx.invalidate(root, "src/db.rs").unwrap();
        assert_eq!(stale_ids, vec![fact.record.id.clone()]);
        let stale_fact = idx.get_by_id(&fact.record.id).unwrap().unwrap();
        assert_eq!(stale_fact.freshness, Freshness::Stale);

        // Cross-session advisory promotion
        let adv1 = idx
            .save_memory(
                root,
                Lane::Advisory,
                "acme-payments",
                "Always run cargo clippy before pushing",
                None,
                vec![],
                None,
            )
            .unwrap();
        assert!(!adv1.promoted_to_lesson);
        let adv2 = idx
            .save_memory(
                root,
                Lane::Advisory,
                "acme-payments",
                "Always run cargo clippy before pushing",
                None,
                vec![],
                None,
            )
            .unwrap();
        assert!(adv2.promoted_to_lesson);
        assert_eq!(adv2.record.lane, Lane::Lesson);
        assert_eq!(adv2.record.scope, "global");

        // Rebuild from Markdown cleanly
        let rebuilt_count = idx.rebuild(root).unwrap();
        assert!(rebuilt_count >= 4);
    }
}

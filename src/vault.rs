use crate::model::{
    extract_wikilinks, generate_record_id, Freshness, Lane, MemoryRecord, VaultConfig,
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

const META_PREFIX: &str = "<!-- memolatch: ";
const META_SUFFIX: &str = " -->";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EntryMeta {
    id: String,
    lane: Lane,
    freshness: Freshness,
    scope: String,
    #[serde(default)]
    ref_id: Option<String>,
    #[serde(default)]
    anchors: Vec<String>,
    #[serde(default)]
    links: Vec<String>,
    #[serde(default)]
    supersedes: Option<String>,
    #[serde(default)]
    superseded_by: Option<String>,
    #[serde(default = "default_one")]
    confirmations: u32,
    created_at: String,
    updated_at: String,
}

fn default_one() -> u32 {
    1
}

/// Atomically write text to a file via a sibling temporary file + rename.
pub fn atomic_write(path: &Path, content: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create parent dir {}", parent.display()))?;
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let tmp_name = format!(
        ".{}.tmp.{}.{}",
        file_name,
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    );
    let tmp_path = path.with_file_name(tmp_name);
    fs::write(&tmp_path, content)
        .with_context(|| format!("Failed to write temp file {}", tmp_path.display()))?;
    fs::rename(&tmp_path, path)
        .with_context(|| format!("Failed to atomically move into {}", path.display()))?;
    Ok(())
}

/// Lazily bootstrap the Obsidian-ready vault layout if any directory or core file is missing.
pub fn ensure_vault(root: &Path) -> Result<()> {
    let dirs = [
        root.to_path_buf(),
        root.join("global"),
        root.join("projects"),
        root.join("inbox"),
        root.join(".latch"),
    ];
    for dir in &dirs {
        if !dir.exists() {
            fs::create_dir_all(dir)
                .with_context(|| format!("Failed to create vault directory {}", dir.display()))?;
        }
    }

    let defaults: &[(&str, &str)] = &[
        (
            "INDEX.md",
            "---\ntitle: MemoLatch Vault Index\nlevel: L0\n---\n\n# MemoLatch Vault\n\nGlobal rules and active projects indexed locally for every coding agent.\n",
        ),
        (
            "global/preferences.md",
            "---\nscope: global\nlane: decision\n---\n\n# Global Preferences\n",
        ),
        (
            "global/decisions.md",
            "---\nscope: global\nlane: decision\n---\n\n# Global Decisions\n",
        ),
        (
            "global/lessons.md",
            "---\nscope: global\nlane: lesson\n---\n\n# Confirmed Cross-Session Lessons\n",
        ),
    ];

    for (rel, body) in defaults {
        let p = root.join(rel);
        if !p.exists() {
            atomic_write(&p, body)?;
        }
    }

    let cfg_path = root.join(".latch").join("config.toml");
    if !cfg_path.exists() {
        let cfg_toml = toml::to_string_pretty(&VaultConfig::default())?;
        atomic_write(&cfg_path, &cfg_toml)?;
    }

    Ok(())
}

pub fn load_config(root: &Path) -> Result<VaultConfig> {
    ensure_vault(root)?;
    let cfg_path = root.join(".latch").join("config.toml");
    let raw = fs::read_to_string(&cfg_path).unwrap_or_default();
    Ok(toml::from_str(&raw).unwrap_or_default())
}

pub fn save_config(root: &Path, cfg: &VaultConfig) -> Result<()> {
    ensure_vault(root)?;
    let cfg_path = root.join(".latch").join("config.toml");
    let raw = toml::to_string_pretty(cfg)?;
    atomic_write(&cfg_path, &raw)
}

/// Ensure a project's Markdown files exist under `projects/<slug>/`.
pub fn ensure_project(root: &Path, project: &str) -> Result<PathBuf> {
    ensure_vault(root)?;
    let proj_dir = root.join("projects").join(project);
    fs::create_dir_all(&proj_dir)?;

    let files: &[(&str, String)] = &[
        (
            "OVERVIEW.md",
            format!(
                "---\nproject: {}\nlevel: L1\n---\n\n# {} Overview\n\nNo recorded project memories yet.\n",
                project, project
            ),
        ),
        (
            "decisions.md",
            format!(
                "---\nproject: {}\nlane: decision\n---\n\n# {} Decisions\n",
                project, project
            ),
        ),
        (
            "facts.md",
            format!(
                "---\nproject: {}\nlane: fact\n---\n\n# {} Verified Facts\n",
                project, project
            ),
        ),
        (
            "advisory.md",
            format!(
                "---\nproject: {}\nlane: advisory\n---\n\n# {} Advisory Notes\n",
                project, project
            ),
        ),
    ];

    for (name, body) in files {
        let p = proj_dir.join(name);
        if !p.exists() {
            atomic_write(&p, body)?;
        }
    }
    Ok(proj_dir)
}

/// Target relative Markdown file for a given scope and trust lane.
pub fn target_markdown_file(scope: &str, lane: Lane) -> String {
    if scope == "global" {
        match lane {
            Lane::Decision | Lane::Fact => "global/decisions.md".to_string(),
            Lane::Lesson => "global/lessons.md".to_string(),
            Lane::Advisory => "global/lessons.md".to_string(),
        }
    } else {
        match lane {
            Lane::Fact => format!("projects/{}/facts.md", scope),
            Lane::Decision => format!("projects/{}/decisions.md", scope),
            Lane::Advisory | Lane::Lesson => format!("projects/{}/advisory.md", scope),
        }
    }
}

/// Format a single MemoryRecord as an Obsidian-friendly heading-chunked Markdown section.
pub fn format_record_section(record: &MemoryRecord) -> Result<String> {
    let meta = EntryMeta {
        id: record.id.clone(),
        lane: record.lane,
        freshness: record.freshness,
        scope: record.scope.clone(),
        ref_id: record.ref_id.clone(),
        anchors: record.anchors.clone(),
        links: record.links.clone(),
        supersedes: record.supersedes.clone(),
        superseded_by: record.superseded_by.clone(),
        confirmations: record.confirmations,
        created_at: record.created_at.clone(),
        updated_at: record.updated_at.clone(),
    };
    let meta_json = serde_json::to_string(&meta)?;

    let advisory_prefix = if record.lane == Lane::Advisory {
        "[advisory] "
    } else {
        ""
    };

    let mut section = String::new();
    section.push_str(&format!(
        "## [{}] {} | {}\n",
        record.id,
        record.freshness.as_str(),
        record.lane.as_str()
    ));
    section.push_str(&format!("{}{}{}\n", META_PREFIX, meta_json, META_SUFFIX));
    section.push_str(&format!("{}{}\n", advisory_prefix, record.text.trim()));

    let mut footers = Vec::new();
    if !record.anchors.is_empty() {
        footers.push(format!("anchors: {}", record.anchors.join(", ")));
    }
    if let Some(ref r) = record.ref_id {
        footers.push(format!("ref: `{}`", r));
    }
    if let Some(ref sup) = record.supersedes {
        footers.push(format!("supersedes: `{}`", sup));
    }
    if let Some(ref by) = record.superseded_by {
        footers.push(format!("superseded_by: `{}`", by));
    }
    if !footers.is_empty() {
        section.push_str(&format!("_({})_\n", footers.join(" · ")));
    }
    Ok(section)
}

/// Append a new record into its canonical Markdown file atomically.
pub fn append_record_to_markdown(root: &Path, record: &MemoryRecord) -> Result<()> {
    if record.scope != "global" {
        ensure_project(root, &record.scope)?;
    } else {
        ensure_vault(root)?;
    }
    let path = root.join(&record.source_file);
    let mut existing = fs::read_to_string(&path).unwrap_or_default();
    if !existing.ends_with('\n') && !existing.is_empty() {
        existing.push('\n');
    }
    if !existing.ends_with("\n\n") && !existing.is_empty() {
        existing.push('\n');
    }
    existing.push_str(&format_record_section(record)?);
    atomic_write(&path, &existing)
}

/// Update an existing record inside its canonical Markdown file by ID.
pub fn update_record_in_markdown(root: &Path, updated: &MemoryRecord) -> Result<bool> {
    let path = root.join(&updated.source_file);
    if !path.exists() {
        return Ok(false);
    }
    let raw = fs::read_to_string(&path)?;
    let (preamble, mut records) = split_preamble_and_records(&raw, &updated.source_file);
    let mut found = false;
    for rec in &mut records {
        if rec.id == updated.id {
            *rec = updated.clone();
            found = true;
            break;
        }
    }
    if !found {
        return Ok(false);
    }
    let mut rebuilt = preamble;
    for rec in &records {
        if !rebuilt.ends_with("\n\n") && !rebuilt.is_empty() {
            if !rebuilt.ends_with('\n') {
                rebuilt.push('\n');
            }
            rebuilt.push('\n');
        }
        rebuilt.push_str(&format_record_section(rec)?);
    }
    atomic_write(&path, &rebuilt)?;
    Ok(true)
}

/// Scan every Markdown memory file in `global/` and `projects/` (heading-aware chunking).
/// Also honors manual Obsidian edits and plain human-written sections.
pub fn scan_all_markdown_records(root: &Path) -> Result<Vec<MemoryRecord>> {
    ensure_vault(root)?;
    let mut all = Vec::new();

    for rel in &[
        "global/preferences.md",
        "global/decisions.md",
        "global/lessons.md",
    ] {
        let p = root.join(rel);
        if p.is_file() {
            let raw = fs::read_to_string(&p)?;
            let (_, mut recs) = split_preamble_and_records(&raw, rel);
            all.append(&mut recs);
        }
    }

    let projects_dir = root.join("projects");
    if projects_dir.is_dir() {
        let mut proj_entries: Vec<_> = fs::read_dir(&projects_dir)?
            .filter_map(|e| e.ok())
            .filter(|e| e.path().is_dir())
            .collect();
        proj_entries.sort_by_key(|e| e.file_name());

        for entry in proj_entries {
            let slug = entry.file_name().to_string_lossy().to_string();
            for fname in &["decisions.md", "facts.md", "advisory.md"] {
                let rel = format!("projects/{}/{}", slug, fname);
                let p = root.join(&rel);
                if p.is_file() {
                    let raw = fs::read_to_string(&p)?;
                    let (_, mut recs) = split_preamble_and_records(&raw, &rel);
                    all.append(&mut recs);
                }
            }
        }
    }

    Ok(all)
}

/// Split a Markdown file into its top-level header preamble and parsed `## ` entry chunks.
pub fn split_preamble_and_records(raw: &str, source_file: &str) -> (String, Vec<MemoryRecord>) {
    let mut preamble = String::new();
    let mut chunks: Vec<String> = Vec::new();
    let mut current: Option<String> = None;

    for line in raw.lines() {
        if line.starts_with("## ") {
            if let Some(chunk) = current.take() {
                chunks.push(chunk);
            }
            let mut s = String::from(line);
            s.push('\n');
            current = Some(s);
        } else if let Some(ref mut chunk) = current {
            chunk.push_str(line);
            chunk.push('\n');
        } else {
            preamble.push_str(line);
            preamble.push('\n');
        }
    }
    if let Some(chunk) = current {
        chunks.push(chunk);
    }

    let (default_scope, default_lane) = infer_scope_and_lane(source_file);
    let mut records = Vec::new();

    for chunk in chunks {
        if let Some(rec) = parse_chunk(&chunk, source_file, &default_scope, default_lane) {
            records.push(rec);
        }
    }

    (preamble, records)
}

fn infer_scope_and_lane(source_file: &str) -> (String, Lane) {
    if source_file.starts_with("global/") {
        let lane = if source_file.ends_with("lessons.md") {
            Lane::Lesson
        } else {
            Lane::Decision
        };
        ("global".to_string(), lane)
    } else if let Some(rest) = source_file.strip_prefix("projects/") {
        let mut parts = rest.splitn(2, '/');
        let slug = parts.next().unwrap_or("default-project").to_string();
        let file = parts.next().unwrap_or("");
        let lane = match file {
            "facts.md" => Lane::Fact,
            "advisory.md" => Lane::Advisory,
            _ => Lane::Decision,
        };
        (slug, lane)
    } else {
        ("global".to_string(), Lane::Decision)
    }
}

fn parse_chunk(
    chunk: &str,
    source_file: &str,
    default_scope: &str,
    default_lane: Lane,
) -> Option<MemoryRecord> {
    let mut lines = chunk.lines();
    let heading = lines.next()?.trim();
    let mut meta: Option<EntryMeta> = None;
    let mut body_lines: Vec<&str> = Vec::new();

    for line in lines {
        let trimmed = line.trim();
        if meta.is_none() && trimmed.starts_with(META_PREFIX) && trimmed.ends_with(META_SUFFIX) {
            let json_str = &trimmed[META_PREFIX.len()..trimmed.len() - META_SUFFIX.len()];
            if let Ok(parsed) = serde_json::from_str::<EntryMeta>(json_str) {
                meta = Some(parsed);
                continue;
            }
        }
        // Skip auto-generated footer line `_(anchors: ...)_`
        if trimmed.starts_with("_(") && trimmed.ends_with(")_") {
            continue;
        }
        body_lines.push(line);
    }

    let raw_body = body_lines.join("\n").trim().to_string();
    let clean_text = raw_body
        .strip_prefix("[advisory] ")
        .unwrap_or(&raw_body)
        .trim()
        .to_string();

    if clean_text.is_empty() && meta.is_none() {
        return None;
    }

    let now = chrono::Utc::now().to_rfc3339();
    let mut record = if let Some(m) = meta {
        let mut links = m.links;
        for l in extract_wikilinks(&clean_text) {
            if !links.contains(&l) {
                links.push(l);
            }
        }
        MemoryRecord {
            id: m.id,
            lane: m.lane,
            freshness: m.freshness,
            scope: m.scope,
            text: clean_text,
            source_file: source_file.to_string(),
            ref_id: m.ref_id,
            anchors: m.anchors,
            links,
            supersedes: m.supersedes,
            superseded_by: m.superseded_by,
            confirmations: m.confirmations,
            created_at: m.created_at,
            updated_at: m.updated_at,
            content_hash: String::new(),
        }
    } else {
        // Human-authored Obsidian section without metadata comment: treat as Lane B ground truth.
        let heading_title = heading.trim_start_matches("## ").trim();
        let combined = if clean_text.is_empty() {
            heading_title.to_string()
        } else {
            format!("{}: {}", heading_title, clean_text)
        };
        let mut hasher = Sha256::new();
        hasher.update(source_file.as_bytes());
        hasher.update(b"|");
        hasher.update(heading_title.as_bytes());
        let id_hex = format!("{:x}", hasher.finalize());
        MemoryRecord {
            id: format!("ml-obs-{}", &id_hex[..10]),
            lane: default_lane,
            freshness: Freshness::Fresh,
            scope: default_scope.to_string(),
            links: extract_wikilinks(&combined),
            text: combined,
            source_file: source_file.to_string(),
            ref_id: None,
            anchors: Vec::new(),
            supersedes: None,
            superseded_by: None,
            confirmations: 1,
            created_at: now.clone(),
            updated_at: now,
            content_hash: String::new(),
        }
    };

    record.content_hash = record.compute_hash();
    Some(record)
}

/// Write an immutable raw evidence receipt into `inbox/<ref_id>.md`.
pub fn write_inbox_ref(root: &Path, label: &str, raw_content: &str) -> Result<String> {
    ensure_vault(root)?;
    let ref_id = generate_record_id(label).replacen("ml-", "ref-", 1);
    let path = root.join("inbox").join(format!("{}.md", ref_id));
    let doc = format!(
        "---\nref_id: {}\nlabel: {}\nrecorded_at: {}\n---\n\n{}\n",
        ref_id,
        label,
        chrono::Utc::now().to_rfc3339(),
        raw_content
    );
    atomic_write(&path, &doc)?;
    Ok(ref_id)
}

/// Read an immutable raw evidence receipt from `inbox/<ref_id>.md`.
pub fn read_inbox_ref(root: &Path, ref_id: &str) -> Result<String> {
    if ref_id.contains('/') || ref_id.contains('\\') || ref_id.contains("..") {
        bail!("Invalid ref_id '{}': path traversal is not allowed", ref_id);
    }
    let clean = ref_id.trim_end_matches(".md");
    let path = root.join("inbox").join(format!("{}.md", clean));
    if !path.is_file() {
        bail!("Reference '{}' not found in inbox/", clean);
    }
    fs::read_to_string(&path).with_context(|| format!("Failed to read {}", path.display()))
}

/// Count inbox receipt files.
pub fn count_inbox_refs(root: &Path) -> usize {
    let inbox = root.join("inbox");
    fs::read_dir(inbox)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("md"))
                .count()
        })
        .unwrap_or(0)
}

/// Refresh compact L0 (`INDEX.md`) and L1 (`projects/<slug>/OVERVIEW.md`) briefs.
pub fn refresh_overviews(
    root: &Path,
    records: &[MemoryRecord],
    project: Option<&str>,
) -> Result<()> {
    ensure_vault(root)?;

    // L0: INDEX.md
    let mut projects: Vec<String> = records
        .iter()
        .filter(|r| r.scope != "global")
        .map(|r| r.scope.clone())
        .collect();
    projects.sort();
    projects.dedup();

    let global_active: Vec<&MemoryRecord> = records
        .iter()
        .filter(|r| r.scope == "global" && r.freshness == Freshness::Fresh)
        .take(8)
        .collect();

    let mut index_md = String::from(
        "---\ntitle: MemoLatch Vault Index\nlevel: L0\n---\n\n# MemoLatch Vault (L0 Index)\n\n## Global Highlights\n",
    );
    if global_active.is_empty() {
        index_md.push_str("- _(No global rules saved yet)_\n");
    } else {
        for r in global_active {
            index_md.push_str(&format!("- [{}] {}\n", r.lane.as_str(), first_line(&r.text)));
        }
    }
    index_md.push_str("\n## Active Projects\n");
    if projects.is_empty() {
        index_md.push_str("- _(No projects indexed yet)_\n");
    } else {
        for p in &projects {
            let count = records
                .iter()
                .filter(|r| r.scope == *p && r.freshness == Freshness::Fresh)
                .count();
            index_md.push_str(&format!(
                "- [[projects/{}/OVERVIEW|{}]] ({} fresh)\n",
                p, p, count
            ));
        }
    }
    atomic_write(&root.join("INDEX.md"), &index_md)?;

    // L1: Project OVERVIEW.md
    if let Some(proj) = project {
        ensure_project(root, proj)?;
        let proj_recs: Vec<&MemoryRecord> = records
            .iter()
            .filter(|r| r.scope == proj && r.freshness == Freshness::Fresh)
            .collect();

        let mut ov = format!(
            "---\nproject: {}\nlevel: L1\n---\n\n# {} (L1 Brief)\n\n",
            proj, proj
        );

        let decisions: Vec<_> = proj_recs
            .iter()
            .filter(|r| r.lane == Lane::Decision)
            .take(6)
            .collect();
        let facts: Vec<_> = proj_recs
            .iter()
            .filter(|r| r.lane == Lane::Fact)
            .take(6)
            .collect();
        let advisories: Vec<_> = proj_recs
            .iter()
            .filter(|r| r.lane == Lane::Advisory)
            .take(4)
            .collect();

        if !decisions.is_empty() {
            ov.push_str("## Decisions\n");
            for r in &decisions {
                ov.push_str(&format!("- `{}` {}\n", r.id, first_line(&r.text)));
            }
            ov.push('\n');
        }
        if !facts.is_empty() {
            ov.push_str("## Verified Facts\n");
            for r in &facts {
                ov.push_str(&format!("- `{}` {}\n", r.id, first_line(&r.text)));
            }
            ov.push('\n');
        }
        if !advisories.is_empty() {
            ov.push_str("## Advisory (Verify Against Live Code)\n");
            for r in &advisories {
                ov.push_str(&format!(
                    "- `{}` [advisory] {}\n",
                    r.id,
                    first_line(&r.text)
                ));
            }
            ov.push('\n');
        }
        if decisions.is_empty() && facts.is_empty() && advisories.is_empty() {
            ov.push_str("_(No active memories for this project yet.)_\n");
        }
        atomic_write(&root.join("projects").join(proj).join("OVERVIEW.md"), &ov)?;
    }

    Ok(())
}

fn first_line(s: &str) -> String {
    let line = s.lines().next().unwrap_or("").trim();
    if line.chars().count() > 160 {
        let truncated: String = line.chars().take(157).collect();
        format!("{}...", truncated)
    } else {
        line.to_string()
    }
}

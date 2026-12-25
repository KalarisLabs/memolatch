use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Lane {
    /// Lane A: Tool & Git verified facts (FRESH/STALE/EXPIRED).
    Fact,
    /// Lane B: Human preferences & decisions (explicit SUPERSEDES history).
    Decision,
    /// Lane C: Unverified agent observations ([advisory]).
    Advisory,
    /// Promoted Lane C: Cross-session confirmed durable lessons.
    Lesson,
}

impl Lane {
    pub fn as_str(&self) -> &'static str {
        match self {
            Lane::Fact => "fact",
            Lane::Decision => "decision",
            Lane::Advisory => "advisory",
            Lane::Lesson => "lesson",
        }
    }

    pub fn from_str_lossy(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "fact" | "lane-a" | "a" => Some(Lane::Fact),
            "decision" | "preference" | "lane-b" | "b" => Some(Lane::Decision),
            "advisory" | "observation" | "lane-c" | "c" => Some(Lane::Advisory),
            "lesson" => Some(Lane::Lesson),
            _ => None,
        }
    }

    /// Deterministic ranking boost for retrieval.
    pub fn rank_boost(&self) -> f64 {
        match self {
            Lane::Decision => 1.35,
            Lane::Fact => 1.25,
            Lane::Lesson => 1.20,
            Lane::Advisory => 0.85,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Freshness {
    Fresh,
    Stale,
    Expired,
    Superseded,
}

impl Freshness {
    pub fn as_str(&self) -> &'static str {
        match self {
            Freshness::Fresh => "FRESH",
            Freshness::Stale => "STALE",
            Freshness::Expired => "EXPIRED",
            Freshness::Superseded => "SUPERSEDED",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s.trim().to_ascii_uppercase().as_str() {
            "FRESH" => Freshness::Fresh,
            "STALE" => Freshness::Stale,
            "EXPIRED" => Freshness::Expired,
            "SUPERSEDED" => Freshness::Superseded,
            _ => Freshness::Fresh,
        }
    }

    pub fn rank_boost(&self) -> f64 {
        match self {
            Freshness::Fresh => 1.25,
            Freshness::Stale => 0.65,
            Freshness::Expired => 0.25,
            Freshness::Superseded => 0.15,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryRecord {
    pub id: String,
    pub lane: Lane,
    pub freshness: Freshness,
    /// `"global"` or a project slug (e.g. `"memolatch"`).
    pub scope: String,
    pub text: String,
    /// Relative path inside the vault (e.g. `projects/memolatch/facts.md`).
    pub source_file: String,
    #[serde(default)]
    pub ref_id: Option<String>,
    #[serde(default)]
    pub anchors: Vec<String>,
    #[serde(default)]
    pub links: Vec<String>,
    #[serde(default)]
    pub supersedes: Option<String>,
    #[serde(default)]
    pub superseded_by: Option<String>,
    #[serde(default = "default_confirmations")]
    pub confirmations: u32,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default)]
    pub content_hash: String,
}

fn default_confirmations() -> u32 {
    1
}

impl MemoryRecord {
    pub fn compute_hash(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.id.as_bytes());
        hasher.update(b"|");
        hasher.update(self.lane.as_str().as_bytes());
        hasher.update(b"|");
        hasher.update(self.freshness.as_str().as_bytes());
        hasher.update(b"|");
        hasher.update(self.scope.as_bytes());
        hasher.update(b"|");
        hasher.update(self.text.as_bytes());
        format!("{:x}", hasher.finalize())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecallHit {
    pub record: MemoryRecord,
    pub score: f64,
    pub bm25_raw: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultStatus {
    pub vault_root: String,
    pub project: Option<String>,
    pub total: usize,
    pub fresh: usize,
    pub stale: usize,
    pub expired: usize,
    pub superseded: usize,
    pub facts: usize,
    pub decisions: usize,
    pub advisory: usize,
    pub lessons: usize,
    pub inbox_refs: usize,
    pub audit_entries: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultConfig {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default = "default_true")]
    pub auto_adopt: bool,
    #[serde(default = "default_max_context")]
    pub max_context_chars: usize,
    #[serde(default)]
    pub connected_harnesses: Vec<String>,
}

fn default_version() -> u32 {
    1
}
fn default_true() -> bool {
    true
}
fn default_max_context() -> usize {
    2400
}

impl Default for VaultConfig {
    fn default() -> Self {
        Self {
            version: default_version(),
            auto_adopt: true,
            max_context_chars: default_max_context(),
            connected_harnesses: Vec::new(),
        }
    }
}

/// Extract `[[wikilinks]]` from markdown text.
pub fn extract_wikilinks(text: &str) -> Vec<String> {
    let mut links = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("[[") {
        let after = &rest[start + 2..];
        if let Some(end) = after.find("]]") {
            let target = after[..end].trim();
            if !target.is_empty() && !links.iter().any(|l| l == target) {
                links.push(target.to_string());
            }
            rest = &after[end + 2..];
        } else {
            break;
        }
    }
    links
}

/// Generate a deterministic-prefix unique ID (`ml-YYYYMMDD-<8hex>`).
pub fn generate_record_id(seed: &str) -> String {
    let now = chrono::Utc::now();
    let date = now.format("%Y%m%d").to_string();
    let mut hasher = Sha256::new();
    hasher.update(now.to_rfc3339().as_bytes());
    hasher.update(b"|");
    hasher.update(seed.as_bytes());
    hasher.update(format!("|{}", std::process::id()).as_bytes());
    let hex = format!("{:x}", hasher.finalize());
    format!("ml-{}-{}", date, &hex[..8])
}

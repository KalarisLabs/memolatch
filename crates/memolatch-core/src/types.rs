use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::MemolatchError;

/// MemoLatch's three trust lanes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Lane {
    /// Lane A: Tool- and Git-grounded facts with deterministic freshness states.
    A,
    /// Lane B: Human-stated preferences, architectural rules, and Obsidian edits.
    B,
    /// Lane C: Agent observations (`[advisory]`) and cross-session confirmed lessons.
    C,
}

impl Lane {
    /// Canonical single-letter string representation (`"A"`, `"B"`, `"C"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::B => "B",
            Self::C => "C",
        }
    }

    /// Parses either a canonical lane letter (`A`/`B`/`C`) or a CLI alias
    /// (`fact`, `decision`, `preference`, `advisory`, `lesson`).
    pub fn from_cli_alias(value: &str) -> Result<Self, MemolatchError> {
        match value.trim().to_ascii_lowercase().as_str() {
            "a" | "lane-a" | "fact" | "facts" => Ok(Self::A),
            "b" | "lane-b" | "decision" | "decisions" | "preference" | "preferences" => Ok(Self::B),
            "c" | "lane-c" | "advisory" | "lesson" | "lessons" | "observation" => Ok(Self::C),
            other => Err(MemolatchError::InvalidInput(format!(
                "unknown lane '{other}' (expected A/fact, B/decision, or C/advisory)"
            ))),
        }
    }
}

impl fmt::Display for Lane {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Lane {
    type Err = MemolatchError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_cli_alias(s)
    }
}

/// Specific semantic kind of a memory entry within its trust lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    /// Tool/git-verified operational or codebase fact (Lane A).
    Fact,
    /// Architectural or workflow decision (Lane B).
    Decision,
    /// Human coding style or personal preference (Lane B).
    Preference,
    /// Cross-session verified engineering lesson (Lane C, promoted).
    Lesson,
    /// Unverified single-session agent observation (Lane C).
    Advisory,
}

impl EntryKind {
    /// Canonical snake_case string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fact => "fact",
            Self::Decision => "decision",
            Self::Preference => "preference",
            Self::Lesson => "lesson",
            Self::Advisory => "advisory",
        }
    }

    /// Default trust lane associated with this entry kind.
    pub const fn default_lane(self) -> Lane {
        match self {
            Self::Fact => Lane::A,
            Self::Decision | Self::Preference => Lane::B,
            Self::Lesson | Self::Advisory => Lane::C,
        }
    }
}

impl fmt::Display for EntryKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EntryKind {
    type Err = MemolatchError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "fact" => Ok(Self::Fact),
            "decision" => Ok(Self::Decision),
            "preference" => Ok(Self::Preference),
            "lesson" => Ok(Self::Lesson),
            "advisory" => Ok(Self::Advisory),
            other => Err(MemolatchError::InvalidInput(format!(
                "unknown entry kind '{other}'"
            ))),
        }
    }
}

/// Visibility scope of a memory entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    /// Universal across all projects on the computer (`global/`).
    Global,
    /// Scoped to a single canonical repository (`projects/<slug>/`).
    Project,
}

impl Scope {
    /// Canonical snake_case string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Project => "project",
        }
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Scope {
    type Err = MemolatchError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "global" => Ok(Self::Global),
            "project" => Ok(Self::Project),
            other => Err(MemolatchError::InvalidInput(format!(
                "unknown scope '{other}' (expected global or project)"
            ))),
        }
    }
}

/// Epistemic trust level of an entry, used to weight recall ranking and context formatting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustTier {
    /// Explicitly authored by the user in chat, CLI, or Obsidian.
    HumanVerified,
    /// Grounded in deterministic tool execution, tests, or git receipts.
    ToolGrounded,
    /// Agent observation independently confirmed across multiple sessions or passing checks.
    AgentConfirmed,
    /// Single-session agent observation requiring verification against live code.
    AgentAdvisory,
}

impl TrustTier {
    /// Canonical snake_case string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HumanVerified => "human_verified",
            Self::ToolGrounded => "tool_grounded",
            Self::AgentConfirmed => "agent_confirmed",
            Self::AgentAdvisory => "agent_advisory",
        }
    }
}

impl fmt::Display for TrustTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TrustTier {
    type Err = MemolatchError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "human_verified" => Ok(Self::HumanVerified),
            "tool_grounded" => Ok(Self::ToolGrounded),
            "agent_confirmed" => Ok(Self::AgentConfirmed),
            "agent_advisory" => Ok(Self::AgentAdvisory),
            other => Err(MemolatchError::InvalidInput(format!(
                "unknown trust tier '{other}'"
            ))),
        }
    }
}

/// Lifecycle status of a memory entry in the bi-temporal DAG.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryStatus {
    /// Current active entry eligible for context and default recall.
    Active,
    /// Replaced by a newer revision via an explicit `SUPERSEDES` edge.
    Superseded,
    /// Deterministically invalidated due to code/commit drift or explicit revocation.
    Invalidated,
}

impl EntryStatus {
    /// Canonical snake_case string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Superseded => "superseded",
            Self::Invalidated => "invalidated",
        }
    }
}

impl fmt::Display for EntryStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EntryStatus {
    type Err = MemolatchError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "active" => Ok(Self::Active),
            "superseded" => Ok(Self::Superseded),
            "invalidated" => Ok(Self::Invalidated),
            other => Err(MemolatchError::InvalidInput(format!(
                "unknown entry status '{other}'"
            ))),
        }
    }
}

/// Deterministic freshness state for Evidence-Gated Memory evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Freshness {
    /// Anchors match the active worktree and entry is within TTL.
    Fresh,
    /// Anchored file or commit drifted, or entry was explicitly marked stale.
    Stale,
    /// Entry passed its deterministic TTL without re-verification.
    Expired,
}

impl Freshness {
    /// Canonical snake_case string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::Stale => "stale",
            Self::Expired => "expired",
        }
    }
}

impl fmt::Display for Freshness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Freshness {
    type Err = MemolatchError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "fresh" => Ok(Self::Fresh),
            "stale" => Ok(Self::Stale),
            "expired" => Ok(Self::Expired),
            other => Err(MemolatchError::InvalidInput(format!(
                "unknown freshness state '{other}'"
            ))),
        }
    }
}

/// Deterministic provenance source of a memory entry or raw evidence receipt.
///
/// Explicitly omits any `Llm` variant: MemoLatch itself never invokes LLMs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceSystem {
    /// Git commit, branch, or diff inspection.
    Git,
    /// Test suite invocation (`cargo test`, `pytest`, `vitest`, etc.).
    TestRunner,
    /// General shell / build command receipt.
    Shell,
    /// Direct filesystem observation or file-hash verification.
    Filesystem,
    /// Explicit human input via chat or direct prompt.
    User,
    /// Native coding-agent lifecycle hook invocation.
    Hook,
    /// Direct human edit inside Obsidian or a text editor.
    Obsidian,
    /// Direct `memolatch` CLI command invocation.
    Cli,
}

impl SourceSystem {
    /// Canonical snake_case string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Git => "git",
            Self::TestRunner => "test_runner",
            Self::Shell => "shell",
            Self::Filesystem => "filesystem",
            Self::User => "user",
            Self::Hook => "hook",
            Self::Obsidian => "obsidian",
            Self::Cli => "cli",
        }
    }
}

impl fmt::Display for SourceSystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SourceSystem {
    type Err = MemolatchError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "git" => Ok(Self::Git),
            "test_runner" | "test-runner" => Ok(Self::TestRunner),
            "shell" => Ok(Self::Shell),
            "filesystem" | "fs" => Ok(Self::Filesystem),
            "user" | "human" => Ok(Self::User),
            "hook" => Ok(Self::Hook),
            "obsidian" => Ok(Self::Obsidian),
            "cli" => Ok(Self::Cli),
            other => Err(MemolatchError::InvalidInput(format!(
                "unknown source system '{other}'"
            ))),
        }
    }
}

/// Author role associated with an immutable `inbox/` evidence receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// End user message or instruction.
    User,
    /// Coding agent response or summary.
    Assistant,
    /// Deterministic tool stdout/stderr output.
    Tool,
    /// Harness lifecycle or system event.
    System,
}

impl Role {
    /// Canonical snake_case string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Assistant => "assistant",
            Self::Tool => "tool",
            Self::System => "system",
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Role {
    type Err = MemolatchError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "user" => Ok(Self::User),
            "assistant" => Ok(Self::Assistant),
            "tool" => Ok(Self::Tool),
            "system" => Ok(Self::System),
            other => Err(MemolatchError::InvalidInput(format!(
                "unknown role '{other}'"
            ))),
        }
    }
}

/// Directed edge relation in MemoLatch's lineage DAG.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineageRelation {
    /// Evidence ref or file anchor grounds a memory entry.
    Grounds,
    /// Newer entry explicitly supersedes an older decision or fact.
    Supersedes,
    /// Entry was derived from or depends on another entry (for cascading invalidation).
    DerivedFrom,
    /// Subsequent session or check confirmed a Lane C observation.
    Confirms,
}

impl LineageRelation {
    /// Canonical snake_case string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Grounds => "grounds",
            Self::Supersedes => "supersedes",
            Self::DerivedFrom => "derived_from",
            Self::Confirms => "confirms",
        }
    }
}

impl fmt::Display for LineageRelation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for LineageRelation {
    type Err = MemolatchError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "grounds" => Ok(Self::Grounds),
            "supersedes" => Ok(Self::Supersedes),
            "derived_from" | "derived-from" => Ok(Self::DerivedFrom),
            "confirms" => Ok(Self::Confirms),
            other => Err(MemolatchError::InvalidInput(format!(
                "unknown lineage relation '{other}'"
            ))),
        }
    }
}

/// Directed edge stored in the bi-temporal lineage DAG.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineageEdge {
    /// Source node ID (e.g., newer entry ID or evidence ref ID).
    pub from_id: String,
    /// Target node ID (e.g., superseded entry ID or grounded entry ID).
    pub to_id: String,
    /// Semantic edge relation.
    pub relation: LineageRelation,
    /// RFC-3339 UTC timestamp when the edge was recorded.
    pub created_at: String,
}

/// Deterministic repository file/commit anchor attached to a Lane A fact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileAnchor {
    /// Anchor kind (e.g., `"file"`, `"symbol"`, `"commit"`, `"command"`).
    pub kind: String,
    /// Repository-relative normalized POSIX path (or command/ref identifier).
    pub path: String,
    /// BLAKE3 lower-hex hash of the anchored file when verified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blake3: Option<String>,
    /// Git commit SHA at which this anchor was verified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
}

/// Canonical project identity resolved without spawning a `git` subprocess.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectIdentity {
    /// Stable 12-hex-char BLAKE3 identifier derived from normalized remote URL or NFC primary root.
    pub project_id: String,
    /// Human-readable Obsidian folder slug under `projects/<slug>/`.
    pub slug: String,
    /// Unicode-NFC canonical primary repository root path.
    pub primary_root: PathBuf,
    /// Shared `.git` common directory across linked git worktrees (when inside a git repo).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub common_dir: Option<PathBuf>,
    /// Normalized `origin` remote (e.g., `github.com/kalarislabs/memolatch`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_normalized: Option<String>,
    /// Active caller worktree branch name (e.g., `main`, `feat/v2`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree_branch: Option<String>,
    /// Active caller worktree `HEAD` commit SHA.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree_head_sha: Option<String>,
    /// Whether the directory resides inside a Git repository.
    pub is_git_repo: bool,
}

/// Canonical memory entry stored in Obsidian Markdown and indexed in SQLite FTS5.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryEntry {
    /// Unique time-sortable identifier (`mem_<ulid>`).
    pub id: String,
    /// Trust lane (`A`, `B`, or `C`).
    pub lane: Lane,
    /// Semantic kind (`fact`, `decision`, `preference`, `lesson`, `advisory`).
    pub kind: EntryKind,
    /// Visibility scope (`global` or `project`).
    pub scope: Scope,
    /// Canonical project ID when `scope == Scope::Project`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    /// Human-readable Obsidian project slug when `scope == Scope::Project`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_slug: Option<String>,
    /// Short scannable title.
    pub title: String,
    /// Sanitized Markdown body text.
    pub body: String,
    /// Normalized tags (lowercase, deduplicated).
    #[serde(default)]
    pub tags: Vec<String>,
    /// Extracted `[[wikilinks]]` outside fenced/inline code spans.
    #[serde(default)]
    pub wikilinks: Vec<String>,
    /// Epistemic trust tier.
    pub trust_tier: TrustTier,
    /// Lifecycle status (`active`, `superseded`, `invalidated`).
    pub status: EntryStatus,
    /// Persisted freshness state (`fresh`, `stale`, `expired`).
    pub freshness: Freshness,
    /// Deterministic provenance source system.
    pub source_system: SourceSystem,
    /// Originating coding-agent harness ID (e.g., `"claude-code"`, `"codex"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_harness: Option<String>,
    /// Originating multi-agent orchestrator (e.g., `"t3-code"`, `"paseo"`, `"openhands"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub orchestrator: Option<String>,
    /// Originating session or orchestrator agent ID (e.g., `PASEO_AGENT_ID`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Git branch of the worktree where this entry was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree_branch: Option<String>,
    /// Git `HEAD` commit SHA of the worktree where this entry was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree_head_sha: Option<String>,
    /// Anchored files/commits for deterministic Lane A freshness checking.
    #[serde(default)]
    pub anchors: Vec<FileAnchor>,
    /// Linked immutable `inbox/` evidence reference IDs (`ev_<ulid>`).
    #[serde(default)]
    pub evidence_refs: Vec<String>,
    /// Prior entry ID superseded by this entry (if any).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes_id: Option<String>,
    /// Newer entry ID that superseded this entry (if `status == EntryStatus::Superseded`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by_id: Option<String>,
    /// Distinct session IDs that confirmed this entry (used for Lane C promotion).
    #[serde(default)]
    pub confirmed_sessions: Vec<String>,
    /// Optional time-to-live in seconds before transitioning to `Freshness::Expired`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u64>,
    /// RFC-3339 UTC creation timestamp.
    pub created_at: String,
    /// RFC-3339 UTC last-modified timestamp.
    pub updated_at: String,
    /// RFC-3339 UTC timestamp when anchors or checks were last verified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_at: Option<String>,
    /// RFC-3339 UTC deterministic expiration timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// Vault-relative Markdown file path containing this entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_file: Option<String>,
    /// BLAKE3 lower-hex digest of canonical entry content for dedup/change detection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_blake3: Option<String>,
}

/// Immutable raw evidence receipt stored under `inbox/` and inspected via `read-ref`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceRef {
    /// Unique identifier (`ev_<ulid>`).
    pub ref_id: String,
    /// Role of the actor/tool that produced the raw payload.
    pub role: Role,
    /// Deterministic source system.
    pub source_system: SourceSystem,
    /// Canonical project ID associated with this receipt (if inside a repo).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    /// Originating harness identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_harness: Option<String>,
    /// Originating orchestrator identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub orchestrator: Option<String>,
    /// Session or agent run ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Command executed (for shell/test tool receipts).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// Process exit code (for shell/test tool receipts).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// Vault-relative path to the immutable receipt file inside `inbox/`.
    pub inbox_path: String,
    /// Standard SHA-256 lower-hex digest of the raw evidence payload (EGM `SourceSpan`).
    pub sha256: String,
    /// BLAKE3 lower-hex digest for fast deduplication.
    pub blake3: String,
    /// Raw payload size in bytes.
    pub byte_len: u64,
    /// RFC-3339 UTC timestamp when captured.
    pub created_at: String,
    /// Optional short sanitized preview excerpt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excerpt: Option<String>,
}

/// Category of deterministic sanitizer finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SanitizeCategory {
    /// Prompt-injection or system-override payload (hard block).
    PromptInjection,
    /// Unicode Tag block, BiDi Trojan Source override, or confusable smuggling.
    UnicodeSmuggling,
    /// Recognized credential, private key, or API token pattern.
    Secret,
    /// High-entropy secret-like assignment value.
    HighEntropyToken,
    /// Disallowed NUL or C0 control character.
    ControlChar,
}

/// Action taken by the deterministic sanitizer for a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SanitizeAction {
    /// Hard-reject the entire write.
    Block,
    /// Replace the matched span with `[REDACTED:<rule_id>]`.
    Redact,
    /// Remove disallowed invisible/control characters.
    Strip,
}

/// Structured diagnostic emitted by the 3-stage deterministic sanitizer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizeViolation {
    /// Stable rule identifier (e.g., `INJ-001`, `SEC-GH-PAT`, `UNI-BIDI`).
    pub rule_id: String,
    /// Finding category.
    pub category: SanitizeCategory,
    /// Action taken (`block`, `redact`, `strip`).
    pub action: SanitizeAction,
    /// Human-readable diagnostic explanation (never echoes raw secrets).
    pub message: String,
    /// Byte offset in the input where the finding began (if applicable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<usize>,
    /// Byte length of the matched span (if applicable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub length: Option<usize>,
}

/// Result of running the 3-stage deterministic sanitizer over candidate text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizeOutcome {
    /// Redacted/cleaned text ready for persistence when `!blocked`.
    pub sanitized_text: String,
    /// `true` if one or more blocking violations occurred.
    pub blocked: bool,
    /// Count of redacted credential/secret spans.
    pub redacted_count: usize,
    /// Count of stripped control/invisible smuggling characters.
    pub stripped_count: usize,
    /// Detailed violations recorded during scanning.
    #[serde(default)]
    pub violations: Vec<SanitizeViolation>,
}

/// Query parameters for read-only FTS5 + bi-temporal + freshness-aware recall.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecallQuery {
    /// Raw search query string.
    pub query: String,
    /// Optional scope filter (`None` searches both global and active project).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<Scope>,
    /// Canonical project ID to include alongside global entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    /// Optional trust-lane filter (empty means all lanes).
    #[serde(default)]
    pub lanes: Vec<Lane>,
    /// Include `STALE` entries in recall results.
    #[serde(default)]
    pub include_stale: bool,
    /// Include `SUPERSEDED` and `EXPIRED` historical entries.
    #[serde(default)]
    pub include_history: bool,
    /// Optional lower bound RFC-3339 UTC timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<String>,
    /// Optional upper bound RFC-3339 UTC timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<String>,
    /// Maximum number of hits to return.
    pub limit: usize,
}

impl Default for RecallQuery {
    fn default() -> Self {
        Self {
            query: String::new(),
            scope: None,
            project_id: None,
            lanes: Vec::new(),
            include_stale: true,
            include_history: false,
            since: None,
            until: None,
            limit: 10,
        }
    }
}

/// Single ranked search hit returned by `memolatch recall`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecallHit {
    /// Matched memory entry.
    pub entry: MemoryEntry,
    /// Read-time effective freshness evaluated against the caller's active worktree.
    pub effective_freshness: Freshness,
    /// Optional worktree-mismatch note (e.g., `"STALE in this worktree · verified on feat/v2@1111111"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freshness_note: Option<String>,
    /// Combined BM25 + lane + freshness ranking score (higher is more relevant).
    pub score: f64,
    /// Optional FTS5 highlight snippet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
}

/// Stable, deterministic L0/L1 session context bundle returned by `memolatch context`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextBundle {
    /// Vault root directory.
    pub vault_path: PathBuf,
    /// Resolved project identity for the caller's working directory (if any).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<ProjectIdentity>,
    /// Active global Lane B preferences and cross-project decisions.
    #[serde(default)]
    pub global_rules: Vec<MemoryEntry>,
    /// Active global Lane C confirmed lessons.
    #[serde(default)]
    pub global_lessons: Vec<MemoryEntry>,
    /// Active project Lane B decisions.
    #[serde(default)]
    pub project_decisions: Vec<MemoryEntry>,
    /// Active project Lane A facts (evaluated against active worktree).
    #[serde(default)]
    pub project_facts: Vec<MemoryEntry>,
    /// Recent project Lane C advisories labeled `[advisory]`.
    #[serde(default)]
    pub project_advisories: Vec<MemoryEntry>,
    /// Deterministic, prompt-cache-safe rendered Markdown brief.
    pub rendered_markdown: String,
    /// Conservative token estimate (`bytes / 4`) of `rendered_markdown`.
    pub estimated_tokens: usize,
    /// BLAKE3 lower-hex digest of `rendered_markdown`.
    pub content_blake3: String,
}

/// Summary health and entry-count snapshot returned by `memolatch status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultStatus {
    /// Vault root directory.
    pub vault_path: PathBuf,
    /// Schema version recorded in SQLite / config.
    pub schema_version: u32,
    /// Resolved project for the current working directory (if any).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<ProjectIdentity>,
    /// Total entries indexed (active + superseded + invalidated).
    pub total_entries: usize,
    /// Currently active entries.
    pub active_entries: usize,
    /// Active entries currently `FRESH`.
    pub fresh_count: usize,
    /// Active entries currently `STALE`.
    pub stale_count: usize,
    /// Active entries currently `EXPIRED`.
    pub expired_count: usize,
    /// Active Lane A fact count.
    pub lane_a_count: usize,
    /// Active Lane B human rule/decision count.
    pub lane_b_count: usize,
    /// Active Lane C confirmed lesson count.
    pub lane_c_confirmed_count: usize,
    /// Active Lane C advisory observation count.
    pub lane_c_advisory_count: usize,
    /// Historical superseded entry count.
    pub superseded_count: usize,
    /// Total immutable evidence receipts in `inbox/`.
    pub evidence_ref_count: usize,
    /// Number of hash-chained entries in `audit_ledger`.
    pub audit_ledger_entries: usize,
    /// Whether the SHA-256 `audit_ledger` hash chain verified cleanly.
    pub audit_chain_valid: bool,
    /// Number of distinct projects tracked in the vault.
    pub project_count: usize,
    /// Harnesses currently wired into MemoLatch.
    #[serde(default)]
    pub connected_harnesses: Vec<HarnessId>,
}

/// Severity outcome of an individual `memolatch doctor` diagnostic check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorStatus {
    /// Check passed cleanly.
    Pass,
    /// Non-fatal condition requiring user awareness (e.g., competing harness memory enabled).
    Warn,
    /// Fatal integrity or connectivity error.
    Fail,
}

/// Single diagnostic check inside a `DoctorReport`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorCheck {
    /// Stable machine-readable check ID (e.g., `vault.writable`, `audit.chain`, `omp.memory`).
    pub id: String,
    /// Short human-readable title.
    pub name: String,
    /// Outcome (`pass`, `warn`, `fail`).
    pub status: DoctorStatus,
    /// Concise diagnostic details.
    pub message: String,
    /// Optional concrete remediation command or instruction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

/// Full environment, vault, harness, and integrity report from `memolatch doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    /// Vault root directory inspected.
    pub vault_path: PathBuf,
    /// Operating system identifier (`linux`, `macos`, `windows`).
    pub os: String,
    /// Whether running inside a container (Docker / OpenHands / CI sandbox).
    pub in_container: bool,
    /// `true` iff no check has `DoctorStatus::Fail`.
    pub ok: bool,
    /// Ordered list of diagnostic checks.
    pub checks: Vec<DoctorCheck>,
}

/// Tamper-evident SHA-256 hash-chained audit ledger record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLedgerEntry {
    /// Monotonically increasing sequence number (`1, 2, ...`).
    pub seq: i64,
    /// Action verb (e.g., `"save"`, `"supersede"`, `"invalidate"`, `"confirm"`, `"rebuild"`).
    pub action: String,
    /// Target memory/evidence/project ID.
    pub target_id: String,
    /// Originating harness ID (if known).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_harness: Option<String>,
    /// Originating orchestrator ID (if known).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub orchestrator: Option<String>,
    /// Originating session ID (if known).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// SHA-256 lower-hex hash of the canonical event payload.
    pub payload_sha256: String,
    /// Previous ledger entry's `entry_hash` (`"0".repeat(64)` for genesis `seq == 1`).
    pub prev_hash: String,
    /// `SHA-256(seq | action | target_id | payload_sha256 | prev_hash | created_at)`.
    pub entry_hash: String,
    /// RFC-3339 UTC timestamp.
    pub created_at: String,
}

/// Local vault settings stored in `~/.memolatch/.latch/config.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VaultConfig {
    /// Config/vault schema version.
    pub schema_version: u32,
    /// Automatically detect and wire newly installed coding agents (`< 3 ms` check).
    pub auto_adopt: bool,
    /// Token budget cap for the L0/L1 session context brief.
    pub max_context_tokens: usize,
    /// Default TTL in seconds for Lane A tool/git facts before becoming `EXPIRED` (7 days).
    pub default_lane_a_ttl_seconds: u64,
    /// Default TTL in seconds for unconfirmed Lane C advisories (14 days).
    pub default_advisory_ttl_seconds: u64,
    /// Distinct sessions required before promoting a Lane C advisory to a confirmed lesson.
    pub confirm_sessions_required: usize,
    /// Deterministic mapping of `project_id -> slug` for collision-free Obsidian folder names.
    pub projects: BTreeMap<String, String>,
    /// Harnesses explicitly wired by `memolatch init` / `memolatch connect`.
    pub connected_harnesses: Vec<HarnessId>,
}

impl Default for VaultConfig {
    fn default() -> Self {
        Self {
            schema_version: crate::SCHEMA_VERSION,
            auto_adopt: true,
            max_context_tokens: 1_500,
            default_lane_a_ttl_seconds: 604_800,
            default_advisory_ttl_seconds: 1_209_600,
            confirm_sessions_required: 2,
            projects: BTreeMap::new(),
            connected_harnesses: Vec::new(),
        }
    }
}

/// Supported coding-agent harnesses and multi-agent orchestrators (Tier 1 & Tier 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HarnessId {
    /// Anthropic Claude Code CLI, Agent Teams, and subagents.
    ClaudeCode,
    /// OpenAI Codex CLI and subagents.
    Codex,
    /// Google Antigravity (`agy`) CLI, IDE, and Swarms.
    Antigravity,
    /// Grok Build (`grok` CLI & Desktop, formerly Cursor).
    GrokBuild,
    /// Cursor / legacy `.cursor/` hooks & rules compatibility.
    Cursor,
    /// OpenCode CLI.
    OpenCode,
    /// GitHub Copilot CLI.
    CopilotCli,
    /// Devin Desktop & Devin CLI (formerly Windsurf).
    Devin,
    /// Legacy Windsurf (`~/.codeium/windsurf`) detection.
    Windsurf,
    /// Qwen Code CLI (millisecond hook timeout profile).
    QwenCode,
    /// Factory Droid CLI.
    FactoryDroid,
    /// KalarisLabs Kalki-Code headless Rust CLI (`policy.toml` deny-first).
    Kalki,
    /// DeepSeek Harness (`dsh`).
    #[serde(rename = "dsh")]
    DeepSeekHarness,
    /// Pi / Oh-My-Pi (`omp`, requires `~/.omp/agent/RULES.md` for subagents).
    #[serde(rename = "omp")]
    OhMyPi,
    /// Cline (VS Code / JetBrains / Desktop / CLI).
    Cline,
    /// Legacy Roo Code detection.
    RooCode,
    /// Block Goose (`aaif-goose/goose`).
    Goose,
    /// Sourcegraph Amp.
    Amp,
    /// JetBrains Junie.
    Junie,
    /// OpenHands / Agent Canvas (local worktrees & Docker ACP).
    OpenHands,
    /// T3 Code multi-provider worktree orchestrator (`pingdotgg/t3code`).
    T3Code,
    /// Paseo multi-agent worktree orchestrator (`getpaseo/paseo`).
    Paseo,
    /// Any other Agent Skills standard compliant harness.
    Generic,
}

impl HarnessId {
    /// All known harnesses in deterministic canonical order.
    pub const ALL: &'static [Self] = &[
        Self::ClaudeCode,
        Self::Codex,
        Self::Antigravity,
        Self::GrokBuild,
        Self::Cursor,
        Self::OpenCode,
        Self::CopilotCli,
        Self::Devin,
        Self::Windsurf,
        Self::QwenCode,
        Self::FactoryDroid,
        Self::Kalki,
        Self::DeepSeekHarness,
        Self::OhMyPi,
        Self::Cline,
        Self::RooCode,
        Self::Goose,
        Self::Amp,
        Self::Junie,
        Self::OpenHands,
        Self::T3Code,
        Self::Paseo,
        Self::Generic,
    ];

    /// Canonical kebab-case CLI/config identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClaudeCode => "claude-code",
            Self::Codex => "codex",
            Self::Antigravity => "antigravity",
            Self::GrokBuild => "grok-build",
            Self::Cursor => "cursor",
            Self::OpenCode => "opencode",
            Self::CopilotCli => "copilot-cli",
            Self::Devin => "devin",
            Self::Windsurf => "windsurf",
            Self::QwenCode => "qwen-code",
            Self::FactoryDroid => "factory-droid",
            Self::Kalki => "kalki",
            Self::DeepSeekHarness => "dsh",
            Self::OhMyPi => "omp",
            Self::Cline => "cline",
            Self::RooCode => "roo-code",
            Self::Goose => "goose",
            Self::Amp => "amp",
            Self::Junie => "junie",
            Self::OpenHands => "openhands",
            Self::T3Code => "t3-code",
            Self::Paseo => "paseo",
            Self::Generic => "generic",
        }
    }

    /// Integration tier (`1` = native lifecycle hooks, `2` = universal skill + rules/policy).
    pub const fn tier(self) -> u8 {
        match self {
            Self::ClaudeCode
            | Self::Codex
            | Self::Antigravity
            | Self::GrokBuild
            | Self::Cursor
            | Self::CopilotCli
            | Self::Devin
            | Self::QwenCode
            | Self::FactoryDroid => 1,
            Self::OpenCode
            | Self::Kalki
            | Self::Windsurf
            | Self::DeepSeekHarness
            | Self::OhMyPi
            | Self::Cline
            | Self::RooCode
            | Self::Goose
            | Self::Amp
            | Self::Junie
            | Self::OpenHands
            | Self::T3Code
            | Self::Paseo
            | Self::Generic => 2,
        }
    }
}

impl fmt::Display for HarnessId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for HarnessId {
    type Err = MemolatchError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "claude" | "claude-code" | "claude_code" => Ok(Self::ClaudeCode),
            "codex" | "codex-cli" => Ok(Self::Codex),
            "antigravity" | "agy" | "gemini" => Ok(Self::Antigravity),
            "grok" | "grok-build" | "grok_build" => Ok(Self::GrokBuild),
            "cursor" | "cursor-cli" => Ok(Self::Cursor),
            "opencode" | "open-code" => Ok(Self::OpenCode),
            "copilot" | "copilot-cli" | "copilot_cli" => Ok(Self::CopilotCli),
            "devin" | "devin-cli" | "devin-desktop" => Ok(Self::Devin),
            "windsurf" => Ok(Self::Windsurf),
            "qwen" | "qwen-code" | "qwen_code" => Ok(Self::QwenCode),
            "droid" | "factory-droid" | "factory_droid" => Ok(Self::FactoryDroid),
            "kalki" | "kalki-code" | "kalki_code" => Ok(Self::Kalki),
            "dsh" | "deepseek" | "deepseek-harness" => Ok(Self::DeepSeekHarness),
            "omp" | "pi" | "oh-my-pi" | "oh_my_pi" => Ok(Self::OhMyPi),
            "cline" => Ok(Self::Cline),
            "roo" | "roo-code" | "roo_code" => Ok(Self::RooCode),
            "goose" => Ok(Self::Goose),
            "amp" => Ok(Self::Amp),
            "junie" | "jetbrains-junie" => Ok(Self::Junie),
            "openhands" | "open-hands" | "agent-canvas" => Ok(Self::OpenHands),
            "t3" | "t3code" | "t3-code" | "t3_code" => Ok(Self::T3Code),
            "paseo" => Ok(Self::Paseo),
            "generic" => Ok(Self::Generic),
            other => Err(MemolatchError::InvalidInput(format!(
                "unknown harness '{other}'"
            ))),
        }
    }
}

/// Native coding-agent lifecycle hook event types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HookEvent {
    /// Agent session startup (or post-compaction re-arm).
    SessionStart,
    /// User prompt submission before model invocation.
    PrePrompt,
    /// Antigravity (`agy`) pre-invocation context injection point.
    PreInvocation,
    /// Post-tool execution hook (deterministic Lane A capture & Grok Build fallback).
    PostTool,
    /// End-of-turn / stop hook (immutable `inbox/` receipt + git staleness check).
    Stop,
    /// Pre-compaction hook (re-arms L0/L1 session context across compaction).
    PreCompact,
}

impl HookEvent {
    /// Canonical kebab-case CLI event name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SessionStart => "session-start",
            Self::PrePrompt => "pre-prompt",
            Self::PreInvocation => "pre-invocation",
            Self::PostTool => "post-tool",
            Self::Stop => "stop",
            Self::PreCompact => "pre-compact",
        }
    }
}

impl fmt::Display for HookEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for HookEvent {
    type Err = MemolatchError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "session-start" | "session_start" | "sessionstart" | "taskstart" | "task-start" => {
                Ok(Self::SessionStart)
            }
            "pre-prompt" | "pre_prompt" | "preprompt" | "userpromptsubmit"
            | "beforesubmitprompt" => Ok(Self::PrePrompt),
            "pre-invocation" | "pre_invocation" | "preinvocation" => Ok(Self::PreInvocation),
            "post-tool" | "post_tool" | "posttool" | "posttooluse" | "post-tool-use" => {
                Ok(Self::PostTool)
            }
            "stop" | "postinvocation" | "post-invocation" => Ok(Self::Stop),
            "pre-compact" | "pre_compact" | "precompact" => Ok(Self::PreCompact),
            other => Err(MemolatchError::InvalidInput(format!(
                "unknown hook event '{other}'"
            ))),
        }
    }
}

/// Dual-case (snake_case + camelCase) normalized stdin JSON envelope for lifecycle hooks.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct HookInput {
    /// Session or conversation identifier.
    #[serde(
        alias = "sessionId",
        alias = "conversation_id",
        alias = "conversationId"
    )]
    pub session_id: Option<String>,
    /// Raw hook event name reported by the calling harness.
    #[serde(alias = "hookEventName", alias = "event")]
    pub hook_event_name: Option<String>,
    /// Working directory of the calling agent session.
    #[serde(alias = "workspaceRoot", alias = "project_dir", alias = "projectDir")]
    pub cwd: Option<PathBuf>,
    /// Multi-root workspace paths (used by Cursor / Grok Build hooks).
    #[serde(alias = "workspaceRoots")]
    pub workspace_roots: Vec<PathBuf>,
    /// Tool name (on `PostTool` hooks).
    #[serde(alias = "toolName")]
    pub tool_name: Option<String>,
    /// Unique tool call/use ID (for event idempotency deduplication).
    #[serde(alias = "toolUseId", alias = "tool_call_id", alias = "toolCallId")]
    pub tool_use_id: Option<String>,
    /// Tool invocation input JSON payload.
    #[serde(alias = "toolInput", alias = "toolArgs", alias = "tool_args")]
    pub tool_input: Option<serde_json::Value>,
    /// Tool invocation output/response JSON payload.
    #[serde(
        alias = "toolResponse",
        alias = "tool_output",
        alias = "toolOutput",
        alias = "toolResult",
        alias = "tool_result"
    )]
    pub tool_response: Option<serde_json::Value>,
    /// User prompt text (on `PrePrompt` / `UserPromptSubmit` hooks).
    #[serde(alias = "user_prompt", alias = "userPrompt")]
    pub prompt: Option<String>,
    /// Last assistant message text (Claude Code `Stop` flush-race guard).
    #[serde(alias = "lastAssistantMessage")]
    pub last_assistant_message: Option<String>,
    /// Path to the harness transcript file (if provided).
    #[serde(alias = "transcriptPath")]
    pub transcript_path: Option<PathBuf>,
    /// Subagent role or type when invoked inside a subagent/team.
    #[serde(alias = "subagentType")]
    pub subagent_type: Option<String>,
    /// Trigger reason (e.g., `"startup"`, `"resume"`, `"compact"`).
    #[serde(alias = "trigger")]
    pub source: Option<String>,
    /// Preserves any harness-specific extension fields without failing deserialization.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Deterministic structured result produced by `memolatch hook` before harness-specific formatting.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HookOutput {
    /// `true` when suppressed by double-fire guard (`GROK_HOOK_EVENT` / `CURSOR_VERSION`) or dedup ring.
    #[serde(default)]
    pub suppressed: bool,
    /// Optional L0/L1 context or targeted recall block to inject into the agent prompt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub additional_context: Option<String>,
    /// Optional concise human/system status message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_message: Option<String>,
    /// `inbox/` evidence reference ID recorded during this hook (if any).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_ref_id: Option<String>,
    /// Memory entry ID created or updated during this hook (if any).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_entry_id: Option<String>,
    /// Number of Lane A facts flipped to `STALE` during this hook.
    #[serde(default)]
    pub stale_invalidated: usize,
}

/// Kind of external file or configuration block managed by `memolatch init`/`connect`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedKind {
    /// Real file copy of `SKILL.md` in a harness skill root.
    SkillFile,
    /// Delimited `<!-- memolatch:start --> ... <!-- memolatch:end -->` rules block.
    RulesBlock,
    /// Native harness hook JSON/script entry.
    HookConfig,
    /// Harness policy rule (e.g., Kalki `policy.toml` allow rule).
    PolicyRule,
    /// Harness skills registry JSON entry (e.g., Antigravity `skills.json`).
    SkillsRegistry,
}

/// Single file or managed-block record tracked for clean `memolatch uninstall`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedFileEntry {
    /// Absolute path to the created or patched file.
    pub path: PathBuf,
    /// Category of managed artifact.
    pub kind: ManagedKind,
    /// Associated harness (if specific to one harness).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<HarnessId>,
    /// BLAKE3 lower-hex digest of the managed content/file when last written.
    pub blake3: String,
    /// `true` if MemoLatch created the file from scratch (safe to delete on uninstall if unchanged);
    /// `false` if MemoLatch only patched an existing user file (strip only MemoLatch's block/entry).
    pub created_by_memolatch: bool,
    /// RFC-3339 UTC timestamp of last sync.
    pub updated_at: String,
}

/// Manifest stored at `~/.memolatch/.latch/managed-files.json` (Paseo `sync.ts` pattern).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ManagedManifest {
    /// Manifest schema version.
    pub schema_version: u32,
    /// Deterministic list of all external files/blocks managed by MemoLatch.
    pub files: Vec<ManagedFileEntry>,
}

impl Default for ManagedManifest {
    fn default() -> Self {
        Self {
            schema_version: crate::SCHEMA_VERSION,
            files: Vec::new(),
        }
    }
}

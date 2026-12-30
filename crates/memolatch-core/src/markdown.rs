//! Hand-rolled zero-copy Obsidian Markdown frontmatter parser, code-fence-aware
//! `[[wikilink]]` extractor, structured + human-freehand vault Markdown parser,
//! deterministic canonical LF serializer, and fast token estimator.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::str::FromStr;

use memchr::memchr;

use crate::error::{MemolatchError, Result};
use crate::git::blake3_bytes;
use crate::types::{
    EntryKind, EntryStatus, FileAnchor, Freshness, Lane, MemoryEntry, Scope, SourceSystem,
    TrustTier,
};

/// Hard cap on YAML frontmatter size (64 KiB) to prevent memory exhaustion on
/// malformed or hostile Markdown inputs.
pub const MAX_FRONTMATTER_BYTES: usize = 64 * 1024;

/// MemoLatch-managed frontmatter keys rendered canonically by
/// [`render_vault_markdown`]. Any other frontmatter key is preserved verbatim
/// in [`ParsedFrontmatter::extra_lines`].
pub const MANAGED_FRONTMATTER_KEYS: &[&str] = &[
    "memolatch_schema",
    "schema_version",
    "scope",
    "project_id",
    "project_slug",
    "file_kind",
    "lane",
    "updated_at",
    "tags",
];

/// Parsed scalar or list value from Obsidian YAML frontmatter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrontmatterValue<'a> {
    /// Single string value (zero-copy borrowed when unquoted or escape-free).
    Scalar(Cow<'a, str>),
    /// Inline (`[a, b]`) or block (`- a\n- b`) list of string items.
    List(Vec<Cow<'a, str>>),
}

impl<'a> FrontmatterValue<'a> {
    /// Returns the scalar value if this entry is a [`FrontmatterValue::Scalar`].
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Scalar(s) => Some(s.as_ref()),
            Self::List(_) => None,
        }
    }

    /// Returns the list items if this entry is a [`FrontmatterValue::List`].
    pub fn as_list(&self) -> Option<&[Cow<'a, str>]> {
        match self {
            Self::List(items) => Some(items.as_slice()),
            Self::Scalar(_) => None,
        }
    }
}

/// Zero-copy parsed Obsidian YAML frontmatter plus remaining Markdown body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedFrontmatter<'a> {
    /// `true` when the input began with a valid `---` frontmatter fence.
    pub has_frontmatter: bool,
    /// All parsed frontmatter key-value pairs (both MemoLatch and user keys).
    pub fields: BTreeMap<&'a str, FrontmatterValue<'a>>,
    /// Unknown user-authored Obsidian properties (e.g. `aliases`, `cssclasses`,
    /// `publish`, Dataview properties) captured verbatim for lossless round-trip.
    pub extra_lines: Vec<&'a str>,
    /// Remaining Markdown body after the closing `---` delimiter (or the full
    /// document if no frontmatter was present).
    pub body: &'a str,
}

impl<'a> ParsedFrontmatter<'a> {
    /// Convenience lookup for a scalar frontmatter field.
    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.fields.get(key).and_then(FrontmatterValue::as_str)
    }

    /// Convenience lookup for a list frontmatter field.
    pub fn get_list(&self, key: &str) -> Option<&[Cow<'a, str>]> {
        self.fields.get(key).and_then(FrontmatterValue::as_list)
    }
}

/// Canonical frontmatter metadata used when serializing a MemoLatch vault
/// Markdown document via [`render_vault_markdown`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VaultFrontmatterMeta {
    /// Vault schema version (defaults to [`crate::SCHEMA_VERSION`] when `0`).
    pub schema_version: u32,
    /// Document visibility scope (`global` or `project`).
    pub scope: Option<Scope>,
    /// Canonical project ID for project-scoped vault files.
    pub project_id: Option<String>,
    /// Human-readable Obsidian project slug for project-scoped vault files.
    pub project_slug: Option<String>,
    /// Logical file kind (e.g., `"decisions"`, `"facts"`, `"rules"`, `"lessons"`, `"overview"`).
    pub file_kind: Option<String>,
    /// Primary trust lane for lane-specific vault files.
    pub lane: Option<Lane>,
    /// RFC-3339 UTC timestamp of last canonical update.
    pub updated_at: Option<String>,
    /// Document-level Obsidian tags (deduplicated and sorted on render).
    pub tags: Vec<String>,
    /// Verbatim user-authored Obsidian frontmatter lines preserved across updates.
    pub extra_lines: Vec<String>,
}

/// Parsed structured `<!-- ml:entry ... --> ... <!-- /ml:entry -->` entry block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedEntryBlock {
    /// Unique time-sortable entry identifier (`mem_<ulid>`).
    pub id: String,
    /// Trust lane (`A`, `B`, or `C`).
    pub lane: Lane,
    /// Semantic kind.
    pub kind: EntryKind,
    /// Lifecycle status.
    pub status: EntryStatus,
    /// Persisted freshness state.
    pub freshness: Freshness,
    /// Epistemic trust tier.
    pub trust_tier: TrustTier,
    /// Deterministic provenance source system.
    pub source_system: SourceSystem,
    /// RFC-3339 UTC creation timestamp.
    pub created_at: String,
    /// RFC-3339 UTC last-modified timestamp.
    pub updated_at: String,
    /// Originating coding-agent harness ID (if recorded).
    pub actor_harness: Option<String>,
    /// Originating orchestrator ID (if recorded).
    pub orchestrator: Option<String>,
    /// Originating session ID (if recorded).
    pub session_id: Option<String>,
    /// Worktree git branch where recorded (if any).
    pub worktree_branch: Option<String>,
    /// Worktree git HEAD SHA where recorded (if any).
    pub worktree_head_sha: Option<String>,
    /// Linked immutable `inbox/` evidence reference IDs.
    pub evidence_refs: Vec<String>,
    /// Repository file/commit anchors.
    pub anchors: Vec<FileAnchor>,
    /// Normalized lowercase tags.
    pub tags: Vec<String>,
    /// Code-fence-aware `[[wikilinks]]` extracted from title and body.
    pub wikilinks: Vec<String>,
    /// Prior superseded entry ID (if any).
    pub supersedes_id: Option<String>,
    /// Newer superseding entry ID (if any).
    pub superseded_by_id: Option<String>,
    /// Distinct sessions that confirmed this entry.
    pub confirmed_sessions: Vec<String>,
    /// Optional TTL in seconds.
    pub ttl_seconds: Option<u64>,
    /// Optional RFC-3339 UTC verification timestamp.
    pub verified_at: Option<String>,
    /// Optional RFC-3339 UTC expiration timestamp.
    pub expires_at: Option<String>,
    /// Entry heading title.
    pub title: String,
    /// Normalized LF Markdown body.
    pub body: String,
}

impl ParsedEntryBlock {
    /// Converts this parsed Markdown block into a full [`MemoryEntry`] with
    /// deterministic content BLAKE3 digest.
    pub fn into_memory_entry(
        self,
        scope: Scope,
        project_id: Option<String>,
        project_slug: Option<String>,
        source_file: Option<String>,
    ) -> MemoryEntry {
        let mut entry = MemoryEntry {
            id: self.id,
            lane: self.lane,
            kind: self.kind,
            scope,
            project_id,
            project_slug,
            title: self.title,
            body: self.body,
            tags: self.tags,
            wikilinks: self.wikilinks,
            trust_tier: self.trust_tier,
            status: self.status,
            freshness: self.freshness,
            source_system: self.source_system,
            actor_harness: self.actor_harness,
            orchestrator: self.orchestrator,
            session_id: self.session_id,
            worktree_branch: self.worktree_branch,
            worktree_head_sha: self.worktree_head_sha,
            anchors: self.anchors,
            evidence_refs: self.evidence_refs,
            supersedes_id: self.supersedes_id,
            superseded_by_id: self.superseded_by_id,
            confirmed_sessions: self.confirmed_sessions,
            ttl_seconds: self.ttl_seconds,
            created_at: self.created_at,
            updated_at: self.updated_at,
            verified_at: self.verified_at,
            expires_at: self.expires_at,
            source_file,
            content_blake3: None,
        };
        let rendered = render_entry_block(&entry);
        entry.content_blake3 = Some(blake3_bytes(rendered.as_bytes()));
        entry
    }
}

/// Logical section extracted from an Obsidian vault Markdown file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedSection {
    /// Structured MemoLatch entry delimited by `<!-- ml:entry ... -->` and
    /// `<!-- /ml:entry -->`.
    Entry(Box<ParsedEntryBlock>),
    /// Untagged human-authored `### Heading` section written directly in
    /// Obsidian, ready for native promotion to Lane B.
    HumanFreehand {
        /// Heading title (without leading `### `).
        title: String,
        /// Normalized LF Markdown body under the heading.
        body: String,
    },
}

/// Complete parsed representation of a MemoLatch Obsidian vault Markdown file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedVaultDoc<'a> {
    /// Parsed YAML frontmatter (including preserved unknown Obsidian properties).
    pub frontmatter: ParsedFrontmatter<'a>,
    /// Optional document-level `# Heading` title.
    pub heading: Option<String>,
    /// Optional introductory prose appearing before the first entry/section.
    pub preamble: String,
    /// Optional human-authored `##` headings or plain freehand paragraphs
    /// appearing after structured entries (preserved across canonical re-renders).
    pub trailing_notes: String,
    /// Ordered sequence of structured entries and human freehand sections.
    pub sections: Vec<ParsedSection>,
    /// All unique `[[wikilinks]]` found in the document body outside code spans.
    pub wikilinks: Vec<String>,
}

/// Parses bounded (`<= 64 KiB`) Obsidian-compatible YAML frontmatter without
/// external YAML dependencies.
///
/// Supports `key: value`, single/double quoted strings, inline `[a, b]` lists,
/// and block `- item` lists. Explicitly rejects YAML anchors (`&`), aliases
/// (`*`), merge keys (`<<:`), and type tags (`!!` / `!tag`) outside quoted
/// strings. Unknown user Obsidian properties are preserved verbatim in
/// `extra_lines` for lossless round-trip serialization.
pub fn parse_frontmatter(input: &str) -> Result<ParsedFrontmatter<'_>> {
    let Some(fm_start) = detect_frontmatter_opening(input) else {
        return Ok(ParsedFrontmatter {
            has_frontmatter: false,
            fields: BTreeMap::new(),
            extra_lines: Vec::new(),
            body: input,
        });
    };

    let (fm_block, body) = locate_frontmatter_closing(input, fm_start)?;

    let mut fields: BTreeMap<&str, FrontmatterValue<'_>> = BTreeMap::new();
    let mut extra_lines: Vec<&str> = Vec::new();

    let lines = split_lines_zero_copy(fm_block);
    let mut idx = 0usize;

    while idx < lines.len() {
        let raw_line = lines[idx];
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            idx += 1;
            continue;
        }

        if raw_line.starts_with(' ') || raw_line.starts_with('\t') {
            return Err(MemolatchError::Serialization(format!(
                "unexpected indented frontmatter line without parent key: '{trimmed}'"
            )));
        }

        let Some((raw_key, raw_rest)) = split_yaml_key_value(raw_line) else {
            return Err(MemolatchError::Serialization(format!(
                "malformed frontmatter line (expected 'key: value'): '{trimmed}'"
            )));
        };

        let key = raw_key.trim();
        validate_yaml_key(key)?;
        let is_managed = is_managed_frontmatter_key(key);

        let val_trimmed = raw_rest.trim();

        if val_trimmed.is_empty() {
            // Check for subsequent block list items (`- item` or `  - item`).
            let mut list_items: Vec<Cow<'_, str>> = Vec::new();
            let mut next_idx = idx + 1;
            let mut extra_block: Vec<&str> = vec![raw_line];

            while next_idx < lines.len() {
                let sub_raw = lines[next_idx];
                let sub_trimmed = sub_raw.trim();
                if sub_trimmed.is_empty() || sub_trimmed.starts_with('#') {
                    next_idx += 1;
                    continue;
                }

                // Check nesting depth: reject indented sub-mappings (`  nested: val`)
                // unless it is a list item (`- ...`).
                if let Some(item_rest) = strip_block_list_marker(sub_trimmed) {
                    let indent = sub_raw.len() - sub_raw.trim_start_matches(' ').len();
                    if indent > 4 || sub_raw.starts_with('\t') {
                        return Err(MemolatchError::Serialization(format!(
                            "frontmatter list nesting exceeds maximum depth: '{sub_trimmed}'"
                        )));
                    }
                    let parsed_item = parse_yaml_scalar(item_rest.trim())?;
                    list_items.push(parsed_item);
                    extra_block.push(sub_raw);
                    next_idx += 1;
                } else if sub_raw.starts_with(' ') || sub_raw.starts_with('\t') {
                    return Err(MemolatchError::Serialization(format!(
                        "nested YAML mappings are not supported in MemoLatch frontmatter: '{sub_trimmed}'"
                    )));
                } else {
                    break;
                }
            }

            if !is_managed {
                extra_lines.extend(extra_block);
            }

            if list_items.is_empty() {
                fields.insert(key, FrontmatterValue::Scalar(Cow::Borrowed("")));
            } else {
                fields.insert(key, FrontmatterValue::List(list_items));
            }
            idx = next_idx;
            continue;
        }

        if val_trimmed.starts_with('[') {
            let items = parse_yaml_inline_list(val_trimmed)?;
            if !is_managed {
                extra_lines.push(raw_line);
            }
            fields.insert(key, FrontmatterValue::List(items));
        } else {
            let scalar = parse_yaml_scalar(val_trimmed)?;
            if !is_managed {
                extra_lines.push(raw_line);
            }
            fields.insert(key, FrontmatterValue::Scalar(scalar));
        }

        idx += 1;
    }

    Ok(ParsedFrontmatter {
        has_frontmatter: true,
        fields,
        extra_lines,
        body,
    })
}

/// Extracts unique `[[wikilinks]]` from Markdown `body` while ignoring fenced
/// code blocks (```` ``` ```` and `~~~`, with proper fence-length matching) and
/// inline code spans (`` `...` ``, ```` ``...`` ````).
///
/// Strips Obsidian display aliases (`[[Target|Alias]]` -> `"Target"`) and
/// optional heading fragments (`[[Target#Section]]` -> `"Target"`).
pub fn extract_wikilinks(body: &str) -> Vec<String> {
    let bytes = body.as_bytes();
    let len = bytes.len();
    let mut out: Vec<String> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();

    let mut pos = 0usize;
    let mut at_line_start = true;
    let mut fence: Option<(u8, usize)> = None;
    let mut tick_index: Option<HashMap<usize, (Vec<usize>, usize)>> = None;

    while pos < len {
        if let Some((fence_byte, fence_len)) = fence {
            let line_end = memchr(b'\n', &bytes[pos..]).map_or(len, |off| pos + off);
            let line = &body[pos..line_end].trim_end_matches('\r');
            if is_closing_code_fence(line, fence_byte, fence_len) {
                fence = None;
            }
            pos = if line_end < len { line_end + 1 } else { len };
            at_line_start = true;
            continue;
        }

        if at_line_start {
            let line_end = memchr(b'\n', &bytes[pos..]).map_or(len, |off| pos + off);
            let line = &body[pos..line_end].trim_end_matches('\r');
            if let Some(opened) = detect_opening_code_fence(line) {
                fence = Some(opened);
                pos = if line_end < len { line_end + 1 } else { len };
                at_line_start = true;
                continue;
            }
            at_line_start = false;
        }

        match bytes[pos] {
            b'\n' => {
                pos += 1;
                at_line_start = true;
            }
            b'\\' => {
                // Skip escaped character (e.g. `\[[not-a-link]]` or `\``).
                pos = advance_one_char(body, pos + 1);
            }
            b'`' => {
                let tick_count = count_consecutive(bytes, pos, b'`');
                let index = tick_index.get_or_insert_with(|| build_backtick_index(bytes, pos));
                if let Some(close_end) =
                    find_closing_inline_code_indexed(index, pos + tick_count, tick_count)
                {
                    // Update `at_line_start` if the code span ended with a newline (rare).
                    at_line_start = close_end > 0 && bytes[close_end - 1] == b'\n';
                    pos = close_end;
                } else {
                    // Unclosed literal backtick run; advance past ticks only.
                    pos += tick_count;
                }
            }
            b'[' if pos + 1 < len && bytes[pos + 1] == b'[' => {
                let content_start = pos + 2;
                if let Some((target, after_close)) = parse_wikilink_at(body, content_start) {
                    if let Some(clean) = normalize_wikilink_target(target)
                        && seen.insert(clean.clone())
                    {
                        out.push(clean);
                    }
                    pos = after_close;
                } else {
                    pos += 1;
                }
            }
            _ => {
                pos += 1;
            }
        }
    }

    out
}

/// Parses a MemoLatch Obsidian vault Markdown document into frontmatter,
/// structured `<!-- ml:entry ... -->` blocks, and untagged human freehand
/// `### Heading` sections edited directly in Obsidian.
pub fn parse_vault_markdown(input: &str) -> Result<ParsedVaultDoc<'_>> {
    let frontmatter = parse_frontmatter(input)?;
    let body = frontmatter.body;
    let wikilinks = extract_wikilinks(body);

    let mut heading: Option<String> = None;
    let mut preamble_lines: Vec<&str> = Vec::new();
    let mut trailing_blocks: Vec<String> = Vec::new();
    let mut current_trailing: Vec<&str> = Vec::new();
    let mut sections: Vec<ParsedSection> = Vec::new();

    let mut active_entry: Option<(EntryMarkerAttrs, Vec<&str>)> = None;
    let mut active_freehand: Option<(String, Vec<&str>)> = None;
    let mut fence: Option<(u8, usize)> = None;

    for raw_line in split_lines_zero_copy(body) {
        let line_no_trail = raw_line.trim_end_matches([' ', '\t']);

        if let Some((ref mut marker, ref mut entry_lines)) = active_entry {
            // Entry closing delimiters are always emitted at column 0 and any
            // literal `<!--` inside rendered entry titles/bodies is escaped, so
            // code fences inside an entry must not suppress the real closing
            // delimiter (which would let an unclosed fence swallow later entries).
            if line_no_trail == "<!-- /ml:entry -->" {
                let finalized = finalize_entry_block(marker, entry_lines);
                sections.push(ParsedSection::Entry(Box::new(finalized)));
                active_entry = None;
                continue;
            }

            if is_ml_entry_open_candidate(line_no_trail)
                || is_ml_entry_close_candidate(line_no_trail)
            {
                return Err(MemolatchError::Serialization(format!(
                    "unexpected nested or malformed ml:entry marker inside entry '{}': '{line_no_trail}'",
                    marker.id
                )));
            }

            entry_lines.push(raw_line);
            continue;
        }

        // Outside an ml:entry block: track fenced code blocks so `###` or
        // example markers inside code blocks do not split human freehand sections.
        if let Some((f_byte, f_len)) = fence {
            if is_closing_code_fence(raw_line, f_byte, f_len) {
                fence = None;
            }
            if let Some((_, ref mut fh_lines)) = active_freehand {
                fh_lines.push(raw_line);
            } else if sections.is_empty() {
                preamble_lines.push(raw_line);
            } else {
                current_trailing.push(raw_line);
            }
            continue;
        }

        if let Some(opened) = detect_opening_code_fence(raw_line) {
            fence = Some(opened);
            if let Some((_, ref mut fh_lines)) = active_freehand {
                fh_lines.push(raw_line);
            } else if sections.is_empty() {
                preamble_lines.push(raw_line);
            } else {
                current_trailing.push(raw_line);
            }
            continue;
        }

        if is_ml_entry_close_candidate(line_no_trail) {
            return Err(MemolatchError::Serialization(format!(
                "unexpected closing ml:entry marker outside an entry block: '{line_no_trail}'"
            )));
        }

        if is_ml_entry_open_candidate(line_no_trail) {
            flush_freehand(&mut active_freehand, &mut sections);
            flush_trailing(&mut current_trailing, &mut trailing_blocks);
            let attrs = parse_entry_marker(line_no_trail)?;
            active_entry = Some((attrs, Vec::new()));
            continue;
        }

        if let Some(rest) = raw_line.strip_prefix("### ") {
            flush_freehand(&mut active_freehand, &mut sections);
            flush_trailing(&mut current_trailing, &mut trailing_blocks);
            let title = rest.trim().to_owned();
            active_freehand = Some((title, Vec::new()));
            continue;
        }

        if raw_line.starts_with("## ") {
            if sections.is_empty() && active_freehand.is_none() {
                preamble_lines.push(raw_line);
            } else {
                flush_freehand(&mut active_freehand, &mut sections);
                current_trailing.push(raw_line);
            }
            continue;
        }

        if let Some(rest) = raw_line.strip_prefix("# ")
            && heading.is_none()
            && sections.is_empty()
            && active_freehand.is_none()
        {
            heading = Some(rest.trim().to_owned());
            continue;
        }

        if let Some((_, ref mut fh_lines)) = active_freehand {
            fh_lines.push(raw_line);
        } else if sections.is_empty() {
            preamble_lines.push(raw_line);
        } else {
            current_trailing.push(raw_line);
        }
    }

    if active_entry.is_some() {
        return Err(MemolatchError::Serialization(
            "unclosed <!-- ml:entry --> block in vault Markdown".to_owned(),
        ));
    }

    flush_freehand(&mut active_freehand, &mut sections);
    flush_trailing(&mut current_trailing, &mut trailing_blocks);

    let preamble = join_trimmed_lf(&preamble_lines);
    let trailing_notes = trailing_blocks.join("\n\n");

    Ok(ParsedVaultDoc {
        frontmatter,
        heading,
        preamble,
        trailing_notes,
        sections,
        wikilinks,
    })
}

/// Renders a single [`MemoryEntry`] into its canonical LF-only
/// `<!-- ml:entry ... --> ... <!-- /ml:entry -->` Markdown block.
pub fn render_entry_block(entry: &MemoryEntry) -> String {
    let refs_str = format_csv_attr_items(entry.evidence_refs.iter().map(String::as_str), false);

    let mut sorted_anchors = entry.anchors.clone();
    sorted_anchors.sort_by(|a, b| {
        (&a.kind, &a.path, &a.blake3, &a.commit).cmp(&(&b.kind, &b.path, &b.blake3, &b.commit))
    });
    sorted_anchors.dedup();
    let anchors_str = sorted_anchors
        .iter()
        .map(format_anchor)
        .collect::<Vec<_>>()
        .join(",");

    let harness_str = entry.actor_harness.as_deref().unwrap_or("");

    let mut out = String::with_capacity(256 + entry.title.len() + entry.body.len());
    out.push_str("<!-- ml:entry");
    push_attr(&mut out, "id", &entry.id);
    push_attr(&mut out, "lane", entry.lane.as_str());
    push_attr(&mut out, "kind", entry.kind.as_str());
    push_attr(&mut out, "status", entry.status.as_str());
    push_attr(&mut out, "freshness", entry.freshness.as_str());
    push_attr(&mut out, "trust", entry.trust_tier.as_str());
    push_attr(&mut out, "created", &entry.created_at);
    push_attr(&mut out, "harness", harness_str);
    push_attr(&mut out, "refs", &refs_str);
    push_attr(&mut out, "anchors", &anchors_str);

    if entry.updated_at != entry.created_at && !entry.updated_at.is_empty() {
        push_attr(&mut out, "updated", &entry.updated_at);
    }
    push_attr(&mut out, "source", entry.source_system.as_str());

    if !entry.tags.is_empty() {
        let tags_str = format_csv_attr_items(entry.tags.iter().map(String::as_str), true);
        if !tags_str.is_empty() {
            push_attr(&mut out, "tags", &tags_str);
        }
    }
    if let Some(ref orch) = entry.orchestrator
        && !orch.is_empty()
    {
        push_attr(&mut out, "orchestrator", orch);
    }
    if let Some(ref session) = entry.session_id
        && !session.is_empty()
    {
        push_attr(&mut out, "session", session);
    }
    if let Some(ref branch) = entry.worktree_branch
        && !branch.is_empty()
    {
        push_attr(&mut out, "branch", branch);
    }
    if let Some(ref head) = entry.worktree_head_sha
        && !head.is_empty()
    {
        push_attr(&mut out, "head", head);
    }
    if let Some(ref sup) = entry.supersedes_id
        && !sup.is_empty()
    {
        push_attr(&mut out, "supersedes", sup);
    }
    if let Some(ref sup_by) = entry.superseded_by_id
        && !sup_by.is_empty()
    {
        push_attr(&mut out, "superseded_by", sup_by);
    }
    if !entry.confirmed_sessions.is_empty() {
        let confirmed_str =
            format_csv_attr_items(entry.confirmed_sessions.iter().map(String::as_str), false);
        if !confirmed_str.is_empty() {
            push_attr(&mut out, "confirmed", &confirmed_str);
        }
    }
    if let Some(ttl) = entry.ttl_seconds {
        let ttl_str = ttl.to_string();
        push_attr(&mut out, "ttl", &ttl_str);
    }
    if let Some(ref verified) = entry.verified_at
        && !verified.is_empty()
    {
        push_attr(&mut out, "verified", verified);
    }
    if let Some(ref expires) = entry.expires_at
        && !expires.is_empty()
    {
        push_attr(&mut out, "expires", expires);
    }

    out.push_str(" -->\n");

    let clean_title = normalize_single_line(&entry.title);
    let escaped_title = escape_entry_content(&clean_title);
    let _ = writeln!(out, "### {escaped_title}");

    let clean_body = normalize_lf(&entry.body);
    let trimmed_body = clean_body.trim_matches('\n');
    if !trimmed_body.is_empty() {
        let escaped_body = escape_entry_content(trimmed_body);
        out.push('\n');
        out.push_str(&escaped_body);
        out.push('\n');
    }

    out.push_str("<!-- /ml:entry -->");
    out
}

/// Serializes a complete MemoLatch vault Markdown document with deterministic
/// LF line endings, canonical frontmatter key ordering, preserved unknown user
/// Obsidian frontmatter lines (`meta.extra_lines`), and deterministically sorted
/// entry blocks.
pub fn render_vault_markdown(
    meta: &VaultFrontmatterMeta,
    heading: &str,
    entries: &[MemoryEntry],
) -> String {
    render_vault_markdown_with_preamble(meta, heading, "", entries)
}

/// Serializes a complete MemoLatch vault Markdown document while preserving
/// user-authored `preamble` prose appearing between the document `# Heading`
/// and the first structured `<!-- ml:entry -->` block.
pub fn render_vault_markdown_with_preamble(
    meta: &VaultFrontmatterMeta,
    heading: &str,
    preamble: &str,
    entries: &[MemoryEntry],
) -> String {
    render_vault_markdown_with_notes(meta, heading, preamble, "", entries)
}

/// Serializes a complete MemoLatch vault Markdown document while preserving
/// both user-authored `preamble` prose (before structured entries) and
/// `trailing_notes` (any `##` headings or plain freehand paragraphs authored
/// after structured entries).
pub fn render_vault_markdown_with_notes(
    meta: &VaultFrontmatterMeta,
    heading: &str,
    preamble: &str,
    trailing_notes: &str,
    entries: &[MemoryEntry],
) -> String {
    let mut out =
        String::with_capacity(512 + preamble.len() + trailing_notes.len() + entries.len() * 256);

    out.push_str("---\n");
    let schema_ver = if meta.schema_version == 0 {
        crate::SCHEMA_VERSION
    } else {
        meta.schema_version
    };
    let _ = writeln!(out, "memolatch_schema: {schema_ver}");

    if let Some(scope) = meta.scope {
        let _ = writeln!(out, "scope: {}", scope.as_str());
    }
    if let Some(ref project_id) = meta.project_id
        && !project_id.is_empty()
    {
        let _ = writeln!(out, "project_id: {}", format_yaml_scalar(project_id));
    }
    if let Some(ref slug) = meta.project_slug
        && !slug.is_empty()
    {
        let _ = writeln!(out, "project_slug: {}", format_yaml_scalar(slug));
    }
    if let Some(ref file_kind) = meta.file_kind
        && !file_kind.is_empty()
    {
        let _ = writeln!(out, "file_kind: {}", format_yaml_scalar(file_kind));
    }
    if let Some(lane) = meta.lane {
        let _ = writeln!(out, "lane: {}", lane.as_str());
    }
    if let Some(ref updated) = meta.updated_at
        && !updated.is_empty()
    {
        let _ = writeln!(out, "updated_at: {}", format_yaml_scalar(updated));
    }
    if !meta.tags.is_empty() {
        let mut sorted_tags: Vec<String> = meta
            .tags
            .iter()
            .map(|t| t.trim().to_ascii_lowercase())
            .filter(|t| !t.is_empty())
            .collect();
        sorted_tags.sort();
        sorted_tags.dedup();
        if !sorted_tags.is_empty() {
            let rendered_items: Vec<String> =
                sorted_tags.iter().map(|t| format_yaml_scalar(t)).collect();
            let _ = writeln!(out, "tags: [{}]", rendered_items.join(", "));
        }
    }

    for extra in &meta.extra_lines {
        let clean = extra.trim_end_matches('\r');
        out.push_str(clean);
        out.push('\n');
    }

    out.push_str("---\n");

    let clean_heading = normalize_single_line(heading);
    if !clean_heading.is_empty() {
        let _ = writeln!(out, "\n# {clean_heading}");
    }

    let clean_preamble = normalize_lf(preamble);
    let trimmed_preamble = join_trimmed_lf(&split_lines_zero_copy(&clean_preamble));
    if !trimmed_preamble.is_empty() {
        out.push('\n');
        out.push_str(&trimmed_preamble);
        out.push('\n');
    }

    let mut ordered: Vec<&MemoryEntry> = entries.iter().collect();
    ordered.sort_by(|a, b| {
        (status_sort_rank(a.status), &a.created_at, &a.id).cmp(&(
            status_sort_rank(b.status),
            &b.created_at,
            &b.id,
        ))
    });

    for entry in ordered {
        out.push('\n');
        out.push_str(&render_entry_block(entry));
        out.push('\n');
    }

    let clean_trailing = normalize_lf(trailing_notes);
    let trimmed_trailing = join_trimmed_lf(&split_lines_zero_copy(&clean_trailing));
    if !trimmed_trailing.is_empty() {
        out.push('\n');
        out.push_str(&trimmed_trailing);
        out.push('\n');
    }

    out
}

/// Fast, zero-dependency, conservative token count estimator (`ceil(bytes / 4)`).
pub const fn estimate_tokens(text: &str) -> usize {
    text.len().div_ceil(4)
}

const fn status_sort_rank(status: EntryStatus) -> u8 {
    match status {
        EntryStatus::Active => 0,
        EntryStatus::Superseded => 1,
        EntryStatus::Invalidated => 2,
    }
}

fn is_managed_frontmatter_key(key: &str) -> bool {
    MANAGED_FRONTMATTER_KEYS.contains(&key)
}

fn detect_frontmatter_opening(input: &str) -> Option<usize> {
    let bytes = input.as_bytes();
    if bytes.len() < 4 || &bytes[..3] != b"---" {
        return None;
    }

    let line_end = memchr(b'\n', bytes)?;
    let trailing = &input[3..line_end].trim_end_matches('\r');
    if trailing.bytes().all(|b| b == b' ' || b == b'\t') {
        Some(line_end + 1)
    } else {
        None
    }
}

fn locate_frontmatter_closing(input: &str, fm_start: usize) -> Result<(&str, &str)> {
    let bytes = input.as_bytes();
    let mut scan_limit = (fm_start + MAX_FRONTMATTER_BYTES).min(bytes.len());
    while scan_limit > fm_start && !input.is_char_boundary(scan_limit) {
        scan_limit -= 1;
    }
    let mut pos = fm_start;

    while pos < scan_limit {
        let rel_nl = memchr(b'\n', &bytes[pos..scan_limit]);
        let line_end = rel_nl.map_or(scan_limit, |off| pos + off);
        let line = &input[pos..line_end].trim_end_matches('\r');

        if is_frontmatter_delimiter_line(line) {
            let fm_block = &input[fm_start..pos];
            let body_start = if line_end < bytes.len() && bytes[line_end] == b'\n' {
                line_end + 1
            } else {
                line_end
            };
            return Ok((fm_block, &input[body_start..]));
        }

        if rel_nl.is_none() {
            break;
        }
        pos = line_end + 1;
    }

    if bytes.len() > fm_start + MAX_FRONTMATTER_BYTES {
        return Err(MemolatchError::Serialization(format!(
            "YAML frontmatter exceeds {MAX_FRONTMATTER_BYTES} byte safety cap"
        )));
    }

    Err(MemolatchError::Serialization(
        "unterminated YAML frontmatter (missing closing '---')".to_owned(),
    ))
}

fn is_frontmatter_delimiter_line(line: &str) -> bool {
    let trimmed = line.trim_end_matches([' ', '\t']);
    trimmed == "---"
}

fn split_lines_zero_copy(s: &str) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut lines = Vec::new();
    let mut pos = 0usize;

    while pos < bytes.len() {
        if let Some(off) = memchr(b'\n', &bytes[pos..]) {
            let end = pos + off;
            let line = s[pos..end].strip_suffix('\r').unwrap_or(&s[pos..end]);
            lines.push(line);
            pos = end + 1;
        } else {
            let line = s[pos..].strip_suffix('\r').unwrap_or(&s[pos..]);
            lines.push(line);
            break;
        }
    }

    lines
}

fn split_yaml_key_value(line: &str) -> Option<(&str, &str)> {
    let colon = memchr(b':', line.as_bytes())?;
    let rest = &line[colon + 1..];
    if !rest.is_empty() && !rest.starts_with(' ') && !rest.starts_with('\t') {
        return None;
    }
    Some((&line[..colon], rest))
}

fn validate_yaml_key(key: &str) -> Result<()> {
    if key.is_empty() {
        return Err(MemolatchError::Serialization(
            "empty key in YAML frontmatter".to_owned(),
        ));
    }
    if key == "<<" || key.starts_with('&') || key.starts_with('*') || key.starts_with('!') {
        return Err(MemolatchError::Serialization(format!(
            "disallowed YAML directive/anchor/merge key in frontmatter: '{key}'"
        )));
    }
    if key.contains("!!") {
        return Err(MemolatchError::Serialization(format!(
            "disallowed YAML type tag in frontmatter key: '{key}'"
        )));
    }
    Ok(())
}

fn strip_block_list_marker(trimmed: &str) -> Option<&str> {
    if trimmed == "-" {
        Some("")
    } else {
        trimmed.strip_prefix("- ")
    }
}

fn parse_yaml_scalar(raw: &str) -> Result<Cow<'_, str>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Cow::Borrowed(""));
    }

    if let Some(after_open) = trimmed.strip_prefix('"') {
        return parse_double_quoted(after_open);
    }
    if let Some(after_open) = trimmed.strip_prefix('\'') {
        return parse_single_quoted(after_open);
    }

    let unquoted = strip_unquoted_yaml_comment(trimmed).trim();
    reject_yaml_anchors_and_tags(unquoted)?;
    Ok(Cow::Borrowed(unquoted))
}

fn parse_double_quoted(after_open: &str) -> Result<Cow<'_, str>> {
    let bytes = after_open.as_bytes();
    let mut has_escape = false;
    let mut i = 0usize;

    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                has_escape = true;
                let Some(next_ch) = after_open[i + 1..].chars().next() else {
                    return Err(MemolatchError::Serialization(
                        "unterminated escape in double-quoted frontmatter string".to_owned(),
                    ));
                };
                i += 1 + next_ch.len_utf8();
            }
            b'"' => {
                let inner = &after_open[..i];
                let trailing = strip_unquoted_yaml_comment(&after_open[i + 1..]).trim();
                if !trailing.is_empty() {
                    return Err(MemolatchError::Serialization(format!(
                        "unexpected trailing characters after quoted frontmatter string: '{trailing}'"
                    )));
                }
                if !has_escape {
                    return Ok(Cow::Borrowed(inner));
                }
                return Ok(Cow::Owned(unescape_double_quoted(inner)?));
            }
            _ => i += 1,
        }
    }

    Err(MemolatchError::Serialization(
        "unterminated double-quoted frontmatter string".to_owned(),
    ))
}

fn unescape_double_quoted(inner: &str) -> Result<String> {
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let Some(esc) = chars.next() else {
                return Err(MemolatchError::Serialization(
                    "dangling backslash in double-quoted frontmatter string".to_owned(),
                ));
            };
            match esc {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                '/' => out.push('/'),
                other => {
                    out.push('\\');
                    out.push(other);
                }
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn parse_single_quoted(after_open: &str) -> Result<Cow<'_, str>> {
    let bytes = after_open.as_bytes();
    let mut has_escaped_quote = false;
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'\'' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                has_escaped_quote = true;
                i += 2;
                continue;
            }
            let inner = &after_open[..i];
            let trailing = strip_unquoted_yaml_comment(&after_open[i + 1..]).trim();
            if !trailing.is_empty() {
                return Err(MemolatchError::Serialization(format!(
                    "unexpected trailing characters after single-quoted frontmatter string: '{trailing}'"
                )));
            }
            if !has_escaped_quote {
                return Ok(Cow::Borrowed(inner));
            }
            return Ok(Cow::Owned(inner.replace("''", "'")));
        }
        i += 1;
    }

    Err(MemolatchError::Serialization(
        "unterminated single-quoted frontmatter string".to_owned(),
    ))
}

fn parse_yaml_inline_list(raw: &str) -> Result<Vec<Cow<'_, str>>> {
    let stripped = strip_unquoted_yaml_comment(raw).trim();
    let Some(inner) = stripped.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        return Err(MemolatchError::Serialization(format!(
            "unterminated inline list in frontmatter: '{stripped}'"
        )));
    };

    if inner.trim().is_empty() {
        return Ok(Vec::new());
    }

    let mut items: Vec<Cow<'_, str>> = Vec::new();
    let bytes = inner.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 1;
                } else {
                    in_single = false;
                }
            }
        } else {
            match b {
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b'[' | b']' | b'{' | b'}' => {
                    return Err(MemolatchError::Serialization(
                        "nested inline collections are not allowed in MemoLatch frontmatter"
                            .to_owned(),
                    ));
                }
                b',' => {
                    let elem = inner[start..i].trim();
                    if !elem.is_empty() {
                        items.push(parse_yaml_scalar(elem)?);
                    }
                    start = i + 1;
                }
                _ => {}
            }
        }
        i += 1;
    }

    if in_double || in_single {
        return Err(MemolatchError::Serialization(
            "unterminated quoted string inside inline frontmatter list".to_owned(),
        ));
    }

    let tail = inner[start..].trim();
    if !tail.is_empty() {
        items.push(parse_yaml_scalar(tail)?);
    }

    Ok(items)
}

fn strip_unquoted_yaml_comment(s: &str) -> &str {
    let bytes = s.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'#' && (i == 0 || bytes[i - 1] == b' ' || bytes[i - 1] == b'\t') {
            return &s[..i];
        }
    }
    s
}

fn reject_yaml_anchors_and_tags(unquoted: &str) -> Result<()> {
    if unquoted.starts_with('&') || unquoted.starts_with('*') || unquoted.starts_with('!') {
        return Err(MemolatchError::Serialization(format!(
            "YAML anchors, aliases, and type tags are rejected in frontmatter: '{unquoted}'"
        )));
    }
    if unquoted.contains("!!") {
        return Err(MemolatchError::Serialization(format!(
            "YAML type tags ('!!') are rejected in frontmatter: '{unquoted}'"
        )));
    }
    // Also reject anchor/alias tokens embedded at word start inside unquoted flow expressions.
    for token in unquoted.split_whitespace().skip(1) {
        if token.starts_with('&') || token.starts_with('*') || token.starts_with("!!") {
            return Err(MemolatchError::Serialization(format!(
                "YAML anchor/alias/tag token rejected in frontmatter: '{token}'"
            )));
        }
    }
    Ok(())
}

fn detect_opening_code_fence(line: &str) -> Option<(u8, usize)> {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && i < 3 && bytes[i] == b' ' {
        i += 1;
    }
    if i >= bytes.len() {
        return None;
    }
    let ch = bytes[i];
    if ch != b'`' && ch != b'~' {
        return None;
    }
    let count = count_consecutive(bytes, i, ch);
    if count < 3 {
        return None;
    }
    // Per CommonMark, info strings on backtick fences cannot contain backticks.
    if ch == b'`' && bytes[i + count..].contains(&b'`') {
        return None;
    }
    Some((ch, count))
}

fn is_closing_code_fence(line: &str, fence_byte: u8, fence_len: usize) -> bool {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && i < 3 && bytes[i] == b' ' {
        i += 1;
    }
    if i >= bytes.len() || bytes[i] != fence_byte {
        return false;
    }
    let count = count_consecutive(bytes, i, fence_byte);
    if count < fence_len {
        return false;
    }
    bytes[i + count..]
        .iter()
        .all(|&b| b == b' ' || b == b'\t' || b == b'\r')
}

fn count_consecutive(bytes: &[u8], start: usize, target: u8) -> usize {
    let mut n = 0usize;
    while start + n < bytes.len() && bytes[start + n] == target {
        n += 1;
    }
    n
}

fn build_backtick_index(bytes: &[u8], start: usize) -> HashMap<usize, (Vec<usize>, usize)> {
    let mut index: HashMap<usize, (Vec<usize>, usize)> = HashMap::new();
    let mut scan = start;
    while scan < bytes.len() {
        let Some(off) = memchr(b'`', &bytes[scan..]) else {
            break;
        };
        scan += off;
        let run = count_consecutive(bytes, scan, b'`');
        index
            .entry(run)
            .or_insert_with(|| (Vec::new(), 0))
            .0
            .push(scan);
        scan += run;
    }
    index
}

fn find_closing_inline_code_indexed(
    index: &mut HashMap<usize, (Vec<usize>, usize)>,
    search_from: usize,
    tick_count: usize,
) -> Option<usize> {
    let (positions, cursor) = index.get_mut(&tick_count)?;
    while *cursor < positions.len() && positions[*cursor] < search_from {
        *cursor += 1;
    }
    if *cursor < positions.len() {
        let close_start = positions[*cursor];
        *cursor += 1;
        Some(close_start + tick_count)
    } else {
        None
    }
}

fn advance_one_char(s: &str, idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    let mut next = idx;
    while next < s.len() && !s.is_char_boundary(next) {
        next += 1;
    }
    s[next..]
        .chars()
        .next()
        .map_or(s.len(), |c| next + c.len_utf8())
}

fn parse_wikilink_at(body: &str, content_start: usize) -> Option<(&str, usize)> {
    let bytes = body.as_bytes();
    let mut pos = content_start;
    while pos < bytes.len() {
        match bytes[pos] {
            b'\n' | b'\r' | b'[' => return None,
            b']' => {
                if pos + 1 < bytes.len() && bytes[pos + 1] == b']' {
                    return Some((&body[content_start..pos], pos + 2));
                }
                return None;
            }
            _ => pos += 1,
        }
    }
    None
}

fn normalize_wikilink_target(raw: &str) -> Option<String> {
    let without_alias = raw.split('|').next().unwrap_or(raw).trim();
    if without_alias.is_empty() {
        return None;
    }
    let target = match without_alias.split_once('#') {
        Some((note, _heading)) => note.trim(),
        None => without_alias,
    };
    if target.is_empty() {
        None
    } else {
        Some(target.to_owned())
    }
}

struct EntryMarkerAttrs {
    id: String,
    lane: Lane,
    kind: EntryKind,
    status: EntryStatus,
    freshness: Freshness,
    trust_tier: TrustTier,
    source_system: SourceSystem,
    created_at: String,
    updated_at: String,
    actor_harness: Option<String>,
    orchestrator: Option<String>,
    session_id: Option<String>,
    worktree_branch: Option<String>,
    worktree_head_sha: Option<String>,
    evidence_refs: Vec<String>,
    anchors: Vec<FileAnchor>,
    tags: Vec<String>,
    supersedes_id: Option<String>,
    superseded_by_id: Option<String>,
    confirmed_sessions: Vec<String>,
    ttl_seconds: Option<u64>,
    verified_at: Option<String>,
    expires_at: Option<String>,
}

fn is_ml_entry_open_candidate(line_no_trail: &str) -> bool {
    let Some(rest) = line_no_trail.strip_prefix("<!--") else {
        return false;
    };
    let rest = rest.trim_start_matches([' ', '\t']);
    let Some(after) = rest.strip_prefix("ml:entry") else {
        return false;
    };
    after.is_empty() || after.starts_with([' ', '\t']) || after.starts_with("-->")
}

fn is_ml_entry_close_candidate(line_no_trail: &str) -> bool {
    let Some(rest) = line_no_trail.strip_prefix("<!--") else {
        return false;
    };
    let rest = rest.trim_start_matches([' ', '\t']);
    let Some(after) = rest.strip_prefix("/ml:entry") else {
        return false;
    };
    after.is_empty() || after.starts_with([' ', '\t']) || after.starts_with("-->")
}

/// Deterministically and reversibly neutralizes HTML comment openers (`<!--`)
/// inside rendered entry titles and bodies so untrusted entry text can never
/// prematurely close `<!-- /ml:entry -->` or smuggle a forged
/// `<!-- ml:entry ... -->` block.
///
/// Uses a pure-ASCII bijective backslash-run escape inside the opener: every
/// `<!` followed by `k >= 0` backslashes and `--` becomes `<!` followed by
/// `k + 1` backslashes and `--` (`<!--` -> `<!\--`, `<!\--` -> `<!\\--`, etc.).
/// Introduces zero invisible Unicode characters and leaves ordinary Markdown
/// without `<!` untouched.
fn escape_entry_content(s: &str) -> Cow<'_, str> {
    if !s.contains("<!") {
        return Cow::Borrowed(s);
    }
    let bytes = s.as_bytes();
    let len = bytes.len();
    let mut out: Option<String> = None;
    let mut last_copied = 0usize;
    let mut i = 0usize;

    while i + 1 < len {
        if bytes[i] == b'<' && bytes[i + 1] == b'!' {
            let mut j = i + 2;
            while j < len && bytes[j] == b'\\' {
                j += 1;
            }
            if j + 1 < len && bytes[j] == b'-' && bytes[j + 1] == b'-' {
                let buf = out.get_or_insert_with(|| String::with_capacity(len + 8));
                buf.push_str(&s[last_copied..j]);
                buf.push('\\');
                buf.push_str("--");
                i = j + 2;
                last_copied = i;
                continue;
            }
            i = j;
            continue;
        }
        i += 1;
    }

    match out {
        Some(mut buf) => {
            buf.push_str(&s[last_copied..]);
            Cow::Owned(buf)
        }
        None => Cow::Borrowed(s),
    }
}

/// Exact inverse of [`escape_entry_content`], restoring every `<!` followed by
/// `k >= 1` backslashes and `--` to `k - 1` backslashes before `--`.
fn unescape_entry_content(s: &str) -> String {
    if !s.contains("<!\\") {
        return s.to_owned();
    }
    let bytes = s.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut last_copied = 0usize;
    let mut i = 0usize;

    while i + 2 < len {
        if bytes[i] == b'<' && bytes[i + 1] == b'!' && bytes[i + 2] == b'\\' {
            let mut j = i + 2;
            while j < len && bytes[j] == b'\\' {
                j += 1;
            }
            if j + 1 < len && bytes[j] == b'-' && bytes[j + 1] == b'-' {
                out.push_str(&s[last_copied..j - 1]);
                out.push_str("--");
                i = j + 2;
                last_copied = i;
                continue;
            }
            i = j;
            continue;
        }
        i += 1;
    }

    out.push_str(&s[last_copied..]);
    out
}

fn parse_entry_marker(trimmed_line: &str) -> Result<EntryMarkerAttrs> {
    let inner = trimmed_line
        .strip_prefix("<!-- ml:entry ")
        .and_then(|s| s.strip_suffix("-->"))
        .ok_or_else(|| {
            MemolatchError::Serialization(format!("malformed ml:entry marker: '{trimmed_line}'"))
        })?
        .trim();

    if inner.contains("<!--") || inner.contains("-->") {
        return Err(MemolatchError::Serialization(format!(
            "disallowed comment delimiter inside ml:entry marker: '{trimmed_line}'"
        )));
    }

    let attrs = parse_comment_attributes(inner)?;

    let id = required_attr(&attrs, "id")?;
    if id.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(MemolatchError::Serialization(format!(
            "invalid whitespace or control character in ml:entry id: '{id}'"
        )));
    }
    let lane = Lane::from_str(&required_attr(&attrs, "lane")?)?;
    let kind = EntryKind::from_str(&required_attr(&attrs, "kind")?)?;
    let status = match attrs.get("status") {
        Some(v) if !v.is_empty() => EntryStatus::from_str(v)?,
        _ => EntryStatus::Active,
    };
    let freshness = match attrs.get("freshness") {
        Some(v) if !v.is_empty() => Freshness::from_str(v)?,
        _ => Freshness::Fresh,
    };
    let trust_tier = match attrs.get("trust") {
        Some(v) if !v.is_empty() => TrustTier::from_str(v)?,
        _ => match lane {
            Lane::A => TrustTier::ToolGrounded,
            Lane::B => TrustTier::HumanVerified,
            Lane::C => TrustTier::AgentAdvisory,
        },
    };
    let source_system = match attrs.get("source") {
        Some(v) if !v.is_empty() => SourceSystem::from_str(v)?,
        _ => SourceSystem::Obsidian,
    };
    let created_at = attrs.get("created").cloned().unwrap_or_default();
    let updated_at = attrs
        .get("updated")
        .filter(|v| !v.is_empty())
        .cloned()
        .unwrap_or_else(|| created_at.clone());

    let actor_harness = optional_non_empty(&attrs, "harness");
    let orchestrator = optional_non_empty(&attrs, "orchestrator");
    let session_id = optional_non_empty(&attrs, "session");
    let worktree_branch = optional_non_empty(&attrs, "branch");
    let worktree_head_sha = optional_non_empty(&attrs, "head");
    let supersedes_id = optional_non_empty(&attrs, "supersedes");
    let superseded_by_id = optional_non_empty(&attrs, "superseded_by");
    let verified_at = optional_non_empty(&attrs, "verified");
    let expires_at = optional_non_empty(&attrs, "expires")
        .map(|raw| crate::time::normalize_rfc3339_utc(&raw).unwrap_or(raw));

    let ttl_seconds = match optional_non_empty(&attrs, "ttl") {
        Some(raw) => Some(raw.parse::<u64>().map_err(|err| {
            MemolatchError::Serialization(format!("invalid ttl '{raw}' in ml:entry '{id}': {err}"))
        })?),
        None => None,
    };

    let evidence_refs = parse_csv_attr(&attrs, "refs")?;
    let tags = parse_csv_attr(&attrs, "tags")?;
    let confirmed_sessions = parse_csv_attr(&attrs, "confirmed")?;
    let anchors = attrs
        .get("anchors")
        .map(|raw| parse_anchors_csv(raw))
        .unwrap_or_default();

    Ok(EntryMarkerAttrs {
        id,
        lane,
        kind,
        status,
        freshness,
        trust_tier,
        source_system,
        created_at,
        updated_at,
        actor_harness,
        orchestrator,
        session_id,
        worktree_branch,
        worktree_head_sha,
        evidence_refs,
        anchors,
        tags,
        supersedes_id,
        superseded_by_id,
        confirmed_sessions,
        ttl_seconds,
        verified_at,
        expires_at,
    })
}

fn parse_comment_attributes(input: &str) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    let bytes = input.as_bytes();
    let mut pos = 0usize;

    while pos < bytes.len() {
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }

        let key_start = pos;
        while pos < bytes.len() && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'_') {
            pos += 1;
        }
        let key = &input[key_start..pos];
        if key.is_empty() || pos >= bytes.len() || bytes[pos] != b'=' {
            return Err(MemolatchError::Serialization(format!(
                "malformed attribute in ml:entry marker near '{}'",
                &input[key_start..]
            )));
        }
        pos += 1; // skip '='

        if pos >= bytes.len() || bytes[pos] != b'"' {
            return Err(MemolatchError::Serialization(format!(
                "expected quoted value for attribute '{key}' in ml:entry marker"
            )));
        }
        pos += 1; // skip opening '"'

        let val_start = pos;
        let Some(rel_end) = memchr(b'"', &bytes[pos..]) else {
            return Err(MemolatchError::Serialization(format!(
                "unterminated quoted value for attribute '{key}' in ml:entry marker"
            )));
        };
        let raw_val = &input[val_start..pos + rel_end];
        pos += rel_end + 1;

        if pos < bytes.len() && !bytes[pos].is_ascii_whitespace() {
            return Err(MemolatchError::Serialization(format!(
                "expected whitespace after attribute '{key}' in ml:entry marker"
            )));
        }

        if map.contains_key(key) {
            return Err(MemolatchError::Serialization(format!(
                "duplicate attribute '{key}' in ml:entry marker"
            )));
        }

        map.insert(key.to_owned(), unescape_attr_value(raw_val));
    }

    Ok(map)
}

fn required_attr(attrs: &BTreeMap<String, String>, key: &str) -> Result<String> {
    attrs
        .get(key)
        .filter(|v| !v.is_empty())
        .cloned()
        .ok_or_else(|| {
            MemolatchError::Serialization(format!(
                "missing required attribute '{key}' in ml:entry marker"
            ))
        })
}

fn optional_non_empty(attrs: &BTreeMap<String, String>, key: &str) -> Option<String> {
    attrs.get(key).filter(|v| !v.is_empty()).cloned()
}

fn percent_encode_csv_item(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '%' | ',' => {
                let _ = write!(out, "%{:02X}", ch as u32);
            }
            c if c.is_control() => {}
            other => out.push(other),
        }
    }
    out
}

fn format_csv_attr_items<'a>(items: impl IntoIterator<Item = &'a str>, lowercase: bool) -> String {
    let mut encoded: Vec<String> = items
        .into_iter()
        .filter_map(|raw| {
            let cleaned: String = raw.chars().filter(|c| !c.is_control()).collect();
            let trimmed = cleaned.trim();
            if trimmed.is_empty() {
                return None;
            }
            let normalized = if lowercase {
                trimmed.to_ascii_lowercase()
            } else {
                trimmed.to_owned()
            };
            Some(percent_encode_csv_item(&normalized))
        })
        .collect();
    encoded.sort();
    encoded.dedup();
    encoded.join(",")
}

fn parse_csv_attr(attrs: &BTreeMap<String, String>, key: &str) -> Result<Vec<String>> {
    let Some(raw) = attrs.get(key) else {
        return Ok(Vec::new());
    };
    if raw.chars().any(char::is_control) {
        return Err(MemolatchError::Serialization(format!(
            "disallowed control character in ml:entry '{key}' attribute"
        )));
    }
    let mut out = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for segment in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let decoded = percent_decode_anchor_part(segment);
        if decoded.chars().any(char::is_control) {
            return Err(MemolatchError::Serialization(format!(
                "disallowed encoded control character in ml:entry '{key}' attribute"
            )));
        }
        let trimmed = decoded.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_owned()) {
            out.push(trimmed.to_owned());
        }
    }
    Ok(out)
}

fn finalize_entry_block(attrs: &EntryMarkerAttrs, lines: &[&str]) -> ParsedEntryBlock {
    let mut start = 0usize;
    while start < lines.len() && lines[start].trim().is_empty() {
        start += 1;
    }

    let (title, body_start) = if start < lines.len() {
        let first = lines[start].trim();
        let extracted = if first == "###" || first == "####" || first == "##" {
            ""
        } else {
            first
                .strip_prefix("### ")
                .or_else(|| first.strip_prefix("#### "))
                .or_else(|| first.strip_prefix("## "))
                .map_or(first, str::trim)
        };
        (unescape_entry_content(extracted), start + 1)
    } else {
        (String::new(), start)
    };

    let body = unescape_entry_content(&join_trimmed_lf(&lines[body_start..]));
    let combined = if body.is_empty() {
        title.clone()
    } else {
        format!("{title}\n{body}")
    };
    let wikilinks = extract_wikilinks(&combined);

    ParsedEntryBlock {
        id: attrs.id.clone(),
        lane: attrs.lane,
        kind: attrs.kind,
        status: attrs.status,
        freshness: attrs.freshness,
        trust_tier: attrs.trust_tier,
        source_system: attrs.source_system,
        created_at: attrs.created_at.clone(),
        updated_at: attrs.updated_at.clone(),
        actor_harness: attrs.actor_harness.clone(),
        orchestrator: attrs.orchestrator.clone(),
        session_id: attrs.session_id.clone(),
        worktree_branch: attrs.worktree_branch.clone(),
        worktree_head_sha: attrs.worktree_head_sha.clone(),
        evidence_refs: attrs.evidence_refs.clone(),
        anchors: attrs.anchors.clone(),
        tags: attrs.tags.clone(),
        wikilinks,
        supersedes_id: attrs.supersedes_id.clone(),
        superseded_by_id: attrs.superseded_by_id.clone(),
        confirmed_sessions: attrs.confirmed_sessions.clone(),
        ttl_seconds: attrs.ttl_seconds,
        verified_at: attrs.verified_at.clone(),
        expires_at: attrs.expires_at.clone(),
        title,
        body,
    }
}

fn flush_freehand(
    active_freehand: &mut Option<(String, Vec<&str>)>,
    sections: &mut Vec<ParsedSection>,
) {
    if let Some((title, lines)) = active_freehand.take() {
        let body = join_trimmed_lf(&lines);
        sections.push(ParsedSection::HumanFreehand { title, body });
    }
}

fn flush_trailing(current_trailing: &mut Vec<&str>, trailing_blocks: &mut Vec<String>) {
    if !current_trailing.is_empty() {
        let block = join_trimmed_lf(current_trailing);
        if !block.is_empty() {
            trailing_blocks.push(block);
        }
        current_trailing.clear();
    }
}

fn join_trimmed_lf(lines: &[&str]) -> String {
    let mut start = 0usize;
    let mut end = lines.len();

    while start < end && lines[start].trim().is_empty() {
        start += 1;
    }
    while end > start && lines[end - 1].trim().is_empty() {
        end -= 1;
    }

    lines[start..end].join("\n")
}

fn push_attr(out: &mut String, key: &str, value: &str) {
    out.push(' ');
    out.push_str(key);
    out.push_str("=\"");
    escape_attr_value_into(out, value);
    out.push('"');
}

fn escape_attr_value_into(out: &mut String, value: &str) {
    let mut prev_hyphen = false;
    for ch in value.chars() {
        match ch {
            '&' => {
                out.push_str("&amp;");
                prev_hyphen = false;
            }
            '"' => {
                out.push_str("&quot;");
                prev_hyphen = false;
            }
            '\n' => {
                out.push_str("&#10;");
                prev_hyphen = false;
            }
            '\r' => {
                out.push_str("&#13;");
                prev_hyphen = false;
            }
            '-' if prev_hyphen => {
                out.push_str("&#45;");
                prev_hyphen = false;
            }
            '-' => {
                out.push('-');
                prev_hyphen = true;
            }
            other => {
                out.push(other);
                prev_hyphen = false;
            }
        }
    }
}

fn unescape_attr_value(raw: &str) -> String {
    if !raw.contains('&') {
        return raw.to_owned();
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp..];
        if let Some(tail) = after.strip_prefix("&quot;") {
            out.push('"');
            rest = tail;
        } else if let Some(tail) = after.strip_prefix("&amp;") {
            out.push('&');
            rest = tail;
        } else if let Some(tail) = after.strip_prefix("&#10;") {
            out.push('\n');
            rest = tail;
        } else if let Some(tail) = after.strip_prefix("&#13;") {
            out.push('\r');
            rest = tail;
        } else if let Some(tail) = after.strip_prefix("&#45;") {
            out.push('-');
            rest = tail;
        } else {
            out.push('&');
            rest = &after[1..];
        }
    }
    out.push_str(rest);
    out
}

fn format_anchor(anchor: &FileAnchor) -> String {
    let mut out = String::new();
    out.push_str(&percent_encode_anchor_part(&anchor.kind));
    out.push(':');
    out.push_str(&percent_encode_anchor_part(&anchor.path));
    if let Some(ref b3) = anchor.blake3
        && !b3.is_empty()
    {
        out.push('@');
        out.push_str(&percent_encode_anchor_part(b3));
    }
    if let Some(ref commit) = anchor.commit
        && !commit.is_empty()
    {
        out.push('#');
        out.push_str(&percent_encode_anchor_part(commit));
    }
    out
}

fn parse_anchors_csv(raw: &str) -> Vec<FileAnchor> {
    raw.split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(parse_single_anchor)
        .collect()
}

fn parse_single_anchor(item: &str) -> FileAnchor {
    let (kind_raw, rest) = match item.split_once(':') {
        Some((k, r)) if !k.is_empty() => (k, r),
        _ => ("file", item),
    };

    let (before_commit, commit) = match rest.rsplit_once('#') {
        Some((lhs, rhs)) if !rhs.is_empty() => (lhs, Some(percent_decode_anchor_part(rhs))),
        _ => (rest, None),
    };

    let (path_raw, blake3) = match before_commit.rsplit_once('@') {
        Some((lhs, rhs)) if !rhs.is_empty() => (lhs, Some(percent_decode_anchor_part(rhs))),
        _ => (before_commit, None),
    };

    FileAnchor {
        kind: percent_decode_anchor_part(kind_raw),
        path: percent_decode_anchor_part(path_raw),
        blake3,
        commit,
    }
}

fn percent_encode_anchor_part(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '%' | ',' | '@' | '#' | '"' | '\n' | '\r' => {
                let _ = write!(out, "%{:02X}", ch as u32);
            }
            other => out.push(other),
        }
    }
    out
}

fn percent_decode_anchor_part(s: &str) -> String {
    if !s.contains('%') {
        return s.to_owned();
    }
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_owned())
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn format_yaml_scalar(value: &str) -> String {
    if value.is_empty() || needs_yaml_quoting(value) {
        let mut out = String::with_capacity(value.len() + 2);
        out.push('"');
        for ch in value.chars() {
            match ch {
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                other => out.push(other),
            }
        }
        out.push('"');
        out
    } else {
        value.to_owned()
    }
}

fn needs_yaml_quoting(s: &str) -> bool {
    if s.starts_with([
        ' ', '\t', '-', '?', ':', ',', '[', ']', '{', '}', '#', '&', '*', '!', '|', '>', '\'', '"',
        '%', '@', '`',
    ]) || s.ends_with([' ', '\t'])
    {
        return true;
    }
    s.contains(": ")
        || s.contains(" #")
        || s.contains('\n')
        || s.contains('\r')
        || s.contains('\t')
        || s.contains('"')
        || s.contains('\'')
        || s.contains('[')
        || s.contains(']')
        || s.contains('{')
        || s.contains('}')
        || s.contains(',')
        || s.contains("!!")
        || s.contains(" &")
        || s.contains(" *")
        || s.split_whitespace()
            .skip(1)
            .any(|tok| tok.starts_with('&') || tok.starts_with('*'))
}

fn normalize_lf(s: &str) -> String {
    if !s.contains('\r') {
        return s.to_owned();
    }
    s.replace("\r\n", "\n").replace('\r', "\n")
}

fn normalize_single_line(s: &str) -> String {
    s.split(['\n', '\r'])
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

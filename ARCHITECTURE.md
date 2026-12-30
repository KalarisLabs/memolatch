# MemoLatch Architecture

This document is a high-level map of the MemoLatch codebase for contributors. It
describes how modules fit together, where invariants live, and how data moves
through the system.

## Bird's-Eye View

MemoLatch is a synchronous, single-binary Rust CLI (`memolatch` /
`memolatch.exe`) that maintains one local, Obsidian-compatible Markdown vault
(`~/.memolatch/` by default, overridable via `MEMOLATCH_VAULT` or `--vault`).

The central architectural split is strict:

- **Canonical source of truth:** Plain UTF-8 LF Markdown files under `global/`
  and `projects/<slug>/`, immutable raw evidence receipts under
  `inbox/YYYY-MM/`, local settings in `.latch/config.toml`, and the append-only
  audit mirror in `.latch/audit.jsonl`.
- **Derived index:** `.latch/index.sqlite` (bundled SQLite WAL + external-content
  FTS5 + bi-temporal lineage DAG + `audit_ledger`). Deleting this file loses no
  memories; `memolatch rebuild` reconstructs it deterministically from disk.
- **Intelligence boundary:** MemoLatch embeds zero LLMs, zero ML runtimes, zero
  MCP servers, zero background daemons, and zero network crates. Coding agents
  call the CLI or receive hook output and supply all reasoning themselves.

## Workspace Layout

```text
memolatch/
├── crates/
│   ├── memolatch-core/       # Core library: vault, SQLite, sanitizer, git, hooks, harnesses
│   │   └── assets/SKILL.md   # Synced copy of skills/memolatch/SKILL.md for cargo package
│   └── memolatch-cli/        # Thin synchronous clap CLI binary (16 subcommands)
├── skills/memolatch/
│   └── SKILL.md              # Canonical 67-line Agent Skill (synced to assets/SKILL.md)
├── scripts/invariants.sh     # Enforces banned crates, #![forbid(unsafe_code)], SKILL.md budget + sync
├── deny.toml                 # cargo-deny advisories, licenses, crate bans, and sources
├── install.sh / install.ps1  # SHA-256 verified POSIX and PowerShell release installers
├── npm/ pypi/ .claude-plugin/# Downstream packaging manifests
└── .github/workflows/        # 3-OS CI, MSRV 1.89.0, CodeQL, and security scanning
```

## Module Map

### `crates/memolatch-core/src/`

- **`lib.rs`**: Public API facade, `#![forbid(unsafe_code)]`, `SCHEMA_VERSION`,
  and embedded `SKILL_MD` constant (`include_str!("../assets/SKILL.md")`).
- **`types.rs`**: Core domain structs and enums: `MemoryEntry`, `EvidenceRef`,
  `Lane` (`A`/`B`/`C`), `EntryKind`, `Scope`, `TrustTier`, `EntryStatus`,
  `Freshness`, `LineageRelation`, `FileAnchor`, `ProjectIdentity`, `VaultConfig`,
  `HarnessId` (22 named harnesses plus `Generic`), `HookEvent`, `HookInput`,
  `HookOutput`, and `DoctorReport`.
- **`error.rs`**: `MemolatchError` (`thiserror`) and deterministic CLI exit code
  mapping: `2` sanitizer block, `3` not found, `4` invalid input / path
  traversal / lineage cycle, `1` I/O, SQLite, config, or serialization error.
- **`time.rs`**: Zero-dependency RFC-3339 UTC formatting and parsing (Howard
  Hinnant civil-calendar algorithm), `YYYY-MM` inbox partitioning, and monotonic
  ULID generators (`mem_<ulid>`, `ev_<ulid>`).
- **`git.rs`**: Zero-subprocess `.git` `commondir` and normalized `origin`
  remote resolution (`resolve_project`) so git worktrees map to one project ID;
  Unicode NFC path normalization (macOS APFS safety); worktree `HEAD` reading;
  BLAKE3/SHA-256 helpers; Unix `0o700`/`0o600` atomic file writes; and
  `ensure_within_root` path/symlink/Windows UNC confinement.
- **`sanitize.rs`**: 3-stage deterministic L1 write sanitizer:
  1. `memchr` + Unicode normalization + UTS #39 confusable / BiDi / Tag-block /
     control-character scan (with ASCII fast path).
  2. `aho-corasick` SIMD literal prefilter.
  3. `regex-lite` + Shannon entropy redaction and hard-block rules.
  Hard-block rules (prompt injection, role forging, covert exfiltration, Unicode
  smuggling) follow an additive invariant and cannot be disabled by caller flags.
- **`markdown.rs`**: Hand-rolled zero-copy YAML frontmatter parser (capped at
  64 KiB, replacing deprecated `serde_yaml`), code-fence-aware `[[wikilink]]`
  extractor, structured `<!-- ml:entry ... -->` plus freehand `### Heading`
  parser that preserves trailing human-authored `##` headings and paragraphs on
  re-render, canonical LF serializer, and fast token estimator.
- **`db.rs`**: Bundled SQLite (`rusqlite`) wrapper managing `meta`,
  `vault_files`, `evidence_refs`, `memories`, external-content FTS5
  `memories_fts` (`porter unicode61 tokenchars '-_./:'` paired with
  deterministic code-token expansion across `camelCase`/`PascalCase`/acronym and
  `[-_./:]` boundaries plus clean extracted `anchors_text`), `lineage_edges`,
  `audit_ledger`, `harness_state`, `hook_dedup` (256-row ring), and
  `entry_confirmations`. Enforces strict RO (`SQLITE_OPEN_READ_ONLY`,
  `PRAGMA query_only = ON`) vs RW (`PRAGMA busy_timeout = 15000` before
  `PRAGMA journal_mode = WAL`, `BEGIN IMMEDIATE`) handles.
- **`vault.rs`**: High-level vault coordinator owning `.latch/write.lock`
  (process-local mutex paired with OS `File::lock()`), stat-first bidirectional
  Obsidian edit sync (`sync_dirty_markdown`), 3-lane epistemic gates,
  worktree-scoped read-time freshness overlay (including BLAKE3 anchor checks on
  human-edited `facts.md` entries), prompt-cache-safe `context` assembly with
  per-section token quotas and spillover, post-staleness stopword-filtered
  AND-to-OR recall fallback, `inbox/` evidence recording, `invalidate` cascade,
  and `rebuild`.
- **`harness.rs`**: Cross-OS (`OsEnv`) detection, read-only `preview_wiring`
  (`DryRunPlan` for `--dry-run`), and wiring for 22 named coding agents and
  multi-agent orchestrators, real-copy universal skill fan-out (avoiding Windows
  admin symlinks), delimited `<!-- memolatch:start/end -->` global rules
  injection (including Roo Code `~/.roo/rules/memolatch.md`), Kalki deny-first
  `policy.toml` wiring, native hook config patching (`NestedInHooksKey`,
  `AntigravityNamed`, `FlatWithVersion`, and Copilot CLI
  `~/.copilot/hooks/memolatch.json`), `< 3 ms` `auto_adopt_new_harnesses`,
  `PATH` visibility and built-in memory coexistence checks, and
  `ManagedManifest`-tracked `uninstall_managed`.
- **`hooks.rs`**: Native lifecycle hook dispatcher (`MAX_HOOK_STDIN_BYTES =
  4 MiB`), dual-case (`snake_case` + `camelCase`) payload normalizer,
  `GROK_HOOK_EVENT` and `CURSOR_VERSION` double-fire guards, SQLite dedup ring,
  prompt-cache-safe context routing (including Grok deferred delivery on
  `PostTool` and Antigravity `PreInvocation`), sanitized `inbox/` receipt
  capture, and harness-specific stdout JSON envelope rendering.

### `crates/memolatch-cli/src/main.rs`

Thin synchronous CLI frontend exposing 16 subcommands (`init`, `connect`,
`context`, `recall`, `save`, `confirm`, `supersede`, `read-ref`, `invalidate`,
`status`, `rebuild`, `doctor`, `open`, `uninstall`, `info`, `hook`), including
zero-write `--dry-run` previews on `init` and `connect`. Everyday commands
(`connect`, `context`, `recall`, `save`, `status`, `open`) lazily bootstrap
`~/.memolatch/` via `open_or_bootstrap_vault` on first run.

## Key Data Flows

### Write Flow (`save`, `supersede`, `confirm`, `invalidate`)

1. CLI parses arguments and lazily opens or initializes the vault.
2. `Vault::save` runs `sanitize::sanitize_for_write` on title, body, tags, and
   anchors **before** acquiring `write.lock`. Blocked writes log a
   `security_blocked` audit event and exit with code `2`.
3. Project identity (`git::resolve_project`) and Lane A file anchor BLAKE3
   hashes are computed outside the lock.
4. `Vault::with_write_lock` acquires the process mutex and OS lock on
   `.latch/write.lock`, applies 3-lane epistemic rules, writes updated Markdown
   atomically (`atomic_write_file`), commits a single `VaultMutation` inside
   SQLite `BEGIN IMMEDIATE`, and appends to `.latch/audit.jsonl`.

### Read Flow (`context`, `recall`, `status`, `read-ref`)

1. `Vault::sync_dirty_markdown` compares vault Markdown files against
   `vault_files` stat metadata (mtime/size). Only when a human edited a file
   externally (for example in Obsidian) does it acquire `write.lock`, verify
   BLAKE3, and re-index that file.
2. Reads open a strict read-only SQLite handle (`IndexDb::open_read_only`).
3. `context` collects active global and project entries in append-only prefix
   order (`created_at ASC, id ASC`) using deterministic per-section token quotas
   with unused-budget spillover capped at `max_context_tokens` (default `1,500`),
   appending a compact `(+N omitted; run memolatch recall "<query>")` footer if
   truncated so LLM prompt prefix caches remain warm and balanced across
   sections.
4. `recall` queries `memories_fts` with code-token-expanded entries, clean
   anchor paths/symbols, and trimmed query prefixes, scores hits by BM25
   multiplied by lane/freshness, status, and active-project scope weights,
   applies a read-time worktree freshness overlay without mutating SQLite, and
   falls back to stopword-filtered OR matching if the filtered AND set is empty.

### Hook Flow (`memolatch hook <event> --harness <id>`)

1. `< 1 ms` fast-path checks `GROK_HOOK_EVENT` and `CURSOR_VERSION` to prevent
   `~/.claude/settings.json` hooks from double-firing inside Grok Build or
   Cursor's Third-Party Imports.
2. Parses bounded stdin JSON (`<= 4 MiB`), resolves `cwd` / `session_id` /
   `orchestrator`, and checks `hook_dedup`.
3. Routes by event: `SessionStart` emits the L0/L1 brief and runs `< 3 ms`
   `auto_adopt`; Antigravity `PreInvocation` delivers session context once while
   other Tier-1 harnesses omit per-prompt hook wiring to avoid wasted spawns;
   `PostTool` and `Stop` write sanitized receipts to `inbox/YYYY-MM/<ref_id>.json`
   (and deliver deferred Grok context); `PreCompact` re-arms session context.
4. `render_hook_stdout` emits the exact JSON envelope expected by the target
   harness.

## 3-Lane Epistemic Model

| Lane | Kinds & Trust Tier | Default TTL | Freshness & Lifecycle |
| :--- | :--- | :--- | :--- |
| **Lane A** | `Fact` (`ToolGrounded`) | 7 days (`604_800`s) | Anchored to repo file BLAKE3 + git commit; flips to `STALE` on worktree hash drift or `invalidate` (cascades over `DerivedFrom`), `EXPIRED` past TTL. |
| **Lane B** | `Decision`, `Preference` (`HumanVerified`) | None | Admitted immediately; revisions use append-only `SUPERSEDES` lineage (cycle-checked up to 64 hops). |
| **Lane C** | `Advisory` (`AgentAdvisory`) -> `Lesson` (`AgentConfirmed`) | 14 days (`1_209_600`s) while advisory | Shared across agents with `[advisory]` framing; promotes to durable `Lesson` after `confirm_sessions_required` (default `2`) distinct sessions or explicit human confirmation. |

## Core Invariants

- **Markdown before SQLite:** Disk Markdown writes complete atomically before
  SQLite commits, avoiding ghost index rows on crash.
- **No silent lock upgrades:** Read paths never mutate SQLite except when
  syncing externally edited Markdown under double-checked `write.lock`.
- **Tamper-evident ledger:** `audit_ledger` hashes length-prefixed immutable
  fields (`seq`, `timestamp_utc`, `event_type`, `harness`, `prev_hash`,
  `payload_json`, `target_id`, `orchestrator`, `session_id`) with SHA-256 under
  `memolatch:audit:v1\0` and mirrors rows to `.latch/audit.jsonl`.
- **Zero `unsafe`, zero panics in `src/`:** `#![forbid(unsafe_code)]` and zero
  `.unwrap()` / `.expect(` in production crate sources.

## Test Suite Map

- `crates/memolatch-core/tests/db_layer.rs`: SQLite schema, FTS5 ranking,
  bi-temporal lineage cycle checks, dedup ring, and SHA-256 `audit_ledger`.
- `crates/memolatch-core/tests/markdown_git.rs`: Frontmatter parser, wikilinks,
  `.git` `commondir` worktree unification, APFS NFC, and path/UNC guards.
- `crates/memolatch-core/tests/obsidian_roundtrip.rs`: Bidirectional human
  Obsidian edits, `save`/`confirm`/`supersede`/`invalidate`, and `rebuild`
  determinism.
- `crates/memolatch-core/tests/secbench_l1.rs`: 45+ sanitizer redaction,
  prompt-injection / Unicode smuggling hard-block, false-positive, and `< 2 ms`
  latency checks.
- `crates/memolatch-core/tests/concurrency_wal.rs`: Multi-process/multi-thread
  SQLite WAL + `write.lock` stress tests.
- `crates/memolatch-core/tests/harness_wiring.rs`: Cross-OS detection, wiring,
  `auto_adopt`, coexistence diagnostics, and reversible `uninstall` across all
  22 harnesses.
- `crates/memolatch-core/tests/harness_envelopes.rs`: Stdin normalization,
  Grok double-fire guard, deferred delivery, and stdout JSON envelopes.
- `crates/memolatch-cli/tests/cli_e2e.rs`: End-to-end binary invocations, lazy
  bootstrap, exit codes, and `doctor` / `rebuild` workflows.

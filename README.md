# MemoLatch

[![CI](https://github.com/KalarisLabs/memolatch/actions/workflows/ci.yml/badge.svg)](https://github.com/KalarisLabs/memolatch/actions/workflows/ci.yml)
[![Security](https://github.com/KalarisLabs/memolatch/actions/workflows/security.yml/badge.svg)](https://github.com/KalarisLabs/memolatch/actions/workflows/security.yml)
[![CodeQL](https://github.com/KalarisLabs/memolatch/actions/workflows/codeql.yml/badge.svg)](https://github.com/KalarisLabs/memolatch/actions/workflows/codeql.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust 1.89+](https://img.shields.io/badge/rust-1.89%2B-orange.svg)](Cargo.toml)
[![Zero-LLM | 100% Local](https://img.shields.io/badge/LLM-none%20%7C%20100%25%20local-brightgreen.svg)](ARCHITECTURE.md)

**Self-learning, local-first memory for coding agents.** Zero-LLM Obsidian-style vault that turns experience into verified rules shared across every agent.

No LLM inside. No API keys asked. No MCP server. No cloud account. No Docker. No Postgres daemon burning RAM.

**100% open source under the MIT License.**

Install MemoLatch once on macOS, Linux, or Windows. Every coding agent on your machine (Claude Code, Codex CLI, Antigravity, OpenCode, T3 Code, Grok Build / Cursor, Copilot CLI, Windsurf, Devin CLI, Roo Code, Kalki, and future agents that follow the Agent Skills standard) shares one human-readable Markdown vault, both inside individual repositories and globally across all your projects.

---

## The Problem We Are Solving

Anyone building software with AI coding agents runs into the same four bottlenecks:

1. **Every new session starts blind.** You explain a repository rule, a test flag, or why an ugly workaround exists in Claude Code on Tuesday. On Thursday you open Codex or a new thread, and the agent repeats the exact same mistake.
2. **Each coding agent locks memory in its own silo.** Claude Code has its own notes. Codex has its own auto-memory. Cursor / Grok Build has its own rules. Switching harnesses throws away your project history.
3. **Existing memory tools make you run server infrastructure and pay a second LLM bill.** Most agent memory systems spin up Postgres, Docker, Python/Node daemons, fragile MCP servers, and hidden LLM extraction calls on every single turn. Worse, research shows that putting a weaker write-time LLM in front of memory creates a **Writer's Ceiling**: a stronger agent reading the memory later cannot recover what a weaker extractor threw away.
4. **Unchecked memory silently poisons future work.** When an agent writes a one-off guess, an outdated file path, or prompt-injected text from a webpage into memory, future sessions treat that stale note as truth and fight your live codebase.

---

## How MemoLatch Solves It (Zero-LLM Substrate + Agent-Powered Intelligence)

MemoLatch draws a clean line between **storage/verification** and **intelligence**:

- **Zero LLMs inside MemoLatch.** We never ask for your OpenAI, Anthropic, or Gemini API keys, never bundle hidden models, and never make surprise background inference calls. **Your own coding agents (and the AI/APIs you already pay for) are the intelligence layer.** Whenever an agent summarizes a session, writes a decision, or searches history, it uses its own model and writes through MemoLatch's deterministic local CLI and Markdown vault.
- **Plain Markdown is the source of truth (Obsidian-ready).** Your entire memory lives in one local folder (`~/.memolatch` on macOS/Linux, `%USERPROFILE%\.memolatch` on Windows). Open it directly in **Obsidian**, VS Code, or any editor. Read any note, fix any rule, or delete anything you dislike. Any edit you make in Obsidian is detected by content hash and honored immediately as ground truth.
- **Zero MCP, zero cloud, zero background server.** MCP servers inject 30 to 40 tool schemas into every prompt, fail when stdio pipes drop, and break unevenly across clients and Windows shells. MemoLatch ships as a single native Rust CLI binary (`< 12 MB`, `< 5 ms` cold start, `0 MB` idle RAM) backed by a local derived SQLite WAL + FTS5 index. If you delete the SQLite index, `memolatch rebuild` reconstructs it cleanly from your Markdown files.
- **Three Trust Lanes so memory stays accurate without getting in your way:**
  1. **Lane A (Tool & Git Facts):** Build flags, test outcomes, API invariants, and file anchors recorded from real tool runs (`git`, `test_runner`, `shell`). Tracked with deterministic `FRESH` / `STALE` / `EXPIRED` states that flip automatically when underlying git commits or file hashes change, preventing stale assumptions from haunting refactored code.
  2. **Lane B (Human Preferences & Decisions):** Rules you state in chat or edit in Obsidian. Admitted immediately with zero friction and tracked cleanly with explicit `SUPERSEDES` history when you change your mind.
  3. **Lane C (Agent Observations):** Discoveries an agent makes on its own during a session. Shared immediately across all your other agents as clearly labeled `[advisory]` notes ("verify against live code") so they never blindly override your repository, and promoted to durable lessons only after cross-session confirmation or passing checks.
- **Deterministic write safety built in.** A fast local Rust sanitizer (`< 2 ms`) scans every write before it enters the vault, stripping accidental secrets/API keys and blocking prompt-injection and Unicode smuggling patterns. Raw transcripts stay isolated in `inbox/` and are never dumped blindly into prompts; agents inspect raw evidence on demand via `ref_id`.

---

## How MemoLatch Saves Your Context Window

- **Zero MCP schema tax:** MCP memory servers inject 30 to 40 tool definitions into every prompt (~4k to 8k tokens spent on every turn before real work begins). MemoLatch exposes a native CLI and a compact 67-line `SKILL.md` (`~4 KB`), keeping startup prompt overhead minimal.
- **Progressive Disclosure (`L0 -> L1 -> L2`) that preserves prompt caching:**
  - **L0 / L1 (Always-on, compact brief):** Session start injects a deterministic, token-budgeted brief built from `INDEX.md`, global rules, and `projects/<repo>/OVERVIEW.md` (capped at `1,500` tokens by default). Per-section token quotas with unused-budget spillover ensure large lists of old global rules never starve project decisions, Lane A facts, or Lane C lessons, appending a compact `(+N omitted; run memolatch recall "<query>")` footer when capped. Because ordering stays deterministic (`created_at ASC`) and hooks do not fire on every user message, your LLM prompt cache stays hot.
  - **L2 (On-demand surgical recall):** Full facts, decisions, and raw receipts in `inbox/` stay off-context until the agent calls `memolatch recall "<query>"` or `memolatch read-ref <ref_id>`, pulling only the top matching entries.
- **Zero stale-context waste:** Deterministic `FRESH` / `STALE` / `EXPIRED` checks and `SUPERSEDES` lineage keep outdated assumptions from burning context tokens or misleading edits on refactored code.

## Lightweight Ontology, Chunking & BM25/FTS5 Retrieval

Plain Markdown is easy for humans to read, and a small deterministic index makes it fast for agents to query at scale without a vector database or graph server:

- **3-Lane Typed Local Ontology:** Every note carries YAML frontmatter and structured metadata encoding its **Trust Lane** (`Lane A` facts, `Lane B` human decisions and preferences, `Lane C` advisories and confirmed lessons), **Scope** (`global` vs. `project` keyed by `.git` `commonDir`), **Anchors** (BLAKE3-hashed file paths, git commits, symbols, and `[[wikilinks]]`), and **Bi-temporal Lineage** (`SUPERSEDES` and `DERIVED_FROM` edges in SQLite) so agents know *what replaced what* and *why*.
- **Entry- and Heading-Aware Markdown Chunking:** Vault files are parsed deterministically by structured entry blocks (`<!-- ml:entry ... -->`) and human-authored `### Heading` sections, preserving YAML frontmatter, tags, file anchors, `ref_id` pointers, and any trailing human headings or paragraphs rather than slicing text at arbitrary token boundaries.
- **Code-Aware SQLite FTS5 / BM25 Retrieval:** Entries are indexed locally in bundled SQLite FTS5 with weighted BM25 ranking across title, body, tags, and clean extracted anchor paths/symbols (excluding raw JSON schema keys and BLAKE3 hashes). Deterministic code-token splitting indexes both exact compound tokens and sub-tokens across `camelCase`/`PascalCase`/acronym boundaries and `[-_./:]` separators (so `src/auth/jwt.ts` matches `jwt`, `SQLITE_BUSY` matches `busy`, and `VaultMutation` matches `mutation`). Scores combine BM25 with deterministic multipliers for trust lane, `FRESH` vs. `STALE` state, and active-project scope match, with stopword-filtered AND-to-OR fallback after staleness filtering. Queries finish in `< 5 ms` with `0 MB` idle RAM and zero embedding model downloads.

---

## What the Vault Looks Like on Your Computer

Open `~/.memolatch` directly in Obsidian on day one:

```text
~/.memolatch/
├── INDEX.md                      # Lightweight L0 map of global rules and active projects
├── global/                       # Universal memory shared across EVERY project on your OS
│   ├── preferences.md            # Lane B: coding style, stack defaults, communication habits
│   ├── decisions.md              # Lane B: cross-project engineering rules
│   └── lessons.md                # Lane C: confirmed lessons proven across multiple sessions
├── projects/
│   └── acme-payments/            # Keyed cleanly by git commonDir (worktree + macOS NFC safe)
│       ├── OVERVIEW.md           # Stable L1 session-start brief (preserves prompt caching)
│       ├── decisions.md          # Lane B: project decisions with explicit SUPERSEDES log
│       ├── facts.md              # Lane A: tool/git-verified facts with FRESH / STALE status
│       └── lessons.md            # Lane C: unverified advisories and confirmed project lessons
├── inbox/                        # Immutable raw L0 receipts and transcripts (read via ref_id)
└── .latch/
    ├── index.sqlite              # Derived SQLite WAL + FTS5 + bi-temporal DAG + audit log
    └── config.toml               # Local OS config and detected coding-agent registry
```

---

## Languages, Stack & Technical Endpoints

MemoLatch is designed to compile into one tiny, dependency-free binary that runs identically on macOS, Linux, and native Windows with zero network ports and zero MCP boilerplate.

### Languages & Core Technologies

| Layer | Language / Technology | Purpose |
| :--- | :--- | :--- |
| **Core CLI & Engine** | **Rust** (single static binary, `memolatch` / `memolatch.exe`) | Sub-5ms startup (survives strict harness hook timeouts), `< 12 MB` binary, `0 MB` idle RAM, memory-safe parsing, native Windows/macOS/Linux builds without Node/Python/Docker. |
| **Local Index & Lineage** | **SQL / SQLite 3** (bundled via `rusqlite`, WAL mode, `busy_timeout = 15000`, FTS5) | Zero-daemon concurrent access across parallel agents, deterministic BM25 keyword search, bi-temporal `SUPERSEDES` and dependency DAG, and SHA-256 hash-chained audit ledger. |
| **Canonical Vault Format** | **Markdown + YAML Frontmatter + `[[wikilinks]]`** | Human-owned, Git-diffable, Obsidian-compatible source of truth that survives model upgrades and agent switches forever. |
| **Config & Hook Envelopes** | **TOML & JSON** | Local settings in `.latch/config.toml`; strict stdin/stdout JSON envelopes for harness lifecycle hooks and `--json` agent output. |
| **OS Installers** | **POSIX Shell (`install.sh`) & PowerShell (`install.ps1`)** | Thin one-line installers that fetch the SHA-256 verified native release binary for macOS, Linux, or Windows so you can run `memolatch init`. |

### Technical Endpoints (100% Local: CLI, Hooks & Filesystem)

Because MemoLatch intentionally exposes **no MCP server and no HTTP cloud endpoint**, every agent interacts through four deterministic local interfaces:

#### 1. CLI Command Endpoints (Used by Any Agent via Shell or by Humans)
```text
memolatch init [--dry-run] [--vault <path>]     # One-time OS vault + skill + harness setup (or preview)
memolatch connect [all | <harness>] [--dry-run] # Wire or preview installed coding agents cleanly
memolatch context [--repo <path>] [--json]      # Return stable L0/L1 brief (global + current project)
memolatch recall "<query>" [--scope all|global|project] [--json]
                                                # Read-only FTS5 + bi-temporal + freshness-filtered recall
memolatch save --lane <fact|decision|advisory> --text "..." [--ref <id>] [--json]
                                                # Sanitize, evidence-gate, write Markdown + update index
memolatch confirm <entry_id> [--session <id>]
                                                # Confirm a Lane-C advisory (promotes to Lesson at >= 2 sessions)
memolatch read-ref <ref_id>                     # On-demand drill-down into immutable raw evidence in inbox/
memolatch supersede <old_id> --text "..."       # Append new revision and mark prior decision superseded
memolatch invalidate --commit <sha> | --file <path>
                                                # Deterministically flip affected Lane-A facts to STALE
memolatch status [--json]                       # Inspect FRESH / STALE / ADVISORY counts and vault health
memolatch rebuild                               # Reconstruct .latch/index.sqlite from Markdown + ledger
memolatch doctor                                # Verify OS paths, PATH visibility, coexistence, and integrity
memolatch open                                  # Open the vault in Obsidian or default editor
memolatch info [--json]                         # Print binary/schema version, invariants, and skill metadata
memolatch uninstall                             # Cleanly remove hooks and skill files (never deletes vault)
```

*Everyday commands (`connect`, `context`, `recall`, `save`, `status`, `open`) lazily bootstrap `~/.memolatch/` on first run. Pass `--dry-run` to `init` or `connect` to inspect every planned file with zero disk writes.*

#### 2. Native Lifecycle Hook Endpoints (Stdin JSON -> Stdout JSON)
```text
memolatch hook session-start  --harness <id> # Emits stable L0/L1 context + <3ms auto-adopt check
memolatch hook pre-invocation --harness <id> # Antigravity context injection point (once per session)
memolatch hook pre-prompt     --harness <id> # Optional pre-prompt handler (not wired on Tier-1 harnesses)
memolatch hook post-tool      --harness <id> # Deterministic Lane-A receipt capture + Grok deferred context
memolatch hook stop           --harness <id> # Captures sanitized turn receipt to inbox/ + observes git HEAD
memolatch hook pre-compact    --harness <id> # Re-arms session context across compaction (Claude/Cursor/Grok)
```

#### 3. Filesystem & Universal Discovery Endpoints
- **Vault Root:** `~/.memolatch/` (macOS/Linux) · `%USERPROFILE%\.memolatch\` (Windows) · override via `MEMOLATCH_VAULT`.
- **Universal Agent Skill:** `~/.agents/skills/memolatch/SKILL.md` (real file copy on all OSes so Windows never needs admin symlinks; automatically discovered by Agent Skills compliant harnesses, present and future).
- **Global Rules Blocks:** Cleanly delimited `<!-- memolatch:start --> ... <!-- memolatch:end -->` pointers injected into detected global agent instruction files (`~/.claude/CLAUDE.md`, `~/.codex/AGENTS.md`, `~/.gemini/GEMINI.md`, `~/.config/opencode/AGENTS.md`, `~/.roo/rules/memolatch.md`, etc.).

#### 4. Git & Cross-OS Resolution Plumbing
- **Git Worktree Unification:** Reads `.git` `commonDir` directly on disk (no `git` subprocess spawn required) so linked `git worktree` checkouts map to the exact same project folder.
- **macOS APFS Normalization:** Normalizes directory paths to Unicode NFC so Claude Code (NFC) and Codex (APFS NFD) never split accented paths into duplicate projects.
- **Zero-Lock Concurrency:** SQLite WAL + `busy_timeout = 15000` + atomic file rewrites on Markdown updates so parallel agents on macOS, Linux, and Windows never collide.

---

## Setup Workflow: Easy Enough for Anyone on Any Computer

You install MemoLatch **once** on your computer. You do not configure per-project servers, edit JSON files by hand, or re-wire tools when switching repositories.

### Option A: Paste One Prompt Into Any Coding Agent (Recommended)
Open whichever coding agent you already use (Claude Code, Codex, Antigravity, OpenCode, T3 Code, Grok Build / Cursor, Copilot CLI, Roo Code, or Windsurf) on macOS, Linux, or Windows, and paste:

```text
Set up MemoLatch (https://github.com/KalarisLabs/memolatch) locally on my computer.

1. Detect my OS (macOS, Linux, or Windows) and scan which coding agents are installed.
2. Preview the exact files and hooks (`memolatch init --dry-run` once installed) and wait for my approval.
3. Install the native `memolatch` binary, initialize my local Obsidian-ready vault at ~/.memolatch, install the universal skill in ~/.agents/skills/memolatch/, and connect all detected agents.
4. Run `memolatch doctor` and show me the verified read/write test output.
```

### Option B: Run One Line in Your Terminal
```bash
# macOS / Linux (invokes ~/.local/bin/memolatch directly in case it is not yet on PATH)
curl -fsSL https://raw.githubusercontent.com/KalarisLabs/memolatch/main/install.sh | sh && "$HOME/.local/bin/memolatch" init

# Windows (PowerShell)
irm https://raw.githubusercontent.com/KalarisLabs/memolatch/main/install.ps1 | iex; memolatch init
```

Want to inspect every planned file before writing anything? Pass `--dry-run`:

```bash
"$HOME/.local/bin/memolatch" init --dry-run
"$HOME/.local/bin/memolatch" connect all --dry-run
```

### How It Works Day to Day After Setup
1. **Works inside every project automatically.** Open any git repo or brand-new folder. Your agent reads the compact L0/L1 context from `~/.memolatch/global/` + `~/.memolatch/projects/<this-repo>/`.
2. **Switch agents mid-task with zero friction.** Close Claude Code, open Codex, OpenCode, or T3 Code in the same repo, and keep going. Decisions, test commands, and `[advisory]` findings from 30 seconds ago are already loaded.
3. **Works across all projects universally.** Your global coding preferences and confirmed lessons in `global/` travel with you into every repository on the machine.
4. **Catches up new agents automatically.** Because MemoLatch installs the open `~/.agents/skills/memolatch/SKILL.md` standard and performs a `< 3 ms` check for newly installed agent directories during normal runs (`auto_adopt`), newly installed agents pick up the vault automatically.
5. **Inspect and own everything in Obsidian.** Open `~/.memolatch` in Obsidian anytime to browse your project graph, edit a decision, or prune stale notes.

---

## Real Compatibility Across Operating Systems and Coding Agents

| Tier | Integration Mechanism | Agents Covered | macOS | Linux | Windows (Native) |
| :--- | :--- | :--- | :---: | :---: | :---: |
| **Tier 1: Full Native Hooks + Skill** | Native lifecycle hooks (`< 5 ms` Rust CLI) + universal skill + zero MCP | Claude Code, Codex CLI, Antigravity (`agy`), Grok Build / Cursor CLI, GitHub Copilot CLI, Devin CLI, Qwen Code, Factory Droid | Yes | Yes | Yes (native `.exe`, no WSL/bash needed) |
| **Tier 2: Universal Open Standard & Policy** | `~/.agents/skills/memolatch/SKILL.md` + global rules block (or Kalki deny-first `policy.toml`) + `memolatch` on `PATH` | T3 Code (auto-discovers shadow Claude/Codex profiles), OpenCode, Kalki, Windsurf / Devin Desktop, Cline, Roo Code (`~/.roo/rules/memolatch.md`), DeepSeek Harness (`dsh`), Pi (`oh-my-pi` via `RULES.md`), Goose, Amp, JetBrains Junie, and **future Agent Skills compliant harnesses** | Yes | Yes | Yes (real file copies, no admin symlinks) |
| **Tier 3: Direct Obsidian / Editor** | Standard Markdown + YAML frontmatter + `[[wikilinks]]` | Obsidian, VS Code, Neovim, or any file/shell-capable agent | Yes | Yes | Yes |

### Real-World Harness Edge Cases Explicitly Handled
- **Zero wasted per-prompt hook spawns:** Tier-1 harnesses wire only `SessionStart`, `PostToolUse`, `Stop`, and `PreCompact` (no dead `UserPromptSubmit` spawns on every turn), while Antigravity (`agy`) hooks `PreInvocation` (its native context-injection point) with camelCase payload parsing.
- **Grok Build & Cursor + Claude Code double-fire guards:** Checks `GROK_HOOK_EVENT` (when `~/.grok/hooks/memolatch.json` is wired) and `CURSOR_VERSION` (when `~/.cursor/hooks.json` is wired) so `~/.claude/settings.json` hooks never double-fire inside Grok Build or Cursor's Third-Party Imports. Cursor also wires `postToolUse` for Lane A receipts and `preCompact` for compaction recovery; Grok delivers staged session context on `PostToolUse`.
- **GitHub Copilot CLI (`$COPILOT_HOME`):** Wires `~/.copilot/hooks/memolatch.json` using Copilot's `{"type": "command", "command": "...", "timeoutSec": N}` schema (`sessionStart`, `postToolUse`, `stop`) and removes any legacy `~/.copilot/hooks.json` entry on connect or uninstall.
- **Roo Code managed rules:** Writes a delimited `~/.roo/rules/memolatch.md` block with symlink guards and clean uninstall.
- **Qwen Code strict timeouts:** Uses millisecond timeout units (`30000`) and `< 5 ms` compiled Rust startup so hooks never get killed before boot (where Node.js hooks die).
- **Claude Code `Stop` race:** Reads `last_assistant_message` cleanly when the transcript file has not flushed yet.

---

## How MemoLatch Compares to Existing Agent Memory Systems

| System | Zero LLM / Zero API Keys Required? | Zero MCP / Zero Server Daemon? | Openable Locally in Obsidian? | Native Windows (No WSL/Docker)? | Deterministic Freshness & Anti-Poisoning? | License |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **Hindsight** | No (LLM extraction + consolidation) | No (Postgres `pg0` + FastAPI + MCP) | No (read-only `fs mount` export only) | Heavy friction (`pg0`/Python/Node) | Opt-in PII regex only; prompt-only conflicts | MIT |
| **OpenViking** | No (requires VLM + embedder) | No (server + MCP) | No (`viking://` server tree) | Desktop app + server | Basic ACLs; no evidence gates | AGPL-3.0 + rewrite ban |
| **GBrain** | Partial (keyless keyword, LLM for enrich) | No (Bun + MCP per client) | Yes (Markdown + PGLite) | Bun/PGLite friction | Trust labels; weak on temporal state changes | MIT |
| **Basic Memory** | Yes | No (Python `uvx` + MCP required) | Yes (Markdown + SQLite) | Python `uvx` shim friction | No evidence gating or injection scanner | AGPL-3.0 |
| **OMEGA-Memory** | Yes (free tier capped at 2K/5K items) | No (Unix socket daemon + MCP) | No (SQLite only) | No (Unix sockets; Claude Code only) | Basic data-vs-instruction label | Apache-2.0 Open-Core |
| **Mem0 / Supermemory / Zep** | No (cloud/LLM write path required) | No (Cloud/SDK/Neo4j/MCP) | No | Server/Cloud dependent | LLM-judged updates; no deterministic cascade | Apache-2.0 / Cloud |
| **MemoLatch** | **Yes (100% agent-powered)** | **Yes (single `< 12 MB` Rust CLI)** | **Yes (`~/.memolatch` vault)** | **Yes (native `.exe`, SQLite WAL)** | **Yes (3-Lane Gates + `< 2 ms` L1 sanitizer + git staleness)** | **MIT** |

---

## Research Foundation & Companion Paper

MemoLatch is built directly on empirical findings from recent agent memory literature, not guesswork:

- **The Writer's Ceiling (`MemoryTax`, [arXiv:2610.29823](https://arxiv.org/abs/2610.29823)):** Shows that pre-extracting memory through a weaker write-time LLM permanently caps stronger reading models, while letting frontier coding agents search raw indexed records outperforms lossy extraction at lower total cost.
- **Model Upgrade Portability ([arXiv:2609.05339](https://arxiv.org/abs/2609.05339)):** Demonstrates that raw-retained notes survive model swaps cleanly, whereas summary-only stores collapse across model upgrades.
- **Filesystem Memory Economics ([arXiv:2607.26637](https://arxiv.org/abs/2607.26637)):** Proves organized Markdown filesystems roughly halve retrieval cost at scale, while pure agent-maintained folders drift without deterministic structural discipline.
- **Evidence-Gated Memory ([arXiv:2612.32088](https://arxiv.org/abs/2612.32088) & [Evidence-Gated-Memory](https://github.com/yushui2022/Evidence-Gated-Memory)):** Proves single-run lesson promotion degrades held-out test accuracy by up to 4.2 percentage points ("lucky runs"), motivating multi-session confirmation, `FRESH`/`STALE`/`EXPIRED` TTLs, and deterministic invalidation.
- **Structured Multi-Signal Recall, Belief Revision & Utility Ranking (`Hindsight` [arXiv:2512.12818](https://arxiv.org/abs/2512.12818), `Graph-Native Cognitive Memory` [arXiv:2603.17244](https://arxiv.org/abs/2603.17244), `MemLens` [arXiv:2607.25992](https://arxiv.org/abs/2607.25992)):** Informs MemoLatch's append-only `SUPERSEDES` revision history, multi-signal retrieval, and usefulness-aware curation without requiring heavy database clusters.

**Kalaris Labs Research Paper (In Preparation):** Alongside the open-source engine, Kalaris Labs is authoring a companion technical paper evaluating this **zero-LLM deterministic vault + user-agent intelligence** architecture across LongMemEval, DolphinBench, SWE-ContextBench, BEAM, and cross-harness coding evaluations (with full open rubrics and reproducible SHA-256 run ledgers).

---

## Documentation, Contributing & Security

- **[Installation Guide](INSTALL.md):** Agent self-setup protocol, SHA-256 verified platform installers, building from source, multi-agent orchestrator notes, and clean uninstall.
- **[Architecture](ARCHITECTURE.md):** Workspace layout, module responsibilities, 3-lane epistemic model, write/read data flows, and enforced invariants.
- **[Contributing](CONTRIBUTING.md):** Local toolchain setup, pre-PR verification commands, coding conventions, and how to add a new coding-agent connector.
- **[Security Policy](SECURITY.md):** Vulnerability disclosure via GitHub Private Vulnerability Reporting, response timelines, and shipped security controls.
- **[Code of Conduct](CODE_OF_CONDUCT.md):** Community standards (Contributor Covenant v2.1).
- **[Changelog](CHANGELOG.md):** Unreleased changes and development history.

Questions, ideas, and agent integration proposals are welcome in [GitHub Discussions](https://github.com/KalarisLabs/memolatch/discussions). Please report bugs or request new harness integrations using the [issue forms](https://github.com/KalarisLabs/memolatch/issues/new/choose).

---

## License

MIT License. Copyright (c) 2026 [Kalaris Labs](https://kalarislabs.com).

# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **Core Rust engine and CLI (`memolatch-core`, `memolatch-cli`):**
  - Local, zero-LLM, zero-MCP, Obsidian-compatible Markdown vault (`~/.memolatch/` by default, overridable via `MEMOLATCH_VAULT` or `--vault`) with derived bundled SQLite WAL + external-content FTS5 BM25 index (`.latch/index.sqlite`).
  - 3-lane epistemic memory model: Lane A tool/git facts with BLAKE3 file anchors, worktree-scoped freshness overlay, and deterministic `invalidate` cascades; Lane B human decisions and preferences with cycle-checked `SUPERSEDES` lineage; Lane C `[advisory]` agent observations promoting to confirmed `Lesson` entries across distinct sessions or human confirmation.
  - Prompt-cache-safe L0/L1 context builder (`memolatch context`) with deterministic `created_at ASC, id ASC` ordering, surgical L2 recall (`memolatch recall`), immutable raw receipts in `inbox/YYYY-MM/` (`memolatch read-ref`), bidirectional Obsidian edit sync, and byte-deterministic `memolatch rebuild`.
  - Zero-subprocess `.git` `commondir` worktree unification and Unicode NFC normalization for macOS APFS safety.
  - Lazy vault bootstrap across everyday CLI commands (`connect`, `context`, `recall`, `save`, `status`, `open`) while preserving Unix `0o700`/`0o600` permissions and symlink checks.
  - 16 CLI subcommands (`init`, `connect`, `context`, `recall`, `save`, `confirm`, `supersede`, `read-ref`, `invalidate`, `status`, `rebuild`, `doctor`, `open`, `uninstall`, `info`, `hook`).
- **22-harness and multi-orchestrator integration:**
  - Cross-OS (macOS, Linux, native Windows) detection, wiring, coexistence diagnostics, `< 3 ms` `auto_adopt`, and manifest-tracked reversible `uninstall` covering Claude Code, Codex CLI, Antigravity, Grok Build, Cursor, OpenCode, GitHub Copilot CLI, Devin, Windsurf, Qwen Code, Factory Droid, Kalki, DeepSeek Harness (`dsh`), Oh-My-Pi (`omp`), Cline, Roo Code, Goose, Amp, JetBrains Junie, OpenHands, T3 Code, Paseo, plus `Generic` Agent Skills fallback.
  - Embedded 65-line universal Agent Skill (`skills/memolatch/SKILL.md`) copied as real files (no Windows admin symlinks required).
  - Native lifecycle hook runner (`session-start`, `pre-prompt`, `pre-invocation`, `post-tool`, `stop`, `pre-compact`) with `GROK_HOOK_EVENT` double-fire suppression, 256-row SQLite event dedup ring, deferred Grok context delivery, Antigravity `PreInvocation` routing, and harness-specific stdout JSON envelopes.
- **Installers and packaging manifests:**
  - POSIX (`install.sh`) and Windows PowerShell (`install.ps1`) release installers, plus `npm/`, `pypi/`, and `.claude-plugin/` packaging metadata.
- **CI, security scanning, and dependency automation:**
  - 3-OS GitHub Actions CI matrix (`ubuntu-latest`, `macos-latest`, `windows-latest`) running `rustfmt`, `clippy -D warnings`, workspace tests, MSRV `1.89.0` verification, `< 12 MB` stripped release binary budget, and E2E rebuild determinism checks.
  - CodeQL (`rust` and `actions`), dedicated `security.yml` workflow (`shellcheck`, SHA-256 verified `actionlint` and `gitleaks`, `cargo-audit`), `cargo-deny` (`deny.toml`), and `scripts/invariants.sh` architectural gate.
  - Weekly Dependabot v2 updates (`.github/dependabot.yml`) for Cargo and GitHub Actions with a 3-day cooldown.

### Security

- Enforced `#![forbid(unsafe_code)]` across the workspace and zero `.unwrap()` / `.expect(` calls in `crates/*/src/`.
- Hardened the `< 2 ms` 3-stage deterministic L1 sanitizer (`memchr`/Unicode/UTS #39 -> `aho-corasick` SIMD -> `regex-lite` + Shannon entropy) against prompt injection, forged role delimiters, split-line evasions, covert exfiltration, Unicode Tag-block smuggling, BiDi Trojan Source overrides, and mixed-script homoglyph spoofing, verified by the `secbench_l1` suite.
- Enforced Unix `0o700` directory and `0o600` file permissions, strict `ensure_within_root` path/symlink confinement, rejection of symlinked vault and `.git`/`commondir` control files, and Windows UNC/device path guards (`\\`, `//`, `\??\`).
- Hardened `install.sh` and `install.ps1` with mandatory HTTPS/TLS 1.2+, SHA-256 verification against `SHA256SUMS.txt`, and tar-slip / zip-slip archive extraction guards.
- Implemented a tamper-evident SHA-256 hash-chained `audit_ledger` (mirrored to `.latch/audit.jsonl` across index rebuilds) with length-prefixed immutable field hashing verified by `memolatch doctor`.
- Added strict input size and traversal caps (4 MiB hook stdin, 64 KiB frontmatter, 16 MiB vault files, 32-token FTS5 queries, 64-hop lineage checks).

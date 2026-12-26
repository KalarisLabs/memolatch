# Security Policy

## Reporting a Vulnerability

Please do **not** report security vulnerabilities through public GitHub issues,
pull requests, or discussions.

Report vulnerabilities privately using one of these channels:

1. **GitHub Private Vulnerability Reporting (preferred):**
   [https://github.com/KalarisLabs/memolatch/security/advisories/new](https://github.com/KalarisLabs/memolatch/security/advisories/new)
2. **Direct security email:** `hello@kalarislabs.com`

Include as much of the following as you can so we can reproduce and fix the
issue quickly:

- MemoLatch version (`memolatch --version`) or commit SHA
- Operating system, architecture, and affected coding-agent harness (if any)
- Step-by-step reproduction instructions or a minimal proof of concept
- Observed impact and any suggested remediation

## Response and Disclosure Timeline

We follow coordinated vulnerability disclosure:

- **Initial acknowledgment:** within 48 hours of receiving your report
- **Triage and severity confirmation:** within 5 business days
- **Remediation targets:**
  - Critical severity: target fix and advisory within 7 days
  - High severity: target fix and advisory within 30 days
  - Medium / Low severity: target fix within 60 to 90 days

Once a fix is ready, we publish a GitHub Security Advisory (GHSA) describing the
impact and mitigation. Reporters are credited in the advisory unless they ask to
remain anonymous.

## Supported Versions

MemoLatch is currently in pre-release development (`0.0.x`). Security fixes land
directly on `main`.

| Version | Supported |
| :--- | :--- |
| `main` (pre-release `0.0.x`) | Yes |
| Older commits or unmaintained forks | No |

Once versioned `0.1.0+` releases ship, security fixes will cover the latest
minor release line.

## Security Architecture and Shipped Controls

MemoLatch is designed to minimize attack surface by construction. The controls
below are active in the shipped codebase and enforced in CI:

- **Zero network, zero LLM, zero MCP attack surface:** The compiled binary links
  zero HTTP clients/servers, TLS stacks, async runtimes, MCP servers, or LLM
  SDKs. `deny.toml` and `scripts/invariants.sh` fail CI if banned crates enter
  the dependency graph.
- **Memory safety (`#![forbid(unsafe_code)]`):** Unsafe Rust is forbidden at the
  workspace level and at every crate root (`crates/memolatch-core/src/lib.rs`,
  `crates/memolatch-cli/src/main.rs`), with zero `.unwrap()` or `.expect(` calls
  in `crates/*/src/`.
- **Deterministic L1 write sanitizer (`< 2 ms`):** Every write runs through a
  3-stage local sanitizer (`memchr` / Unicode / UTS #39 -> `aho-corasick` SIMD
  prefilter -> `regex-lite` + Shannon entropy) before acquiring `write.lock`. It
  redacts accidental secrets and unconditionally blocks prompt injection, forged
  role delimiters, covert exfiltration, Unicode Tag-block smuggling, BiDi Trojan
  Source overrides, and mixed-script homoglyph spoofing. Hard-block rules cannot
  be bypassed by caller flags.
- **Filesystem permissions and path confinement:** On Unix, vault directories
  are created with `0o700` permissions and vault files with `0o600`. All vault,
  anchor, and `inbox/` paths pass `git::ensure_within_root`, rejecting `..`
  traversal, NUL bytes, dangling symlinks, and symlinked control files
  (`write.lock`, `audit.jsonl`, `.git`, `commondir`). Windows UNC and device
  prefixes (`\\`, `//`, `\??\`) are rejected in git pointers and hook payloads.
- **Installer integrity and archive extraction guards:** `install.sh` and
  `install.ps1` enforce HTTPS (TLS 1.2+), verify SHA-256 checksums against
  `SHA256SUMS.txt` before extracting, and reject tar-slip / zip-slip paths
  (absolute paths, `..`, drive letters, leading `-`, and symlinked binaries).
- **Tamper-evident SHA-256 `audit_ledger`:** Mutations append to `audit_ledger`
  in `.latch/index.sqlite` and mirror to `.latch/audit.jsonl` so the chain
  survives index rebuilds. Each row links `prev_hash` from `GENESIS_PREV_HASH`
  and hashes length-prefixed immutable fields (`seq`, `timestamp_utc`,
  `event_type`, `harness`, `prev_hash`, `payload_json`, plus `target_id`,
  `orchestrator`, and `session_id`) alongside `payload_sha256`. Run
  `memolatch doctor` to verify the full chain.
- **Strict input bounds:** Hook stdin JSON is capped at 4 MiB, YAML frontmatter
  at 64 KiB, vault files read from disk at 16 MiB, FTS5 recall queries at 32
  tokens, and lineage traversal at 64 hops.

## Security Boundaries (Threat Model)

**In scope:**

- Prompt injection, Unicode smuggling, or credential leaks bypassing the L1
  sanitizer (`crates/memolatch-core/src/sanitize.rs`)
- Path traversal, symlink escape, or permission regressions in vault, git,
  harness wiring, or installer scripts
- Audit ledger chain-verification bypasses or SQLite/FTS5 injection flaws
- Denial-of-service crashes or panics on untrusted hook envelopes, Markdown, or
  git metadata

**Out of scope:**

- Attacks assuming the adversary already has arbitrary code execution under the
  same OS user account (any local process running as your user can directly read
  or edit `~/.memolatch/`)
- Vulnerabilities inside third-party coding agents, editors, or external LLMs

## Continuous Security Verification

Every push and pull request runs `cargo-deny`, `cargo-audit`, CodeQL (`rust` and
`actions`), `gitleaks`, `shellcheck`, `actionlint`, and architectural invariant
checks (`scripts/invariants.sh`) on Ubuntu CI runners, alongside the full
workspace test suite (including `secbench_l1`) and release binary checks across
Linux, macOS, and Windows.

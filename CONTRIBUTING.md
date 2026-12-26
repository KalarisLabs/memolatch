# Contributing to MemoLatch

Thanks for helping improve MemoLatch. We keep the codebase small, fast,
deterministic, and boring to maintain. Before starting a large change, open an
issue or discussion so we can align on design before you spend time writing
code.

## Core Architectural Invariants

Every pull request must preserve these invariants (most are enforced
automatically by `scripts/invariants.sh` and `deny.toml`):

1. **Zero LLM, zero ML, zero API keys:** MemoLatch never bundles models or calls
   external inference APIs (`openai`, `anthropic`, `ort`, `candle-core` are
   banned). The user's own coding agents provide the intelligence layer.
2. **Zero MCP, zero daemon, zero async runtime:** MemoLatch is a synchronous
   single-binary CLI (`< 5 ms` startup, `0 MB` idle RAM). Do not add `rmcp`,
   `tokio`, `async-std`, or `smol`.
3. **Zero network crates:** The runtime binary makes no network calls and links
   no HTTP or TLS stack (`reqwest`, `hyper`, `ureq`, `openssl`, `rustls` are
   banned).
4. **MIT-compatible licensing only:** MemoLatch is MIT licensed. New
   dependencies must satisfy the allowlist in `deny.toml`.
5. **Memory and panic safety:** `#![forbid(unsafe_code)]` is enforced across the
   workspace and all crate roots (`scripts/invariants.sh` and Cargo lints). Keep
   `0` `.unwrap()` and `.expect(` calls in `crates/*/src/` (enforced by code
   review; propagate `MemolatchError` via `?` or handle fallbacks explicitly).
6. **Binary and skill budgets:** The stripped release binary must stay under
   12 MB on Linux, macOS, and Windows. `skills/memolatch/SKILL.md` must stay
   under 110 lines with a frontmatter `description` of at most 160 characters.
7. **Deterministic rebuilds:** Deleting `.latch/index.sqlite` and running
   `memolatch rebuild` must reproduce byte-identical `memolatch context --json`
   output.

## Local Toolchain

- **Rust:** stable toolchain plus MSRV `1.89.0` (Edition `2024`, workspace
  resolver `3`), with `rustfmt` and `clippy` components installed.
- **SQLite:** bundled via `rusqlite` (`features = ["bundled"]`), so no system
  `libsqlite3` is required.
- **Optional CI parity tools:** `cargo-deny`, `cargo-audit`, `shellcheck`,
  `actionlint`, and `gitleaks`.

## Pre-PR Check Commands

Run these from the repository root before opening a pull request:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
./scripts/invariants.sh
```

When modifying dependencies, shell scripts, GitHub workflows, or security rules,
also run the matching CI checks:

```bash
cargo +1.89.0 check --workspace --all-targets --locked
cargo deny check advisories licenses bans sources
cargo audit
shellcheck -a -S style install.sh scripts/invariants.sh
actionlint
gitleaks detect --source . --config .gitleaks.toml --redact
```

## Adding a New Coding Agent or Orchestrator Connector

MemoLatch supports Tier 1 harnesses (native lifecycle hooks + universal skill)
and Tier 2 harnesses (universal skill + global rules block or policy wiring). To
add a new harness cleanly:

1. **Register the identifier (`crates/memolatch-core/src/types.rs`):**
   - Add a new variant to `HarnessId` (with kebab-case serde serialization).
   - Update `HarnessId::ALL`, `as_str()`, `FromStr`, and `display_name()`.
2. **Add detection, wiring, and clean uninstall (`crates/memolatch-core/src/harness.rs`):**
   - Add OS-aware detection in `detect_installed_harnesses_with_vault` using
     `OsEnv` (macOS, Linux, and native Windows paths; never read host env vars
     directly inside detection helpers).
   - Add wiring in `connect_single_harness`. Reuse existing primitives where
     possible: real file copy of `SKILL_MD` (no symlinks so native Windows works
     without admin privileges), `<!-- memolatch:start -->` /
     `<!-- memolatch:end -->` delimited global rules blocks, or one of the
     native `HookShape` formats (`NestedInHooksKey`, `AntigravityNamed`,
     `FlatWithVersion`).
   - Record every touched file in `ManagedManifest` so `uninstall_managed`
     reverses changes cleanly without deleting user-owned config or the vault.
   - Add coexistence checks in `check_coexistence_and_harnesses` if the harness
     ships a conflicting built-in memory or hook system.
3. **Add hook normalization and envelope emission (`crates/memolatch-core/src/hooks.rs`):**
   - If the harness uses native lifecycle hooks, verify dual-case payload
     parsing in `parse_hook_input`, double-fire / dedup handling, prompt-cache
     context delivery timing, and stdout JSON formatting in
     `render_hook_stdout`.
4. **Write cross-OS tests:**
   - Add detection, idempotent `connect`, and reversible `uninstall` tests in
     `crates/memolatch-core/tests/harness_wiring.rs`.
   - Add stdin/stdout envelope round-trip and edge-case tests in
     `crates/memolatch-core/tests/harness_envelopes.rs`.
   - Keep `skills/memolatch/SKILL.md` under its 110-line and 160-char
     description budgets.

## Pull Request and Commit Guidelines

- **Commit messages:** Use [Conventional Commits](https://www.conventionalcommits.org/)
  (for example: `feat(harness): add foo-agent hook wiring`, `fix(sanitize):
  block split-line role delimiter`, `docs: clarify rebuild determinism`).
- **Focused PRs:** Keep each PR scoped to one logical change. Split refactors
  from behavioral changes when practical.
- **Tests for every bug fix:** Every bug fix needs a regression test. Changes to
  sanitization or security controls must add test cases to
  `crates/memolatch-core/tests/secbench_l1.rs` without breaking multilingual or
  code false-positive guards.
- **Cross-OS awareness:** Keep Linux, macOS (APFS NFC), and native Windows
  (drive paths, `.exe` command quoting, no admin symlinks) in mind whenever
  touching paths, hooks, or file locks.

## License

By contributing to MemoLatch, you agree that your contributions will be licensed
under the [MIT License](LICENSE).

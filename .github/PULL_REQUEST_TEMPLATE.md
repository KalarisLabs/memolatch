## Summary

<!-- Explain what this PR changes and why. Link the relevant issue below. -->

Fixes #

## Cross-OS Notes

<!-- Note any macOS (APFS NFC), Linux (0o700/0o600 permissions), or native Windows (paths, `.exe` quoting, no admin symlinks) considerations, or write N/A. -->

## Verification Checklist

- [ ] `cargo fmt --all --check` passes
- [ ] `cargo clippy --workspace --all-targets --locked -- -D warnings` passes
- [ ] `cargo test --workspace --locked` passes (including tests for new behavior or bug fixes)
- [ ] `./scripts/invariants.sh` passes (zero banned crates, `#![forbid(unsafe_code)]`, `SKILL.md` within budget)
- [ ] No LLM, MCP, daemon, async runtime, or network crates introduced (`deny.toml` compliant)
- [ ] Zero `.unwrap()` or `.expect(` introduced in `crates/*/src/`
- [ ] Cross-OS behavior verified or documented above

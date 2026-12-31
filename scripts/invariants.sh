#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

echo "==> Checking MemoLatch architectural invariants..."

# 1. Verify Cargo.lock exists and resolved workspace dependencies contain zero banned crates
if [[ ! -f "Cargo.lock" ]]; then
  echo "ERROR: Cargo.lock is missing. Run 'cargo check --workspace' first." >&2
  exit 1
fi

if ! command -v cargo >/dev/null 2>&1; then
  echo "ERROR: cargo is required to resolve active workspace dependencies." >&2
  exit 1
fi

BANNED_EXACT=(
  tokio
  async-std
  smol
  reqwest
  hyper
  ureq
  openssl
  openssl-sys
  rustls
  wasmtime
  yara-x
  serde_yaml
  regex
  tantivy
  duckdb
  redb
  ort
  candle-core
  rmcp
  openai
  anthropic
)

FAILED=0
# Resolve active workspace dependencies (normal, build, and dev) for the native host target
# rather than grepping raw Cargo.lock, avoiding false positives from unreachable target-gated
# crates (e.g., wasm/emscripten-only dependencies). Complements cargo-deny's multi-target check.
RESOLVED_TREE="$(cargo tree --locked --workspace --all-features --edges normal,build,dev --prefix none --format '{p}')"
DEP_NAMES="$(printf '%s\n' "$RESOLVED_TREE" | awk 'NF {print $1}' | sort -u)"

if [[ -z "$DEP_NAMES" ]]; then
  echo "ERROR: Failed to resolve workspace dependencies via cargo tree." >&2
  exit 1
fi

for crate in "${BANNED_EXACT[@]}"; do
  if printf '%s\n' "$DEP_NAMES" | grep -Fxq "$crate"; then
    echo "ERROR: Banned crate detected in resolved dependency graph: $crate" >&2
    FAILED=1
  fi
done

# Also catch any crate name containing openai, anthropic, or mcp-server/rmcp variants
if printf '%s\n' "$DEP_NAMES" | grep -iE '(^|[-_])(openai|anthropic)($|[-_])' >/dev/null 2>&1; then
  echo "ERROR: LLM vendor crate detected in resolved dependency graph:" >&2
  printf '%s\n' "$DEP_NAMES" | grep -iE '(^|[-_])(openai|anthropic)($|[-_])' >&2
  FAILED=1
fi

# 2. Verify #![forbid(unsafe_code)] in all crate roots and zero unsafe blocks in source files
for root in crates/memolatch-core/src/lib.rs crates/memolatch-cli/src/main.rs; do
  if [[ ! -f "$root" ]]; then
    echo "ERROR: Missing expected crate root: $root" >&2
    FAILED=1
  elif ! grep -Fq '#![forbid(unsafe_code)]' "$root"; then
    echo "ERROR: Missing #![forbid(unsafe_code)] in $root" >&2
    FAILED=1
  fi
done

# Strip single-line comments before checking for unsafe blocks/items
UNSAFE_HITS="$(
  find crates -type f -name '*.rs' -path '*/src/*' -print0 | while IFS= read -r -d '' file; do
    awk '
      BEGIN { in_block = 0 }
      {
        line = $0
        # Skip obvious line comments
        sub(/\/\/.*/, "", line)
        if (line ~ /\bunsafe[[:space:]]*(\{|fn\b|impl\b|trait\b|extern\b)/) {
          printf "%s:%d:%s\n", FILENAME, NR, $0
        }
      }
    ' "$file"
  done
)"

if [[ -n "$UNSAFE_HITS" ]]; then
  echo "ERROR: Unsafe Rust code detected in crates/*/src:" >&2
  printf '%s\n' "$UNSAFE_HITS" >&2
  FAILED=1
fi

# 3. Verify universal SKILL.md stays within Codex startup budget (description <= 160 chars, < 110 lines)
#    and stays byte-identical to crates/memolatch-core/assets/SKILL.md for `cargo package`.
SKILL_FILE="skills/memolatch/SKILL.md"
EMBEDDED_SKILL_FILE="crates/memolatch-core/assets/SKILL.md"
if [[ ! -f "$SKILL_FILE" ]]; then
  echo "ERROR: Missing canonical skill file: $SKILL_FILE" >&2
  FAILED=1
else
  SKILL_LINES="$(wc -l < "$SKILL_FILE" | tr -d ' ')"
  if [[ "$SKILL_LINES" -ge 110 ]]; then
    echo "ERROR: $SKILL_FILE has $SKILL_LINES lines (must be < 110 lines)" >&2
    FAILED=1
  fi

  DESC_LEN="$(python3 - "$SKILL_FILE" <<'PY'
import sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    lines = f.read().splitlines()
if not lines or lines[0].strip() != "---":
    print(-1)
    sys.exit(0)
for line in lines[1:]:
    if line.strip() == "---":
        break
    if line.startswith("description:"):
        val = line[len("description:"):].strip()
        if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
            val = val[1:-1]
        print(len(val))
        sys.exit(0)
print(-1)
PY
)"
  if [[ "$DESC_LEN" -le 0 || "$DESC_LEN" -gt 160 ]]; then
    echo "ERROR: $SKILL_FILE frontmatter description length is $DESC_LEN (must be 1..=160 chars)" >&2
    FAILED=1
  fi

  if [[ ! -f "$EMBEDDED_SKILL_FILE" ]]; then
    echo "ERROR: Missing crate-local embedded skill copy: $EMBEDDED_SKILL_FILE" >&2
    FAILED=1
  elif ! cmp -s "$SKILL_FILE" "$EMBEDDED_SKILL_FILE"; then
    echo "ERROR: $EMBEDDED_SKILL_FILE drifted from $SKILL_FILE; copy it byte-identically." >&2
    FAILED=1
  fi
fi

if [[ "$FAILED" -ne 0 ]]; then
  echo "FAILED: One or more MemoLatch invariants failed." >&2
  exit 1
fi

echo "OK: All MemoLatch invariants passed (0 banned crates, 0 unsafe blocks, SKILL.md within budget and synced)."

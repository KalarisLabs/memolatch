# MemoLatch Agent Self-Setup Guide

This guide is designed for both humans and coding agents (Claude Code, Codex CLI, Antigravity, OpenCode, Grok Build, Cursor, GitHub Copilot CLI, Devin Desktop/CLI, DeepSeek Harness, Oh-My-Pi, Cline, Roo Code, Goose, Amp, Kalki-Code, and multi-agent orchestrators such as T3 Code, Paseo, and OpenHands).

MemoLatch is **100% local, zero-LLM, zero-MCP, and zero-daemon**. Never ask the user for LLM API keys, never start a background server, and never delete the user's vault (`~/.memolatch`).

---

## Agent Self-Setup Protocol

When a user asks you to set up MemoLatch on their computer, follow these 4 steps in order:

### Step 1: Detect OS, Architecture, and Installed Harnesses

Inspect the local environment without modifying files:

- **OS & Architecture:** macOS (`arm64` / `x86_64`), Linux (`x86_64` / `aarch64`), or native Windows (`x86_64` / `arm64`, no WSL required).
- **Existing Harnesses & Orchestrators:** Check for config directories such as `~/.claude` (and `$CLAUDE_CONFIG_DIR`), `~/.codex` (and `$CODEX_HOME`), `~/.gemini`, `~/.grok`, `~/.cursor`, `~/.config/opencode`, `~/.copilot` (and `$COPILOT_HOME`), `~/.devin`, `~/.dsh`, `~/.omp`, `~/.cline`, `~/.roo`, `~/.config/goose`, `~/.config/amp`, `~/.config/kalki`, `~/.t3`, and `~/.paseo`.

### Step 2: Preview Planned Changes and Request Approval

Before writing outside the current workspace, show the user the exact plan. Once the binary is available, run `memolatch init --dry-run` (or `memolatch connect all --dry-run`) to print the exact vault root, skill copies, detected harnesses, and config files with zero disk writes:

1. Where the native `memolatch` binary will be installed (`~/.local/bin/memolatch` on macOS/Linux, `%LOCALAPPDATA%\memolatch\bin\memolatch.exe` on Windows).
2. The local Obsidian vault path (`~/.memolatch`, or `$MEMOLATCH_VAULT` if set).
3. The exact skill copies (real files, **never symlinks**), delimited `<!-- memolatch:start --> ... <!-- memolatch:end -->` global rules blocks, and native hook config files `memolatch init` will update.

Wait for user confirmation before running Step 3.

### Step 3: Install Binary and Initialize Vault

Choose the matching installation method (pass `--dry-run` first if you want to inspect planned file paths before writing):

#### macOS / Linux (SHA-256 Verified Installer)

```sh
curl -fsSL https://raw.githubusercontent.com/KalarisLabs/memolatch/main/install.sh | sh
"$HOME/.local/bin/memolatch" init --dry-run
"$HOME/.local/bin/memolatch" init
```

#### Windows (Native PowerShell, SHA-256 Verified Installer)

```powershell
irm https://raw.githubusercontent.com/KalarisLabs/memolatch/main/install.ps1 | iex
memolatch init --dry-run
memolatch init
```

#### Build From Source (Rust 1.89+ Required)

```sh
cargo install --git https://github.com/KalarisLabs/memolatch --locked memolatch-cli
memolatch init --dry-run
memolatch init
```

### Step 4: Verify Installation With `memolatch doctor`

Run the health check and report the full output to the user:

```sh
memolatch doctor
memolatch status
```

Confirm all critical checks pass (`binary.os_nfc`, `vault.audit_chain`, `sqlite.wal_concurrency`, `sanitizer.self_test`, `hooks.envelopes`, `git.project_resolution`, `env.path_visibility`, and Claude/Codex/harness coexistence checks).

---

## Multi-Agent Orchestrators & Special Harness Notes

| Tool / Orchestrator | What `memolatch init` / `connect` Handles Automatically | Extra Guidance |
| :--- | :--- | :--- |
| **T3 Code** (`t3code`) | Unifies `~/.t3/worktrees/<repo>/<branch>` via `.git` `commondir` with zero `git` subprocesses; read-time worktree freshness prevents cross-branch staleness poisoning. | If using secondary work/personal accounts with custom `CLAUDE_CONFIG_DIR` or `CODEX_HOME`, run `memolatch connect --config-dir <path>` per profile (`--dry-run` supported). |
| **Paseo** | Unifies hashed `$PASEO_HOME/worktrees/<hash>/<slug>` via `.git` `commondir`; records `PASEO_AGENT_ID` provenance; installs real skill copies (no symlinks) compatible with Paseo's manifest check. | No extra setup required on host machines. |
| **OpenHands / Docker** | Supports `MEMOLATCH_VAULT` override everywhere. | When running agents inside Docker containers, bind-mount the host vault: `-v "$HOME/.memolatch:/memolatch" -e MEMOLATCH_VAULT=/memolatch`. |
| **Oh-My-Pi (`omp`)** | Injects the MemoLatch pointer into **`~/.omp/agent/RULES.md`** (because `omp` task subagents drop `AGENTS.md` and only inherit `RULES.md`). | Disable built-in `memory.backend` (`off`) if `memolatch doctor` warns of double-memory. |
| **Claude Code** | Copies `SKILL.md` to `~/.claude/skills/memolatch/SKILL.md` (and `~/.agents/skills/`), adds `CLAUDE.md` pointer, wires `SessionStart`/`PostToolUse`/`Stop`/`PreCompact` hooks (no wasted `UserPromptSubmit` spawns). | Uses `last_assistant_message` on `Stop` to avoid transcript flush races; `memolatch doctor` reports built-in Claude auto-memory coexistence guidance. |
| **Codex CLI** | Installs compact `SKILL.md` (`<= 160` char description for Codex's startup budget), updates `$CODEX_HOME/AGENTS.md` and `$CODEX_HOME/hooks.json` without wasted per-prompt spawns. | Honors custom `$CODEX_HOME` automatically; `memolatch doctor` reports `~/.codex/memories/` coexistence guidance. |
| **Antigravity (`agy`)** | Copies `SKILL.md` to `~/.gemini/config/skills/memolatch/SKILL.md`, registers `~/.agents/skills` in `~/.gemini/config/skills.json`, wires named top-level `~/.gemini/config/hooks.json` (`SessionStart`/`PreInvocation`). | Safe across parallel Antigravity Swarms via `write.lock` + SQLite WAL. |
| **Grok Build / Cursor** | Guards Claude hooks on `GROK_HOOK_EVENT` and `CURSOR_VERSION` to prevent 2-3x double-firing, writes `~/.grok/rules/memolatch.md`, wires Cursor `postToolUse` and `preCompact`, accepts camelCase envelopes, and falls back to `PostToolUse` context delivery on Grok. | Works across Grok CLI, Cursor CLI, and Desktop Agents without wasted per-prompt spawns. |
| **GitHub Copilot CLI** | Respects `$COPILOT_HOME` (default `~/.copilot`), wires `~/.copilot/hooks/memolatch.json` using `{"type": "command", "command": "...", "timeoutSec": N}` (`sessionStart`, `postToolUse`, `stop`), and cleans up any legacy `~/.copilot/hooks.json` entry. | Also copies the universal skill and global instructions cleanly. |
| **Roo Code** | Writes a delimited rules block to `~/.roo/rules/memolatch.md` with symlink guards and clean uninstall, alongside the universal skill copy. | No manual rule editing required. |
| **OpenCode / Devin / DSH / Goose / Amp / Cline** | Fans out real copies of `SKILL.md` to each harness's global skill directory (`~/.agents/skills/`, `~/.cline/skills/`, `~/.config/agents/skills/`, etc.) and inserts delimited global rules blocks. | Newly installed agents are detected automatically when `auto_adopt = true`. |
| **Kalki-Code** | Inserts an `allow-memolatch` rule **after** existing `deny` rules in `~/.config/kalki/policy.toml` (`%APPDATA%\kalki\policy.toml` on Windows). | Required because Kalki uses a deny-first command allowlist. |

---

## Clean Uninstall (Never Deletes Your Vault)

To remove all MemoLatch-managed hooks, copied skills, policy rules, and delimited rules blocks without touching your Markdown notes in `~/.memolatch`:

```sh
memolatch uninstall
```

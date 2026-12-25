use crate::paths;
use crate::vault;
use crate::UNIVERSAL_SKILL_MD;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

pub const RULES_START: &str = "<!-- memolatch:start -->";
pub const RULES_END: &str = "<!-- memolatch:end -->";

const GLOBAL_RULES_BLOCK: &str = r#"<!-- memolatch:start -->
## MemoLatch (Shared Local Memory Vault)
- MemoLatch is installed globally at `~/.memolatch` with universal skill `~/.agents/skills/memolatch/SKILL.md`.
- Before asking the user to repeat project rules or debugging history, run `memolatch recall "<query>" --json`.
- When you learn a verified repo/tool fact, save it with `memolatch save --lane fact --text "..." --anchor <file>`.
- When the user states a preference or engineering decision, save it with `memolatch save --lane decision --text "..."`.
- When you notice an unverified discovery, save it with `memolatch save --lane advisory --text "..."`.
- Never dump raw logs into memory; inspect raw receipts on demand with `memolatch read-ref <ref_id>`.
<!-- memolatch:end -->"#;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarnessDescriptor {
    pub id: String,
    pub display_name: String,
    pub detected: bool,
    pub config_dir: PathBuf,
    pub rules_file: Option<PathBuf>,
    pub settings_json: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectReport {
    pub vault_root: String,
    pub skill_path: String,
    pub connected: Vec<String>,
    pub rules_updated: Vec<String>,
    pub hooks_updated: Vec<String>,
}

/// Detect installed coding agent harnesses on the current machine (macOS, Linux, Windows).
pub fn detect_harnesses(home: &Path) -> Vec<HarnessDescriptor> {
    let candidates: Vec<(&str, &str, PathBuf, Option<PathBuf>, Option<PathBuf>)> = vec![
        (
            "claude",
            "Claude Code",
            home.join(".claude"),
            Some(home.join(".claude").join("CLAUDE.md")),
            Some(home.join(".claude").join("settings.json")),
        ),
        (
            "codex",
            "Codex CLI",
            home.join(".codex"),
            Some(home.join(".codex").join("AGENTS.md")),
            None,
        ),
        (
            "antigravity",
            "Antigravity",
            home.join(".gemini"),
            Some(home.join(".gemini").join("GEMINI.md")),
            None,
        ),
        (
            "opencode",
            "OpenCode",
            home.join(".config").join("opencode"),
            Some(home.join(".config").join("opencode").join("AGENTS.md")),
            None,
        ),
        (
            "cursor",
            "Cursor / Grok Build",
            home.join(".cursor"),
            Some(home.join(".cursor").join("rules").join("memolatch.md")),
            None,
        ),
        (
            "t3code",
            "T3 Code",
            home.join(".t3"),
            Some(home.join(".t3").join("AGENTS.md")),
            None,
        ),
        (
            "windsurf",
            "Windsurf",
            home.join(".codeium").join("windsurf"),
            Some(
                home.join(".codeium")
                    .join("windsurf")
                    .join("memories")
                    .join("global_rules.md"),
            ),
            None,
        ),
        (
            "copilot",
            "GitHub Copilot CLI",
            home.join(".copilot"),
            Some(home.join(".copilot").join("copilot-instructions.md")),
            None,
        ),
        (
            "qwen",
            "Qwen Code",
            home.join(".qwen"),
            Some(home.join(".qwen").join("QWEN.md")),
            None,
        ),
        (
            "devin",
            "Devin CLI",
            home.join(".devin"),
            Some(home.join(".devin").join("AGENTS.md")),
            None,
        ),
    ];

    candidates
        .into_iter()
        .map(|(id, name, dir, rules_file, settings_json)| {
            let detected = dir.exists();
            HarnessDescriptor {
                id: id.to_string(),
                display_name: name.to_string(),
                detected,
                config_dir: dir,
                rules_file,
                settings_json,
            }
        })
        .collect()
}

/// Install the universal Agent Skills file at `~/.agents/skills/memolatch/SKILL.md` (real file copy).
pub fn install_universal_skill(home: &Path) -> Result<PathBuf> {
    let skill_dir = home.join(".agents").join("skills").join("memolatch");
    fs::create_dir_all(&skill_dir)?;
    let skill_path = skill_dir.join("SKILL.md");
    vault::atomic_write(&skill_path, UNIVERSAL_SKILL_MD)?;
    Ok(skill_path)
}

/// Connect MemoLatch globally: bootstrap `~/.memolatch`, install `SKILL.md`,
/// inject delimited rules blocks, and wire native hooks for detected harnesses.
pub fn connect_harnesses(vault_root: &Path, target: &str) -> Result<ConnectReport> {
    vault::ensure_vault(vault_root)?;
    let home = dirs::home_dir().context("Could not determine home directory")?;
    connect_harnesses_with_home(vault_root, &home, target)
}

pub fn connect_harnesses_with_home(
    vault_root: &Path,
    home: &Path,
    target: &str,
) -> Result<ConnectReport> {
    vault::ensure_vault(vault_root)?;
    let skill_path = install_universal_skill(home)?;
    let harnesses = detect_harnesses(home);

    let mut cfg = vault::load_config(vault_root)?;
    let mut connected = Vec::new();
    let mut rules_updated = Vec::new();
    let mut hooks_updated = Vec::new();

    for h in harnesses {
        let should_wire = if target.eq_ignore_ascii_case("all") {
            h.detected
        } else {
            h.id.eq_ignore_ascii_case(target)
        };

        if !should_wire {
            continue;
        }

        if let Some(ref rules_path) = h.rules_file {
            inject_rules_block(rules_path)?;
            rules_updated.push(rules_path.display().to_string());
        }

        if h.id == "claude" {
            if let Some(ref settings_path) = h.settings_json {
                wire_claude_hooks(settings_path)?;
                hooks_updated.push(settings_path.display().to_string());
            }
        }

        if !cfg.connected_harnesses.contains(&h.id) {
            cfg.connected_harnesses.push(h.id.clone());
        }
        connected.push(h.id);
    }

    vault::save_config(vault_root, &cfg)?;

    Ok(ConnectReport {
        vault_root: vault_root.display().to_string(),
        skill_path: skill_path.display().to_string(),
        connected,
        rules_updated,
        hooks_updated,
    })
}

/// `< 3 ms` auto-adopt check during normal runs: if a new harness directory appeared on disk,
/// automatically wire its rules block and register it in `.latch/config.toml`.
pub fn auto_adopt_new_harnesses(vault_root: &Path) -> Result<Vec<String>> {
    let cfg = vault::load_config(vault_root)?;
    if !cfg.auto_adopt {
        return Ok(Vec::new());
    }
    let Some(home) = dirs::home_dir() else {
        return Ok(Vec::new());
    };
    let detected = detect_harnesses(&home);
    let mut newly_adopted = Vec::new();
    for h in detected {
        if h.detected && !cfg.connected_harnesses.contains(&h.id) {
            let _ = connect_harnesses_with_home(vault_root, &home, &h.id);
            newly_adopted.push(h.id);
        }
    }
    Ok(newly_adopted)
}

/// Idempotently inject or update the `<!-- memolatch:start --> ... <!-- memolatch:end -->` block.
pub fn inject_rules_block(path: &Path) -> Result<()> {
    let existing = fs::read_to_string(path).unwrap_or_default();
    let updated = upsert_delimited_block(&existing, GLOBAL_RULES_BLOCK);
    vault::atomic_write(path, &updated)
}

pub fn upsert_delimited_block(existing: &str, block: &str) -> String {
    if let (Some(start), Some(end)) = (existing.find(RULES_START), existing.find(RULES_END)) {
        if end >= start {
            let after_end = end + RULES_END.len();
            let mut out = String::new();
            out.push_str(&existing[..start]);
            out.push_str(block);
            out.push_str(&existing[after_end..]);
            return out;
        }
    }
    let mut out = existing.to_string();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    if !out.is_empty() && !out.ends_with("\n\n") {
        out.push('\n');
    }
    out.push_str(block);
    out.push('\n');
    out
}

pub fn remove_delimited_block(existing: &str) -> String {
    if let (Some(start), Some(end)) = (existing.find(RULES_START), existing.find(RULES_END)) {
        if end >= start {
            let after_end = end + RULES_END.len();
            let mut out = String::new();
            out.push_str(existing[..start].trim_end());
            let rest = existing[after_end..].trim_start();
            if !out.is_empty() && !rest.is_empty() {
                out.push_str("\n\n");
            }
            out.push_str(rest);
            if !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
            }
            return out;
        }
    }
    existing.to_string()
}

/// Wire MemoLatch lifecycle hooks into `~/.claude/settings.json` without clobbering existing user hooks.
pub fn wire_claude_hooks(settings_path: &Path) -> Result<()> {
    let mut root: Value = if settings_path.is_file() {
        let raw = fs::read_to_string(settings_path).unwrap_or_else(|_| "{}".to_string());
        serde_json::from_str(&raw).unwrap_or_else(|_| json!({}))
    } else {
        json!({})
    };

    let obj = root
        .as_object_mut()
        .context("settings.json root is not a JSON object")?;
    let hooks = obj
        .entry("hooks")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .context("hooks field in settings.json is not an object")?;

    let specs = [
        ("SessionStart", "memolatch hook session-start --harness claude"),
        ("PostToolUse", "memolatch hook post-tool --harness claude"),
        ("Stop", "memolatch hook stop --harness claude"),
        ("PreCompact", "memolatch hook pre-compact --harness claude"),
    ];

    for (event, cmd) in specs {
        let arr = hooks
            .entry(event)
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .context("hook event entry is not an array")?;

        let already_present = arr.iter().any(|item| item.to_string().contains("memolatch hook"));
        if !already_present {
            arr.push(json!({
                "matcher": "*",
                "hooks": [
                    {
                        "type": "command",
                        "command": cmd,
                        "timeout": 10
                    }
                ]
            }));
        }
    }

    let formatted = serde_json::to_string_pretty(&root)?;
    vault::atomic_write(settings_path, &formatted)
}

/// Cleanly remove MemoLatch hooks, rules blocks, and universal SKILL.md (never deletes `~/.memolatch`).
pub fn uninstall_integrations(vault_root: &Path) -> Result<Vec<String>> {
    let home = dirs::home_dir().context("Could not determine home directory")?;
    let mut removed = Vec::new();

    // Remove universal SKILL.md
    if let Ok(skill_dir) = paths::universal_skill_dir() {
        let skill_file = skill_dir.join("SKILL.md");
        if skill_file.is_file() {
            fs::remove_file(&skill_file)?;
            removed.push(skill_file.display().to_string());
        }
    }

    // Remove delimited blocks & Claude hooks
    for h in detect_harnesses(&home) {
        if let Some(ref rules_path) = h.rules_file {
            if rules_path.is_file() {
                let raw = fs::read_to_string(rules_path)?;
                if raw.contains(RULES_START) {
                    let cleaned = remove_delimited_block(&raw);
                    vault::atomic_write(rules_path, &cleaned)?;
                    removed.push(format!("rules block in {}", rules_path.display()));
                }
            }
        }
        if let Some(ref settings_path) = h.settings_json {
            if settings_path.is_file() {
                if let Ok(raw) = fs::read_to_string(settings_path) {
                    if let Ok(mut val) = serde_json::from_str::<Value>(&raw) {
                        if let Some(hooks) = val.get_mut("hooks").and_then(|v| v.as_object_mut()) {
                            let mut changed = false;
                            for (_k, arr_val) in hooks.iter_mut() {
                                if let Some(arr) = arr_val.as_array_mut() {
                                    let before = arr.len();
                                    arr.retain(|item| !item.to_string().contains("memolatch hook"));
                                    if arr.len() != before {
                                        changed = true;
                                    }
                                }
                            }
                            if changed {
                                let formatted = serde_json::to_string_pretty(&val)?;
                                vault::atomic_write(settings_path, &formatted)?;
                                removed.push(format!("hooks in {}", settings_path.display()));
                            }
                        }
                    }
                }
            }
        }
    }

    if vault_root.exists() {
        if let Ok(mut cfg) = vault::load_config(vault_root) {
            cfg.connected_harnesses.clear();
            let _ = vault::save_config(vault_root, &cfg);
        }
    }

    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn rules_block_upsert_and_remove_is_idempotent() {
        let initial = "# My Existing Claude Rules\n\nAlways write tests.\n";
        let once = upsert_delimited_block(initial, GLOBAL_RULES_BLOCK);
        let twice = upsert_delimited_block(&once, GLOBAL_RULES_BLOCK);
        assert_eq!(once, twice);
        assert!(once.contains("Always write tests."));
        assert!(once.contains(RULES_START));

        let removed = remove_delimited_block(&twice);
        assert!(!removed.contains(RULES_START));
        assert!(removed.contains("Always write tests."));
    }

    #[test]
    fn connect_installs_skill_and_wires_detected_harnesses() {
        let tmp = TempDir::new().unwrap();
        let fake_home = tmp.path().join("home");
        let vault_root = tmp.path().join("vault");
        fs::create_dir_all(fake_home.join(".claude")).unwrap();
        fs::create_dir_all(fake_home.join(".t3")).unwrap();

        let report = connect_harnesses_with_home(&vault_root, &fake_home, "all").unwrap();
        assert!(Path::new(&report.skill_path).is_file());
        assert!(report.connected.contains(&"claude".to_string()));
        assert!(report.connected.contains(&"t3code".to_string()));
        assert!(fake_home.join(".claude").join("settings.json").is_file());
        assert!(fake_home.join(".t3").join("AGENTS.md").is_file());
    }
}

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use memolatch_core::harness::{
    ANTIGRAVITY_HOOK_NAMESPACE, DryRunPlan, GLOBAL_RULES_BLOCK, KALKI_RULE_ID,
    MAX_RULES_BLOCK_TOKENS, OsEnv, RULES_END_MARKER, RULES_START_MARKER, auto_adopt_new_harnesses,
    check_coexistence_and_harnesses, connect_harnesses, detect_installed_harnesses,
    extract_command_executable, format_hook_command, format_hook_command_for_os,
    is_memolatch_hook_command, load_managed_manifest, preview_wiring, save_managed_manifest,
    uninstall_managed,
};
use memolatch_core::markdown::estimate_tokens;
use memolatch_core::{
    DoctorStatus, HarnessId, ManagedFileEntry, ManagedKind, ManagedManifest, MemolatchError,
    SKILL_MD, VaultConfig,
};
use serde_json::{Value as JsonValue, json};
use tempfile::TempDir;

fn create_fake_binary(dir: &Path, name: &str) -> PathBuf {
    let bin_path = dir.join(name);
    fs::write(&bin_path, b"#!/bin/sh\nexit 0\n").unwrap();
    bin_path
}

fn read_json(path: &Path) -> JsonValue {
    let raw = fs::read_to_string(path).unwrap();
    serde_json::from_str(&raw).unwrap()
}

fn read_toml(path: &Path) -> toml::Table {
    let raw = fs::read_to_string(path).unwrap();
    toml::from_str(&raw).unwrap()
}

fn assert_real_skill_file(path: &Path) {
    let meta = fs::symlink_metadata(path)
        .unwrap_or_else(|e| panic!("expected skill file at {}: {e}", path.display()));
    assert!(
        !meta.file_type().is_symlink(),
        "skill file must be a real file copy, never a symlink: {}",
        path.display()
    );
    assert!(
        meta.is_file(),
        "expected regular file at {}",
        path.display()
    );
    let content = fs::read_to_string(path).unwrap();
    assert_eq!(content, SKILL_MD);
}

#[test]
fn detect_all_tier1_tier2_harnesses_and_orchestrators() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let env = OsEnv::for_test(home.clone());

    let cfg_root = env.config_root();

    let dirs_to_create = [
        home.join(".claude"),
        home.join(".codex"),
        home.join(".gemini"),
        home.join(".grok"),
        home.join(".cursor"),
        cfg_root.join("opencode"),
        home.join(".copilot"),
        home.join(".qwen"),
        home.join(".devin"),
        home.join(".codeium/windsurf"),
        home.join(".factory"),
        home.join(".dsh"),
        home.join(".omp"),
        home.join(".cline"),
        home.join(".roo"),
        cfg_root.join("goose"),
        cfg_root.join("amp"),
        cfg_root.join("kalki"),
        home.join(".junie"),
        home.join(".t3"),
        home.join(".paseo"),
        home.join(".openhands"),
    ];
    for dir in &dirs_to_create {
        fs::create_dir_all(dir).unwrap();
    }

    let started = Instant::now();
    let detected = detect_installed_harnesses(&env);
    let elapsed = started.elapsed();

    assert!(
        elapsed.as_millis() < 50,
        "harness detection should be fast stat()-only I/O, took {elapsed:?}"
    );

    let expected_ids = [
        HarnessId::ClaudeCode,
        HarnessId::Codex,
        HarnessId::Antigravity,
        HarnessId::GrokBuild,
        HarnessId::Cursor,
        HarnessId::OpenCode,
        HarnessId::CopilotCli,
        HarnessId::QwenCode,
        HarnessId::Devin,
        HarnessId::Windsurf,
        HarnessId::FactoryDroid,
        HarnessId::DeepSeekHarness,
        HarnessId::OhMyPi,
        HarnessId::Cline,
        HarnessId::RooCode,
        HarnessId::Goose,
        HarnessId::Amp,
        HarnessId::Kalki,
        HarnessId::Junie,
        HarnessId::T3Code,
        HarnessId::Paseo,
        HarnessId::OpenHands,
    ];

    for id in expected_ids {
        assert!(
            detected.iter().any(|d| d.id == id),
            "expected harness {id} to be detected"
        );
    }

    for orch in [HarnessId::T3Code, HarnessId::Paseo, HarnessId::OpenHands] {
        let entry = detected.iter().find(|d| d.id == orch).unwrap();
        assert!(
            entry.is_orchestrator,
            "expected {orch} to be flagged as orchestrator"
        );
    }

    // Verify global rules block stays strictly under 180 tokens.
    assert!(
        estimate_tokens(GLOBAL_RULES_BLOCK) < MAX_RULES_BLOCK_TOKENS,
        "global rules block must be < {MAX_RULES_BLOCK_TOKENS} tokens, got {}",
        estimate_tokens(GLOBAL_RULES_BLOCK)
    );

    // Smoke-check live OsEnv::from_host() succeeds without mutating anything.
    let host_env = OsEnv::from_host().unwrap();
    assert_ne!(host_env.os, "");
    assert_ne!(host_env.home.as_os_str(), "");
}

#[test]
fn preserves_user_hooks_rules_and_harness_specific_schemas() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let vault = home.join(".memolatch");
    fs::create_dir_all(&vault).unwrap();
    let bin = create_fake_binary(tmp.path(), "memolatch");
    let env = OsEnv::for_test(home.clone());

    // Pre-populate pre-existing user hooks & rules across harnesses:
    // 1. Claude Code
    fs::create_dir_all(home.join(".claude")).unwrap();
    fs::write(
        home.join(".claude/settings.json"),
        serde_json::to_string_pretty(&json!({
            "model": "claude-opus-4-6",
            "hooks": {
                "SessionStart": [
                    { "hooks": [{ "type": "command", "command": "echo user-claude-start", "timeout": 5 }] }
                ],
                "PreToolUse": [
                    { "hooks": [{ "type": "command", "command": "echo user-pre-tool", "timeout": 5 }] }
                ]
            }
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        home.join(".claude/CLAUDE.md"),
        "# User Claude Rules\nPrefer explicit types.\n",
    )
    .unwrap();

    // 2. Codex CLI
    fs::create_dir_all(home.join(".codex")).unwrap();
    fs::write(
        home.join(".codex/hooks.json"),
        serde_json::to_string_pretty(&json!({
            "hooks": {
                "Stop": [
                    { "hooks": [{ "type": "command", "command": "echo user-codex-stop", "timeout": 15 }] }
                ]
            }
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        home.join(".codex/config.toml"),
        "model = \"gpt-5.3-codex\"\n\n[features]\nexperimental_search = true\n",
    )
    .unwrap();
    fs::write(
        home.join(".codex/AGENTS.md"),
        "# Codex Global Rules\nRun tests.\n",
    )
    .unwrap();

    // 3. Antigravity
    fs::create_dir_all(home.join(".gemini/config")).unwrap();
    fs::write(
        home.join(".gemini/config/hooks.json"),
        serde_json::to_string_pretty(&json!({
            "user-bundle": {
                "PreInvocation": [
                    { "hooks": [{ "type": "command", "command": "echo agy-user-hook", "timeout": 10 }] }
                ]
            }
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        home.join(".gemini/config/skills.json"),
        serde_json::to_string_pretty(&json!({
            "skillPaths": ["/custom/team/skills"]
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(home.join(".gemini/GEMINI.md"), "# Antigravity User Guide\n").unwrap();

    // 4. Cursor
    fs::create_dir_all(home.join(".cursor")).unwrap();
    fs::write(
        home.join(".cursor/hooks.json"),
        serde_json::to_string_pretty(&json!({
            "version": 1,
            "hooks": {
                "beforeSubmitPrompt": [
                    { "command": "echo cursor-user-prompt", "timeout": 5 }
                ]
            }
        }))
        .unwrap(),
    )
    .unwrap();

    // 5. Grok Build
    fs::create_dir_all(home.join(".grok")).unwrap();

    // 6. Qwen Code (millisecond timeouts!)
    fs::create_dir_all(home.join(".qwen")).unwrap();
    fs::write(
        home.join(".qwen/settings.json"),
        serde_json::to_string_pretty(&json!({
            "theme": "dark",
            "hooks": {
                "SessionStart": [
                    { "hooks": [{ "type": "command", "command": "echo qwen-user-start", "timeout": 5000 }] }
                ]
            }
        }))
        .unwrap(),
    )
    .unwrap();

    // 7. Copilot CLI
    fs::create_dir_all(home.join(".copilot")).unwrap();
    fs::write(
        home.join(".copilot/hooks.json"),
        serde_json::to_string_pretty(&json!({
            "version": 1,
            "hooks": {
                "sessionStart": [
                    { "command": "echo copilot-user-start", "timeout": 5 }
                ]
            }
        }))
        .unwrap(),
    )
    .unwrap();

    // 8. Devin CLI & Factory Droid
    fs::create_dir_all(home.join(".devin")).unwrap();
    fs::write(
        home.join(".devin/settings.json"),
        "{\"workspace\": \"local\"}\n",
    )
    .unwrap();
    fs::create_dir_all(home.join(".factory")).unwrap();
    fs::write(
        home.join(".factory/settings.json"),
        serde_json::to_string_pretty(&json!({
            "hooks": {
                "Notification": [
                    { "hooks": [{ "type": "command", "command": "echo droid-notify-user", "timeout": 5 }] }
                ]
            }
        }))
        .unwrap(),
    )
    .unwrap();

    // 9. Kalki-Code (deny-first policy!)
    let cfg_root = env.config_root();
    fs::create_dir_all(cfg_root.join("kalki")).unwrap();
    fs::write(
        cfg_root.join("kalki/policy.toml"),
        r#"default_action = "deny"

[[rules]]
id = "deny-rm"
action = "deny"
tools = ["bash"]
commands = ["rm"]

[[rules]]
id = "allow-git"
action = "allow"
tools = ["bash"]
commands = ["git"]

[[rules]]
id = "deny-sudo"
action = "deny"
tools = ["bash"]
commands = ["sudo"]
"#,
    )
    .unwrap();

    // 10. Oh-My-Pi (subagent RULES.md!)
    fs::create_dir_all(home.join(".omp/agent")).unwrap();
    fs::write(
        home.join(".omp/agent/RULES.md"),
        "# OMP Subagent Rules\nNever skip formatting.\n",
    )
    .unwrap();

    // 11. DSH, OpenCode, Goose, Amp, Cline
    fs::create_dir_all(home.join(".dsh")).unwrap();
    fs::create_dir_all(cfg_root.join("opencode")).unwrap();
    fs::create_dir_all(cfg_root.join("goose")).unwrap();
    fs::create_dir_all(cfg_root.join("amp")).unwrap();
    fs::create_dir_all(home.join(".cline")).unwrap();

    // Connect all detected harnesses
    let report = connect_harnesses(&env, &vault, &bin, &[]).unwrap();
    assert_ne!(report.files_written.len(), 0);

    // Verify real skill copies (zero symlinks!)
    assert_real_skill_file(&home.join(".agents/skills/memolatch/SKILL.md"));
    assert_real_skill_file(&home.join(".claude/skills/memolatch/SKILL.md"));
    assert_real_skill_file(&home.join(".gemini/config/skills/memolatch/SKILL.md"));
    assert_real_skill_file(&home.join(".cline/skills/memolatch/SKILL.md"));
    assert_real_skill_file(&cfg_root.join("agents/skills/memolatch/SKILL.md"));
    assert_real_skill_file(&home.join(".omp/agent/skills/memolatch/SKILL.md"));

    // Verify Claude Code hooks & rules preserved + wired
    let claude = read_json(&home.join(".claude/settings.json"));
    assert_eq!(claude["model"], "claude-opus-4-6");
    let claude_start = claude["hooks"]["SessionStart"].as_array().unwrap();
    assert_eq!(claude_start.len(), 2);
    assert_eq!(
        claude_start[0]["hooks"][0]["command"],
        "echo user-claude-start"
    );
    assert_eq!(claude_start[1]["hooks"][0]["timeout"], 30);
    assert_eq!(
        claude["hooks"]["PreToolUse"][0]["hooks"][0]["command"],
        "echo user-pre-tool"
    );
    assert!(
        claude["hooks"].get("UserPromptSubmit").is_none(),
        "Claude Code must not wire dead UserPromptSubmit hook"
    );
    assert_eq!(claude["hooks"]["PostToolUse"][0]["hooks"][0]["timeout"], 10);
    assert_eq!(claude["hooks"]["Stop"][0]["hooks"][0]["timeout"], 60);
    assert_eq!(claude["hooks"]["PreCompact"][0]["hooks"][0]["timeout"], 30);
    let claude_md = fs::read_to_string(home.join(".claude/CLAUDE.md")).unwrap();
    assert!(claude_md.contains("# User Claude Rules"));
    assert!(claude_md.contains(RULES_START_MARKER));
    assert!(claude_md.contains(RULES_END_MARKER));

    // Verify Codex hooks + [features] codex_hooks = true + preserved user keys
    let codex_hooks = read_json(&home.join(".codex/hooks.json"));
    assert!(
        codex_hooks["hooks"].get("UserPromptSubmit").is_none(),
        "Codex must not wire dead UserPromptSubmit hook"
    );
    let codex_stop = codex_hooks["hooks"]["Stop"].as_array().unwrap();
    assert_eq!(codex_stop.len(), 2);
    assert_eq!(codex_stop[0]["hooks"][0]["command"], "echo user-codex-stop");
    let codex_toml = read_toml(&home.join(".codex/config.toml"));
    assert_eq!(codex_toml["model"].as_str(), Some("gpt-5.3-codex"));
    assert_eq!(
        codex_toml["features"]["experimental_search"].as_bool(),
        Some(true)
    );
    assert_eq!(codex_toml["features"]["codex_hooks"].as_bool(), Some(true));
    let codex_agents = fs::read_to_string(home.join(".codex/AGENTS.md")).unwrap();
    assert!(codex_agents.contains("# Codex Global Rules"));
    assert!(codex_agents.contains(RULES_START_MARKER));

    // Verify Antigravity named top-level hooks.json + skills.json + GEMINI.md (PreInvocation stays wired!)
    let agy_hooks = read_json(&home.join(".gemini/config/hooks.json"));
    assert_eq!(
        agy_hooks["user-bundle"]["PreInvocation"][0]["hooks"][0]["command"],
        "echo agy-user-hook"
    );
    let agy_ml = &agy_hooks[ANTIGRAVITY_HOOK_NAMESPACE];
    assert!(agy_ml["SessionStart"].is_array());
    assert!(agy_ml["PreInvocation"].is_array());
    assert!(agy_ml["Stop"].is_array());
    let agy_skills = read_json(&home.join(".gemini/config/skills.json"));
    let paths = agy_skills["skillPaths"].as_array().unwrap();
    assert!(paths.iter().any(|v| v == "/custom/team/skills"));
    assert!(
        paths
            .iter()
            .any(|v| v.as_str()
                == Some(env.canonical_agents_skills_dir().to_string_lossy().as_ref()))
    );

    // Verify Cursor flat hooks + version: 1 + postToolUse + preserved user beforeSubmitPrompt (no dead MemoLatch entry)
    let cursor = read_json(&home.join(".cursor/hooks.json"));
    assert_eq!(cursor["version"], 1);
    let cursor_prompt = cursor["hooks"]["beforeSubmitPrompt"].as_array().unwrap();
    assert_eq!(cursor_prompt.len(), 1);
    assert_eq!(cursor_prompt[0]["command"], "echo cursor-user-prompt");
    assert!(
        cursor["hooks"]["sessionStart"][0]["command"]
            .as_str()
            .unwrap()
            .contains("hook session-start --harness cursor")
    );
    assert!(
        cursor["hooks"]["postToolUse"][0]["command"]
            .as_str()
            .unwrap()
            .contains("hook post-tool --harness cursor")
    );
    assert_eq!(cursor["hooks"]["postToolUse"][0]["timeout"], 10);
    assert!(
        cursor["hooks"]["preCompact"][0]["command"]
            .as_str()
            .unwrap()
            .contains("hook pre-compact --harness cursor")
    );
    assert!(
        cursor["hooks"]["stop"][0]["command"]
            .as_str()
            .unwrap()
            .contains("hook stop --harness cursor")
    );

    // Verify Grok Build SessionStart/PostToolUse/Stop/PreCompact + rules/memolatch.md
    let grok_hooks = read_json(&home.join(".grok/hooks/memolatch.json"));
    assert!(grok_hooks["hooks"]["SessionStart"].is_array());
    assert!(grok_hooks["hooks"]["PostToolUse"].is_array());
    assert!(grok_hooks["hooks"]["Stop"].is_array());
    assert!(grok_hooks["hooks"]["PreCompact"].is_array());
    let grok_rules = fs::read_to_string(home.join(".grok/rules/memolatch.md")).unwrap();
    assert!(grok_rules.contains(RULES_START_MARKER));

    // Verify Qwen Code MILLISECOND timeouts (30000, 10000, 60000 ms) + preserved user hook + no dead UserPromptSubmit
    let qwen = read_json(&home.join(".qwen/settings.json"));
    assert_eq!(qwen["theme"], "dark");
    let qwen_start = qwen["hooks"]["SessionStart"].as_array().unwrap();
    assert_eq!(qwen_start.len(), 2);
    assert_eq!(qwen_start[0]["hooks"][0]["command"], "echo qwen-user-start");
    assert_eq!(qwen_start[1]["hooks"][0]["timeout"], 30_000);
    assert!(
        qwen["hooks"].get("UserPromptSubmit").is_none(),
        "Qwen Code must not wire dead UserPromptSubmit hook"
    );
    assert_eq!(
        qwen["hooks"]["PostToolUse"][0]["hooks"][0]["timeout"],
        10_000
    );
    assert_eq!(qwen["hooks"]["Stop"][0]["hooks"][0]["timeout"], 60_000);

    // Verify Copilot CLI ~/.copilot/hooks/memolatch.json schema (`type: "command"`, `timeoutSec`)
    // and that pre-existing user hooks in ~/.copilot/hooks.json are preserved untouched.
    let copilot_legacy = read_json(&home.join(".copilot/hooks.json"));
    assert_eq!(
        copilot_legacy["hooks"]["sessionStart"][0]["command"],
        "echo copilot-user-start"
    );
    assert_eq!(
        copilot_legacy["hooks"]["sessionStart"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let copilot = read_json(&home.join(".copilot/hooks/memolatch.json"));
    assert_eq!(copilot["version"], 1);
    assert!(copilot["hooks"].get("userPromptTransformed").is_none());
    assert!(copilot["hooks"].get("agentStop").is_none());
    assert_eq!(copilot["hooks"]["sessionStart"][0]["type"], "command");
    assert_eq!(copilot["hooks"]["sessionStart"][0]["timeoutSec"], 30);
    assert!(
        copilot["hooks"]["sessionStart"][0]["command"]
            .as_str()
            .unwrap()
            .contains("hook session-start --harness copilot-cli")
    );
    assert_eq!(copilot["hooks"]["postToolUse"][0]["type"], "command");
    assert_eq!(copilot["hooks"]["postToolUse"][0]["timeoutSec"], 10);
    assert!(
        copilot["hooks"]["postToolUse"][0]["command"]
            .as_str()
            .unwrap()
            .contains("hook post-tool --harness copilot-cli")
    );
    assert_eq!(copilot["hooks"]["stop"][0]["type"], "command");
    assert_eq!(copilot["hooks"]["stop"][0]["timeoutSec"], 60);
    assert!(
        copilot["hooks"]["stop"][0]["command"]
            .as_str()
            .unwrap()
            .contains("hook stop --harness copilot-cli")
    );

    // Verify Devin CLI & Factory Droid (incl. Notification hook, zero dead UserPromptSubmit!)
    let devin = read_json(&home.join(".devin/settings.json"));
    assert_eq!(devin["workspace"], "local");
    assert!(devin["hooks"]["SessionStart"].is_array());
    assert!(devin["hooks"].get("UserPromptSubmit").is_none());
    assert!(devin["hooks"]["PostToolUse"].is_array());
    assert!(devin["hooks"]["Stop"].is_array());

    let factory = read_json(&home.join(".factory/settings.json"));
    assert!(factory["hooks"].get("UserPromptSubmit").is_none());
    let notify = factory["hooks"]["Notification"].as_array().unwrap();
    assert_eq!(notify.len(), 2);
    assert_eq!(notify[0]["hooks"][0]["command"], "echo droid-notify-user");
    assert!(
        notify[1]["hooks"][0]["command"]
            .as_str()
            .unwrap()
            .contains("--harness factory-droid")
    );

    // Verify Kalki-Code allow-memolatch placed STRICTLY AFTER all deny rules!
    let kalki = read_toml(&cfg_root.join("kalki/policy.toml"));
    assert_eq!(kalki["default_action"].as_str(), Some("deny"));
    let rules = kalki["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 4);
    assert_eq!(rules[0]["id"].as_str(), Some("deny-rm"));
    assert_eq!(rules[1]["id"].as_str(), Some("allow-git"));
    assert_eq!(rules[2]["id"].as_str(), Some("deny-sudo"));
    let last_deny_idx = rules
        .iter()
        .rposition(|r| r["action"].as_str() == Some("deny"))
        .unwrap();
    let ml_idx = rules
        .iter()
        .position(|r| r["id"].as_str() == Some(KALKI_RULE_ID))
        .unwrap();
    assert!(
        ml_idx > last_deny_idx,
        "allow-memolatch (idx {ml_idx}) MUST be placed strictly AFTER last deny rule (idx {last_deny_idx})"
    );
    assert_eq!(rules[ml_idx]["action"].as_str(), Some("allow"));
    assert_eq!(rules[ml_idx]["tools"][0].as_str(), Some("bash"));
    assert_eq!(rules[ml_idx]["commands"][0].as_str(), Some("memolatch"));

    // Verify Oh-My-Pi RULES.md (subagent fix!) + other Tier-2 rules files
    let omp_rules = fs::read_to_string(home.join(".omp/agent/RULES.md")).unwrap();
    assert!(omp_rules.contains("# OMP Subagent Rules"));
    assert!(omp_rules.contains(RULES_START_MARKER));
    assert!(
        fs::read_to_string(home.join(".dsh/AGENTS.md"))
            .unwrap()
            .contains(RULES_START_MARKER)
    );
    assert!(
        fs::read_to_string(cfg_root.join("opencode/AGENTS.md"))
            .unwrap()
            .contains(RULES_START_MARKER)
    );
    assert!(
        fs::read_to_string(cfg_root.join("goose/.goosehints"))
            .unwrap()
            .contains(RULES_START_MARKER)
    );
    assert!(
        fs::read_to_string(cfg_root.join("amp/AGENTS.md"))
            .unwrap()
            .contains(RULES_START_MARKER)
    );
    assert!(
        fs::read_to_string(home.join("Documents/Cline/Rules/memolatch.md"))
            .unwrap()
            .contains(RULES_START_MARKER)
    );
}

#[test]
fn idempotent_double_connect_produces_zero_duplicates() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let vault = home.join(".memolatch");
    fs::create_dir_all(&vault).unwrap();
    let bin = create_fake_binary(tmp.path(), "memolatch");
    let env = OsEnv::for_test(home.clone());

    let targets = [
        HarnessId::ClaudeCode,
        HarnessId::Codex,
        HarnessId::Antigravity,
        HarnessId::Cursor,
        HarnessId::GrokBuild,
        HarnessId::QwenCode,
        HarnessId::CopilotCli,
        HarnessId::Devin,
        HarnessId::FactoryDroid,
        HarnessId::Kalki,
        HarnessId::OhMyPi,
        HarnessId::Cline,
        HarnessId::RooCode,
        HarnessId::Amp,
    ];

    let first = connect_harnesses(&env, &vault, &bin, &targets).unwrap();
    assert_ne!(first.files_written.len(), 0);

    let second = connect_harnesses(&env, &vault, &bin, &targets).unwrap();
    assert_eq!(
        second.files_written,
        Vec::<PathBuf>::new(),
        "second connect should be a 100% idempotent no-op"
    );
    assert_ne!(second.files_unchanged.len(), 0);

    // Zero duplicate hook entries (and zero dead per-prompt entries)
    let claude = read_json(&home.join(".claude/settings.json"));
    assert!(claude["hooks"].get("UserPromptSubmit").is_none());
    for event in ["SessionStart", "PostToolUse", "Stop", "PreCompact"] {
        assert_eq!(claude["hooks"][event].as_array().unwrap().len(), 1);
    }

    let cursor = read_json(&home.join(".cursor/hooks.json"));
    assert!(cursor["hooks"].get("beforeSubmitPrompt").is_none());
    for event in ["sessionStart", "postToolUse", "preCompact", "stop"] {
        assert_eq!(cursor["hooks"][event].as_array().unwrap().len(), 1);
    }

    let copilot = read_json(&home.join(".copilot/hooks/memolatch.json"));
    assert!(copilot["hooks"].get("userPromptTransformed").is_none());
    for event in ["sessionStart", "postToolUse", "stop"] {
        assert_eq!(copilot["hooks"][event].as_array().unwrap().len(), 1);
    }

    let agy_skills = read_json(&home.join(".gemini/config/skills.json"));
    assert_eq!(agy_skills["skillPaths"].as_array().unwrap().len(), 1);

    // Zero duplicate delimited rules blocks
    for rel in [
        ".claude/CLAUDE.md",
        ".codex/AGENTS.md",
        ".gemini/GEMINI.md",
        ".omp/agent/RULES.md",
        ".roo/rules/memolatch.md",
    ] {
        let content = fs::read_to_string(home.join(rel)).unwrap();
        assert_eq!(
            content.matches(RULES_START_MARKER).count(),
            1,
            "duplicate start marker in {rel}"
        );
        assert_eq!(
            content.matches(RULES_END_MARKER).count(),
            1,
            "duplicate end marker in {rel}"
        );
    }

    // Zero duplicate Kalki rules
    let kalki = read_toml(&env.config_root().join("kalki").join("policy.toml"));
    let ml_rules: Vec<_> = kalki["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["id"].as_str() == Some(KALKI_RULE_ID))
        .collect();
    assert_eq!(ml_rules.len(), 1);
}

#[test]
fn auto_adopt_detects_and_wires_newly_installed_harnesses() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let vault = home.join(".memolatch");
    fs::create_dir_all(&vault).unwrap();
    let bin = create_fake_binary(tmp.path(), "memolatch");
    let env = OsEnv::for_test(home.clone());
    let cfg_root = env.config_root();

    // Initially only Claude Code exists
    fs::create_dir_all(home.join(".claude")).unwrap();
    connect_harnesses(&env, &vault, &bin, &[]).unwrap();

    // Clean check adopts nothing and runs fast
    let started = Instant::now();
    let adopted_none = auto_adopt_new_harnesses(&env, &vault, &bin).unwrap();
    assert_eq!(adopted_none, Vec::<HarnessId>::new());
    assert!(started.elapsed().as_millis() < 50);

    // User later installs Cursor, Oh-My-Pi, and Kalki-Code
    fs::create_dir_all(home.join(".cursor")).unwrap();
    fs::create_dir_all(home.join(".omp/agent")).unwrap();
    fs::create_dir_all(cfg_root.join("kalki")).unwrap();

    let adopted = auto_adopt_new_harnesses(&env, &vault, &bin).unwrap();
    assert!(adopted.contains(&HarnessId::Cursor));
    assert!(adopted.contains(&HarnessId::OhMyPi));
    assert!(adopted.contains(&HarnessId::Kalki));
    assert!(!adopted.contains(&HarnessId::ClaudeCode));

    assert!(home.join(".cursor/hooks.json").is_file());
    assert!(
        fs::read_to_string(home.join(".omp/agent/RULES.md"))
            .unwrap()
            .contains(RULES_START_MARKER)
    );
    assert!(cfg_root.join("kalki/policy.toml").is_file());

    // Subsequent run is a no-op
    let adopted_again = auto_adopt_new_harnesses(&env, &vault, &bin).unwrap();
    assert_eq!(adopted_again, Vec::<HarnessId>::new());

    // Respects auto_adopt = false in .latch/config.toml
    let cfg_path = vault.join(".latch/config.toml");
    let mut cfg: VaultConfig = toml::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
    cfg.auto_adopt = false;
    fs::write(&cfg_path, toml::to_string_pretty(&cfg).unwrap()).unwrap();

    fs::create_dir_all(home.join(".qwen")).unwrap();
    let adopted_disabled = auto_adopt_new_harnesses(&env, &vault, &bin).unwrap();
    assert_eq!(adopted_disabled, Vec::<HarnessId>::new());
    assert!(!home.join(".qwen/settings.json").exists());
}

#[test]
fn uninstall_removes_only_memolatch_entries_and_never_deletes_vault() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let vault = home.join(".memolatch");
    fs::create_dir_all(vault.join("global")).unwrap();
    fs::create_dir_all(vault.join("projects/demo")).unwrap();
    fs::write(vault.join("INDEX.md"), "# MemoLatch Vault\n").unwrap();
    fs::write(
        vault.join("global/decisions.md"),
        "# Decisions\nKeep me forever!\n",
    )
    .unwrap();
    fs::write(vault.join("projects/demo/OVERVIEW.md"), "# Demo Overview\n").unwrap();

    let bin = create_fake_binary(tmp.path(), "memolatch");
    let env = OsEnv::for_test(home.clone());
    let cfg_root = env.config_root();

    // Pre-existing user files
    fs::create_dir_all(home.join(".claude")).unwrap();
    fs::write(
        home.join(".claude/settings.json"),
        serde_json::to_string_pretty(&json!({
            "model": "claude-opus-4-6",
            "hooks": {
                "SessionStart": [
                    { "hooks": [{ "type": "command", "command": "echo keep-me", "timeout": 5 }] }
                ]
            }
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        home.join(".claude/CLAUDE.md"),
        "# User Rules\nKeep this rule.\n",
    )
    .unwrap();

    fs::create_dir_all(home.join(".gemini/config")).unwrap();
    fs::write(
        home.join(".gemini/config/hooks.json"),
        serde_json::to_string_pretty(&json!({
            "custom-user": {
                "Stop": [{ "hooks": [{ "type": "command", "command": "echo keep-agy" }] }]
            }
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        home.join(".gemini/config/skills.json"),
        serde_json::to_string_pretty(&json!({ "skillPaths": ["/user/skills"] })).unwrap(),
    )
    .unwrap();

    fs::create_dir_all(cfg_root.join("kalki")).unwrap();
    fs::write(
        cfg_root.join("kalki/policy.toml"),
        "[[rules]]\nid = \"deny-rm\"\naction = \"deny\"\ntools = [\"bash\"]\ncommands = [\"rm\"]\n",
    )
    .unwrap();

    fs::create_dir_all(home.join(".omp/agent")).unwrap();
    fs::write(
        home.join(".omp/agent/RULES.md"),
        "# User OMP Rules\nStay intact.\n",
    )
    .unwrap();

    fs::create_dir_all(home.join(".cursor")).unwrap();
    fs::create_dir_all(home.join(".grok")).unwrap();
    fs::create_dir_all(home.join(".qwen")).unwrap();
    fs::create_dir_all(home.join(".copilot")).unwrap();
    fs::create_dir_all(home.join(".cline")).unwrap();
    fs::create_dir_all(home.join(".roo")).unwrap();
    fs::create_dir_all(cfg_root.join("amp")).unwrap();

    // Connect TWICE to verify created_by_memolatch is preserved across re-connects!
    connect_harnesses(&env, &vault, &bin, &[]).unwrap();
    connect_harnesses(&env, &vault, &bin, &[]).unwrap();

    let report = uninstall_managed(&env, &vault).unwrap();
    assert_eq!(report.warnings, Vec::<String>::new());
    assert_ne!(report.files_removed.len(), 0);
    assert_ne!(report.files_reverted.len(), 0);

    // All skill copies deleted
    assert!(!home.join(".agents/skills/memolatch/SKILL.md").exists());
    assert!(!home.join(".claude/skills/memolatch/SKILL.md").exists());
    assert!(
        !home
            .join(".gemini/config/skills/memolatch/SKILL.md")
            .exists()
    );
    assert!(!home.join(".cline/skills/memolatch/SKILL.md").exists());
    assert!(!cfg_root.join("agents/skills/memolatch/SKILL.md").exists());
    assert!(!home.join(".omp/agent/skills/memolatch/SKILL.md").exists());

    // MemoLatch-created-only hook & rules files cleanly deleted
    assert!(!home.join(".grok/hooks/memolatch.json").exists());
    assert!(!home.join(".grok/rules/memolatch.md").exists());
    assert!(!home.join(".cursor/hooks.json").exists());
    assert!(!home.join(".qwen/settings.json").exists());
    assert!(!home.join(".copilot/hooks/memolatch.json").exists());
    assert!(!home.join(".copilot/hooks.json").exists());
    assert!(!home.join(".roo/rules/memolatch.md").exists());
    assert!(!home.join("Documents/Cline/Rules/memolatch.md").exists());

    // Pre-existing Claude hooks & rules preserved with zero MemoLatch remnants
    let claude = read_json(&home.join(".claude/settings.json"));
    assert_eq!(claude["model"], "claude-opus-4-6");
    let start_arr = claude["hooks"]["SessionStart"].as_array().unwrap();
    assert_eq!(start_arr.len(), 1);
    assert_eq!(start_arr[0]["hooks"][0]["command"], "echo keep-me");
    assert!(claude["hooks"].get("Stop").is_none());
    assert!(claude["hooks"].get("PreCompact").is_none());
    let claude_md = fs::read_to_string(home.join(".claude/CLAUDE.md")).unwrap();
    assert_eq!(claude_md, "# User Rules\nKeep this rule.\n");
    assert!(!claude_md.contains(RULES_START_MARKER));

    // Pre-existing Antigravity user bundle & skills.json preserved, memolatch namespace removed
    let agy_hooks = read_json(&home.join(".gemini/config/hooks.json"));
    assert!(agy_hooks.get(ANTIGRAVITY_HOOK_NAMESPACE).is_none());
    assert_eq!(
        agy_hooks["custom-user"]["Stop"][0]["hooks"][0]["command"],
        "echo keep-agy"
    );
    let agy_skills = read_json(&home.join(".gemini/config/skills.json"));
    assert_eq!(agy_skills["skillPaths"], json!(["/user/skills"]));

    // Pre-existing Kalki deny-rm preserved, allow-memolatch removed
    let kalki = read_toml(&cfg_root.join("kalki/policy.toml"));
    let rules = kalki["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0]["id"].as_str(), Some("deny-rm"));

    // Pre-existing OMP RULES.md preserved, MemoLatch block stripped
    let omp_rules = fs::read_to_string(home.join(".omp/agent/RULES.md")).unwrap();
    assert_eq!(omp_rules, "# User OMP Rules\nStay intact.\n");

    // Managed manifest reset cleanly
    let manifest = load_managed_manifest(&vault).unwrap();
    assert_eq!(manifest.files, Vec::<ManagedFileEntry>::new());

    // CRITICAL INVARIANT: The user's vault and notes are 100% untouched!
    assert_eq!(
        fs::read_to_string(vault.join("INDEX.md")).unwrap(),
        "# MemoLatch Vault\n"
    );
    assert_eq!(
        fs::read_to_string(vault.join("global/decisions.md")).unwrap(),
        "# Decisions\nKeep me forever!\n"
    );
    assert_eq!(
        fs::read_to_string(vault.join("projects/demo/OVERVIEW.md")).unwrap(),
        "# Demo Overview\n"
    );

    // Double uninstall is a clean no-op
    let second_uninstall = uninstall_managed(&env, &vault).unwrap();
    assert_eq!(second_uninstall.files_removed, Vec::<PathBuf>::new());
    assert_eq!(second_uninstall.files_reverted, Vec::<PathBuf>::new());

    // Hard safety guard: even a tampered manifest entry inside vault_root is refused!
    let tampered = ManagedManifest {
        schema_version: 1,
        files: vec![ManagedFileEntry {
            path: vault.join("global/decisions.md"),
            kind: ManagedKind::SkillFile,
            harness: None,
            blake3: String::new(),
            created_by_memolatch: true,
            updated_at: "2026-12-24T00:00:00Z".to_owned(),
        }],
    };
    save_managed_manifest(&vault, &tampered).unwrap();
    let guarded = uninstall_managed(&env, &vault).unwrap();
    assert_ne!(guarded.warnings.len(), 0);
    assert!(vault.join("global/decisions.md").is_file());
}

#[test]
fn multi_account_claude_config_dir_codex_home_and_t3_shadow_profiles() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let vault = home.join(".memolatch");
    fs::create_dir_all(&vault).unwrap();
    let bin = create_fake_binary(tmp.path(), "memolatch");

    let claude_personal = home.join(".claude");
    let claude_work = home.join(".claude-work");
    let claude_t3 = home.join(".t3/profiles/claude-shadow");
    let codex_work = home.join(".codex-work");
    let codex_t3 = home.join(".t3/profiles/codex-shadow");
    let custom_pi_dir = home.join(".custom-pi-agent");

    for dir in [
        &claude_personal,
        &claude_work,
        &claude_t3,
        &codex_work,
        &codex_t3,
        &custom_pi_dir,
    ] {
        fs::create_dir_all(dir).unwrap();
    }

    // T3 Code settings referencing shadow Claude and Codex directories
    fs::create_dir_all(home.join(".t3")).unwrap();
    fs::write(
        home.join(".t3/settings.json"),
        serde_json::to_string_pretty(&json!({
            "providers": {
                "claude": { "claudeConfigDir": claude_t3.to_string_lossy() },
                "codex": { "codexHome": codex_t3.to_string_lossy() }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let mut env = OsEnv::for_test(home.clone());
    env.claude_config_dir = Some(claude_work.clone());
    env.codex_home = Some(codex_work.clone());
    env.pi_coding_agent_dir = Some(custom_pi_dir.clone());

    let detected = detect_installed_harnesses(&env);
    let claude_det = detected
        .iter()
        .find(|d| d.id == HarnessId::ClaudeCode)
        .unwrap();
    assert_eq!(claude_det.config_dir, claude_personal);
    assert!(claude_det.extra_config_dirs.contains(&claude_work));
    assert!(claude_det.extra_config_dirs.contains(&claude_t3));

    let codex_det = detected.iter().find(|d| d.id == HarnessId::Codex).unwrap();
    assert_eq!(codex_det.config_dir, codex_work);
    assert!(codex_det.extra_config_dirs.contains(&codex_t3));

    let omp_det = detected.iter().find(|d| d.id == HarnessId::OhMyPi).unwrap();
    assert_eq!(omp_det.config_dir, custom_pi_dir);

    connect_harnesses(&env, &vault, &bin, &[]).unwrap();

    // All three Claude profiles wired with real skill copies, rules, and hooks
    for dir in [&claude_personal, &claude_work, &claude_t3] {
        assert_real_skill_file(&dir.join("skills/memolatch/SKILL.md"));
        assert!(
            fs::read_to_string(dir.join("CLAUDE.md"))
                .unwrap()
                .contains(RULES_START_MARKER)
        );
        let settings = read_json(&dir.join("settings.json"));
        assert!(settings["hooks"]["SessionStart"].is_array());
    }

    // Both Codex shadow homes wired (and default ~/.codex NOT spuriously created!)
    assert!(!home.join(".codex").exists());
    for dir in [&codex_work, &codex_t3] {
        assert!(dir.join("hooks.json").is_file());
        let cfg = read_toml(&dir.join("config.toml"));
        assert_eq!(cfg["features"]["codex_hooks"].as_bool(), Some(true));
        assert!(
            fs::read_to_string(dir.join("AGENTS.md"))
                .unwrap()
                .contains(RULES_START_MARKER)
        );
    }

    // Relocated PI_CODING_AGENT_DIR wired with RULES.md & real skill copy
    assert_real_skill_file(&custom_pi_dir.join("skills/memolatch/SKILL.md"));
    assert!(
        fs::read_to_string(custom_pi_dir.join("RULES.md"))
            .unwrap()
            .contains(RULES_START_MARKER)
    );

    // Adding a brand-new CLAUDE_CONFIG_DIR later is caught by auto_adopt
    let claude_extra = home.join(".claude-enterprise");
    fs::create_dir_all(&claude_extra).unwrap();
    env.claude_config_dir = Some(claude_extra.clone());
    let adopted = auto_adopt_new_harnesses(&env, &vault, &bin).unwrap();
    assert!(adopted.contains(&HarnessId::ClaudeCode));
    assert!(claude_extra.join("settings.json").is_file());
    assert_real_skill_file(&claude_extra.join("skills/memolatch/SKILL.md"));
}

#[test]
fn doctor_checks_omp_memory_hindsight_docker_and_binary_paths() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let vault = home.join(".memolatch");
    fs::create_dir_all(&vault).unwrap();
    let bin = create_fake_binary(tmp.path(), "memolatch");

    // 1. Set up Oh-My-Pi with conflicting memory.backend = local
    fs::create_dir_all(home.join(".omp/agent")).unwrap();
    fs::write(
        home.join(".omp/agent/config.yml"),
        "# Oh-My-Pi settings\nmemory:\n  backend: local # conflicts with memolatch\n",
    )
    .unwrap();

    // 2. Set up Claude Code with pre-existing Hindsight hook
    fs::create_dir_all(home.join(".claude")).unwrap();
    fs::write(
        home.join(".claude/settings.json"),
        serde_json::to_string_pretty(&json!({
            "hooks": {
                "SessionStart": [
                    { "hooks": [{ "type": "command", "command": "node /opt/hindsight-coding-agents/dist/claude-hook.js", "timeout": 30 }] }
                ]
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let mut env = OsEnv::for_test(home.clone());
    env.in_container = true;

    connect_harnesses(&env, &vault, &bin, &[]).unwrap();

    let checks = check_coexistence_and_harnesses(&env, &vault);

    // Canonical skill passes
    let skill_chk = checks.iter().find(|c| c.id == "skill.installed").unwrap();
    assert_eq!(skill_chk.status, DoctorStatus::Pass);

    // Binary path passes (real temp file exists)
    let bin_chk = checks
        .iter()
        .find(|c| c.id == "harness.binary_path")
        .unwrap();
    assert_eq!(bin_chk.status, DoctorStatus::Pass);

    // OMP memory.backend = local warns
    let omp_chk = checks
        .iter()
        .find(|c| c.id == "coexistence.omp_memory")
        .unwrap();
    assert_eq!(omp_chk.status, DoctorStatus::Warn);
    assert!(omp_chk.message.contains("local"));

    // OMP RULES.md passes
    let omp_rules = checks.iter().find(|c| c.id == "harness.omp.rules").unwrap();
    assert_eq!(omp_rules.status, DoctorStatus::Pass);

    // Hindsight hook coexistence warns AND Hindsight hook was NOT deleted!
    let hs_chk = checks
        .iter()
        .find(|c| c.id == "coexistence.hindsight_hooks")
        .unwrap();
    assert_eq!(hs_chk.status, DoctorStatus::Warn);
    let claude_after = fs::read_to_string(home.join(".claude/settings.json")).unwrap();
    assert!(claude_after.contains("hindsight-coding-agents"));

    // Container without MEMOLATCH_VAULT warns with exact docker bind-mount flags
    let container_chk = checks
        .iter()
        .find(|c| c.id == "environment.container_vault")
        .unwrap();
    assert_eq!(container_chk.status, DoctorStatus::Warn);
    assert!(
        container_chk
            .remediation
            .as_deref()
            .unwrap()
            .contains("MEMOLATCH_VAULT=/memolatch")
    );

    // Setting MEMOLATCH_VAULT to an existing mounted path makes container check Pass
    env.memolatch_vault = Some(vault.clone());
    // Turning OMP memory.backend off makes OMP coexistence check Pass
    fs::write(
        home.join(".omp/agent/config.yml"),
        "memory:\n  backend: off\n",
    )
    .unwrap();
    let checks_clean = check_coexistence_and_harnesses(&env, &vault);
    assert_eq!(
        checks_clean
            .iter()
            .find(|c| c.id == "environment.container_vault")
            .unwrap()
            .status,
        DoctorStatus::Pass
    );
    assert_eq!(
        checks_clean
            .iter()
            .find(|c| c.id == "coexistence.omp_memory")
            .unwrap()
            .status,
        DoctorStatus::Pass
    );

    // Missing wired binary causes harness.binary_path Fail
    fs::remove_file(&bin).unwrap();
    let checks_missing_bin = check_coexistence_and_harnesses(&env, &vault);
    assert_eq!(
        checks_missing_bin
            .iter()
            .find(|c| c.id == "harness.binary_path")
            .unwrap()
            .status,
        DoctorStatus::Fail
    );

    // Corrupted JSON causes harness.config_parse Fail
    fs::write(home.join(".claude/settings.json"), "{ invalid json").unwrap();
    let checks_bad_json = check_coexistence_and_harnesses(&env, &vault);
    assert_eq!(
        checks_bad_json
            .iter()
            .find(|c| c.id == "harness.config_parse")
            .unwrap()
            .status,
        DoctorStatus::Fail
    );
}

#[test]
fn windows_native_paths_and_kalki_misordered_repair() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("Users/Alice");
    let app_data = home.join("AppData/Roaming");
    let vault = home.join(".memolatch");
    fs::create_dir_all(&vault).unwrap();
    fs::create_dir_all(app_data.join("kalki")).unwrap();
    fs::create_dir_all(app_data.join("opencode")).unwrap();

    // Pre-existing Kalki policy with allow-memolatch mistakenly placed BEFORE a deny rule!
    fs::write(
        app_data.join("kalki/policy.toml"),
        r#"[[rules]]
id = "allow-memolatch"
action = "allow"
tools = ["bash"]
commands = ["memolatch"]

[[rules]]
id = "deny-format-c"
action = "deny"
tools = ["bash"]
commands = ["format"]
"#,
    )
    .unwrap();

    let mut env = OsEnv::for_test(home.clone());
    env.os = "windows".to_owned();
    env.app_data = Some(app_data.clone());

    let detected = detect_installed_harnesses(&env);
    assert!(
        detected
            .iter()
            .any(|d| d.id == HarnessId::Kalki && d.config_dir == app_data.join("kalki"))
    );
    assert!(
        detected
            .iter()
            .any(|d| d.id == HarnessId::OpenCode && d.config_dir == app_data.join("opencode"))
    );

    let win_bin = PathBuf::from(r"C:\Program Files\MemoLatch\memolatch.exe");
    let cmd = format_hook_command(&win_bin, "session-start", HarnessId::ClaudeCode).unwrap();
    assert_eq!(
        cmd,
        r#""C:\Program Files\MemoLatch\memolatch.exe" hook session-start --harness claude-code"#
    );
    assert!(!cmd.contains("sh -c") && !cmd.contains("bash"));
    assert!(is_memolatch_hook_command(&cmd));
    assert!(is_memolatch_hook_command(
        "memolatch.exe hook stop --harness cursor"
    ));
    assert!(!is_memolatch_hook_command("echo memolatch hook stop"));

    connect_harnesses(
        &env,
        &vault,
        &win_bin,
        &[HarnessId::Kalki, HarnessId::OpenCode],
    )
    .unwrap();

    // Verify Kalki repaired the ordering so allow-memolatch is strictly AFTER deny-format-c
    let policy = read_toml(&app_data.join("kalki/policy.toml"));
    let rules = policy["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[0]["id"].as_str(), Some("deny-format-c"));
    assert_eq!(rules[1]["id"].as_str(), Some(KALKI_RULE_ID));

    // Verify OpenCode AGENTS.md patched under %APPDATA%\opencode
    let opencode_md = fs::read_to_string(app_data.join("opencode/AGENTS.md")).unwrap();
    assert!(opencode_md.contains(RULES_START_MARKER));
}

#[cfg(unix)]
#[test]
fn refuses_symlink_escape_when_installing_skills() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let vault = home.join(".memolatch");
    fs::create_dir_all(&vault).unwrap();
    let outside_target = tmp.path().join("outside-secret.txt");
    fs::write(&outside_target, "do-not-overwrite").unwrap();

    let claude_skill_dir = home.join(".claude/skills/memolatch");
    fs::create_dir_all(&claude_skill_dir).unwrap();
    symlink(&outside_target, claude_skill_dir.join("SKILL.md")).unwrap();

    let bin = create_fake_binary(tmp.path(), "memolatch");
    let env = OsEnv::for_test(home);

    let err = connect_harnesses(&env, &vault, &bin, &[HarnessId::ClaudeCode]).unwrap_err();
    assert!(
        matches!(err, MemolatchError::PathTraversal(_)),
        "expected PathTraversal when skill target is a symlink, got {err:?}"
    );
    assert_eq!(
        fs::read_to_string(&outside_target).unwrap(),
        "do-not-overwrite"
    );

    // Also reject a symlinked skills root directory BEFORE create_dir_all
    let outside_dir = tmp.path().join("outside-dir");
    fs::create_dir_all(&outside_dir).unwrap();
    let home2 = tmp.path().join("home2");
    let vault2 = home2.join(".memolatch");
    fs::create_dir_all(&vault2).unwrap();
    fs::create_dir_all(home2.join(".claude")).unwrap();
    symlink(&outside_dir, home2.join(".claude/skills")).unwrap();
    let env2 = OsEnv::for_test(home2);
    let err2 = connect_harnesses(&env2, &vault2, &bin, &[HarnessId::ClaudeCode]).unwrap_err();
    assert!(
        matches!(err2, MemolatchError::PathTraversal(_)),
        "expected PathTraversal when skills root is a symlink, got {err2:?}"
    );
    assert!(!outside_dir.join("memolatch/SKILL.md").exists());

    // Also reject a symlinked `skills/memolatch` subdir
    let home3 = tmp.path().join("home3");
    let vault3 = home3.join(".memolatch");
    fs::create_dir_all(&vault3).unwrap();
    fs::create_dir_all(home3.join(".claude/skills")).unwrap();
    symlink(&outside_dir, home3.join(".claude/skills/memolatch")).unwrap();
    let env3 = OsEnv::for_test(home3);
    let err3 = connect_harnesses(&env3, &vault3, &bin, &[HarnessId::ClaudeCode]).unwrap_err();
    assert!(
        matches!(err3, MemolatchError::PathTraversal(_)),
        "expected PathTraversal when skills/memolatch is a symlink, got {err3:?}"
    );
    assert!(!outside_dir.join("SKILL.md").exists());

    // Also reject a symlinked ancestor directory (`~/.agents -> outside_dir`) BEFORE create_dir_all (Qodo #11)
    let home4 = tmp.path().join("home4");
    let vault4 = home4.join(".memolatch");
    fs::create_dir_all(&vault4).unwrap();
    symlink(&outside_dir, home4.join(".agents")).unwrap();
    let env4 = OsEnv::for_test(home4);
    let err4 = connect_harnesses(&env4, &vault4, &bin, &[HarnessId::Generic]).unwrap_err();
    assert!(
        matches!(err4, MemolatchError::PathTraversal(_)),
        "expected PathTraversal when ~/.agents ancestor is a symlink, got {err4:?}"
    );
    assert!(!outside_dir.join("skills/memolatch/SKILL.md").exists());
}

#[test]
fn devin_config_dir_detection_wiring_and_uninstall() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let vault = home.join(".memolatch");
    fs::create_dir_all(&vault).unwrap();
    let bin = create_fake_binary(tmp.path(), "memolatch");

    let env = OsEnv::for_test(home.clone());
    // ONLY config_root/devin exists (~/.config/devin on Unix, %APPDATA%\devin on Windows; NOT ~/.devin)
    let cfg_devin = env.config_root().join("devin");
    fs::create_dir_all(&cfg_devin).unwrap();
    fs::write(
        cfg_devin.join("settings.json"),
        serde_json::to_string_pretty(&json!({
            "workspace": "spaces",
            "hooks": {
                "SessionStart": [
                    { "hooks": [{ "type": "command", "command": "echo keep-devin-user", "timeout": 5 }] }
                ]
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let detected = detect_installed_harnesses(&env);
    let devin_det = detected.iter().find(|d| d.id == HarnessId::Devin).unwrap();
    assert_eq!(devin_det.config_dir, cfg_devin);

    connect_harnesses(&env, &vault, &bin, &[]).unwrap();

    // Must wire config_root/devin/settings.json and MUST NOT create ~/.devin!
    assert!(!home.join(".devin").exists());
    let settings = read_json(&cfg_devin.join("settings.json"));
    assert_eq!(settings["workspace"], "spaces");
    let start_hooks = settings["hooks"]["SessionStart"].as_array().unwrap();
    assert_eq!(start_hooks.len(), 2);
    assert_eq!(
        start_hooks[0]["hooks"][0]["command"],
        "echo keep-devin-user"
    );

    // Uninstall reverts config_root/devin/settings.json cleanly preserving user hooks
    let report = uninstall_managed(&env, &vault).unwrap();
    assert_eq!(report.warnings, Vec::<String>::new());
    let after = read_json(&cfg_devin.join("settings.json"));
    assert_eq!(after["workspace"], "spaces");
    assert_eq!(after["hooks"]["SessionStart"].as_array().unwrap().len(), 1);
    assert!(after["hooks"].get("Stop").is_none());
}

#[test]
fn posix_single_quoting_prevents_dollar_and_backtick_expansion() {
    // Test POSIX single-quoting deterministically on ALL OSes (Linux, macOS, Windows)
    let tricky = PathBuf::from("/tmp/dir$HOME_test (1)/o'brien/`id`/memolatch");
    let cmd =
        format_hook_command_for_os(&tricky, "session-start", HarnessId::ClaudeCode, false).unwrap();
    assert_eq!(
        cmd,
        "'/tmp/dir$HOME_test (1)/o'\\''brien/`id`/memolatch' hook session-start --harness claude-code"
    );
    assert!(is_memolatch_hook_command(&cmd));
    assert_eq!(
        extract_command_executable(&cmd).as_deref(),
        Some("/tmp/dir$HOME_test (1)/o'brien/`id`/memolatch")
    );

    // Test Windows double-quoting deterministically on ALL OSes too
    let win_tricky = PathBuf::from(r"C:\Program Files (x86)\MemoLatch\memolatch.exe");
    let win_cmd =
        format_hook_command_for_os(&win_tricky, "session-start", HarnessId::ClaudeCode, true)
            .unwrap();
    assert_eq!(
        win_cmd,
        r#""C:\Program Files (x86)\MemoLatch\memolatch.exe" hook session-start --harness claude-code"#
    );
    assert!(is_memolatch_hook_command(&win_cmd));
    assert_eq!(
        extract_command_executable(&win_cmd).as_deref(),
        Some(r"C:\Program Files (x86)\MemoLatch\memolatch.exe")
    );

    // Empirically execute via `/bin/sh -c` on Unix to prove zero $HOME expansion!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;

        let tmp = TempDir::new().unwrap();
        let weird_dir = tmp.path().join("dir$HOME_test (1)");
        fs::create_dir_all(&weird_dir).unwrap();
        let bin = weird_dir.join("memolatch");
        fs::write(&bin, b"#!/bin/sh\nprintf '%s' \"$*\"\n").unwrap();
        let mut perms = fs::metadata(&bin).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&bin, perms).unwrap();

        let shell_cmd = format_hook_command(&bin, "post-tool", HarnessId::ClaudeCode).unwrap();
        let output = Command::new("/bin/sh")
            .arg("-c")
            .arg(&shell_cmd)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "quoted hook command failed under /bin/sh -c: cmd={shell_cmd}, stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            "hook post-tool --harness claude-code"
        );
    }
}

#[test]
fn windows_config_root_fallback_without_appdata_env() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("Users/Bob");
    let roaming = home.join("AppData/Roaming");
    fs::create_dir_all(roaming.join("kalki")).unwrap();
    fs::create_dir_all(roaming.join("opencode")).unwrap();

    let mut env = OsEnv::for_test(home);
    env.os = "windows".to_owned();
    env.app_data = None; // Unset %APPDATA% -> must fall back to config_root()!

    let detected = detect_installed_harnesses(&env);
    assert!(
        detected
            .iter()
            .any(|d| d.id == HarnessId::Kalki && d.config_dir == roaming.join("kalki"))
    );
    assert!(
        detected
            .iter()
            .any(|d| d.id == HarnessId::OpenCode && d.config_dir == roaming.join("opencode"))
    );
}

#[cfg(unix)]
#[test]
fn uninstall_skips_symlinks_on_rules_hooks_policy_and_skills_registry() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let vault = home.join(".memolatch");
    fs::create_dir_all(&vault).unwrap();

    let outside_rules = tmp.path().join("outside-rules.md");
    let outside_hooks = tmp.path().join("outside-hooks.json");
    let outside_policy = tmp.path().join("outside-policy.toml");
    let outside_skills_reg = tmp.path().join("outside-skills.json");
    fs::write(
        &outside_rules,
        format!("{RULES_START_MARKER}\nsecret\n{RULES_END_MARKER}\n"),
    )
    .unwrap();
    fs::write(&outside_hooks, "{\"hooks\":{}}\n").unwrap();
    fs::write(&outside_policy, "[[rules]]\nid = \"allow-memolatch\"\n").unwrap();
    fs::write(
        &outside_skills_reg,
        "{\"skillPaths\":[\"~/.agents/skills\"]}\n",
    )
    .unwrap();

    let rules_link = home.join(".claude/CLAUDE.md");
    let hooks_link = home.join(".claude/settings.json");
    let policy_link = home.join(".config/kalki/policy.toml");
    let reg_link = home.join(".gemini/config/skills.json");
    for p in [&rules_link, &hooks_link, &policy_link, &reg_link] {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
    }
    symlink(&outside_rules, &rules_link).unwrap();
    symlink(&outside_hooks, &hooks_link).unwrap();
    symlink(&outside_policy, &policy_link).unwrap();
    symlink(&outside_skills_reg, &reg_link).unwrap();

    let manifest = ManagedManifest {
        schema_version: 1,
        files: vec![
            ManagedFileEntry {
                path: rules_link,
                kind: ManagedKind::RulesBlock,
                harness: Some(HarnessId::ClaudeCode),
                blake3: String::new(),
                created_by_memolatch: true,
                updated_at: "2026-12-24T00:00:00Z".to_owned(),
            },
            ManagedFileEntry {
                path: hooks_link,
                kind: ManagedKind::HookConfig,
                harness: Some(HarnessId::ClaudeCode),
                blake3: String::new(),
                created_by_memolatch: true,
                updated_at: "2026-12-24T00:00:00Z".to_owned(),
            },
            ManagedFileEntry {
                path: policy_link,
                kind: ManagedKind::PolicyRule,
                harness: Some(HarnessId::Kalki),
                blake3: String::new(),
                created_by_memolatch: true,
                updated_at: "2026-12-24T00:00:00Z".to_owned(),
            },
            ManagedFileEntry {
                path: reg_link,
                kind: ManagedKind::SkillsRegistry,
                harness: Some(HarnessId::Antigravity),
                blake3: String::new(),
                created_by_memolatch: true,
                updated_at: "2026-12-24T00:00:00Z".to_owned(),
            },
        ],
    };
    save_managed_manifest(&vault, &manifest).unwrap();

    let env = OsEnv::for_test(home);
    let report = uninstall_managed(&env, &vault).unwrap();
    assert_eq!(report.warnings.len(), 4);
    assert_eq!(report.files_removed, Vec::<PathBuf>::new());
    assert_eq!(report.files_reverted, Vec::<PathBuf>::new());
    assert!(outside_rules.is_file());
    assert!(outside_hooks.is_file());
    assert!(outside_policy.is_file());
    assert!(outside_skills_reg.is_file());
}

#[test]
fn discover_t3_provider_dirs_and_auto_adopt_reject_unconfined_paths() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let outside = tmp.path().join("outside");
    let vault = home.join(".memolatch");
    let valid_t3_claude = home.join(".t3/profiles/valid-claude");
    fs::create_dir_all(&vault).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::create_dir_all(&valid_t3_claude).unwrap();
    fs::create_dir_all(home.join(".t3")).unwrap();

    // Poisoned ~/.t3/settings.json trying to point claudeConfigDir / codexHome at `/`,
    // `$HOME`, the vault root, an outside directory, and a Windows UNC path.
    fs::write(
        home.join(".t3/settings.json"),
        serde_json::to_string_pretty(&json!({
            "badRoot": { "claudeConfigDir": "/" },
            "badHome": { "claude_config_dir": home.to_string_lossy() },
            "badUnc": { "CLAUDE_CONFIG_DIR": r"\\attacker\share\claude" },
            "badVault": { "codexHome": vault.to_string_lossy() },
            "badOutside": { "codex_home": outside.to_string_lossy() },
            "goodProfile": { "claudeConfigDir": valid_t3_claude.to_string_lossy() }
        }))
        .unwrap(),
    )
    .unwrap();

    let mut env = OsEnv::for_test(home.clone());
    let claude_dirs = env.claude_config_dirs();
    assert!(
        claude_dirs.contains(&valid_t3_claude),
        "legitimate confined T3 subdir should still be discovered"
    );
    assert!(!claude_dirs.contains(&PathBuf::from("/")));
    assert!(!claude_dirs.contains(&home));
    assert!(!claude_dirs.contains(&PathBuf::from(r"\\attacker\share\claude")));

    let codex_dirs = env.codex_homes();
    assert!(!codex_dirs.contains(&vault));
    assert!(!codex_dirs.contains(&outside));

    let detected = detect_installed_harnesses(&env);
    if let Some(claude_det) = detected.iter().find(|d| d.id == HarnessId::ClaudeCode) {
        assert_eq!(claude_det.config_dir, valid_t3_claude);
        assert_eq!(claude_det.extra_config_dirs, Vec::<PathBuf>::new());
    } else {
        panic!("expected valid confined T3 claude dir to be detected");
    }
    assert!(
        !detected.iter().any(|d| d.id == HarnessId::Codex),
        "poisoned codex dirs must not be detected"
    );

    // auto_adopt_new_harnesses must ignore unconfined custom env overrides (/, $HOME, outside, vault)
    let bin = create_fake_binary(tmp.path(), "memolatch");
    for bad_dir in [
        PathBuf::from("/"),
        home.clone(),
        outside.clone(),
        vault.clone(),
    ] {
        env.claude_config_dir = Some(bad_dir);
        let _ = auto_adopt_new_harnesses(&env, &vault, &bin).unwrap();
    }
    assert!(!outside.join("settings.json").exists());
    assert!(!outside.join("CLAUDE.md").exists());
    assert!(!home.join("settings.json").exists());
    assert!(!vault.join("settings.json").exists());
}

#[cfg(unix)]
#[test]
fn patch_and_uninstall_reject_symlinked_parent_directories() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let vault = home.join(".memolatch");
    fs::create_dir_all(&vault).unwrap();
    let bin = create_fake_binary(tmp.path(), "memolatch");

    let outside_claude = tmp.path().join("outside-claude");
    let outside_codex = tmp.path().join("outside-codex");
    let outside_gemini = tmp.path().join("outside-gemini");
    let outside_kalki = tmp.path().join("outside-kalki");
    for d in [
        &outside_claude,
        &outside_codex,
        &outside_gemini,
        &outside_kalki,
    ] {
        fs::create_dir_all(d).unwrap();
    }
    fs::create_dir_all(outside_gemini.join("config")).unwrap();
    fs::create_dir_all(outside_claude.join("skills/memolatch")).unwrap();

    fs::write(outside_claude.join("settings.json"), "{\"user\":true}\n").unwrap();
    fs::write(
        outside_claude.join("CLAUDE.md"),
        format!("{RULES_START_MARKER}\nkeep\n{RULES_END_MARKER}\n"),
    )
    .unwrap();
    fs::write(
        outside_claude.join("skills/memolatch/SKILL.md"),
        "keep-skill\n",
    )
    .unwrap();
    fs::write(outside_codex.join("config.toml"), "model = \"gpt\"\n").unwrap();
    fs::write(
        outside_gemini.join("config/skills.json"),
        "{\"skillPaths\":[\"~/.agents/skills\"]}\n",
    )
    .unwrap();
    fs::write(
        outside_kalki.join("policy.toml"),
        "[[rules]]\nid = \"allow-memolatch\"\n",
    )
    .unwrap();

    // Symlink parent harness directories under $HOME / ~/.config to outside locations
    fs::create_dir_all(home.join(".config")).unwrap();
    symlink(&outside_claude, home.join(".claude")).unwrap();
    symlink(&outside_codex, home.join(".codex")).unwrap();
    symlink(&outside_gemini, home.join(".gemini")).unwrap();
    symlink(&outside_kalki, home.join(".config/kalki")).unwrap();

    let env = OsEnv::for_test(home.clone());

    // 1. patch_hooks_json, patch_rules_file, patch_codex_config_toml, patch_antigravity_skills_json,
    //    and patch_kalki_policy_toml must ALL reject symlinked parent directories with PathTraversal!
    for target in [
        HarnessId::ClaudeCode,
        HarnessId::Codex,
        HarnessId::Antigravity,
        HarnessId::Kalki,
    ] {
        let err = connect_harnesses(&env, &vault, &bin, &[target]).unwrap_err();
        assert!(
            matches!(err, MemolatchError::PathTraversal(_)),
            "expected PathTraversal for symlinked parent dir on {target}, got {err:?}"
        );
    }
    assert_eq!(
        fs::read_to_string(outside_claude.join("settings.json")).unwrap(),
        "{\"user\":true}\n"
    );
    assert_eq!(
        fs::read_to_string(outside_codex.join("config.toml")).unwrap(),
        "model = \"gpt\"\n"
    );

    // 2. uninstall_* helpers must also reject symlinked parent directories and leave outside files intact!
    let manifest = ManagedManifest {
        schema_version: 1,
        files: vec![
            ManagedFileEntry {
                path: home.join(".claude/skills/memolatch/SKILL.md"),
                kind: ManagedKind::SkillFile,
                harness: Some(HarnessId::ClaudeCode),
                blake3: String::new(),
                created_by_memolatch: true,
                updated_at: "2026-12-25T00:00:00Z".to_owned(),
            },
            ManagedFileEntry {
                path: home.join(".claude/CLAUDE.md"),
                kind: ManagedKind::RulesBlock,
                harness: Some(HarnessId::ClaudeCode),
                blake3: String::new(),
                created_by_memolatch: true,
                updated_at: "2026-12-25T00:00:00Z".to_owned(),
            },
            ManagedFileEntry {
                path: home.join(".claude/settings.json"),
                kind: ManagedKind::HookConfig,
                harness: Some(HarnessId::ClaudeCode),
                blake3: String::new(),
                created_by_memolatch: true,
                updated_at: "2026-12-25T00:00:00Z".to_owned(),
            },
            ManagedFileEntry {
                path: home.join(".config/kalki/policy.toml"),
                kind: ManagedKind::PolicyRule,
                harness: Some(HarnessId::Kalki),
                blake3: String::new(),
                created_by_memolatch: true,
                updated_at: "2026-12-25T00:00:00Z".to_owned(),
            },
            ManagedFileEntry {
                path: home.join(".gemini/config/skills.json"),
                kind: ManagedKind::SkillsRegistry,
                harness: Some(HarnessId::Antigravity),
                blake3: String::new(),
                created_by_memolatch: true,
                updated_at: "2026-12-25T00:00:00Z".to_owned(),
            },
        ],
    };
    save_managed_manifest(&vault, &manifest).unwrap();

    let report = uninstall_managed(&env, &vault).unwrap();
    assert_eq!(report.warnings.len(), 5);
    assert_eq!(report.files_removed, Vec::<PathBuf>::new());
    assert_eq!(report.files_reverted, Vec::<PathBuf>::new());
    assert!(outside_claude.join("skills/memolatch/SKILL.md").is_file());
    assert!(outside_claude.join("CLAUDE.md").is_file());
    assert!(outside_claude.join("settings.json").is_file());
    assert!(outside_kalki.join("policy.toml").is_file());
    assert!(outside_gemini.join("config/skills.json").is_file());
}

#[test]
fn format_hook_command_for_os_rejects_invalid_events_and_shell_injection() {
    let clean_unix = PathBuf::from("/usr/local/bin/memolatch");
    let clean_win = PathBuf::from(r"C:\Program Files\MemoLatch\memolatch.exe");

    // Strict event allowlist
    for bad_event in ["", "SessionStart", "stop && calc", "post-tool;id"] {
        assert!(
            matches!(
                format_hook_command_for_os(&clean_unix, bad_event, HarnessId::ClaudeCode, false),
                Err(MemolatchError::InvalidInput(_))
            ),
            "expected InvalidInput for bad event '{bad_event}'"
        );
    }

    // Reject empty, NUL, CR, LF on both OSes
    for bad_bin in [
        "",
        "/tmp/memo\0latch",
        "/tmp/memo\rlatch",
        "/tmp/memo\nlatch",
    ] {
        for is_win in [false, true] {
            assert!(
                matches!(
                    format_hook_command_for_os(
                        Path::new(bad_bin),
                        "stop",
                        HarnessId::ClaudeCode,
                        is_win
                    ),
                    Err(MemolatchError::InvalidInput(_))
                ),
                "expected InvalidInput for control char in '{bad_bin:?}' (is_win={is_win})"
            );
        }
    }

    // Reject Windows shell-injectable characters when is_windows == true
    for ch in ['"', '%', '!', '$', '`', '&', '|', '^', ';'] {
        let poisoned = PathBuf::from(format!(r"C:\Tools\bad{ch}dir\memolatch.exe"));
        assert!(
            matches!(
                format_hook_command_for_os(&poisoned, "stop", HarnessId::ClaudeCode, true),
                Err(MemolatchError::InvalidInput(_))
            ),
            "expected InvalidInput for Windows metachar '{ch}'"
        );
    }

    // Clean paths succeed on all 6 allowed events
    for event in [
        "session-start",
        "pre-prompt",
        "pre-invocation",
        "post-tool",
        "stop",
        "pre-compact",
    ] {
        assert!(format_hook_command_for_os(&clean_unix, event, HarnessId::Codex, false).is_ok());
        assert!(format_hook_command_for_os(&clean_win, event, HarnessId::Codex, true).is_ok());
    }
}

#[test]
fn t3_provider_dir_inside_explicit_non_default_vault_is_rejected() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let custom_vault = home.join("custom-vault");
    let inside_vault_claude = custom_vault.join("claude-inside-vault");
    let inside_vault_codex = custom_vault.join("codex-inside-vault");
    fs::create_dir_all(&inside_vault_claude).unwrap();
    fs::create_dir_all(&inside_vault_codex).unwrap();
    fs::create_dir_all(home.join(".t3")).unwrap();

    fs::write(
        home.join(".t3/settings.json"),
        serde_json::to_string_pretty(&json!({
            "providers": {
                "claude": { "claudeConfigDir": inside_vault_claude.to_string_lossy() },
                "codex": { "codexHome": inside_vault_codex.to_string_lossy() }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    // `memolatch_vault` is NOT set in env (simulating explicit `--vault <custom_vault>`).
    let env = OsEnv::for_test(home);
    let bin = create_fake_binary(tmp.path(), "memolatch");

    let adopted = auto_adopt_new_harnesses(&env, &custom_vault, &bin).unwrap();
    assert!(!adopted.contains(&HarnessId::ClaudeCode));
    assert!(!adopted.contains(&HarnessId::Codex));
    assert!(!inside_vault_claude.join("settings.json").exists());
    assert!(!inside_vault_claude.join("CLAUDE.md").exists());
    assert!(!inside_vault_codex.join("hooks.json").exists());

    // Explicit connect_harnesses with non-default vault_root must also refuse writing inside it.
    connect_harnesses(
        &env,
        &custom_vault,
        &bin,
        &[HarnessId::ClaudeCode, HarnessId::Codex],
    )
    .unwrap();
    assert!(!inside_vault_claude.join("settings.json").exists());
    assert!(!inside_vault_claude.join("CLAUDE.md").exists());
    assert!(!inside_vault_codex.join("hooks.json").exists());
    assert!(!inside_vault_codex.join("config.toml").exists());
}

#[cfg(unix)]
#[test]
fn nonexistent_candidate_under_symlinked_allowed_base_is_rejected() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let vault = home.join(".memolatch");
    let outside = tmp.path().join("outside");
    let symlinked_xdg = tmp.path().join("xdg-link");
    fs::create_dir_all(&vault).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::create_dir_all(home.join(".t3")).unwrap();

    // Symlink BOTH an external XDG base (`xdg-link -> outside`) AND `~/.config -> outside`.
    symlink(&outside, &symlinked_xdg).unwrap();
    symlink(&outside, home.join(".config")).unwrap();

    let nonexistent_claude = symlinked_xdg.join("nonexistent-claude");
    let nonexistent_codex = home.join(".config/nonexistent-codex");
    assert!(!nonexistent_claude.exists());
    assert!(!nonexistent_codex.exists());

    fs::write(
        home.join(".t3/settings.json"),
        serde_json::to_string_pretty(&json!({
            "providers": {
                "claude": { "claudeConfigDir": nonexistent_claude.to_string_lossy() },
                "codex": { "codexHome": nonexistent_codex.to_string_lossy() }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let mut env = OsEnv::for_test(home);
    env.xdg_config_home = symlinked_xdg;

    assert!(
        !env.claude_config_dirs().contains(&nonexistent_claude),
        "nonexistent candidate under symlinked XDG base must be rejected"
    );
    assert!(
        !env.codex_homes().contains(&nonexistent_codex),
        "nonexistent candidate under symlinked ~/.config must be rejected"
    );

    // auto_adopt must also ignore a custom env override pointing at a nonexistent dir under symlinked base
    let bin = create_fake_binary(tmp.path(), "memolatch");
    env.claude_config_dir = Some(nonexistent_claude);
    let _ = auto_adopt_new_harnesses(&env, &vault, &bin).unwrap();
    assert!(!outside.join("nonexistent-claude").exists());
}

#[test]
fn dead_per_prompt_hooks_stripped_on_all_seven_harnesses_and_upgrade_keeps_antigravity_pre_invocation()
 {
    // 1. Verify HarnessId::tier() accurately classifies OpenCode and Kalki as Tier 2.
    assert_eq!(HarnessId::OpenCode.tier(), 2);
    assert_eq!(HarnessId::Kalki.tier(), 2);
    assert_eq!(HarnessId::RooCode.tier(), 2);
    for tier1 in [
        HarnessId::ClaudeCode,
        HarnessId::Codex,
        HarnessId::Antigravity,
        HarnessId::GrokBuild,
        HarnessId::Cursor,
        HarnessId::CopilotCli,
        HarnessId::Devin,
        HarnessId::QwenCode,
        HarnessId::FactoryDroid,
    ] {
        assert_eq!(tier1.tier(), 1, "expected {tier1} to be Tier 1");
    }

    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let vault = home.join(".memolatch");
    fs::create_dir_all(&vault).unwrap();
    let bin = create_fake_binary(tmp.path(), "memolatch");
    let env = OsEnv::for_test(home.clone());

    let legacy_cmd = |harness: HarnessId| -> String {
        format_hook_command_for_os(&bin, "pre-prompt", harness, cfg!(windows)).unwrap()
    };

    // Seed legacy MemoLatch per-prompt hooks (plus one foreign user hook in Cursor & Claude)
    // across all 7 harnesses to verify clean upgrade stripping without clobbering user hooks.
    fs::create_dir_all(home.join(".claude")).unwrap();
    fs::write(
        home.join(".claude").join("settings.json"),
        serde_json::to_string_pretty(&json!({
            "hooks": {
                "UserPromptSubmit": [
                    { "hooks": [{ "type": "command", "command": "echo user-claude-prompt", "timeout": 5 }] },
                    { "hooks": [{ "type": "command", "command": legacy_cmd(HarnessId::ClaudeCode), "timeout": 10 }] }
                ]
            }
        }))
        .unwrap(),
    )
    .unwrap();

    for (rel_dir, file_name, harness) in [
        (".codex", "hooks.json", HarnessId::Codex),
        (".qwen", "settings.json", HarnessId::QwenCode),
        (".devin", "settings.json", HarnessId::Devin),
        (".factory", "settings.json", HarnessId::FactoryDroid),
    ] {
        fs::create_dir_all(home.join(rel_dir)).unwrap();
        fs::write(
            home.join(rel_dir).join(file_name),
            serde_json::to_string_pretty(&json!({
                "hooks": {
                    "UserPromptSubmit": [
                        { "hooks": [{ "type": "command", "command": legacy_cmd(harness), "timeout": 10 }] }
                    ]
                }
            }))
            .unwrap(),
        )
        .unwrap();
    }

    fs::create_dir_all(home.join(".cursor")).unwrap();
    fs::write(
        home.join(".cursor").join("hooks.json"),
        serde_json::to_string_pretty(&json!({
            "version": 1,
            "hooks": {
                "beforeSubmitPrompt": [
                    { "command": "echo user-cursor-prompt", "timeout": 5 },
                    { "command": legacy_cmd(HarnessId::Cursor), "timeout": 10 }
                ]
            }
        }))
        .unwrap(),
    )
    .unwrap();

    fs::create_dir_all(home.join(".copilot")).unwrap();
    fs::write(
        home.join(".copilot").join("hooks.json"),
        serde_json::to_string_pretty(&json!({
            "version": 1,
            "hooks": {
                "userPromptTransformed": [
                    { "command": legacy_cmd(HarnessId::CopilotCli), "timeout": 10 }
                ],
                "agentStop": [
                    { "command": format_hook_command_for_os(&bin, "stop", HarnessId::CopilotCli, cfg!(windows)).unwrap(), "timeout": 60 }
                ]
            }
        }))
        .unwrap(),
    )
    .unwrap();

    fs::create_dir_all(home.join(".gemini").join("config")).unwrap();

    connect_harnesses(&env, &vault, &bin, &[]).unwrap();

    // Claude keeps user's UserPromptSubmit hook, strips MemoLatch's dead entry
    let claude = read_json(&home.join(".claude").join("settings.json"));
    let claude_ups = claude["hooks"]["UserPromptSubmit"].as_array().unwrap();
    assert_eq!(claude_ups.len(), 1);
    assert_eq!(
        claude_ups[0]["hooks"][0]["command"],
        "echo user-claude-prompt"
    );

    // Codex, Qwen, Devin, Factory Droid have UserPromptSubmit removed completely
    for (rel_dir, file_name) in [
        (".codex", "hooks.json"),
        (".qwen", "settings.json"),
        (".devin", "settings.json"),
        (".factory", "settings.json"),
    ] {
        let parsed = read_json(&home.join(rel_dir).join(file_name));
        assert!(
            parsed["hooks"].get("UserPromptSubmit").is_none(),
            "expected legacy UserPromptSubmit stripped from {rel_dir}/{file_name}"
        );
    }

    // Cursor keeps user's beforeSubmitPrompt hook, strips MemoLatch's dead entry, and wires postToolUse
    let cursor = read_json(&home.join(".cursor").join("hooks.json"));
    let cursor_bsp = cursor["hooks"]["beforeSubmitPrompt"].as_array().unwrap();
    assert_eq!(cursor_bsp.len(), 1);
    assert_eq!(cursor_bsp[0]["command"], "echo user-cursor-prompt");
    assert!(cursor["hooks"]["postToolUse"].is_array());

    // Copilot CLI deleted the MemoLatch-only legacy hooks.json and wrote hooks/memolatch.json without userPromptTransformed
    assert!(!home.join(".copilot").join("hooks.json").exists());
    let copilot = read_json(&home.join(".copilot").join("hooks").join("memolatch.json"));
    assert!(copilot["hooks"].get("userPromptTransformed").is_none());
    assert!(copilot["hooks"].get("agentStop").is_none());
    assert!(copilot["hooks"]["sessionStart"].is_array());
    assert!(copilot["hooks"]["postToolUse"].is_array());
    assert!(copilot["hooks"]["stop"].is_array());

    // Antigravity PreInvocation MUST stay wired!
    let agy = read_json(&home.join(".gemini").join("config").join("hooks.json"));
    assert!(
        agy[ANTIGRAVITY_HOOK_NAMESPACE]["PreInvocation"][0]["hooks"][0]["command"]
            .as_str()
            .unwrap()
            .contains("hook pre-invocation --harness antigravity")
    );
}

#[test]
fn copilot_cli_respects_copilot_home_schema_and_cleans_legacy_hooks_on_connect_and_uninstall() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let vault = home.join(".memolatch");
    let custom_copilot = home.join(".copilot-enterprise");
    fs::create_dir_all(&vault).unwrap();
    fs::create_dir_all(&custom_copilot).unwrap();

    let bin = create_fake_binary(tmp.path(), "memolatch");
    let mut env = OsEnv::for_test(home.clone());
    env.copilot_home = Some(custom_copilot.clone());

    // Detection respects $COPILOT_HOME
    let detected = detect_installed_harnesses(&env);
    let copilot_det = detected
        .iter()
        .find(|d| d.id == HarnessId::CopilotCli)
        .unwrap();
    assert_eq!(copilot_det.config_dir, custom_copilot);
    assert_eq!(copilot_det.detected_via, "$COPILOT_HOME");

    // Pre-seed legacy flat $COPILOT_HOME/hooks.json with BOTH a user hook and legacy MemoLatch hooks
    let legacy_cmd =
        format_hook_command_for_os(&bin, "pre-prompt", HarnessId::CopilotCli, cfg!(windows))
            .unwrap();
    let legacy_path = custom_copilot.join("hooks.json");
    fs::write(
        &legacy_path,
        serde_json::to_string_pretty(&json!({
            "version": 1,
            "hooks": {
                "sessionStart": [
                    { "type": "command", "command": "echo keep-copilot-user", "timeoutSec": 5 }
                ],
                "userPromptTransformed": [
                    { "command": legacy_cmd, "timeout": 10 }
                ]
            }
        }))
        .unwrap(),
    )
    .unwrap();

    connect_harnesses(&env, &vault, &bin, &[]).unwrap();

    // Must write $COPILOT_HOME/hooks/memolatch.json with Copilot CLI schema (`type: "command"`, `timeoutSec`)
    // and MUST NOT create default ~/.copilot
    assert!(!home.join(".copilot").exists());
    let hooks_path = custom_copilot.join("hooks").join("memolatch.json");
    let hooks = read_json(&hooks_path);
    assert_eq!(hooks["version"], 1);
    assert!(hooks["hooks"].get("userPromptTransformed").is_none());
    for (event, cli_ev, expected_timeout) in [
        ("sessionStart", "session-start", 30),
        ("postToolUse", "post-tool", 10),
        ("stop", "stop", 60),
    ] {
        let entry = &hooks["hooks"][event][0];
        assert_eq!(entry["type"], "command");
        assert_eq!(entry["timeoutSec"], expected_timeout);
        assert!(entry.get("timeout").is_none());
        let expected_cmd =
            format_hook_command_for_os(&bin, cli_ev, HarnessId::CopilotCli, cfg!(windows)).unwrap();
        assert_eq!(entry["command"].as_str(), Some(expected_cmd.as_str()));
    }

    // Legacy $COPILOT_HOME/hooks.json stripped MemoLatch's userPromptTransformed while preserving user's hook
    let legacy_after = read_json(&legacy_path);
    assert!(legacy_after["hooks"].get("userPromptTransformed").is_none());
    assert_eq!(
        legacy_after["hooks"]["sessionStart"][0]["command"],
        "echo keep-copilot-user"
    );

    // Also test uninstall cleans up BOTH hooks/memolatch.json AND a standalone legacy MemoLatch-only hooks.json
    let legacy_default = home.join(".copilot").join("hooks.json");
    fs::create_dir_all(home.join(".copilot")).unwrap();
    fs::write(
        &legacy_default,
        serde_json::to_string_pretty(&json!({
            "version": 1,
            "hooks": {
                "userPromptTransformed": [
                    { "command": legacy_cmd, "timeout": 10 }
                ]
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let uninstall = uninstall_managed(&env, &vault).unwrap();
    assert_eq!(uninstall.warnings, Vec::<String>::new());
    assert!(!hooks_path.exists());
    assert!(
        !legacy_default.exists(),
        "uninstall must cleanly remove legacy MemoLatch-only ~/.copilot/hooks.json"
    );
    // User-only $COPILOT_HOME/hooks.json must remain untouched
    assert_eq!(
        read_json(&legacy_path)["hooks"]["sessionStart"][0]["command"],
        "echo keep-copilot-user"
    );

    // Regression (CodeAnt #1): a pre-existing user-created version-only hooks.json with empty
    // hooks map (0 MemoLatch entries) must NEVER be deleted or modified on connect.
    let version_only = "{\"version\": 1, \"hooks\": {}}\n";
    fs::write(&legacy_path, version_only).unwrap();
    let reconnect = connect_harnesses(&env, &vault, &bin, &[HarnessId::CopilotCli]).unwrap();
    assert!(
        legacy_path.is_file(),
        "connect must never delete unrelated version-only legacy hooks.json"
    );
    assert_eq!(fs::read_to_string(&legacy_path).unwrap(), version_only);
    assert!(!reconnect.files_written.contains(&legacy_path));
}

#[test]
fn roo_code_rules_connect_preserve_uninstall_and_symlink_guard() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let vault = home.join(".memolatch");
    fs::create_dir_all(&vault).unwrap();
    fs::create_dir_all(home.join(".roo")).unwrap();
    let bin = create_fake_binary(tmp.path(), "memolatch");
    let env = OsEnv::for_test(home.clone());

    let roo_rules = home.join(".roo").join("rules").join("memolatch.md");

    // 1. Fresh connect creates ~/.roo/rules/memolatch.md with managed markers
    connect_harnesses(&env, &vault, &bin, &[HarnessId::RooCode]).unwrap();
    let content = fs::read_to_string(&roo_rules).unwrap();
    assert!(content.contains(RULES_START_MARKER));
    assert!(content.contains(RULES_END_MARKER));

    // Second connect is idempotent
    let second = connect_harnesses(&env, &vault, &bin, &[HarnessId::RooCode]).unwrap();
    assert_eq!(second.files_written, Vec::<PathBuf>::new());

    // Uninstall removes MemoLatch-created file completely
    let report = uninstall_managed(&env, &vault).unwrap();
    assert_eq!(report.warnings, Vec::<String>::new());
    assert!(!roo_rules.exists());

    // 2. Pre-existing user rules in ~/.roo/rules/memolatch.md are preserved across connect & uninstall
    fs::create_dir_all(roo_rules.parent().unwrap()).unwrap();
    fs::write(&roo_rules, "# Custom Roo Rules\nAlways run fmt.\n").unwrap();

    connect_harnesses(&env, &vault, &bin, &[HarnessId::RooCode]).unwrap();
    let merged = fs::read_to_string(&roo_rules).unwrap();
    assert!(merged.contains("# Custom Roo Rules\nAlways run fmt."));
    assert!(merged.contains(RULES_START_MARKER));

    uninstall_managed(&env, &vault).unwrap();
    let reverted = fs::read_to_string(&roo_rules).unwrap();
    assert_eq!(reverted, "# Custom Roo Rules\nAlways run fmt.\n");
    assert!(!reverted.contains(RULES_START_MARKER));

    // 3. Symlink chain guard rejects symlinked ~/.roo/rules
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let outside = tmp.path().join("outside-roo");
        fs::create_dir_all(&outside).unwrap();
        let home2 = tmp.path().join("home2");
        let vault2 = home2.join(".memolatch");
        fs::create_dir_all(&vault2).unwrap();
        fs::create_dir_all(home2.join(".roo")).unwrap();
        symlink(&outside, home2.join(".roo").join("rules")).unwrap();

        let env2 = OsEnv::for_test(home2);
        let err = connect_harnesses(&env2, &vault2, &bin, &[HarnessId::RooCode]).unwrap_err();
        assert!(matches!(err, MemolatchError::PathTraversal(_)));
        assert!(!outside.join("memolatch.md").exists());
    }
}

#[test]
fn preview_wiring_creates_zero_files_and_lists_exact_planned_paths() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let vault = home.join(".memolatch");
    let env = OsEnv::for_test(home.clone());
    let cfg_root = env.config_root();

    // Create only pre-existing harness dirs (NO vault dir, NO ~/.agents, NO hook/rules files)
    fs::create_dir_all(home.join(".claude")).unwrap();
    fs::create_dir_all(home.join(".codex")).unwrap();
    fs::create_dir_all(home.join(".cursor")).unwrap();
    fs::create_dir_all(home.join(".copilot")).unwrap();
    fs::create_dir_all(home.join(".roo")).unwrap();
    fs::create_dir_all(cfg_root.join("kalki")).unwrap();
    fs::create_dir_all(cfg_root.join("opencode")).unwrap();

    let bin = tmp.path().join("memolatch");

    // 1. Auto-detected dry-run preview when vault does not exist yet
    let plan: DryRunPlan = preview_wiring(&env, &vault, &[], &bin).unwrap();
    assert_eq!(plan.vault_root, vault.to_string_lossy());
    assert!(plan.vault_would_create);

    for expected_harness in [
        HarnessId::ClaudeCode,
        HarnessId::Codex,
        HarnessId::Cursor,
        HarnessId::CopilotCli,
        HarnessId::RooCode,
        HarnessId::Kalki,
        HarnessId::OpenCode,
    ] {
        assert!(
            plan.planned_harnesses.contains(&expected_harness),
            "expected {expected_harness} in planned_harnesses: {:?}",
            plan.planned_harnesses
        );
    }

    assert!(
        plan.skill_targets.contains(
            &home
                .join(".agents")
                .join("skills")
                .join("memolatch")
                .join("SKILL.md")
                .to_string_lossy()
                .into_owned()
        )
    );
    assert!(
        plan.skill_targets.contains(
            &home
                .join(".claude")
                .join("skills")
                .join("memolatch")
                .join("SKILL.md")
                .to_string_lossy()
                .into_owned()
        )
    );

    for expected_file in [
        home.join(".claude").join("CLAUDE.md"),
        home.join(".claude").join("settings.json"),
        home.join(".codex").join("AGENTS.md"),
        home.join(".codex").join("hooks.json"),
        home.join(".codex").join("config.toml"),
        home.join(".cursor").join("hooks.json"),
        home.join(".copilot").join("hooks").join("memolatch.json"),
        home.join(".roo").join("rules").join("memolatch.md"),
        cfg_root.join("kalki").join("policy.toml"),
        cfg_root.join("opencode").join("AGENTS.md"),
    ] {
        let s = expected_file.to_string_lossy().into_owned();
        assert!(
            plan.planned_files.contains(&s),
            "expected '{s}' in planned_files: {:?}",
            plan.planned_files
        );
    }

    // CRITICAL: ZERO filesystem mutations occurred!
    assert!(!vault.exists());
    assert!(!home.join(".agents").exists());
    assert!(!home.join(".claude").join("settings.json").exists());
    assert!(!home.join(".claude").join("CLAUDE.md").exists());
    assert!(!home.join(".cursor").join("hooks.json").exists());
    assert!(!home.join(".copilot").join("hooks").exists());
    assert!(!home.join(".roo").join("rules").exists());
    assert!(!cfg_root.join("kalki").join("policy.toml").exists());

    // 2. Explicit requested targets + existing vault config -> vault_would_create == false
    fs::create_dir_all(vault.join(".latch")).unwrap();
    fs::write(
        vault.join(".latch").join("config.toml"),
        "auto_adopt = true\n",
    )
    .unwrap();

    let explicit = preview_wiring(
        &env,
        &vault,
        &[HarnessId::Antigravity, HarnessId::RooCode],
        &bin,
    )
    .unwrap();
    assert!(!explicit.vault_would_create);
    assert_eq!(
        explicit.planned_harnesses,
        vec![HarnessId::Antigravity, HarnessId::RooCode]
    );
    assert!(
        explicit.planned_files.contains(
            &home
                .join(".gemini")
                .join("config")
                .join("hooks.json")
                .to_string_lossy()
                .into_owned()
        )
    );
    assert!(
        explicit.planned_files.contains(
            &home
                .join(".roo")
                .join("rules")
                .join("memolatch.md")
                .to_string_lossy()
                .into_owned()
        )
    );
    assert!(!home.join(".gemini").exists());
    assert!(!home.join(".roo").join("rules").exists());
}

#[test]
fn doctor_checks_path_visibility_and_claude_codex_memory_coexistence() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let vault = home.join(".memolatch");
    let empty_dir = tmp.path().join("empty-bin");
    fs::create_dir_all(&vault).unwrap();
    fs::create_dir_all(&empty_dir).unwrap();
    fs::create_dir_all(home.join(".claude")).unwrap();
    fs::create_dir_all(home.join(".codex")).unwrap();

    let native_bin_name = if cfg!(windows) {
        "memolatch.exe"
    } else {
        "memolatch"
    };
    let install_bin_dir = if cfg!(windows) {
        home.join("AppData")
            .join("Local")
            .join("memolatch")
            .join("bin")
    } else {
        home.join(".local").join("bin")
    };
    fs::create_dir_all(&install_bin_dir).unwrap();

    // Put a differently-named executable inside `empty_dir` and point `binary_path` at it:
    // doctor must NEVER return a false Pass from directory membership alone.
    let other_bin = create_fake_binary(&empty_dir, "harness_wiring-test-bin");
    let joined_path = std::env::join_paths([&empty_dir, &install_bin_dir])
        .unwrap()
        .to_string_lossy()
        .into_owned();

    // 1. Native host PATH contains empty install dir + differently-named binary -> Warn (never Fail!)
    let mut env = OsEnv::for_test(home.clone());
    env.path_env = Some(joined_path);
    env.binary_path = Some(other_bin);

    let checks = check_coexistence_and_harnesses(&env, &vault);
    let path_chk = checks
        .iter()
        .find(|c| c.id == "env.path_visibility")
        .unwrap();
    assert_eq!(path_chk.status, DoctorStatus::Warn);
    let expected_remediation_hint = if cfg!(windows) {
        "%LOCALAPPDATA%\\memolatch\\bin"
    } else {
        ".local/bin"
    };
    assert!(
        path_chk
            .remediation
            .as_deref()
            .unwrap()
            .contains(expected_remediation_hint)
    );

    // Claude settings absent/default & Codex without memories/ -> Pass (never Fail!)
    let claude_mem = checks
        .iter()
        .find(|c| c.id == "coexistence.claude_auto_memory")
        .unwrap();
    assert_eq!(claude_mem.status, DoctorStatus::Pass);

    let codex_mem = checks
        .iter()
        .find(|c| c.id == "coexistence.codex_memory")
        .unwrap();
    assert_eq!(codex_mem.status, DoctorStatus::Pass);

    // 2. Placing an actual `memolatch` / `memolatch.exe` inside a PATH dir makes env.path_visibility Pass
    create_fake_binary(&install_bin_dir, native_bin_name);
    let checks_on_path = check_coexistence_and_harnesses(&env, &vault);
    assert_eq!(
        checks_on_path
            .iter()
            .find(|c| c.id == "env.path_visibility")
            .unwrap()
            .status,
        DoctorStatus::Pass
    );

    // 3. Claude MEMORY.md and Codex memories/ trigger gentle coexistence Warn (never Fail!)
    let claude_mem_dir = home
        .join(".claude")
        .join("projects")
        .join("demo-repo")
        .join("memory");
    fs::create_dir_all(&claude_mem_dir).unwrap();
    fs::write(claude_mem_dir.join("MEMORY.md"), "# Auto Memory\n").unwrap();
    fs::write(
        home.join(".claude").join("settings.json"),
        "{\"model\": \"claude-opus-4-6\"}\n",
    )
    .unwrap();
    fs::create_dir_all(home.join(".codex").join("memories")).unwrap();

    let checks_coexist = check_coexistence_and_harnesses(&env, &vault);
    let claude_warn = checks_coexist
        .iter()
        .find(|c| c.id == "coexistence.claude_auto_memory")
        .unwrap();
    assert_eq!(claude_warn.status, DoctorStatus::Warn);
    assert!(claude_warn.message.contains("MEMORY.md"));

    let codex_warn = checks_coexist
        .iter()
        .find(|c| c.id == "coexistence.codex_memory")
        .unwrap();
    assert_eq!(codex_warn.status, DoctorStatus::Warn);
    assert!(codex_warn.message.contains("memories"));

    // 4. Setting autoMemoryEnabled: false in ~/.claude/settings.json transitions Claude check to Pass
    fs::write(
        home.join(".claude").join("settings.json"),
        "{\"autoMemoryEnabled\": false}\n",
    )
    .unwrap();
    let checks_disabled = check_coexistence_and_harnesses(&env, &vault);
    assert_eq!(
        checks_disabled
            .iter()
            .find(|c| c.id == "coexistence.claude_auto_memory")
            .unwrap()
            .status,
        DoctorStatus::Pass
    );

    // 5. Simulated Windows PATH visibility check uses `;` separator and requires actual memolatch.exe
    let local_app_data = home.join("WinAppData").join("Local");
    let win_bin_dir = local_app_data.join("memolatch").join("bin");
    fs::create_dir_all(&win_bin_dir).unwrap();
    let mut win_env = OsEnv::for_test(home);
    win_env.os = "windows".to_owned();
    win_env.local_app_data = Some(local_app_data);
    win_env.path_env = Some(format!("{};{}", empty_dir.display(), win_bin_dir.display()));

    // Empty %LOCALAPPDATA%\memolatch\bin on PATH without memolatch.exe -> Warn
    let win_missing = check_coexistence_and_harnesses(&win_env, &vault);
    let win_warn = win_missing
        .iter()
        .find(|c| c.id == "env.path_visibility")
        .unwrap();
    assert_eq!(win_warn.status, DoctorStatus::Warn);
    assert!(
        win_warn
            .remediation
            .as_deref()
            .unwrap()
            .contains("%LOCALAPPDATA%\\memolatch\\bin")
    );

    // Creating memolatch.exe inside %LOCALAPPDATA%\memolatch\bin -> Pass
    create_fake_binary(&win_bin_dir, "memolatch.exe");
    let win_present = check_coexistence_and_harnesses(&win_env, &vault);
    assert_eq!(
        win_present
            .iter()
            .find(|c| c.id == "env.path_visibility")
            .unwrap()
            .status,
        DoctorStatus::Pass
    );
}

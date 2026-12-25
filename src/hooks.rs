use crate::harness;
use crate::index::VaultIndex;
use crate::model::Lane;
use crate::paths;
use crate::vault;
use anyhow::Result;
use serde_json::{json, Value};
use std::io::{self, IsTerminal, Read};
use std::path::{Path, PathBuf};

/// Read optional JSON payload from stdin without blocking when stdin is an interactive TTY.
fn read_stdin_json() -> Value {
    if io::stdin().is_terminal() {
        return json!({});
    }
    let mut buf = String::new();
    if io::stdin().read_to_string(&mut buf).is_ok() && !buf.trim().is_empty() {
        serde_json::from_str(&buf).unwrap_or_else(|_| json!({}))
    } else {
        json!({})
    }
}

fn resolve_cwd_from_payload(payload: &Value) -> PathBuf {
    for key in ["cwd", "working_directory", "workingDirectory", "workspace", "repo"] {
        if let Some(s) = payload.get(key).and_then(|v| v.as_str()) {
            if !s.trim().is_empty() {
                return PathBuf::from(s);
            }
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

/// Format hook output according to harness-specific envelope conventions.
fn emit_context_envelope(harness_id: &str, event: &str, context_text: &str) -> Value {
    match harness_id.to_ascii_lowercase().as_str() {
        "claude" => json!({
            "hookSpecificOutput": {
                "hookEventName": event,
                "additionalContext": context_text
            }
        }),
        "antigravity" | "agy" => json!({
            "additionalContext": context_text,
            "source": "memolatch"
        }),
        _ => json!({
            "additionalContext": context_text,
            "harness": harness_id,
            "event": event
        }),
    }
}

pub fn handle_hook(vault_root: &Path, event: &str, harness_id: &str) -> Result<Value> {
    // Grok Build double-firing guard: if running under Grok Build while Claude hooks also exist,
    // skip duplicate `claude` hook invocations.
    if harness_id.eq_ignore_ascii_case("claude") && std::env::var("GROK_HOOK_EVENT").is_ok() {
        return Ok(json!({ "skipped": "grok_double_fire_guard" }));
    }

    let payload = read_stdin_json();
    let cwd = resolve_cwd_from_payload(&payload);
    let project = paths::resolve_project_slug(&cwd);
    let idx = VaultIndex::open(vault_root)?;
    let cfg = vault::load_config(vault_root)?;

    match event {
        "session-start" => {
            let adopted = harness::auto_adopt_new_harnesses(vault_root).unwrap_or_default();
            let brief = idx.build_context_brief(vault_root, Some(&project), cfg.max_context_chars)?;
            let mut env = emit_context_envelope(harness_id, "SessionStart", &brief);
            if !adopted.is_empty() {
                env["autoAdopted"] = json!(adopted);
            }
            Ok(env)
        }
        "pre-prompt" => {
            let prompt = payload
                .get("prompt")
                .or_else(|| payload.get("user_prompt"))
                .or_else(|| payload.get("userPrompt"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if prompt.trim().is_empty() {
                return Ok(json!({}));
            }
            let hits = idx.recall(prompt, "all", Some(&project), 5, false)?;
            if hits.is_empty() {
                return Ok(json!({}));
            }
            let mut snippet = String::from("# MemoLatch Targeted Recall\n");
            for h in hits {
                snippet.push_str(&format!(
                    "- [{}|{}|{}] {}\n",
                    h.record.scope,
                    h.record.lane.as_str(),
                    h.record.id,
                    h.record.text
                ));
            }
            Ok(emit_context_envelope(harness_id, "UserPromptSubmit", &snippet))
        }
        "post-tool" => {
            // Deterministic Lane-A capture for verifiable tool receipts (tests, builds, git).
            let tool_name = payload
                .get("tool_name")
                .or_else(|| payload.get("toolName"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let command = payload
                .get("tool_input")
                .and_then(|i| i.get("command").or_else(|| i.get("cmd")))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let output = payload
                .get("tool_response")
                .or_else(|| payload.get("toolOutput"))
                .map(|v| v.to_string())
                .unwrap_or_default();

            let is_verifiable = command.contains("cargo test")
                || command.contains("pytest")
                || command.contains("npm test")
                || command.contains("go test")
                || command.contains("git commit");

            if is_verifiable && !output.is_empty() {
                let receipt = format!(
                    "harness: {}\ntool: {}\ncommand: {}\n\n{}",
                    harness_id, tool_name, command, output
                );
                let ref_id = vault::write_inbox_ref(vault_root, "post-tool", &receipt)?;
                let mut anchors = Vec::new();
                if let Some(sha) = paths::read_git_head_sha(&cwd) {
                    anchors.push(sha);
                }
                let summary = format!("Verified tool run `{}` (raw output in `{}`)", command, ref_id);
                let _ = idx.save_memory(
                    vault_root,
                    Lane::Fact,
                    &project,
                    &summary,
                    Some(ref_id.clone()),
                    anchors,
                    None,
                );
                return Ok(json!({ "captured": true, "ref_id": ref_id }));
            }

            // Grok Build accepts additionalContext on PostToolUse
            if std::env::var("GROK_HOOK_EVENT").is_ok() {
                let brief =
                    idx.build_context_brief(vault_root, Some(&project), cfg.max_context_chars)?;
                return Ok(emit_context_envelope(harness_id, "PostToolUse", &brief));
            }

            Ok(json!({ "captured": false }))
        }
        "stop" => {
            // Handle Claude Code Stop race: prefer `last_assistant_message` if present.
            let msg = payload
                .get("last_assistant_message")
                .or_else(|| payload.get("lastAssistantMessage"))
                .or_else(|| payload.get("summary"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if !msg.trim().is_empty() {
                let receipt = format!("harness: {}\nproject: {}\n\n{}", harness_id, project, msg);
                let ref_id = vault::write_inbox_ref(vault_root, "turn-stop", &receipt)?;
                return Ok(json!({ "recorded": true, "ref_id": ref_id }));
            }
            Ok(json!({ "recorded": false }))
        }
        "pre-compact" => {
            let brief = idx.build_context_brief(vault_root, Some(&project), cfg.max_context_chars)?;
            Ok(emit_context_envelope(harness_id, "PreCompact", &brief))
        }
        _ => Ok(json!({ "ignored": event })),
    }
}

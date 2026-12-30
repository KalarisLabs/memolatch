//! Native coding-agent lifecycle hook normalizer, `GROK_HOOK_EVENT` /
//! `CURSOR_VERSION` double-fire guard, SQLite event idempotency dedup ring,
//! deterministic `inbox/` receipt capture, prompt-cache-safe context routing,
//! and harness-specific stdout JSON envelope emitter.

use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};

use serde_json::{Map, Value as JsonValue, json};

use crate::db::IndexDb;
use crate::error::{MemolatchError, Result};
use crate::git::{self, atomic_write_file, blake3_bytes};
use crate::harness::{self, OsEnv};
use crate::time;
use crate::types::{HarnessId, HookEvent, HookInput, HookOutput, Role, SourceSystem};
use crate::vault::{RecordEvidenceRequest, Vault};

/// Hard safety cap on hook stdin JSON payloads (4 MiB).
pub const MAX_HOOK_STDIN_BYTES: usize = 4 * 1024 * 1024;

/// Maximum bytes retained from a single tool output or transcript tail receipt.
const MAX_RECEIPT_TEXT_BYTES: usize = 16 * 1024;

/// Maximum tail bytes read from a harness transcript fallback file on `Stop`.
const MAX_TRANSCRIPT_TAIL_BYTES: u64 = 8 * 1024;

/// Parses and normalizes a dual-case (snake_case + camelCase) hook stdin JSON
/// payload with a strict [`MAX_HOOK_STDIN_BYTES`] (4 MiB) size bound.
///
/// Empty or whitespace-only stdin is accepted as [`HookInput::default()`].
pub fn parse_hook_input(raw_stdin: &str) -> Result<HookInput> {
    if raw_stdin.len() > MAX_HOOK_STDIN_BYTES {
        return Err(MemolatchError::InvalidInput(format!(
            "hook stdin payload ({} bytes) exceeds {MAX_HOOK_STDIN_BYTES}-byte limit",
            raw_stdin.len()
        )));
    }

    let trimmed = raw_stdin.trim();
    if trimmed.is_empty() {
        return Ok(HookInput::default());
    }

    let mut input: HookInput = serde_json::from_str(trimmed)
        .map_err(|err| MemolatchError::InvalidInput(format!("invalid hook stdin JSON: {err}")))?;

    normalize_hook_input(&mut input);
    Ok(input)
}

/// Dispatches a native coding-agent lifecycle hook deterministically with zero
/// LLM calls, enforcing the Grok Build & Cursor double-fire guard, SQLite dedup
/// ring, prompt-cache-safe L0/L1 context delivery, and sanitized `inbox/` capture.
pub fn handle_hook(
    vault: &Vault,
    env: &OsEnv,
    event: HookEvent,
    harness_id: HarnessId,
    raw_stdin: &str,
    binary_path: Option<&Path>,
) -> Result<HookOutput> {
    // 1. Cross-harness double/triple-fire guard (< 1 ms fast-path before SQLite I/O).
    // - Grok Build merges ~/.claude/settings.json + ~/.cursor/hooks.json + ~/.grok/hooks/*.json.
    // - Cursor Third-Party Imports merges ~/.claude/settings.json alongside ~/.cursor/hooks.json.
    if should_suppress_double_fire(env, harness_id, None) {
        return Ok(HookOutput {
            suppressed: true,
            ..HookOutput::default()
        });
    }

    let input = parse_hook_input(raw_stdin)?;
    if should_suppress_double_fire(env, harness_id, Some(&input)) {
        return Ok(HookOutput {
            suppressed: true,
            ..HookOutput::default()
        });
    }

    let cwd = resolve_effective_cwd(&input, env);
    let session_id = resolve_effective_session_id(&input, env);
    let orchestrator = resolve_effective_orchestrator(&input, env);
    let session_hash = compute_session_hash(harness_id, session_id.as_deref(), cwd.as_deref());

    match event {
        HookEvent::SessionStart => handle_session_start(
            vault,
            env,
            harness_id,
            cwd.as_deref(),
            &session_hash,
            binary_path,
        ),
        HookEvent::PrePrompt => {
            if harness_id == HarnessId::Antigravity {
                handle_antigravity_pre_invocation(vault, cwd.as_deref(), &session_hash)
            } else {
                // Keep LLM prompt prefix caches hot; avoid per-turn injection noise.
                Ok(HookOutput::default())
            }
        }
        HookEvent::PreInvocation => {
            handle_antigravity_pre_invocation(vault, cwd.as_deref(), &session_hash)
        }
        HookEvent::PostTool => handle_post_tool(
            vault,
            harness_id,
            &input,
            cwd.as_deref(),
            session_id.as_deref(),
            orchestrator.as_deref(),
            &session_hash,
        ),
        HookEvent::Stop => handle_stop(
            vault,
            env,
            harness_id,
            &input,
            cwd.as_deref(),
            session_id.as_deref(),
            orchestrator.as_deref(),
        ),
        HookEvent::PreCompact => {
            handle_pre_compact(vault, harness_id, cwd.as_deref(), &session_hash)
        }
    }
}

/// Formats a [`HookOutput`] into the exact JSON stdout envelope expected by
/// `harness` and `event`.
///
/// - Claude Code, Codex, Devin, Qwen Code, Factory Droid, Grok Build:
///   `{"hookSpecificOutput": {"hookEventName": "...", "additionalContext": "..."}}`
/// - Cursor CLI: `{"additional_context": "..."}` (snake_case)
/// - Copilot CLI, Antigravity, OpenCode, and other harnesses:
///   `{"additionalContext": "..."}`
/// - Suppressed or empty outputs always render as `"{}"`.
pub fn render_hook_stdout(
    harness_id: HarnessId,
    event: HookEvent,
    output: &HookOutput,
) -> Result<String> {
    if output.suppressed {
        return Ok("{}".to_owned());
    }

    let has_ctx = output
        .additional_context
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    let has_sys = output
        .system_message
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());

    if !has_ctx && !has_sys {
        return Ok("{}".to_owned());
    }

    let payload = match harness_id {
        HarnessId::ClaudeCode
        | HarnessId::Codex
        | HarnessId::Devin
        | HarnessId::QwenCode
        | HarnessId::FactoryDroid
        | HarnessId::GrokBuild => {
            let mut root = Map::new();
            if let Some(ctx) = output
                .additional_context
                .as_deref()
                .filter(|s| !s.trim().is_empty())
            {
                root.insert(
                    "hookSpecificOutput".to_owned(),
                    json!({
                        "hookEventName": native_hook_event_name(event),
                        "additionalContext": ctx,
                    }),
                );
            }
            if let Some(msg) = output
                .system_message
                .as_deref()
                .filter(|s| !s.trim().is_empty())
            {
                root.insert(
                    "systemMessage".to_owned(),
                    JsonValue::String(msg.to_owned()),
                );
            }
            JsonValue::Object(root)
        }
        HarnessId::Cursor => {
            let mut root = Map::new();
            if let Some(ctx) = output
                .additional_context
                .as_deref()
                .filter(|s| !s.trim().is_empty())
            {
                root.insert(
                    "additional_context".to_owned(),
                    JsonValue::String(ctx.to_owned()),
                );
            }
            if let Some(msg) = output
                .system_message
                .as_deref()
                .filter(|s| !s.trim().is_empty())
            {
                root.insert(
                    "system_message".to_owned(),
                    JsonValue::String(msg.to_owned()),
                );
            }
            JsonValue::Object(root)
        }
        HarnessId::Antigravity
        | HarnessId::CopilotCli
        | HarnessId::OpenCode
        | HarnessId::Windsurf
        | HarnessId::Kalki
        | HarnessId::DeepSeekHarness
        | HarnessId::OhMyPi
        | HarnessId::Cline
        | HarnessId::RooCode
        | HarnessId::Goose
        | HarnessId::Amp
        | HarnessId::Junie
        | HarnessId::OpenHands
        | HarnessId::T3Code
        | HarnessId::Paseo
        | HarnessId::Generic => {
            let mut root = Map::new();
            if let Some(ctx) = output
                .additional_context
                .as_deref()
                .filter(|s| !s.trim().is_empty())
            {
                root.insert(
                    "additionalContext".to_owned(),
                    JsonValue::String(ctx.to_owned()),
                );
            }
            if let Some(msg) = output
                .system_message
                .as_deref()
                .filter(|s| !s.trim().is_empty())
            {
                root.insert(
                    "systemMessage".to_owned(),
                    JsonValue::String(msg.to_owned()),
                );
            }
            JsonValue::Object(root)
        }
    };

    Ok(serde_json::to_string(&payload)?)
}

/// Zero-I/O live self-test invoked by `memolatch doctor` to verify dual-case
/// stdin normalization and stdout envelope rendering across all harness families.
pub fn self_test_envelopes() -> bool {
    // 1. Empty stdin parses cleanly to default HookInput.
    if parse_hook_input("   \n").is_err() {
        return false;
    }

    // 2. Snake-case Claude Code Stop payload with last_assistant_message.
    let claude_raw = r#"{"session_id":"s-1","cwd":"/tmp/demo","last_assistant_message":"done"}"#;
    let Ok(claude_in) = parse_hook_input(claude_raw) else {
        return false;
    };
    if claude_in.session_id.as_deref() != Some("s-1")
        || claude_in.last_assistant_message.as_deref() != Some("done")
    {
        return false;
    }

    // 3. CamelCase Grok / Antigravity PostToolUse payload.
    let camel_raw = r#"{"conversationId":"c-9","hookEventName":"PostToolUse","toolName":"Bash","toolUseId":"tu-1","toolInput":{"command":"cargo test"},"toolOutput":{"exitCode":0,"stdout":"ok"},"workspaceRoots":["/tmp/repo"],"subagentType":"worker"}"#;
    let Ok(camel_in) = parse_hook_input(camel_raw) else {
        return false;
    };
    if camel_in.session_id.as_deref() != Some("c-9")
        || camel_in.tool_name.as_deref() != Some("Bash")
        || camel_in.tool_use_id.as_deref() != Some("tu-1")
        || camel_in.subagent_type.as_deref() != Some("worker")
        || camel_in.cwd.as_deref() != Some(Path::new("/tmp/repo"))
    {
        return false;
    }

    // 4. Verify all 3 stdout envelope shapes + suppressed empty output.
    let sample = HookOutput {
        additional_context: Some("# MemoLatch Context\n- Rule".to_owned()),
        ..HookOutput::default()
    };

    let Ok(claude_out) =
        render_hook_stdout(HarnessId::ClaudeCode, HookEvent::SessionStart, &sample)
    else {
        return false;
    };
    let Ok(claude_json) = serde_json::from_str::<JsonValue>(&claude_out) else {
        return false;
    };
    if claude_json["hookSpecificOutput"]["hookEventName"] != "SessionStart"
        || claude_json["hookSpecificOutput"]["additionalContext"] != "# MemoLatch Context\n- Rule"
    {
        return false;
    }

    let Ok(cursor_out) = render_hook_stdout(HarnessId::Cursor, HookEvent::PreCompact, &sample)
    else {
        return false;
    };
    let Ok(cursor_json) = serde_json::from_str::<JsonValue>(&cursor_out) else {
        return false;
    };
    if cursor_json["additional_context"] != "# MemoLatch Context\n- Rule" {
        return false;
    }

    let Ok(agy_out) = render_hook_stdout(HarnessId::Antigravity, HookEvent::PreInvocation, &sample)
    else {
        return false;
    };
    let Ok(agy_json) = serde_json::from_str::<JsonValue>(&agy_out) else {
        return false;
    };
    if agy_json["additionalContext"] != "# MemoLatch Context\n- Rule" {
        return false;
    }

    let suppressed = HookOutput {
        suppressed: true,
        additional_context: Some("must not leak".to_owned()),
        ..HookOutput::default()
    };
    let Ok(sup_out) = render_hook_stdout(HarnessId::ClaudeCode, HookEvent::PostTool, &suppressed)
    else {
        return false;
    };
    sup_out == "{}"
}

// ---------------------------------------------------------------------------
// Per-event handlers
// ---------------------------------------------------------------------------

fn handle_session_start(
    vault: &Vault,
    env: &OsEnv,
    harness_id: HarnessId,
    cwd: Option<&Path>,
    session_hash: &str,
    binary_path: Option<&Path>,
) -> Result<HookOutput> {
    // Best-effort < 3 ms auto_adopt check; never fails a live agent session hook.
    if let Some(bin) = binary_path
        && vault.config().auto_adopt
    {
        let _ = harness::auto_adopt_new_harnesses(env, vault.root(), bin);
    }

    let bundle = vault.context(cwd, None)?;

    if harness_id == HarnessId::GrokBuild {
        // Grok Build TUI discards SessionStart additionalContext; stage a pending
        // marker and clear any prior delivered marker so PostToolUse delivers
        // the L0/L1 brief once on the first tool call.
        let delivered_path = session_delivered_marker_path(vault.root(), session_hash);
        let _ = fs::remove_file(&delivered_path);
        let pending_path = grok_pending_marker_path(vault.root(), session_hash);
        let _ = atomic_write_file(&pending_path, b"pending\n");
    } else if harness_id == HarnessId::Antigravity {
        // Mark delivered so a subsequent PreInvocation in the same session stays cache-warm.
        let delivered_path = session_delivered_marker_path(vault.root(), session_hash);
        let _ = atomic_write_file(&delivered_path, b"delivered\n");
    }

    Ok(HookOutput {
        additional_context: Some(bundle.rendered_markdown),
        ..HookOutput::default()
    })
}

fn handle_antigravity_pre_invocation(
    vault: &Vault,
    cwd: Option<&Path>,
    session_hash: &str,
) -> Result<HookOutput> {
    let delivered_path = session_delivered_marker_path(vault.root(), session_hash);
    if delivered_path.is_file() {
        return Ok(HookOutput::default());
    }

    let bundle = vault.context(cwd, None)?;
    let _ = atomic_write_file(&delivered_path, b"delivered\n");

    Ok(HookOutput {
        additional_context: Some(bundle.rendered_markdown),
        ..HookOutput::default()
    })
}

fn handle_post_tool(
    vault: &Vault,
    harness_id: HarnessId,
    input: &HookInput,
    cwd: Option<&Path>,
    session_id: Option<&str>,
    orchestrator: Option<&str>,
    session_hash: &str,
) -> Result<HookOutput> {
    let pending_path = grok_pending_marker_path(vault.root(), session_hash);
    let delivered_path = session_delivered_marker_path(vault.root(), session_hash);
    let needs_grok_brief =
        harness_id == HarnessId::GrokBuild && (pending_path.is_file() || !delivered_path.is_file());
    let classified = classify_deterministic_tool_receipt(input);

    // Fast-path no-op: non-capturing tools (Read/Glob/Grep/etc.) that do not
    // require Grok deferred delivery return immediately with zero SQLite I/O.
    if !needs_grok_brief && classified.is_none() {
        return Ok(HookOutput::default());
    }

    let fingerprint = post_tool_fingerprint_at(input, time::now_utc_ms());
    let dedup_key = compute_dedup_key(harness_id, session_id, HookEvent::PostTool, &fingerprint);
    if is_duplicate_hook_event(vault, &dedup_key)? {
        return Ok(HookOutput {
            suppressed: true,
            ..HookOutput::default()
        });
    }

    let mut output = HookOutput::default();

    // Grok Build deferred L0/L1 brief delivery (once per session / compaction).
    if needs_grok_brief {
        let _ = fs::remove_file(&pending_path);
        let _ = atomic_write_file(&delivered_path, b"delivered\n");
        let bundle = vault.context(cwd, None)?;
        output.additional_context = Some(bundle.rendered_markdown);
    }

    // Deterministic capture of git / test / build tool receipts into immutable inbox/.
    if let Some((source_system, command)) = classified {
        let exit_code = extract_exit_code(input.tool_response.as_ref());
        let project_id = cwd
            .and_then(|dir| git::resolve_project(dir).ok())
            .map(|p| p.project_id);
        let raw_content = format_tool_receipt_payload(
            input.tool_name.as_deref(),
            &command,
            exit_code,
            input.subagent_type.as_deref(),
            input.tool_response.as_ref(),
        );

        let req = RecordEvidenceRequest {
            role: Role::Tool,
            source_system,
            project_id,
            actor_harness: Some(harness_id.as_str().to_owned()),
            orchestrator: orchestrator.map(str::to_owned),
            session_id: session_id.map(str::to_owned),
            command: Some(command),
            exit_code,
            raw_content,
        };

        match vault.record_evidence(req) {
            Ok(ev) => {
                output.recorded_ref_id = Some(ev.ref_id);
            }
            Err(MemolatchError::SanitizeBlocked { .. }) => {
                // Non-blocking: vault already recorded `security_blocked` in audit_ledger.
                output.system_message =
                    Some("MemoLatch blocked unsafe tool output from entering inbox/.".to_owned());
            }
            Err(err) => return Err(err),
        }
    }

    Ok(output)
}

fn handle_stop(
    vault: &Vault,
    env: &OsEnv,
    harness_id: HarnessId,
    input: &HookInput,
    cwd: Option<&Path>,
    session_id: Option<&str>,
    orchestrator: Option<&str>,
) -> Result<HookOutput> {
    let summary_text = extract_stop_summary(input, env);
    let project = cwd.and_then(|dir| git::resolve_project(dir).ok());
    let head_sha = project
        .as_ref()
        .and_then(|p| p.worktree_head_sha.as_deref());

    let fingerprint = build_stop_fingerprint(input, summary_text.as_deref(), cwd, head_sha);
    let dedup_key = compute_dedup_key(harness_id, session_id, HookEvent::Stop, &fingerprint);
    if is_duplicate_hook_event(vault, &dedup_key)? {
        return Ok(HookOutput {
            suppressed: true,
            ..HookOutput::default()
        });
    }

    let mut output = HookOutput::default();

    if let Some(text) = summary_text {
        let mut raw_content = String::new();
        if let Some(sub) = input.subagent_type.as_deref().filter(|s| !s.is_empty()) {
            raw_content.push_str("[subagent: ");
            raw_content.push_str(sub);
            raw_content.push_str("]\n");
        }
        raw_content.push_str(&truncate_utf8(&text, MAX_RECEIPT_TEXT_BYTES));

        let req = RecordEvidenceRequest {
            role: Role::Assistant,
            source_system: SourceSystem::Hook,
            project_id: project.as_ref().map(|p| p.project_id.clone()),
            actor_harness: Some(harness_id.as_str().to_owned()),
            orchestrator: orchestrator.map(str::to_owned),
            session_id: session_id.map(str::to_owned),
            command: None,
            exit_code: None,
            raw_content,
        };

        match vault.record_evidence(req) {
            Ok(ev) => {
                output.recorded_ref_id = Some(ev.ref_id);
            }
            Err(MemolatchError::SanitizeBlocked { .. }) => {
                output.system_message =
                    Some("MemoLatch blocked unsafe stop summary from entering inbox/.".to_owned());
            }
            Err(err) => return Err(err),
        }
    }

    // Non-destructive git HEAD observation (preserves worktree-scoped freshness
    // without mutating other branches' SQLite facts).
    if let Some(ref proj) = project
        && let Some(ref sha) = proj.worktree_head_sha
    {
        let _head_changed = observe_worktree_head_change(vault.root(), &proj.project_id, sha);
    }

    Ok(output)
}

fn handle_pre_compact(
    vault: &Vault,
    harness_id: HarnessId,
    cwd: Option<&Path>,
    session_hash: &str,
) -> Result<HookOutput> {
    // Reset session delivery marker so post-compaction invocations re-arm cleanly.
    let delivered_path = session_delivered_marker_path(vault.root(), session_hash);
    let _ = fs::remove_file(&delivered_path);

    if harness_id == HarnessId::GrokBuild {
        let pending_path = grok_pending_marker_path(vault.root(), session_hash);
        let _ = atomic_write_file(&pending_path, b"pending\n");
    }

    let bundle = vault.context(cwd, None)?;
    Ok(HookOutput {
        additional_context: Some(bundle.rendered_markdown),
        ..HookOutput::default()
    })
}

// ---------------------------------------------------------------------------
// Internal normalization, guard, dedup & extraction helpers
// ---------------------------------------------------------------------------

fn should_suppress_double_fire(
    env: &OsEnv,
    harness_id: HarnessId,
    input: Option<&HookInput>,
) -> bool {
    let has_grok_event = env
        .grok_hook_event
        .as_deref()
        .is_some_and(|v| !v.trim().is_empty());
    if has_grok_event
        && matches!(harness_id, HarnessId::ClaudeCode | HarnessId::Cursor)
        && (env
            .grok_dir()
            .join("hooks")
            .join("memolatch.json")
            .is_file()
            || env
                .home
                .join(".grok")
                .join("hooks")
                .join("memolatch.json")
                .is_file())
    {
        return true;
    }

    if harness_id != HarnessId::ClaudeCode {
        return false;
    }

    // Stdin `cursor_version` / `cursorVersion` unambiguously indicates a Cursor
    // hook invocation (standalone `claude` CLI never emits it), even when
    // Cursor's host process inherits `TERM_PROGRAM`.
    let stdin_has_cursor_version =
        input.is_some_and(|inp| extra_str(inp, &["cursor_version", "cursorVersion"]).is_some());

    // Env `CURSOR_VERSION` alone suppresses only outside interactive integrated
    // terminals (where `TERM_PROGRAM`, e.g., `vscode`, indicates a user-launched
    // standalone `claude` CLI inheriting Cursor's environment).
    let env_has_cursor_version = env
        .cursor_version
        .as_deref()
        .is_some_and(|v| !v.trim().is_empty());
    let in_interactive_terminal = env
        .term_program
        .as_deref()
        .is_some_and(|v| !v.trim().is_empty());

    let cursor_triggered =
        stdin_has_cursor_version || (env_has_cursor_version && !in_interactive_terminal);

    cursor_triggered
        && harness::file_contains_memolatch_hook(&env.home.join(".cursor").join("hooks.json"))
}

fn normalize_hook_input(input: &mut HookInput) {
    if input.cwd.is_none() {
        if let Some(first) = input.workspace_roots.first() {
            input.cwd = Some(first.clone());
        } else if let Some(path) = extra_str(
            input,
            &[
                "working_directory",
                "workingDirectory",
                "workspaceFolder",
                "workspace_folder",
                "repo_path",
                "repoPath",
            ],
        ) {
            input.cwd = Some(PathBuf::from(path));
        }
    }

    if input.session_id.is_none()
        && let Some(sid) = extra_str(
            input,
            &[
                "thread_id",
                "threadId",
                "run_id",
                "runId",
                "task_id",
                "taskId",
            ],
        )
    {
        input.session_id = Some(sid.to_owned());
    }

    if input.tool_name.is_none()
        && let Some(tool) = extra_str(input, &["tool"])
    {
        input.tool_name = Some(tool.to_owned());
    }

    if input.prompt.is_none()
        && let Some(prompt) = extra_str(input, &["text", "input"])
    {
        input.prompt = Some(prompt.to_owned());
    }

    if input.last_assistant_message.is_none()
        && let Some(msg) = extra_str(
            input,
            &[
                "assistant_message",
                "assistantMessage",
                "message",
                "notification",
                "summary",
                "response",
            ],
        )
    {
        input.last_assistant_message = Some(msg.to_owned());
    }
}

fn extra_str<'a>(input: &'a HookInput, keys: &[&str]) -> Option<&'a str> {
    for key in keys {
        if let Some(val) = input.extra.get(*key).and_then(JsonValue::as_str) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

fn resolve_effective_cwd(input: &HookInput, env: &OsEnv) -> Option<PathBuf> {
    let candidate = input
        .cwd
        .clone()
        .or_else(|| input.workspace_roots.first().cloned())
        .or_else(|| env.claude_project_dir.clone())?;
    if is_unsafe_raw_path(&candidate) {
        return None;
    }
    if candidate.exists() {
        Some(candidate)
    } else {
        None
    }
}

fn is_unsafe_raw_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    raw.is_empty()
        || raw.contains('\0')
        || raw.starts_with("\\\\")
        || raw.starts_with("//")
        || raw.starts_with("\\??\\")
}

fn resolve_effective_session_id(input: &HookInput, env: &OsEnv) -> Option<String> {
    input
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            env.paseo_agent_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        })
}

fn resolve_effective_orchestrator(input: &HookInput, env: &OsEnv) -> Option<String> {
    if let Some(orch) = env.active_orchestrator() {
        return Some(orch.to_owned());
    }
    input
        .subagent_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|sub| format!("subagent:{sub}"))
}

fn compute_session_hash(
    harness_id: HarnessId,
    session_id: Option<&str>,
    cwd: Option<&Path>,
) -> String {
    let material = if let Some(sid) = session_id {
        format!("{}|sid:{sid}", harness_id.as_str())
    } else {
        let cwd_str = cwd.map_or_else(String::new, |p| p.to_string_lossy().into_owned());
        format!("{}|cwd:{cwd_str}", harness_id.as_str())
    };
    blake3_bytes(material.as_bytes()).chars().take(16).collect()
}

fn grok_pending_marker_path(vault_root: &Path, session_hash: &str) -> PathBuf {
    vault_root
        .join(".latch")
        .join(format!("grok-pending-{session_hash}"))
}

fn session_delivered_marker_path(vault_root: &Path, session_hash: &str) -> PathBuf {
    vault_root
        .join(".latch")
        .join(format!("session-delivered-{session_hash}"))
}

fn compute_dedup_key(
    harness_id: HarnessId,
    session_id: Option<&str>,
    event: HookEvent,
    fingerprint: &str,
) -> String {
    let sid = session_id.unwrap_or("anon");
    let material = format!(
        "{}|{sid}|{}|{fingerprint}",
        harness_id.as_str(),
        event.as_str()
    );
    blake3_bytes(material.as_bytes())
}

fn is_duplicate_hook_event(vault: &Vault, dedup_key: &str) -> Result<bool> {
    let mut db = IndexDb::open_read_write(&vault.db_path())?;
    db.check_and_record_dedup(dedup_key, time::now_utc_ms())
}

/// Computes the deterministic `PostTool` deduplication fingerprint at `now_ms`.
///
/// When `tool_use_id` is present, deduplicates strictly by exact `tool_use_id`.
/// When `tool_use_id` is absent, buckets by a coarse 5-second UTC epoch window
/// (`now_unix_secs / 5`) so concurrent/dual-fired hooks within the same turn
/// deduplicate while identical commands run in later turns are still captured.
pub fn post_tool_fingerprint_at(input: &HookInput, now_ms: i64) -> String {
    if let Some(ref tool_use_id) = input.tool_use_id
        && !tool_use_id.trim().is_empty()
    {
        return format!("tool_use:{}", tool_use_id.trim());
    }

    let bucket = now_ms.div_euclid(5_000);
    let tool = input.tool_name.as_deref().unwrap_or("");
    let in_str = input
        .tool_input
        .as_ref()
        .map_or_else(String::new, JsonValue::to_string);
    let out_str = input
        .tool_response
        .as_ref()
        .map_or_else(String::new, JsonValue::to_string);
    let combined = format!("{tool}|{in_str}|{out_str}|b:{bucket}");
    format!("tool_hash:{bucket}:{}", blake3_bytes(combined.as_bytes()))
}

fn build_stop_fingerprint(
    input: &HookInput,
    summary_text: Option<&str>,
    cwd: Option<&Path>,
    head_sha: Option<&str>,
) -> String {
    if let Some(turn_id) = input
        .tool_use_id
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        return format!("turn:{}", turn_id.trim());
    }
    if let Some(turn_id) = extra_str(input, &["turn_id", "turnId", "message_id", "messageId"]) {
        return format!("turn:{turn_id}");
    }
    if let Some(text) = summary_text {
        return format!("msg:{}", blake3_bytes(text.as_bytes()));
    }
    let cwd_str = cwd.map_or_else(String::new, |p| p.to_string_lossy().into_owned());
    let sha = head_sha.unwrap_or("");
    format!(
        "empty:{}",
        blake3_bytes(format!("{cwd_str}|{sha}").as_bytes())
    )
}

fn classify_deterministic_tool_receipt(input: &HookInput) -> Option<(SourceSystem, String)> {
    const TEST_PATTERNS: &[&str] = &[
        "cargo test",
        "cargo nextest",
        "pytest",
        "vitest",
        "jest",
        "go test",
        "npm test",
        "npm run test",
        "pnpm test",
        "yarn test",
        "bun test",
        "ctest",
        "rspec",
        "phpunit",
        "mvn test",
        "gradle test",
        "dotnet test",
    ];
    const GIT_PATTERNS: &[&str] = &[
        "git commit",
        "git merge",
        "git rebase",
        "git checkout",
        "git switch",
        "git reset",
        "git cherry-pick",
        "git pull",
        "git push",
    ];
    const BUILD_PATTERNS: &[&str] = &[
        "cargo build",
        "cargo check",
        "cargo clippy",
        "npm run build",
        "pnpm build",
        "yarn build",
        "tsc",
        "go build",
        "make",
        "cmake",
        "ruff",
        "eslint",
        "mypy",
        "rustc",
    ];

    let command = extract_shell_command(input)?;
    let lower = command.to_ascii_lowercase();

    if TEST_PATTERNS.iter().any(|pat| lower.contains(pat)) {
        return Some((SourceSystem::TestRunner, command));
    }
    if GIT_PATTERNS.iter().any(|pat| lower.contains(pat)) {
        return Some((SourceSystem::Git, command));
    }
    if BUILD_PATTERNS.iter().any(|pat| lower.contains(pat)) {
        return Some((SourceSystem::Shell, command));
    }

    None
}

fn extract_shell_command(input: &HookInput) -> Option<String> {
    let is_shell_tool = input.tool_name.as_deref().is_none_or(|name| {
        let lower = name.trim().to_ascii_lowercase();
        matches!(
            lower.as_str(),
            "bash"
                | "shell"
                | "run_command"
                | "run_shell_command"
                | "execute_command"
                | "exec"
                | "terminal"
                | "cmd"
                | "powershell"
        ) || lower.contains("bash")
            || lower.contains("shell")
            || lower.contains("command")
            || lower.contains("terminal")
    });
    if !is_shell_tool {
        return None;
    }

    let tool_input = input.tool_input.as_ref()?;
    match tool_input {
        JsonValue::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else if trimmed.starts_with('{')
                && let Ok(JsonValue::Object(map)) = serde_json::from_str::<JsonValue>(trimmed)
                && let Some(cmd) = extract_command_from_object(&map)
            {
                Some(cmd)
            } else {
                Some(trimmed.to_owned())
            }
        }
        JsonValue::Object(map) => extract_command_from_object(map),
        _ => None,
    }
}

fn extract_command_from_object(map: &Map<String, JsonValue>) -> Option<String> {
    for key in ["command", "cmd", "CommandLine", "command_line", "script"] {
        if let Some(val) = map.get(key).and_then(JsonValue::as_str) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

fn extract_exit_code(tool_response: Option<&JsonValue>) -> Option<i32> {
    let obj = tool_response?.as_object()?;
    for key in [
        "exit_code",
        "exitCode",
        "return_code",
        "returnCode",
        "status",
    ] {
        if let Some(n) = obj.get(key).and_then(JsonValue::as_i64)
            && let Ok(code) = i32::try_from(n)
        {
            return Some(code);
        }
    }
    None
}

fn format_tool_receipt_payload(
    tool_name: Option<&str>,
    command: &str,
    exit_code: Option<i32>,
    subagent_type: Option<&str>,
    tool_response: Option<&JsonValue>,
) -> String {
    let mut out = String::new();
    if let Some(tool) = tool_name {
        out.push_str("tool: ");
        out.push_str(tool);
        out.push('\n');
    }
    out.push_str("command: ");
    out.push_str(command);
    out.push('\n');
    if let Some(code) = exit_code {
        let _ = writeln!(out, "exit_code: {code}");
    }
    if let Some(sub) = subagent_type.filter(|s| !s.is_empty()) {
        out.push_str("subagent_type: ");
        out.push_str(sub);
        out.push('\n');
    }

    if let Some(resp) = tool_response {
        let body = extract_response_text(resp);
        if !body.is_empty() {
            out.push_str("\noutput:\n");
            out.push_str(&truncate_utf8(&body, MAX_RECEIPT_TEXT_BYTES));
        }
    }
    out
}

fn extract_response_text(resp: &JsonValue) -> String {
    match resp {
        JsonValue::String(s) => s.trim().to_owned(),
        JsonValue::Object(map) => {
            let mut parts: Vec<String> = Vec::new();
            for key in [
                "stdout",
                "output",
                "content",
                "text",
                "textResultForLlm",
                "text_result_for_llm",
                "stderr",
                "error",
            ] {
                if let Some(val) = map.get(key).and_then(JsonValue::as_str) {
                    let trimmed = val.trim();
                    if !trimmed.is_empty() && !parts.iter().any(|existing| existing == trimmed) {
                        parts.push(trimmed.to_owned());
                    }
                }
            }
            if parts.is_empty() {
                resp.to_string()
            } else {
                parts.join("\n")
            }
        }
        other => other.to_string(),
    }
}

fn extract_stop_summary(input: &HookInput, env: &OsEnv) -> Option<String> {
    // Prefer `last_assistant_message` FIRST to eliminate Claude Code's #5790
    // transcript flush race condition.
    if let Some(msg) = input
        .last_assistant_message
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(msg.to_owned());
    }

    if let Some(ref path) = input.transcript_path
        && let Some(allowed) = resolve_allowed_transcript_path(path, env)
        && let Some(tail) = read_bounded_tail_utf8(&allowed, MAX_TRANSCRIPT_TAIL_BYTES)
    {
        let trimmed = tail.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }

    None
}

fn resolve_allowed_transcript_path(candidate: &Path, env: &OsEnv) -> Option<PathBuf> {
    // Reject Windows UNC/device prefixes (`\\`, `//`, `\??\`) and NUL bytes
    // BEFORE any `exists()` or `canonicalize()` call to prevent SMB/NTLMv2 leaks.
    if is_unsafe_raw_path(candidate) {
        return None;
    }
    if candidate
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return None;
    }
    if !is_allowed_transcript_filename(candidate) {
        return None;
    }

    let canonical = fs::canonicalize(candidate).ok()?;
    if !is_allowed_transcript_filename(&canonical) {
        return None;
    }
    if !fs::metadata(&canonical).ok()?.is_file() {
        return None;
    }
    if has_sensitive_path_component(&canonical) {
        return None;
    }

    let canon_home = fs::canonicalize(&env.home).ok();
    let mut allowed_roots = vec![
        env.home.join(".claude"),
        env.home.join(".codex"),
        env.home.join(".gemini"),
        env.home.join(".cursor"),
        env.home.join(".grok"),
        env.home.join(".factory"),
        env.home.join(".devin"),
        env.config_root().join("devin"),
        env.xdg_config_home.join("devin"),
        env.home.join(".qwen"),
        env.home.join(".copilot"),
        env.copilot_dir(),
        env.home.join(".omp"),
        env.omp_agent_dir(),
        env.home.join(".cline"),
        env.home.join(".roo"),
        env.home.join("Documents").join("Cline"),
        env.goose_dir(),
        env.xdg_config_home.join("goose"),
        env.opencode_dir(),
        env.xdg_config_home.join("opencode"),
        env.dsh_dir(),
        env.paseo_dir(),
        env.home.join(".t3"),
        env.home.join(".openhands"),
        env.grok_dir(),
    ];
    allowed_roots.extend(env.claude_config_dirs());
    allowed_roots.extend(env.codex_homes());

    for root in allowed_roots {
        if is_unsafe_raw_path(&root) {
            continue;
        }
        if let Ok(canon_root) = fs::canonicalize(&root)
            && canon_root.parent().is_some()
            && canon_home.as_ref().is_none_or(|h| h != &canon_root)
            && !has_sensitive_path_component(&canon_root)
            && canonical != canon_root
            && canonical.starts_with(&canon_root)
        {
            return Some(canonical);
        }
    }

    None
}

fn is_allowed_transcript_filename(path: &Path) -> bool {
    const DENIED_EXACT: &[&str] = &["hosts.json", "config.toml", "settings.json", "mcp.json"];
    const DENIED_SUBSTRINGS: &[&str] = &[
        "auth", "cred", "secret", "token", "oauth", ".env", ".pem", ".key",
    ];

    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    let ext_lower = ext.to_ascii_lowercase();
    if !matches!(ext_lower.as_str(), "jsonl" | "json" | "md" | "txt" | "log") {
        return false;
    }

    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = file_name.to_ascii_lowercase();
    if DENIED_EXACT.contains(&lower.as_str()) {
        return false;
    }

    !DENIED_SUBSTRINGS.iter().any(|pat| lower.contains(pat))
}

fn has_sensitive_path_component(path: &Path) -> bool {
    let mut prev_is_config = false;
    for comp in path.components() {
        let Component::Normal(os_name) = comp else {
            prev_is_config = false;
            continue;
        };
        let lower = os_name.to_string_lossy().to_ascii_lowercase();
        if matches!(lower.as_str(), ".ssh" | ".aws" | ".gnupg" | ".kube") {
            return true;
        }
        if prev_is_config && lower == "gcloud" {
            return true;
        }
        prev_is_config = matches!(lower.as_str(), ".config" | "config");
    }
    false
}

fn read_bounded_tail_utf8(path: &Path, max_bytes: u64) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let len = meta.len();
    if len == 0 {
        return None;
    }
    let start = len.saturating_sub(max_bytes);
    if start > 0 {
        file.seek(SeekFrom::Start(start)).ok()?;
    }
    let mut buf = Vec::new();
    file.take(max_bytes).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn observe_worktree_head_change(vault_root: &Path, project_id: &str, head_sha: &str) -> bool {
    let safe_pid: String = project_id
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(24)
        .collect();
    if safe_pid.is_empty() {
        return false;
    }
    let marker = vault_root
        .join(".latch")
        .join(format!("last-head-{safe_pid}"));
    let prev = fs::read_to_string(&marker).ok();
    let changed = prev
        .as_deref()
        .map(str::trim)
        .is_some_and(|p| p != head_sha);
    if prev.as_deref().map(str::trim) != Some(head_sha) {
        let _ = atomic_write_file(&marker, format!("{head_sha}\n").as_bytes());
    }
    changed
}

fn truncate_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = text[..end].to_owned();
    out.push_str("\n...[truncated]");
    out
}

const fn native_hook_event_name(event: HookEvent) -> &'static str {
    match event {
        HookEvent::SessionStart => "SessionStart",
        HookEvent::PrePrompt => "UserPromptSubmit",
        HookEvent::PreInvocation => "PreInvocation",
        HookEvent::PostTool => "PostToolUse",
        HookEvent::Stop => "Stop",
        HookEvent::PreCompact => "PreCompact",
    }
}

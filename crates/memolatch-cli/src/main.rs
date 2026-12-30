#![forbid(unsafe_code)]

use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, ExitCode};
use std::str::FromStr;

use clap::{Args, Parser, Subcommand};
use memolatch_core::db::IndexDb;
use memolatch_core::error::{MemolatchError, Result};
use memolatch_core::git;
use memolatch_core::harness::{self, OsEnv};
use memolatch_core::hooks;
use memolatch_core::sanitize;
use memolatch_core::types::{
    DoctorCheck, DoctorReport, DoctorStatus, EntryKind, FileAnchor, Freshness, HarnessId,
    HookEvent, Lane, RecallQuery, Role, Scope, SourceSystem,
};
use memolatch_core::vault::{self, SaveRequest, Vault};

/// Self-learning, local-first memory for coding agents (zero-LLM Obsidian-style vault).
#[derive(Debug, Parser)]
#[command(name = "memolatch", version, about)]
struct Cli {
    /// Override vault root directory (defaults to $MEMOLATCH_VAULT or ~/.memolatch).
    #[arg(long, global = true, value_name = "PATH")]
    vault: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Initialize the local Obsidian-ready vault, universal skill, and detected agents.
    Init(InitArgs),
    /// Wire or re-wire installed coding agents and orchestrator profiles.
    Connect(ConnectArgs),
    /// Emit a deterministic, prompt-cache-safe L0/L1 context brief.
    Context(ContextArgs),
    /// Strictly read-only multi-signal recall with worktree freshness evaluation.
    Recall(RecallArgs),
    /// Sanitize, evidence-gate, and persist a memory entry to Markdown and SQLite.
    Save(SaveArgs),
    /// Confirm a Lane C advisory note (promotes to Lesson at >= 2 confirmations or human confirm).
    Confirm(ConfirmArgs),
    /// Append a new revision and mark a prior entry superseded with explicit lineage.
    Supersede(SupersedeArgs),
    /// Inspect an immutable raw L0 evidence receipt stored in inbox/.
    ReadRef(ReadRefArgs),
    /// Deterministically mark affected Lane A facts and lineage dependents as STALE.
    Invalidate(InvalidateArgs),
    /// Display vault health, project identity, and FRESH/STALE/lane counts.
    Status(StatusArgs),
    /// Reconstruct .latch/index.sqlite deterministically from Markdown, inbox/, and audit.jsonl.
    Rebuild(RebuildArgs),
    /// Run live OS, vault, SHA-256 audit chain, WAL, sanitizer, hook, and git diagnostics.
    Doctor(DoctorArgs),
    /// Open the vault root in Obsidian or the default OS file manager.
    Open,
    /// Remove MemoLatch hooks, rules blocks, policy rules, and copied skills (preserves vault).
    Uninstall(UninstallArgs),
    /// Print binary version, schema version, zero-LLM/zero-MCP invariants, and skill metadata.
    Info(InfoArgs),
    /// Handle a native coding-agent lifecycle hook envelope on stdin -> stdout JSON.
    Hook(HookArgs),
}

#[derive(Debug, Args)]
struct InitArgs {
    /// Skip auto-connecting detected coding agents (still installs ~/.agents/skills/memolatch/SKILL.md).
    #[arg(long)]
    no_connect: bool,

    /// Preview planned vault, skill copies, and harness config patches without writing any files.
    #[arg(long)]
    dry_run: bool,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ConnectArgs {
    /// Harnesses to wire (omit or pass `all` to wire every detected harness).
    #[arg(value_name = "HARNESS")]
    targets: Vec<String>,

    /// Explicit harness config directory override (for multi-account T3 Code / Codex profiles).
    #[arg(long, value_name = "PATH")]
    config_dir: Option<PathBuf>,

    /// Preview planned skill copies and harness config patches without writing any files.
    #[arg(long)]
    dry_run: bool,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ContextArgs {
    /// Repository or worktree directory (defaults to current working directory).
    #[arg(long, value_name = "PATH")]
    repo: Option<PathBuf>,

    /// Maximum token budget for the rendered context brief.
    #[arg(long, value_name = "N")]
    max_tokens: Option<usize>,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct RecallArgs {
    /// Search query string (FTS5 symbols, keywords, or phrases).
    #[arg(value_name = "QUERY", allow_hyphen_values = true)]
    query: String,

    /// Scope filter: all, global, or project.
    #[arg(long, default_value = "all", value_name = "SCOPE")]
    scope: String,

    /// Repository or worktree directory for project resolution and freshness evaluation.
    #[arg(long, value_name = "PATH")]
    repo: Option<PathBuf>,

    /// Maximum number of ranked hits to return.
    #[arg(long, default_value_t = 10, value_name = "N")]
    limit: usize,

    /// Include SUPERSEDED and EXPIRED historical entries.
    #[arg(long)]
    include_history: bool,

    /// Exclude STALE entries from results.
    #[arg(long)]
    exclude_stale: bool,

    /// Filter to specific trust lanes (A/fact, B/decision, C/advisory).
    #[arg(long = "lane", value_name = "LANE")]
    lanes: Vec<String>,

    /// Optional RFC-3339 UTC lower timestamp bound.
    #[arg(long, value_name = "RFC3339")]
    since: Option<String>,

    /// Optional RFC-3339 UTC upper timestamp bound.
    #[arg(long, value_name = "RFC3339")]
    until: Option<String>,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct SaveArgs {
    /// Trust lane or alias (A|B|C|fact|decision|preference|advisory|lesson).
    #[arg(long, value_name = "LANE")]
    lane: String,

    /// Short scannable entry title (derived automatically from --text if omitted).
    #[arg(long, value_name = "STR")]
    title: Option<String>,

    /// Detailed Markdown body text.
    #[arg(long, value_name = "STR")]
    body: Option<String>,

    /// Concise note text (sets body and derives a <=80-char title when --title is omitted).
    #[arg(long, value_name = "STR")]
    text: Option<String>,

    /// Semantic entry kind override (fact, decision, preference, lesson, advisory).
    #[arg(long, value_name = "KIND")]
    kind: Option<String>,

    /// Visibility scope (project or global).
    #[arg(long, value_name = "SCOPE")]
    scope: Option<String>,

    /// Repository or worktree directory for project scoping and Lane A anchor hashing.
    #[arg(long, value_name = "PATH")]
    repo: Option<PathBuf>,

    /// Tag(s) attached to this entry (repeatable or comma-delimited).
    #[arg(
        long = "tag",
        alias = "tags",
        value_delimiter = ',',
        value_name = "TAG"
    )]
    tags: Vec<String>,

    /// File/symbol/commit/command anchor (`<kind>:<path>` or bare `<path>` for file anchors).
    #[arg(long = "anchor", value_name = "ANCHOR")]
    anchors: Vec<String>,

    /// Linked immutable `inbox/` evidence reference ID (`ev_<ulid>`).
    #[arg(long = "ref", value_name = "REF_ID")]
    refs: Vec<String>,

    /// Originating harness identifier (defaults to `cli`).
    #[arg(long, value_name = "ID")]
    harness: Option<String>,

    /// Originating session identifier.
    #[arg(long, value_name = "ID")]
    session: Option<String>,

    /// Prior entry ID explicitly superseded by this save.
    #[arg(long, value_name = "ID")]
    supersedes: Option<String>,

    /// Upstream memory entry ID(s) this entry depends on.
    #[arg(long = "derived-from", value_name = "ID")]
    derived_from: Vec<String>,

    /// Explicit TTL in seconds overriding lane defaults.
    #[arg(long, value_name = "SECS")]
    ttl: Option<u64>,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ConfirmArgs {
    /// Memory entry ID (`mem_<ulid>`) to confirm.
    #[arg(value_name = "ENTRY_ID")]
    entry_id: String,

    /// Originating harness or actor (`user`/`human` promotes immediately).
    #[arg(long, default_value = "cli", value_name = "ID")]
    harness: String,

    /// Distinct session identifier confirming this entry.
    #[arg(long, value_name = "ID")]
    session: Option<String>,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct SupersedeArgs {
    /// Existing memory entry ID (`mem_<ulid>`) being superseded.
    #[arg(value_name = "OLD_ID")]
    old_id: String,

    /// Updated note text (derives title if --title is omitted).
    #[arg(long, value_name = "STR")]
    text: Option<String>,

    /// Explicit title for the replacement entry.
    #[arg(long, value_name = "STR")]
    title: Option<String>,

    /// Explicit Markdown body for the replacement entry.
    #[arg(long, value_name = "STR")]
    body: Option<String>,

    /// Optional lane override (defaults to the superseded entry's lane).
    #[arg(long, value_name = "LANE")]
    lane: Option<String>,

    /// Optional entry kind override (defaults to the superseded entry's kind).
    #[arg(long, value_name = "KIND")]
    kind: Option<String>,

    /// Optional scope override (defaults to the superseded entry's scope).
    #[arg(long, value_name = "SCOPE")]
    scope: Option<String>,

    /// Repository or worktree directory.
    #[arg(long, value_name = "PATH")]
    repo: Option<PathBuf>,

    /// Optional tags overriding the prior entry's tags.
    #[arg(
        long = "tag",
        alias = "tags",
        value_delimiter = ',',
        value_name = "TAG"
    )]
    tags: Vec<String>,

    /// Optional anchors attached to the new revision.
    #[arg(long = "anchor", value_name = "ANCHOR")]
    anchors: Vec<String>,

    /// Optional linked evidence reference IDs.
    #[arg(long = "ref", value_name = "REF_ID")]
    refs: Vec<String>,

    /// Originating harness identifier.
    #[arg(long, value_name = "ID")]
    harness: Option<String>,

    /// Originating session identifier.
    #[arg(long, value_name = "ID")]
    session: Option<String>,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ReadRefArgs {
    /// Immutable evidence reference ID (`ev_<ulid>`).
    #[arg(value_name = "REF_ID")]
    ref_id: String,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct InvalidateArgs {
    /// Git commit SHA whose anchored Lane A facts should be marked STALE.
    #[arg(long, value_name = "SHA")]
    commit: Option<String>,

    /// Repository-relative file path whose anchored Lane A facts should be marked STALE.
    #[arg(long, value_name = "PATH")]
    file: Option<String>,

    /// Repository or worktree directory (defaults to current working directory).
    #[arg(long, value_name = "PATH")]
    repo: Option<PathBuf>,

    /// Originating harness identifier.
    #[arg(long, default_value = "cli", value_name = "ID")]
    harness: String,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct StatusArgs {
    /// Repository or worktree directory (defaults to current working directory).
    #[arg(long, value_name = "PATH")]
    repo: Option<PathBuf>,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct RebuildArgs {
    /// Emit machine-readable JSON output.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct DoctorArgs {
    /// Repository or worktree directory to probe (defaults to current working directory).
    #[arg(long, value_name = "PATH")]
    repo: Option<PathBuf>,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct UninstallArgs {
    /// Emit machine-readable JSON output.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct InfoArgs {
    /// Emit machine-readable JSON output.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct HookArgs {
    #[command(subcommand)]
    event: HookSubcommand,
}

#[derive(Debug, Subcommand)]
enum HookSubcommand {
    /// Session startup / post-compaction brief injection and auto-adopt check.
    SessionStart(HookHarnessArg),
    /// Pre-prompt / user prompt submission hook.
    PrePrompt(HookHarnessArg),
    /// Antigravity pre-invocation context injection hook.
    PreInvocation(HookHarnessArg),
    /// Post-tool execution hook (deterministic Lane A receipts & Grok fallback).
    PostTool(HookHarnessArg),
    /// End-of-turn receipt capture and non-destructive git staleness check.
    Stop(HookHarnessArg),
    /// Pre-compaction context re-arming hook.
    PreCompact(HookHarnessArg),
}

#[derive(Debug, Args)]
struct HookHarnessArg {
    /// Calling coding-agent harness identifier (e.g., claude-code, codex, grok-build, antigravity).
    #[arg(long, value_name = "ID")]
    harness: String,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match dispatch(cli) {
        Ok(code) => code,
        Err(err) => {
            report_error(&err);
            let raw = err.exit_code();
            let byte = u8::try_from(raw).unwrap_or(1);
            ExitCode::from(byte)
        }
    }
}

fn report_error(err: &MemolatchError) {
    eprintln!("memolatch error: {err}");
    if let MemolatchError::SanitizeBlocked { violations } = err {
        for v in violations {
            eprintln!("  - [{}] {:?}: {}", v.rule_id, v.category, v.message);
        }
    }
}

fn dispatch(cli: Cli) -> Result<ExitCode> {
    let vault_override = cli.vault.as_deref();
    match cli.command {
        Command::Init(args) => cmd_init(vault_override, &args),
        Command::Connect(args) => cmd_connect(vault_override, args),
        Command::Context(args) => cmd_context(vault_override, args),
        Command::Recall(args) => cmd_recall(vault_override, args),
        Command::Save(args) => cmd_save(vault_override, args),
        Command::Confirm(args) => cmd_confirm(vault_override, &args),
        Command::Supersede(args) => cmd_supersede(vault_override, args),
        Command::ReadRef(args) => cmd_read_ref(vault_override, &args),
        Command::Invalidate(args) => cmd_invalidate(vault_override, args),
        Command::Status(args) => cmd_status(vault_override, args),
        Command::Rebuild(args) => cmd_rebuild(vault_override, &args),
        Command::Doctor(args) => cmd_doctor(vault_override, args),
        Command::Open => cmd_open(vault_override),
        Command::Uninstall(args) => cmd_uninstall(vault_override, &args),
        Command::Info(args) => cmd_info(vault_override, &args),
        Command::Hook(args) => Ok(cmd_hook(vault_override, args)),
    }
}

fn current_binary_path() -> PathBuf {
    std::env::current_exe().unwrap_or_else(|_| PathBuf::from("memolatch"))
}

fn resolve_optional_repo(explicit: Option<PathBuf>) -> Option<PathBuf> {
    explicit.or_else(|| std::env::current_dir().ok())
}

/// Opens an existing vault or lazily bootstraps a fresh one via [`Vault::init`],
/// preserving all `0o700`/`0o600` Unix permissions and symlink guards.
fn open_or_bootstrap_vault(root: PathBuf) -> Result<Vault> {
    if root.join(".latch").join("config.toml").exists() {
        Vault::open(root)
    } else {
        Vault::init(root, None)
    }
}

macro_rules! print_json {
    ($value:expr) => {{
        let rendered = serde_json::to_string_pretty($value)?;
        println!("{rendered}");
        Ok::<(), MemolatchError>(())
    }};
}

fn print_dry_run_plan(plan: &harness::DryRunPlan, no_connect: bool) {
    println!("MemoLatch dry run (no files modified)");
    println!(
        "Vault: {} ({})",
        plan.vault_root,
        if plan.vault_would_create {
            "would create"
        } else {
            "already initialized"
        }
    );
    if no_connect {
        println!("Harnesses: auto-connect skipped (--no-connect)");
    } else if plan.planned_harnesses.is_empty() {
        println!("Harnesses: none detected (universal skill only)");
    } else {
        let names: Vec<&str> = plan.planned_harnesses.iter().map(|h| h.as_str()).collect();
        println!("Harnesses ({}): {}", names.len(), names.join(", "));
    }
    println!("Skill copies ({}):", plan.skill_targets.len());
    for path in &plan.skill_targets {
        println!("  - {path}");
    }
    println!("Config files to patch ({}):", plan.planned_files.len());
    if plan.planned_files.is_empty() {
        println!("  (none)");
    } else {
        for path in &plan.planned_files {
            println!("  - {path}");
        }
    }
}

fn cmd_init(vault_override: Option<&Path>, args: &InitArgs) -> Result<ExitCode> {
    let root = vault::resolve_vault_root(vault_override)?;
    let env = OsEnv::from_host()?;
    let bin = current_binary_path();

    if args.dry_run {
        let plan = if args.no_connect {
            harness::DryRunPlan {
                vault_root: root.to_string_lossy().into_owned(),
                vault_would_create: !root.join(".latch").join("config.toml").exists(),
                skill_targets: vec![
                    env.canonical_agents_skills_dir()
                        .join("memolatch")
                        .join("SKILL.md")
                        .to_string_lossy()
                        .into_owned(),
                ],
                planned_harnesses: Vec::new(),
                planned_files: Vec::new(),
            }
        } else {
            harness::preview_wiring(&env, &root, &[], &bin)?
        };
        if args.json {
            print_json!(&plan)?;
        } else {
            print_dry_run_plan(&plan, args.no_connect);
        }
        return Ok(ExitCode::SUCCESS);
    }

    let vault = Vault::init(root, None)?;

    let report = if args.no_connect {
        harness::connect_harnesses(&env, vault.root(), &bin, &[HarnessId::Generic])?
    } else {
        harness::connect_harnesses(&env, vault.root(), &bin, &[])?
    };

    if args.json {
        let payload = serde_json::json!({
            "vault_path": vault.root(),
            "schema_version": memolatch_core::SCHEMA_VERSION,
            "skill_path": env.canonical_agents_skills_dir().join("memolatch").join("SKILL.md"),
            "no_connect": args.no_connect,
            "connect": report,
        });
        print_json!(&payload)?;
    } else {
        println!("Initialized MemoLatch vault at {}", vault.root().display());
        println!(
            "Universal skill installed at {}",
            env.canonical_agents_skills_dir()
                .join("memolatch")
                .join("SKILL.md")
                .display()
        );
        if args.no_connect {
            println!("Harness auto-connect skipped (--no-connect).");
        } else if report.connected.is_empty() {
            println!("No additional harness directories detected; universal skill is active.");
        } else {
            let names: Vec<&str> = report.connected.iter().map(|h| h.as_str()).collect();
            println!(
                "Connected harnesses ({}): {}",
                names.len(),
                names.join(", ")
            );
        }
        for warning in &report.warnings {
            eprintln!("warning: {warning}");
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn cmd_connect(vault_override: Option<&Path>, args: ConnectArgs) -> Result<ExitCode> {
    let use_all =
        args.targets.is_empty() || args.targets.iter().any(|t| t.eq_ignore_ascii_case("all"));

    let mut targets: Vec<HarnessId> = Vec::new();
    if !use_all {
        for raw in &args.targets {
            targets.push(HarnessId::from_str(raw)?);
        }
    }

    let root = vault::resolve_vault_root(vault_override)?;
    let mut env = OsEnv::from_host()?;
    let bin = current_binary_path();

    if let Some(config_dir) = args.config_dir {
        apply_config_dir_override(&mut env, &targets, &config_dir);
    }

    if args.dry_run {
        let plan = harness::preview_wiring(&env, &root, &targets, &bin)?;
        if args.json {
            print_json!(&plan)?;
        } else {
            print_dry_run_plan(&plan, false);
        }
        return Ok(ExitCode::SUCCESS);
    }

    let vault = open_or_bootstrap_vault(root)?;
    let report = harness::connect_harnesses(&env, vault.root(), &bin, &targets)?;

    if args.json {
        print_json!(&report)?;
    } else {
        let names: Vec<&str> = report.connected.iter().map(|h| h.as_str()).collect();
        println!(
            "Connected harnesses ({}): {}",
            names.len(),
            if names.is_empty() {
                "universal-skill-only".to_string()
            } else {
                names.join(", ")
            }
        );
        println!(
            "Managed files: {} written, {} unchanged",
            report.files_written.len(),
            report.files_unchanged.len()
        );
        for warning in &report.warnings {
            eprintln!("warning: {warning}");
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn apply_config_dir_override(env: &mut OsEnv, targets: &[HarnessId], config_dir: &Path) {
    if targets.is_empty() {
        let lower = config_dir.to_string_lossy().to_ascii_lowercase();
        if lower.contains("codex") {
            env.codex_home = Some(config_dir.to_path_buf());
        } else if lower.contains("grok") {
            env.grok_home = Some(config_dir.to_path_buf());
        } else if lower.contains("dsh") || lower.contains("deepseek") {
            env.dsh_home = Some(config_dir.to_path_buf());
        } else if lower.contains("omp") || lower.contains("pi") {
            env.pi_coding_agent_dir = Some(config_dir.to_path_buf());
        } else if lower.contains("paseo") {
            env.paseo_home = Some(config_dir.to_path_buf());
        } else {
            env.claude_config_dir = Some(config_dir.to_path_buf());
        }
        return;
    }

    for target in targets {
        match target {
            HarnessId::ClaudeCode => env.claude_config_dir = Some(config_dir.to_path_buf()),
            HarnessId::Codex => env.codex_home = Some(config_dir.to_path_buf()),
            HarnessId::GrokBuild => env.grok_home = Some(config_dir.to_path_buf()),
            HarnessId::DeepSeekHarness => env.dsh_home = Some(config_dir.to_path_buf()),
            HarnessId::OhMyPi => env.pi_coding_agent_dir = Some(config_dir.to_path_buf()),
            HarnessId::Paseo => env.paseo_home = Some(config_dir.to_path_buf()),
            _ => {}
        }
    }
}

fn cmd_context(vault_override: Option<&Path>, args: ContextArgs) -> Result<ExitCode> {
    let root = vault::resolve_vault_root(vault_override)?;
    let vault = open_or_bootstrap_vault(root)?;
    let repo_dir = resolve_optional_repo(args.repo);
    let bundle = vault.context(repo_dir.as_deref(), args.max_tokens)?;

    if args.json {
        print_json!(&bundle)?;
    } else {
        print!("{}", bundle.rendered_markdown);
        if !bundle.rendered_markdown.ends_with('\n') {
            println!();
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn cmd_recall(vault_override: Option<&Path>, args: RecallArgs) -> Result<ExitCode> {
    let scope = match args.scope.trim().to_ascii_lowercase().as_str() {
        "all" => None,
        "global" => Some(Scope::Global),
        "project" => Some(Scope::Project),
        other => {
            return Err(MemolatchError::InvalidInput(format!(
                "invalid recall scope '{other}' (expected all, global, or project)"
            )));
        }
    };

    let mut lanes = Vec::with_capacity(args.lanes.len());
    for raw in &args.lanes {
        lanes.push(Lane::from_cli_alias(raw)?);
    }

    let root = vault::resolve_vault_root(vault_override)?;
    let vault = open_or_bootstrap_vault(root)?;
    let repo_dir = resolve_optional_repo(args.repo);

    let query = RecallQuery {
        query: args.query,
        scope,
        project_id: None,
        lanes,
        include_stale: !args.exclude_stale,
        include_history: args.include_history,
        since: args.since,
        until: args.until,
        limit: args.limit.max(1),
    };

    let hits = vault.recall(&query, repo_dir.as_deref())?;

    if args.json {
        print_json!(&hits)?;
    } else if hits.is_empty() {
        println!("No matching memories found.");
    } else {
        for hit in &hits {
            let freshness_badge = match hit.effective_freshness {
                Freshness::Fresh => "[FRESH]",
                Freshness::Stale => "[⚠ STALE]",
                Freshness::Expired => "[EXPIRED]",
            };
            println!(
                "{} [Lane {} · {}] {} — {} (score: {:.3})",
                freshness_badge,
                hit.entry.lane,
                hit.entry.kind,
                hit.entry.id,
                hit.entry.title,
                hit.score
            );
            if let Some(ref note) = hit.freshness_note {
                println!("  note: {note}");
            }
            if !hit.entry.body.trim().is_empty() {
                println!("  {}", hit.entry.body.trim());
            }
            if !hit.entry.evidence_refs.is_empty() {
                println!("  refs: {}", hit.entry.evidence_refs.join(", "));
            }
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn parse_lane_and_default_kind(raw: &str) -> Result<(Lane, EntryKind)> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "a" | "lane-a" | "fact" | "facts" => Ok((Lane::A, EntryKind::Fact)),
        "b" | "lane-b" | "decision" | "decisions" => Ok((Lane::B, EntryKind::Decision)),
        "preference" | "preferences" => Ok((Lane::B, EntryKind::Preference)),
        "c" | "lane-c" | "advisory" | "observation" => Ok((Lane::C, EntryKind::Advisory)),
        "lesson" | "lessons" => Ok((Lane::C, EntryKind::Lesson)),
        other => Err(MemolatchError::InvalidInput(format!(
            "unknown lane '{other}' (expected A|B|C|fact|decision|preference|advisory|lesson)"
        ))),
    }
}

fn derive_title_from_text(text: &str) -> String {
    let first_line = text
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("");
    let cleaned = first_line.trim_start_matches(['#', '-', '*', ' ']).trim();

    // Prefer first sentence if short and clean.
    let sentence = cleaned
        .split_once(". ")
        .map_or(cleaned, |(head, _)| head)
        .trim_end_matches('.');

    let candidate = if sentence.is_empty() {
        cleaned
    } else {
        sentence
    };

    if candidate.chars().count() <= 80 {
        return candidate.to_string();
    }

    let mut out = String::new();
    for (idx, ch) in candidate.chars().enumerate() {
        if idx >= 77 {
            out.push_str("...");
            break;
        }
        out.push(ch);
    }
    out
}

fn resolve_title_and_body(
    title: Option<String>,
    body: Option<String>,
    text: Option<String>,
) -> Result<(String, String)> {
    let effective_body = match (body, text) {
        (Some(b), Some(t)) => {
            if b.trim().is_empty() {
                Some(t)
            } else if t.trim().is_empty() || b == t {
                Some(b)
            } else {
                Some(format!("{b}\n\n{t}"))
            }
        }
        (Some(b), None) => Some(b),
        (None, Some(t)) => Some(t),
        (None, None) => None,
    };

    match (title, effective_body) {
        (Some(t), Some(b)) => Ok((t, b)),
        (Some(t), None) => Ok((t, String::new())),
        (None, Some(b)) => {
            let derived = derive_title_from_text(&b);
            if derived.is_empty() {
                return Err(MemolatchError::InvalidInput(
                    "memory text must not be empty".to_string(),
                ));
            }
            Ok((derived, b))
        }
        (None, None) => Err(MemolatchError::InvalidInput(
            "expected --text or --title/--body".to_string(),
        )),
    }
}

fn parse_anchor_arg(raw: &str) -> Result<FileAnchor> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(MemolatchError::InvalidInput(
            "anchor must not be empty".to_string(),
        ));
    }

    if let Some((prefix, rest)) = trimmed.split_once(':') {
        let lower = prefix.trim().to_ascii_lowercase();
        if matches!(lower.as_str(), "file" | "symbol" | "commit" | "command") {
            let path = rest.trim();
            if path.is_empty() {
                return Err(MemolatchError::InvalidInput(format!(
                    "anchor '{raw}' is missing path after '{prefix}:'"
                )));
            }
            return Ok(FileAnchor {
                kind: lower,
                path: path.to_string(),
                blake3: None,
                commit: None,
            });
        }
    }

    Ok(FileAnchor {
        kind: "file".to_string(),
        path: trimmed.to_string(),
        blake3: None,
        commit: None,
    })
}

fn detect_orchestrator_and_session(
    explicit_session: Option<String>,
) -> (Option<String>, Option<String>) {
    let env = OsEnv::from_host().ok();
    let orchestrator = env
        .as_ref()
        .and_then(|e| e.active_orchestrator().map(str::to_string));
    let session = explicit_session.or_else(|| {
        env.and_then(|e| e.paseo_agent_id).or_else(|| {
            std::env::var("MEMOLATCH_SESSION_ID")
                .ok()
                .filter(|s| !s.is_empty())
        })
    });
    (orchestrator, session)
}

fn validate_lane_and_kind(lane: Lane, kind: EntryKind) -> Result<()> {
    let expected = kind.default_lane();
    if lane != expected {
        return Err(MemolatchError::InvalidInput(format!(
            "contradictory --lane '{lane}' and --kind '{kind}' (kind '{kind}' belongs to Lane {expected})"
        )));
    }
    Ok(())
}

fn validate_supersede_target(
    vault: &Vault,
    old_id: &str,
    scope: Scope,
    repo_dir: Option<&Path>,
) -> Result<()> {
    let prior = {
        let ro = IndexDb::open_read_only(&vault.db_path())?;
        ro.get_memory(old_id)?
    };
    let Some(old) = prior else {
        return Ok(());
    };
    match old.scope {
        Scope::Project => {
            if scope != Scope::Project {
                return Err(MemolatchError::InvalidInput(format!(
                    "cannot supersede project entry '{old_id}' with a global-scoped entry"
                )));
            }
            let dir = repo_dir.ok_or_else(|| {
                MemolatchError::InvalidInput(format!(
                    "superseding project entry '{old_id}' requires --repo or a valid current directory"
                ))
            })?;
            let resolved = git::resolve_project(dir)?;
            if old.project_id.as_deref() != Some(resolved.project_id.as_str()) {
                return Err(MemolatchError::InvalidInput(format!(
                    "cannot supersede project entry '{old_id}' (project '{}', id '{}') from different repository ('{}', id '{}'); pass --repo for the original repository",
                    old.project_slug.as_deref().unwrap_or("unknown"),
                    old.project_id.as_deref().unwrap_or("unknown"),
                    resolved.slug,
                    resolved.project_id,
                )));
            }
        }
        Scope::Global => {
            if scope != Scope::Global {
                return Err(MemolatchError::InvalidInput(format!(
                    "cannot supersede global entry '{old_id}' with a project-scoped entry"
                )));
            }
        }
    }
    Ok(())
}

fn cmd_save(vault_override: Option<&Path>, args: SaveArgs) -> Result<ExitCode> {
    let (lane, default_kind) = parse_lane_and_default_kind(&args.lane)?;
    let kind = match args.kind {
        Some(raw) => EntryKind::from_str(&raw)?,
        None => default_kind,
    };
    validate_lane_and_kind(lane, kind)?;
    let (title, body) = resolve_title_and_body(args.title, args.body, args.text)?;

    let mut anchors = Vec::with_capacity(args.anchors.len());
    for raw in &args.anchors {
        anchors.push(parse_anchor_arg(raw)?);
    }

    let (scope, repo_dir) = resolve_save_scope(args.scope.as_deref(), args.repo, kind)?;
    let root = vault::resolve_vault_root(vault_override)?;
    let vault = open_or_bootstrap_vault(root)?;
    if let Some(ref old_id) = args.supersedes {
        validate_supersede_target(&vault, old_id, scope, repo_dir.as_deref())?;
    }
    let (orchestrator, session_id) = detect_orchestrator_and_session(args.session);
    let harness = args.harness.unwrap_or_else(|| "cli".to_string());
    let (source_system, role) = match lane {
        Lane::A => (SourceSystem::Cli, Role::Tool),
        Lane::B => (SourceSystem::User, Role::User),
        Lane::C => (SourceSystem::Cli, Role::Assistant),
    };

    let req = SaveRequest {
        scope,
        lane,
        kind,
        title,
        body,
        tags: args.tags,
        anchors,
        source_refs: args.refs,
        source_system,
        role,
        harness,
        orchestrator,
        session_id,
        repo_dir,
        supersedes: args.supersedes,
        derived_from: args.derived_from,
        ttl_seconds: args.ttl,
    };

    let entry = vault.save(req)?;

    if args.json {
        print_json!(&entry)?;
    } else {
        println!(
            "Saved {} [Lane {} · {} · {}] — {}",
            entry.id, entry.lane, entry.kind, entry.scope, entry.title
        );
        if let Some(ref src) = entry.source_file {
            println!("  file: {src}");
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn resolve_save_scope(
    explicit_scope: Option<&str>,
    explicit_repo: Option<PathBuf>,
    kind: EntryKind,
) -> Result<(Scope, Option<PathBuf>)> {
    if let Some(raw_scope) = explicit_scope {
        let scope = Scope::from_str(raw_scope)?;
        return match scope {
            Scope::Global => Ok((Scope::Global, explicit_repo)),
            Scope::Project => {
                let dir = resolve_optional_repo(explicit_repo).ok_or_else(|| {
                    MemolatchError::InvalidInput(
                        "project-scoped save requires --repo or a valid current directory"
                            .to_string(),
                    )
                })?;
                Ok((Scope::Project, Some(dir)))
            }
        };
    }

    if let Some(repo) = explicit_repo {
        return Ok((Scope::Project, Some(repo)));
    }

    if kind == EntryKind::Preference {
        return Ok((Scope::Global, None));
    }

    if let Ok(cwd) = std::env::current_dir()
        && let Ok(identity) = git::resolve_project(&cwd)
        && identity.is_git_repo
    {
        return Ok((Scope::Project, Some(cwd)));
    }

    Ok((Scope::Global, None))
}

fn cmd_confirm(vault_override: Option<&Path>, args: &ConfirmArgs) -> Result<ExitCode> {
    let root = vault::resolve_vault_root(vault_override)?;
    let vault = Vault::open(root)?;
    let entry = vault.confirm(&args.entry_id, &args.harness, args.session.as_deref())?;

    if args.json {
        print_json!(&entry)?;
    } else {
        println!(
            "Confirmed {} [Lane {} · {} · {}] — {}",
            entry.id, entry.lane, entry.kind, entry.trust_tier, entry.title
        );
    }

    Ok(ExitCode::SUCCESS)
}

fn cmd_supersede(vault_override: Option<&Path>, args: SupersedeArgs) -> Result<ExitCode> {
    let root = vault::resolve_vault_root(vault_override)?;
    let vault = Vault::open(root)?;

    let prior = {
        let ro = IndexDb::open_read_only(&vault.db_path())?;
        ro.get_memory(&args.old_id)?
    };

    let (lane, default_kind) = if let Some(ref raw_lane) = args.lane {
        parse_lane_and_default_kind(raw_lane)?
    } else if let Some(ref old) = prior {
        (old.lane, old.kind)
    } else {
        (Lane::B, EntryKind::Decision)
    };

    let kind = match args.kind {
        Some(ref raw) => EntryKind::from_str(raw)?,
        None => default_kind,
    };
    validate_lane_and_kind(lane, kind)?;

    let (title, body) = resolve_title_and_body(args.title, args.body, args.text)?;

    let (scope, repo_dir) = if args.scope.is_some() {
        resolve_save_scope(args.scope.as_deref(), args.repo, kind)?
    } else if let Some(ref old) = prior {
        match old.scope {
            Scope::Global => (Scope::Global, args.repo),
            Scope::Project => {
                let dir = resolve_optional_repo(args.repo).ok_or_else(|| {
                    MemolatchError::InvalidInput(
                        "superseding a project entry requires --repo or a valid current directory"
                            .to_string(),
                    )
                })?;
                (Scope::Project, Some(dir))
            }
        }
    } else {
        resolve_save_scope(None, args.repo, kind)?
    };

    validate_supersede_target(&vault, &args.old_id, scope, repo_dir.as_deref())?;

    let mut anchors = Vec::with_capacity(args.anchors.len());
    for raw in &args.anchors {
        anchors.push(parse_anchor_arg(raw)?);
    }

    let tags = if args.tags.is_empty() {
        prior.as_ref().map_or_else(Vec::new, |p| p.tags.clone())
    } else {
        args.tags
    };

    let (orchestrator, session_id) = detect_orchestrator_and_session(args.session);
    let harness = args.harness.unwrap_or_else(|| "cli".to_string());
    let (source_system, role) = match lane {
        Lane::A => (SourceSystem::Cli, Role::Tool),
        Lane::B => (SourceSystem::User, Role::User),
        Lane::C => (SourceSystem::Cli, Role::Assistant),
    };

    let req = SaveRequest {
        scope,
        lane,
        kind,
        title,
        body,
        tags,
        anchors,
        source_refs: args.refs,
        source_system,
        role,
        harness,
        orchestrator,
        session_id,
        repo_dir,
        supersedes: Some(args.old_id.clone()),
        derived_from: Vec::new(),
        ttl_seconds: None,
    };

    let entry = vault.supersede(&args.old_id, req)?;

    if args.json {
        print_json!(&entry)?;
    } else {
        println!(
            "Superseded {} -> {} [Lane {} · {}] — {}",
            args.old_id, entry.id, entry.lane, entry.kind, entry.title
        );
    }

    Ok(ExitCode::SUCCESS)
}

fn cmd_read_ref(vault_override: Option<&Path>, args: &ReadRefArgs) -> Result<ExitCode> {
    let root = vault::resolve_vault_root(vault_override)?;
    let vault = Vault::open(root)?;
    let (evidence, content) = vault.read_ref(&args.ref_id)?;

    if args.json {
        let payload = serde_json::json!({
            "evidence": evidence,
            "content": content,
        });
        print_json!(&payload)?;
    } else {
        println!(
            "Evidence {} [{} · {} · sha256={}]",
            evidence.ref_id, evidence.role, evidence.source_system, evidence.sha256
        );
        println!("--- raw immutable receipt (untrusted data) ---");
        println!("{content}");
    }

    Ok(ExitCode::SUCCESS)
}

fn cmd_invalidate(vault_override: Option<&Path>, args: InvalidateArgs) -> Result<ExitCode> {
    if args.file.is_none() && args.commit.is_none() {
        return Err(MemolatchError::InvalidInput(
            "invalidate requires --file <path> and/or --commit <sha>".to_string(),
        ));
    }

    let root = vault::resolve_vault_root(vault_override)?;
    let vault = Vault::open(root)?;
    let repo_dir = resolve_optional_repo(args.repo);
    let marked = vault.invalidate(
        repo_dir.as_deref(),
        args.file.as_deref(),
        args.commit.as_deref(),
        &args.harness,
    )?;

    if args.json {
        let payload = serde_json::json!({
            "invalidated_count": marked.len(),
            "invalidated_ids": marked,
            "file": args.file,
            "commit": args.commit,
        });
        print_json!(&payload)?;
    } else if marked.is_empty() {
        println!("No active Lane A facts matched the invalidation criteria.");
    } else {
        println!(
            "Marked {} entry/entries STALE: {}",
            marked.len(),
            marked.join(", ")
        );
    }

    Ok(ExitCode::SUCCESS)
}

fn cmd_status(vault_override: Option<&Path>, args: StatusArgs) -> Result<ExitCode> {
    let root = vault::resolve_vault_root(vault_override)?;
    let vault = open_or_bootstrap_vault(root)?;
    let repo_dir = resolve_optional_repo(args.repo);
    let status = vault.status(repo_dir.as_deref())?;

    if args.json {
        print_json!(&status)?;
    } else {
        println!(
            "MemoLatch Vault: {} (schema v{})",
            status.vault_path.display(),
            status.schema_version
        );
        if let Some(ref proj) = status.project {
            let branch = proj.worktree_branch.as_deref().unwrap_or("detached/none");
            println!(
                "Project: {} (id: {}, branch: {}, git: {})",
                proj.slug, proj.project_id, branch, proj.is_git_repo
            );
        }
        println!(
            "Entries: {} active / {} total ({} superseded)",
            status.active_entries, status.total_entries, status.superseded_count
        );
        println!(
            "Freshness: {} FRESH, {} STALE, {} EXPIRED",
            status.fresh_count, status.stale_count, status.expired_count
        );
        println!(
            "Lanes: Lane A={} | Lane B={} | Lane C={} confirmed, {} advisory",
            status.lane_a_count,
            status.lane_b_count,
            status.lane_c_confirmed_count,
            status.lane_c_advisory_count
        );
        println!(
            "Evidence refs: {} | Audit chain: {} entries ({})",
            status.evidence_ref_count,
            status.audit_ledger_entries,
            if status.audit_chain_valid {
                "VALID"
            } else {
                "CORRUPTED"
            }
        );
        if !status.connected_harnesses.is_empty() {
            let names: Vec<&str> = status
                .connected_harnesses
                .iter()
                .map(|h| h.as_str())
                .collect();
            println!("Connected harnesses: {}", names.join(", "));
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn cmd_rebuild(vault_override: Option<&Path>, args: &RebuildArgs) -> Result<ExitCode> {
    let root = vault::resolve_vault_root(vault_override)?;
    let vault = Vault::open(root)?;
    let indexed = vault.rebuild()?;

    if args.json {
        let payload = serde_json::json!({
            "vault_path": vault.root(),
            "indexed_entries": indexed,
            "db_path": vault.db_path(),
        });
        print_json!(&payload)?;
    } else {
        println!(
            "Rebuilt {} deterministically ({} entries indexed).",
            vault.db_path().display(),
            indexed
        );
    }

    Ok(ExitCode::SUCCESS)
}

fn cmd_doctor(vault_override: Option<&Path>, args: DoctorArgs) -> Result<ExitCode> {
    let env = OsEnv::from_host()?;
    let vault_root = vault::resolve_vault_root(vault_override)?;
    let bin = current_binary_path();
    let mut checks: Vec<DoctorCheck> = Vec::new();

    // 1. Binary & OS + Unicode NFC normalization self-test
    let decomposed_probe = Path::new("caf\u{0065}\u{0301}");
    let normalized_probe = git::normalize_nfc_path(decomposed_probe);
    let nfc_ok = normalized_probe.to_string_lossy().contains("caf\u{00e9}");
    checks.push(DoctorCheck {
        id: "binary.os_nfc".to_string(),
        name: "Binary & OS + NFC".to_string(),
        status: if nfc_ok {
            DoctorStatus::Pass
        } else {
            DoctorStatus::Fail
        },
        message: format!(
            "memolatch {} on {}/{} ({}); APFS Unicode-NFC probe {}",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::OS,
            std::env::consts::ARCH,
            bin.display(),
            if nfc_ok { "passed" } else { "FAILED" }
        ),
        remediation: (!nfc_ok).then(|| "Reinstall memolatch release binary".to_string()),
    });

    // 2 & 3. Vault + SHA-256 Audit Chain + SQLite WAL Dual-Connection Concurrency Probe
    match Vault::open(vault_root.clone()) {
        Ok(vault) => match vault.verify_wal_and_audit() {
            Ok((audit_count, audit_valid, wal_ok)) => {
                checks.push(DoctorCheck {
                    id: "vault.audit_chain".to_string(),
                    name: "Vault + SHA-256 Audit Chain".to_string(),
                    status: if audit_valid {
                        DoctorStatus::Pass
                    } else {
                        DoctorStatus::Fail
                    },
                    message: format!(
                        "Vault {} readable; SHA-256 audit ledger has {} entry/entries ({})",
                        vault.root().display(),
                        audit_count,
                        if audit_valid { "valid" } else { "TAMPERED" }
                    ),
                    remediation: (!audit_valid).then(|| {
                        "Inspect .latch/audit.jsonl and run `memolatch rebuild`".to_string()
                    }),
                });
                checks.push(DoctorCheck {
                    id: "sqlite.wal_concurrency".to_string(),
                    name: "SQLite WAL Dual-Connection Concurrency Probe".to_string(),
                    status: if wal_ok {
                        DoctorStatus::Pass
                    } else {
                        DoctorStatus::Fail
                    },
                    message: if wal_ok {
                        "Concurrent WAL read-only + read-write probe succeeded".to_string()
                    } else {
                        "SQLite WAL dual-connection read/write probe failed".to_string()
                    },
                    remediation: (!wal_ok).then(|| {
                        "Run `memolatch rebuild` to recreate .latch/index.sqlite".to_string()
                    }),
                });
            }
            Err(err) => {
                checks.push(DoctorCheck {
                    id: "vault.audit_chain".to_string(),
                    name: "Vault + SHA-256 Audit Chain".to_string(),
                    status: DoctorStatus::Fail,
                    message: format!("Vault verification failed: {err}"),
                    remediation: Some("Run `memolatch rebuild` or `memolatch init`".to_string()),
                });
                checks.push(DoctorCheck {
                    id: "sqlite.wal_concurrency".to_string(),
                    name: "SQLite WAL Dual-Connection Concurrency Probe".to_string(),
                    status: DoctorStatus::Fail,
                    message: "Skipped because vault database failed to open".to_string(),
                    remediation: Some("Run `memolatch rebuild`".to_string()),
                });
            }
        },
        Err(err) => {
            checks.push(DoctorCheck {
                id: "vault.audit_chain".to_string(),
                name: "Vault + SHA-256 Audit Chain".to_string(),
                status: DoctorStatus::Fail,
                message: format!("{err}"),
                remediation: Some(format!(
                    "Run `memolatch init --vault {}`",
                    vault_root.display()
                )),
            });
            checks.push(DoctorCheck {
                id: "sqlite.wal_concurrency".to_string(),
                name: "SQLite WAL Dual-Connection Concurrency Probe".to_string(),
                status: DoctorStatus::Fail,
                message: "Vault not initialized; WAL probe cannot run".to_string(),
                remediation: Some("Run `memolatch init` first".to_string()),
            });
        }
    }

    // 4. L1 Sanitizer Self-Test
    let san_ok = sanitize::self_test();
    checks.push(DoctorCheck {
        id: "sanitizer.self_test".to_string(),
        name: "L1 Sanitizer Self-Test".to_string(),
        status: if san_ok {
            DoctorStatus::Pass
        } else {
            DoctorStatus::Fail
        },
        message: if san_ok {
            "Secret redaction, prompt-injection block, Unicode Tag & BiDi smuggling probes passed"
                .to_string()
        } else {
            "Deterministic L1 sanitizer self-test failed".to_string()
        },
        remediation: (!san_ok).then(|| "Reinstall memolatch binary and report bug".to_string()),
    });

    // 5. Hook Envelopes + Harness/Orchestrator Coexistence
    let env_ok = hooks::self_test_envelopes();
    checks.push(DoctorCheck {
        id: "hooks.envelopes".to_string(),
        name: "Hook Envelopes Self-Test".to_string(),
        status: if env_ok {
            DoctorStatus::Pass
        } else {
            DoctorStatus::Fail
        },
        message: if env_ok {
            "Dual-case stdin parsing and harness stdout envelope probes passed".to_string()
        } else {
            "Hook envelope self-test failed".to_string()
        },
        remediation: (!env_ok).then(|| "Reinstall memolatch binary and report bug".to_string()),
    });
    checks.extend(harness::check_coexistence_and_harnesses(&env, &vault_root));

    // 6. Git Repo / Worktree Resolution
    let repo_dir = resolve_optional_repo(args.repo);
    match repo_dir.as_deref().map(git::resolve_project).transpose() {
        Ok(Some(proj)) => {
            let status = if proj.is_git_repo {
                DoctorStatus::Pass
            } else {
                DoctorStatus::Warn
            };
            let branch = proj.worktree_branch.as_deref().unwrap_or("none");
            let head_short = proj
                .worktree_head_sha
                .as_deref()
                .map_or("none", |s| &s[..s.len().min(7)]);
            checks.push(DoctorCheck {
                id: "git.project_resolution".to_string(),
                name: "Git Repo/Worktree Resolution".to_string(),
                status,
                message: format!(
                    "Resolved slug='{}' id={} git={} branch={} head={}",
                    proj.slug, proj.project_id, proj.is_git_repo, branch, head_short
                ),
                remediation: (!proj.is_git_repo).then(|| {
                    "Run inside a git repository (or pass --repo <path>) to test worktree commondir resolution".to_string()
                }),
            });
        }
        Ok(None) => {
            checks.push(DoctorCheck {
                id: "git.project_resolution".to_string(),
                name: "Git Repo/Worktree Resolution".to_string(),
                status: DoctorStatus::Warn,
                message: "No current working directory available for project probe".to_string(),
                remediation: Some("Pass `--repo <path>` to verify project resolution".to_string()),
            });
        }
        Err(err) => {
            checks.push(DoctorCheck {
                id: "git.project_resolution".to_string(),
                name: "Git Repo/Worktree Resolution".to_string(),
                status: DoctorStatus::Fail,
                message: format!("Failed to resolve project directory: {err}"),
                remediation: Some("Verify --repo path exists and is readable".to_string()),
            });
        }
    }

    let ok = !checks.iter().any(|c| c.status == DoctorStatus::Fail);
    let report = DoctorReport {
        vault_path: vault_root,
        os: env.os,
        in_container: env.in_container,
        ok,
        checks,
    };

    if args.json {
        print_json!(&report)?;
    } else {
        println!(
            "MemoLatch Doctor ({}) — {}",
            report.os,
            if report.ok { "OK" } else { "FAILED" }
        );
        for check in &report.checks {
            let tag = match check.status {
                DoctorStatus::Pass => "PASS",
                DoctorStatus::Warn => "WARN",
                DoctorStatus::Fail => "FAIL",
            };
            println!("  [{tag}] {}: {}", check.name, check.message);
            if let Some(ref rem) = check.remediation {
                println!("         remediation: {rem}");
            }
        }
    }

    if report.ok {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(1))
    }
}

fn cmd_open(vault_override: Option<&Path>) -> Result<ExitCode> {
    let root = vault::resolve_vault_root(vault_override)?;
    let vault = open_or_bootstrap_vault(root)?;
    let path = vault.root();

    let no_open = std::env::var("MEMOLATCH_NO_OPEN")
        .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        || std::env::var("CI").is_ok_and(|v| !v.is_empty());

    let headless_linux = cfg!(target_os = "linux")
        && std::env::var_os("DISPLAY").is_none()
        && std::env::var_os("WAYLAND_DISPLAY").is_none();

    if no_open || headless_linux {
        println!("{}", path.display());
        return Ok(ExitCode::SUCCESS);
    }

    let launch_res = open_in_os(path);
    if launch_res.is_err() {
        println!("{}", path.display());
    } else {
        println!("Opened MemoLatch vault: {}", path.display());
    }
    Ok(ExitCode::SUCCESS)
}

fn open_in_os(path: &Path) -> io::Result<()> {
    let canonical = std::fs::canonicalize(path)?;
    if !canonical.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "vault path is not a directory",
        ));
    }
    #[cfg(target_os = "macos")]
    {
        ProcessCommand::new("/usr/bin/open")
            .arg("--")
            .arg(&canonical)
            .spawn()?;
        Ok(())
    }
    #[cfg(target_os = "windows")]
    {
        let explorer = std::env::var_os("WINDIR")
            .filter(|v| !v.is_empty())
            .map(|dir| PathBuf::from(dir).join("explorer.exe"))
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows\explorer.exe"));
        let target = canonical
            .to_str()
            .and_then(|s| s.strip_prefix(r"\\?\"))
            .filter(|rest| !rest.starts_with(r"UNC\"))
            .map(PathBuf::from)
            .unwrap_or(canonical);
        ProcessCommand::new(explorer).arg(target).spawn()?;
        Ok(())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        ProcessCommand::new("xdg-open").arg(&canonical).spawn()?;
        Ok(())
    }
}

fn cmd_uninstall(vault_override: Option<&Path>, args: &UninstallArgs) -> Result<ExitCode> {
    let root = vault::resolve_vault_root(vault_override)?;
    let env = OsEnv::from_host()?;
    let report = harness::uninstall_managed(&env, &root)?;

    if args.json {
        print_json!(&report)?;
    } else {
        println!(
            "Uninstalled MemoLatch hooks/skills ({} removed, {} reverted, {} skipped).",
            report.files_removed.len(),
            report.files_reverted.len(),
            report.files_skipped.len()
        );
        println!("Vault preserved untouched at {}", root.display());
        for warning in &report.warnings {
            eprintln!("warning: {warning}");
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn cmd_info(vault_override: Option<&Path>, args: &InfoArgs) -> Result<ExitCode> {
    let vault_path = vault::resolve_vault_root(vault_override).ok();
    let payload = serde_json::json!({
        "name": "memolatch",
        "version": env!("CARGO_PKG_VERSION"),
        "schema_version": memolatch_core::SCHEMA_VERSION,
        "vault_path": vault_path,
        "skill_md_bytes": memolatch_core::SKILL_MD.len(),
        "invariants": {
            "zero_llm": true,
            "zero_mcp": true,
            "zero_daemon": true,
            "unsafe_code": "forbidden"
        }
    });

    if args.json {
        print_json!(&payload)?;
    } else {
        println!(
            "memolatch {} (schema v{}, zero-LLM, zero-MCP, zero-daemon, SKILL.md {} bytes)",
            env!("CARGO_PKG_VERSION"),
            memolatch_core::SCHEMA_VERSION,
            memolatch_core::SKILL_MD.len()
        );
        if let Some(ref p) = vault_path {
            println!("Vault path: {}", p.display());
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn cmd_hook(vault_override: Option<&Path>, args: HookArgs) -> ExitCode {
    let (event, harness_raw) = match args.event {
        HookSubcommand::SessionStart(h) => (HookEvent::SessionStart, h.harness),
        HookSubcommand::PrePrompt(h) => (HookEvent::PrePrompt, h.harness),
        HookSubcommand::PreInvocation(h) => (HookEvent::PreInvocation, h.harness),
        HookSubcommand::PostTool(h) => (HookEvent::PostTool, h.harness),
        HookSubcommand::Stop(h) => (HookEvent::Stop, h.harness),
        HookSubcommand::PreCompact(h) => (HookEvent::PreCompact, h.harness),
    };

    let harness_id = match HarnessId::from_str(&harness_raw) {
        Ok(id) => id,
        Err(err) => {
            eprintln!("memolatch hook warning: {err}; failing open");
            println!("{{}}");
            return ExitCode::SUCCESS;
        }
    };

    // Strictly bounded 4 MiB stdin read so malicious/runaway hook payloads cannot OOM.
    let limit = u64::try_from(hooks::MAX_HOOK_STDIN_BYTES)
        .unwrap_or(4 * 1024 * 1024)
        .saturating_add(1);
    let mut raw_bytes = Vec::new();
    if let Err(err) = io::stdin().lock().take(limit).read_to_end(&mut raw_bytes) {
        eprintln!("memolatch hook warning: failed reading stdin ({err}); failing open");
        println!("{{}}");
        return ExitCode::SUCCESS;
    }

    if raw_bytes.len() > hooks::MAX_HOOK_STDIN_BYTES {
        eprintln!(
            "memolatch hook warning: stdin payload exceeded {} bytes; ignoring",
            hooks::MAX_HOOK_STDIN_BYTES
        );
        println!("{{}}");
        return ExitCode::SUCCESS;
    }

    let raw_stdin = match String::from_utf8(raw_bytes) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("memolatch hook warning: non-UTF-8 stdin ({err}); ignoring");
            println!("{{}}");
            return ExitCode::SUCCESS;
        }
    };

    let root = match vault::resolve_vault_root(vault_override) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("memolatch hook warning: {err}");
            println!("{{}}");
            return ExitCode::SUCCESS;
        }
    };

    let vault = match Vault::open(root) {
        Ok(v) => v,
        Err(err) => {
            eprintln!("memolatch hook warning: {err}");
            println!("{{}}");
            return ExitCode::SUCCESS;
        }
    };

    let env = match OsEnv::from_host() {
        Ok(e) => e,
        Err(err) => {
            eprintln!("memolatch hook warning: {err}");
            println!("{{}}");
            return ExitCode::SUCCESS;
        }
    };

    let bin = current_binary_path();
    match hooks::handle_hook(&vault, &env, event, harness_id, &raw_stdin, Some(&bin)) {
        Ok(output) => match hooks::render_hook_stdout(harness_id, event, &output) {
            Ok(rendered) => {
                println!("{rendered}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("memolatch hook warning: {err}");
                println!("{{}}");
                ExitCode::SUCCESS
            }
        },
        Err(err) => {
            eprintln!("memolatch hook warning: {err}");
            println!("{{}}");
            ExitCode::SUCCESS
        }
    }
}

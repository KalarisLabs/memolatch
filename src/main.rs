use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use memolatch::{
    harness, hooks,
    index::VaultIndex,
    model::Lane,
    paths, vault,
};
use serde_json::json;
use std::path::PathBuf;
use std::process::Command;

#[derive(Parser)]
#[command(
    name = "memolatch",
    version,
    about = "One local, zero-LLM, Obsidian-style memory vault shared by every coding agent."
)]
struct Cli {
    /// Override vault directory (defaults to MEMOLATCH_VAULT or ~/.memolatch)
    #[arg(long, global = true)]
    vault: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Auto-bootstrap ~/.memolatch + universal SKILL.md and wire detected coding agents
    #[command(alias = "init")]
    Connect {
        /// Target harness id (e.g. claude, codex, cursor, t3code) or 'all'
        #[arg(default_value = "all")]
        target: String,
        #[arg(long)]
        json: bool,
    },

    /// Return compact, prompt-cache-stable L0/L1 context (global + current project)
    Context {
        #[arg(long)]
        repo: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },

    /// Read-only FTS5/BM25 + ontology + freshness-filtered recall
    Recall {
        query: String,
        #[arg(long, default_value = "all")]
        scope: String,
        #[arg(long, default_value_t = 8)]
        limit: usize,
        #[arg(long)]
        include_stale: bool,
        #[arg(long)]
        repo: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },

    /// Sanitize, evidence-gate, write canonical Markdown, and index in FTS5/BM25
    Save {
        #[arg(long)]
        lane: String,
        #[arg(long)]
        text: String,
        #[arg(long)]
        scope: Option<String>,
        #[arg(long, name = "ref")]
        ref_id: Option<String>,
        #[arg(long)]
        anchor: Vec<String>,
        #[arg(long)]
        repo: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },

    /// On-demand drill-down into immutable raw evidence stored in inbox/
    ReadRef {
        ref_id: String,
    },

    /// Append a new revision and mark the prior record as SUPERSEDED
    Supersede {
        old_id: String,
        #[arg(long)]
        text: String,
        #[arg(long)]
        json: bool,
    },

    /// Deterministically flip affected Lane-A facts to STALE when a commit or file changes
    Invalidate {
        #[arg(long)]
        commit: Option<String>,
        #[arg(long)]
        file: Option<String>,
        #[arg(long)]
        json: bool,
    },

    /// Inspect FRESH / STALE / ADVISORY counts and vault health
    Status {
        #[arg(long)]
        repo: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },

    /// Reconstruct .latch/index.sqlite cleanly from canonical Markdown files
    Rebuild {
        #[arg(long)]
        json: bool,
    },

    /// Verify OS paths, wired coding agents, and SQLite/Markdown read-write integrity
    Doctor {
        #[arg(long)]
        json: bool,
    },

    /// Open the vault in Obsidian or the system default file manager
    Open,

    /// Cleanly remove hooks and universal SKILL.md (never deletes ~/.memolatch)
    Uninstall {
        #[arg(long)]
        json: bool,
    },

    /// Native lifecycle hook endpoints (stdin JSON -> stdout JSON)
    Hook {
        #[command(subcommand)]
        event: HookEvent,
    },
}

#[derive(Subcommand)]
enum HookEvent {
    SessionStart {
        #[arg(long, default_value = "generic")]
        harness: String,
    },
    PrePrompt {
        #[arg(long, default_value = "generic")]
        harness: String,
    },
    PostTool {
        #[arg(long, default_value = "generic")]
        harness: String,
    },
    Stop {
        #[arg(long, default_value = "generic")]
        harness: String,
    },
    PreCompact {
        #[arg(long, default_value = "generic")]
        harness: String,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let vault_root = match cli.vault {
        Some(p) => p,
        None => paths::vault_root()?,
    };

    match cli.command {
        Commands::Connect { target, json: as_json } => {
            let report = harness::connect_harnesses(&vault_root, &target)?;
            let _ = VaultIndex::open(&vault_root)?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("MemoLatch ready (zero-LLM, local-first)");
                println!("  Vault:     {}", report.vault_root);
                println!("  Skill:     {}", report.skill_path);
                if report.connected.is_empty() {
                    println!("  Harnesses: universal SKILL.md installed (no specific harness dirs detected yet; auto-adopt enabled)");
                } else {
                    println!("  Harnesses: {}", report.connected.join(", "));
                }
            }
        }

        Commands::Context { repo, json: as_json } => {
            let cwd = repo.unwrap_or_else(|| std::env::current_dir().unwrap_or_default());
            let project = paths::resolve_project_slug(&cwd);
            let idx = VaultIndex::open(&vault_root)?;
            let cfg = vault::load_config(&vault_root)?;
            let brief = idx.build_context_brief(&vault_root, Some(&project), cfg.max_context_chars)?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "vault": vault_root.display().to_string(),
                        "project": project,
                        "context": brief,
                    }))?
                );
            } else {
                print!("{}", brief);
            }
        }

        Commands::Recall {
            query,
            scope,
            limit,
            include_stale,
            repo,
            json: as_json,
        } => {
            let cwd = repo.unwrap_or_else(|| std::env::current_dir().unwrap_or_default());
            let project = paths::resolve_project_slug(&cwd);
            let idx = VaultIndex::open(&vault_root)?;
            let hits = idx.recall(&query, &scope, Some(&project), limit, include_stale)?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&hits)?);
            } else if hits.is_empty() {
                println!("No matching memories for \"{}\".", query);
            } else {
                for (i, h) in hits.iter().enumerate() {
                    println!(
                        "{}. [{} | {} | {}] ({:.2}) {}",
                        i + 1,
                        h.record.scope,
                        h.record.lane.as_str(),
                        h.record.freshness.as_str(),
                        h.score,
                        h.record.text
                    );
                    println!("   id: {}  file: {}", h.record.id, h.record.source_file);
                }
            }
        }

        Commands::Save {
            lane,
            text,
            scope,
            ref_id,
            anchor,
            repo,
            json: as_json,
        } => {
            let parsed_lane = Lane::from_str_lossy(&lane)
                .ok_or_else(|| anyhow::anyhow!("Unknown lane '{}'. Use fact, decision, advisory, or lesson.", lane))?;
            let resolved_scope = match scope {
                Some(s) if s.eq_ignore_ascii_case("global") => "global".to_string(),
                Some(s) => paths::slugify(&paths::normalize_nfc(&s)),
                None => {
                    let cwd = repo.unwrap_or_else(|| std::env::current_dir().unwrap_or_default());
                    paths::resolve_project_slug(&cwd)
                }
            };
            let idx = VaultIndex::open(&vault_root)?;
            let res = idx.save_memory(
                &vault_root,
                parsed_lane,
                &resolved_scope,
                &text,
                ref_id,
                anchor,
                None,
            )?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "record": res.record,
                        "promoted_to_lesson": res.promoted_to_lesson,
                        "redacted_secrets": res.redacted_secrets,
                    }))?
                );
            } else {
                println!(
                    "Saved {} [{} | {}] -> {}",
                    res.record.id,
                    res.record.lane.as_str(),
                    res.record.scope,
                    res.record.source_file
                );
                if res.promoted_to_lesson {
                    println!("  Promoted confirmed advisory to durable global lesson!");
                }
                if !res.redacted_secrets.is_empty() {
                    println!(
                        "  L1 Sanitizer redacted: {}",
                        res.redacted_secrets.join(", ")
                    );
                }
            }
        }

        Commands::ReadRef { ref_id } => {
            let content = vault::read_inbox_ref(&vault_root, &ref_id)?;
            print!("{}", content);
        }

        Commands::Supersede {
            old_id,
            text,
            json: as_json,
        } => {
            let idx = VaultIndex::open(&vault_root)?;
            let rec = idx.supersede(&vault_root, &old_id, &text)?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&rec)?);
            } else {
                println!("Created {} superseding {}", rec.id, old_id);
            }
        }

        Commands::Invalidate {
            commit,
            file,
            json: as_json,
        } => {
            let needle = match (commit, file) {
                (Some(c), _) => c,
                (None, Some(f)) => f,
                (None, None) => bail!("Provide either --commit <sha> or --file <path>"),
            };
            let idx = VaultIndex::open(&vault_root)?;
            let ids = idx.invalidate(&vault_root, &needle)?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "invalidated": ids,
                        "count": ids.len(),
                    }))?
                );
            } else {
                println!("Marked {} Lane-A fact(s) STALE for '{}'.", ids.len(), needle);
            }
        }

        Commands::Status { repo, json: as_json } => {
            let cwd = repo.unwrap_or_else(|| std::env::current_dir().unwrap_or_default());
            let project = paths::resolve_project_slug(&cwd);
            let idx = VaultIndex::open(&vault_root)?;
            let st = idx.status(&vault_root, Some(&project))?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&st)?);
            } else {
                println!("Vault:    {}", st.vault_root);
                println!("Project:  {}", st.project.as_deref().unwrap_or("(none)"));
                println!(
                    "Records:  {} total ({} FRESH, {} STALE, {} EXPIRED, {} SUPERSEDED)",
                    st.total, st.fresh, st.stale, st.expired, st.superseded
                );
                println!(
                    "Lanes:    {} facts, {} decisions, {} advisory, {} lessons",
                    st.facts, st.decisions, st.advisory, st.lessons
                );
                println!("Inbox:    {} raw refs | Audit ledger: {} entries", st.inbox_refs, st.audit_entries);
            }
        }

        Commands::Rebuild { json: as_json } => {
            let idx = VaultIndex::open(&vault_root)?;
            let count = idx.rebuild(&vault_root)?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({ "rebuilt_records": count }))?
                );
            } else {
                println!("Rebuilt SQLite FTS5/BM25 index from {} Markdown entries.", count);
            }
        }

        Commands::Doctor { json: as_json } => {
            vault::ensure_vault(&vault_root)?;
            let idx = VaultIndex::open(&vault_root)?;
            let st = idx.status(&vault_root, None)?;
            let home = dirs::home_dir().unwrap_or_default();
            let skill_exists = home
                .join(".agents")
                .join("skills")
                .join("memolatch")
                .join("SKILL.md")
                .is_file();
            let detected: Vec<String> = harness::detect_harnesses(&home)
                .into_iter()
                .filter(|h| h.detected)
                .map(|h| h.id)
                .collect();
            let cfg = vault::load_config(&vault_root)?;

            // Quick read/write integrity check on SQLite FTS5
            let fts_ok = idx.recall("memolatch", "all", None, 1, true).is_ok();

            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": fts_ok,
                        "vault_root": vault_root.display().to_string(),
                        "universal_skill_installed": skill_exists,
                        "detected_harnesses": detected,
                        "connected_harnesses": cfg.connected_harnesses,
                        "sqlite_fts5_ok": fts_ok,
                        "records": st.total,
                        "audit_entries": st.audit_entries,
                    }))?
                );
            } else {
                println!("MemoLatch Doctor");
                println!("  [OK] Vault root:       {}", vault_root.display());
                println!(
                    "  [{}] Universal skill:  ~/.agents/skills/memolatch/SKILL.md",
                    if skill_exists { "OK" } else { "MISSING - run `memolatch connect all`" }
                );
                println!(
                    "  [{}] SQLite WAL+FTS5:  {} records, {} audit entries",
                    if fts_ok { "OK" } else { "ERR" },
                    st.total,
                    st.audit_entries
                );
                println!(
                    "  [INFO] Detected harnesses:  {}",
                    if detected.is_empty() {
                        "(none)".to_string()
                    } else {
                        detected.join(", ")
                    }
                );
                println!(
                    "  [INFO] Connected harnesses: {}",
                    if cfg.connected_harnesses.is_empty() {
                        "(none)".to_string()
                    } else {
                        cfg.connected_harnesses.join(", ")
                    }
                );
            }
        }

        Commands::Open => {
            vault::ensure_vault(&vault_root)?;
            #[cfg(target_os = "macos")]
            let _ = Command::new("open").arg(&vault_root).status();
            #[cfg(target_os = "linux")]
            let _ = Command::new("xdg-open").arg(&vault_root).status();
            #[cfg(target_os = "windows")]
            let _ = Command::new("cmd")
                .args(["/C", "start", "", &vault_root.display().to_string()])
                .status();
            println!("Opened vault: {}", vault_root.display());
        }

        Commands::Uninstall { json: as_json } => {
            let removed = harness::uninstall_integrations(&vault_root)?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "removed": removed,
                        "vault_preserved": vault_root.display().to_string(),
                    }))?
                );
            } else {
                println!("Removed MemoLatch hooks and universal skill.");
                println!("Your Obsidian Markdown vault at {} was preserved.", vault_root.display());
            }
        }

        Commands::Hook { event } => {
            let (event_name, harness_id) = match event {
                HookEvent::SessionStart { harness } => ("session-start", harness),
                HookEvent::PrePrompt { harness } => ("pre-prompt", harness),
                HookEvent::PostTool { harness } => ("post-tool", harness),
                HookEvent::Stop { harness } => ("stop", harness),
                HookEvent::PreCompact { harness } => ("pre-compact", harness),
            };
            let out = hooks::handle_hook(&vault_root, event_name, &harness_id)?;
            println!("{}", serde_json::to_string(&out)?);
        }
    }

    Ok(())
}

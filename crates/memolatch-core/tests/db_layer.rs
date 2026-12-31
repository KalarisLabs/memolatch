use std::thread;

use memolatch_core::db::{
    GENESIS_PREV_HASH, HOOK_DEDUP_MAX_ROWS, HarnessStateRecord, INDEX_SCHEMA_VERSION, IndexDb,
    VaultFileRecord, compute_audit_entry_hash, expand_code_tokens_for_fts,
};
use memolatch_core::{
    EntryKind, EntryStatus, EvidenceRef, FileAnchor, Freshness, Lane, LineageEdge, LineageRelation,
    MemolatchError, MemoryEntry, RecallQuery, Role, SCHEMA_VERSION, Scope, SourceSystem, TrustTier,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

fn sample_memory(id: &str, scope: Scope, lane: Lane, title: &str, body: &str) -> MemoryEntry {
    let (kind, trust_tier) = match lane {
        Lane::A => (EntryKind::Fact, TrustTier::ToolGrounded),
        Lane::B => (EntryKind::Decision, TrustTier::HumanVerified),
        Lane::C => (EntryKind::Advisory, TrustTier::AgentAdvisory),
    };
    let (project_id, project_slug, source_file) = match scope {
        Scope::Global => (None, None, Some("global/rules.md".to_string())),
        Scope::Project => (
            Some("proj_alpha001".to_string()),
            Some("alpha".to_string()),
            Some("projects/alpha/facts.md".to_string()),
        ),
    };

    MemoryEntry {
        id: id.to_string(),
        lane,
        kind,
        scope,
        project_id,
        project_slug,
        title: title.to_string(),
        body: body.to_string(),
        tags: vec!["rust".to_string()],
        wikilinks: vec!["[[architecture]]".to_string()],
        trust_tier,
        status: EntryStatus::Active,
        freshness: Freshness::Fresh,
        source_system: SourceSystem::Cli,
        actor_harness: Some("claude-code".to_string()),
        orchestrator: Some("t3-code".to_string()),
        session_id: Some("sess_001".to_string()),
        worktree_branch: Some("main".to_string()),
        worktree_head_sha: Some("1111111".to_string()),
        anchors: Vec::new(),
        evidence_refs: Vec::new(),
        supersedes_id: None,
        superseded_by_id: None,
        confirmed_sessions: vec!["sess_001".to_string()],
        ttl_seconds: Some(604_800),
        created_at: "2026-12-24T10:00:00Z".to_string(),
        updated_at: "2026-12-24T10:00:00Z".to_string(),
        verified_at: Some("2026-12-24T10:00:00Z".to_string()),
        expires_at: None,
        source_file,
        content_blake3: Some("deadbeef".to_string()),
    }
}

fn sample_evidence(ref_id: &str) -> EvidenceRef {
    EvidenceRef {
        ref_id: ref_id.to_string(),
        role: Role::Tool,
        source_system: SourceSystem::TestRunner,
        project_id: Some("proj_alpha001".to_string()),
        actor_harness: Some("codex".to_string()),
        orchestrator: Some("paseo".to_string()),
        session_id: Some("paseo_agent_42".to_string()),
        command: Some("cargo test --workspace".to_string()),
        exit_code: Some(0),
        inbox_path: format!("inbox/2026-12/{ref_id}.md"),
        sha256: "a".repeat(64),
        blake3: "b".repeat(64),
        byte_len: 1024,
        created_at: "2026-12-24T12:30:00Z".to_string(),
        excerpt: Some("test result: ok. 42 passed".to_string()),
    }
}

#[test]
fn open_modes_pragmas_and_strict_read_only_enforcement() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join(".latch/index.sqlite");

    // Read-write open creates parent dir, enables WAL + pragmas, initializes schema idempotently.
    let mut rw = IndexDb::open_read_write(&db_path).expect("open rw");
    assert!(!rw.is_read_only());
    assert_eq!(rw.schema_version().expect("schema_version"), SCHEMA_VERSION);

    let journal_mode: String = rw
        .connection()
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .expect("pragma journal_mode");
    assert_eq!(journal_mode.to_ascii_lowercase(), "wal");

    let busy_timeout: i64 = rw
        .connection()
        .query_row("PRAGMA busy_timeout", [], |r| r.get(0))
        .expect("pragma busy_timeout");
    assert_eq!(busy_timeout, 15_000);

    let foreign_keys: i64 = rw
        .connection()
        .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
        .expect("pragma foreign_keys");
    assert_eq!(foreign_keys, 1);

    // Seed one memory via RW so RO can read it.
    let mem = sample_memory(
        "mem_ro_check",
        Scope::Global,
        Lane::B,
        "Read-only check",
        "Verify query_only enforcement",
    );
    rw.upsert_memory(&mem).expect("upsert");

    // Re-opening RW is idempotent.
    let rw2 = IndexDb::open_read_write(&db_path).expect("reopen rw");
    assert_eq!(
        rw2.schema_version().expect("schema_version"),
        SCHEMA_VERSION
    );
    drop(rw2);
    drop(rw);

    // Open strict read-only connection.
    let mut ro = IndexDb::open_read_only(&db_path).expect("open ro");
    assert!(ro.is_read_only());

    let query_only: i64 = ro
        .connection()
        .query_row("PRAGMA query_only", [], |r| r.get(0))
        .expect("pragma query_only");
    assert_eq!(query_only, 1);

    let ro_busy: i64 = ro
        .connection()
        .query_row("PRAGMA busy_timeout", [], |r| r.get(0))
        .expect("pragma busy_timeout");
    assert_eq!(ro_busy, 15_000);

    #[cfg(all(unix, target_pointer_width = "64"))]
    {
        let mmap_size: i64 = ro
            .connection()
            .query_row("PRAGMA mmap_size", [], |r| r.get(0))
            .expect("pragma mmap_size");
        assert_eq!(mmap_size, 67_108_864);
    }

    // Reads work cleanly.
    let loaded = ro
        .get_memory("mem_ro_check")
        .expect("get_memory")
        .expect("present");
    assert_eq!(loaded.title, "Read-only check");

    // ALL write attempts on read-only connection MUST fail with Sqlite error (query_only / readonly).
    let upsert_err = ro.upsert_memory(&mem).expect_err("ro upsert must fail");
    assert!(matches!(upsert_err, MemolatchError::Sqlite(_)));

    let audit_err = ro
        .append_audit("2026-12-24T12:00:00Z", "test", "cli", &json!({"x": 1}))
        .expect_err("ro append_audit must fail");
    assert!(matches!(audit_err, MemolatchError::Sqlite(_)));

    let dedup_err = ro
        .check_and_record_dedup("k1", 1000)
        .expect_err("ro dedup must fail");
    assert!(matches!(dedup_err, MemolatchError::Sqlite(_)));

    let raw_sql_err = ro
        .connection()
        .execute("INSERT INTO meta (key, value) VALUES ('x', 'y')", [])
        .expect_err("raw SQL insert on query_only=ON must fail");
    assert_ne!(raw_sql_err.to_string(), "");
}

#[test]
fn vault_files_evidence_refs_and_memory_roundtrip() {
    let dir = TempDir::new().expect("tempdir");
    let mut db = IndexDb::open_read_write(&dir.path().join("index.sqlite")).expect("open");

    // vault_files CRUD
    let f1 = VaultFileRecord {
        rel_path: "global/rules.md".to_string(),
        blake3_hex: "11".repeat(32),
        mtime_ns: 1_700_000_000_000_000_000,
        byte_len: 512,
        last_synced_ms: 1_700_000_000_100,
    };
    let f2 = VaultFileRecord {
        rel_path: "projects/alpha/facts.md".to_string(),
        blake3_hex: "22".repeat(32),
        mtime_ns: 1_700_000_000_000_000_500,
        byte_len: 1024,
        last_synced_ms: 1_700_000_000_200,
    };
    db.upsert_vault_file(&f1).expect("upsert f1");
    db.upsert_vault_file(&f2).expect("upsert f2");
    assert_eq!(
        db.get_vault_file("global/rules.md").expect("get"),
        Some(f1.clone())
    );
    assert_eq!(db.list_vault_files().expect("list"), vec![f1, f2]);
    assert!(db.delete_vault_file("global/rules.md").expect("delete"));
    assert!(
        !db.delete_vault_file("global/rules.md")
            .expect("delete missing")
    );

    // evidence_refs CRUD + revocation
    let ev = sample_evidence("ev_01JTEST0001");
    db.insert_evidence_ref(&ev).expect("insert ev");
    assert_eq!(
        db.get_evidence_ref(&ev.ref_id).expect("get ev"),
        Some(ev.clone())
    );
    assert_eq!(db.count_evidence_refs().expect("count"), 1);
    assert_eq!(db.get_evidence_revocation(&ev.ref_id).expect("rev"), None);

    db.revoke_evidence_ref(&ev.ref_id, "2026-12-24T13:00:00Z", "superseded test run")
        .expect("revoke");
    assert_eq!(
        db.get_evidence_revocation(&ev.ref_id).expect("rev"),
        Some((
            "2026-12-24T13:00:00Z".to_string(),
            "superseded test run".to_string()
        ))
    );
    let nf = db
        .revoke_evidence_ref("ev_nonexistent", "2026-12-24T13:00:00Z", "n/a")
        .expect_err("not found");
    assert!(matches!(nf, MemolatchError::NotFound(_)));

    // memory lossless round-trip + confirm metrics
    let mut mem = sample_memory(
        "mem_01JTEST0001",
        Scope::Project,
        Lane::C,
        "Advisory about Cargo workspace lock",
        "Always pass --locked in CI builds",
    );
    mem.anchors.push(FileAnchor {
        kind: "file".to_string(),
        path: "Cargo.toml".to_string(),
        blake3: Some("cc".repeat(32)),
        commit: Some("abcdef1".to_string()),
    });
    mem.evidence_refs.push(ev.ref_id.clone());

    db.upsert_memory(&mem).expect("upsert mem");
    let loaded = db.get_memory(&mem.id).expect("get mem").expect("exists");
    assert_eq!(loaded, mem);

    // Increment confirm without promotion first, then with promotion.
    assert_eq!(db.increment_confirm(&mem.id, false).expect("confirm 1"), 2);
    let after1 = db.get_memory(&mem.id).expect("get").expect("exists");
    assert_eq!(after1.trust_tier, TrustTier::AgentAdvisory);
    assert_eq!(after1.kind, EntryKind::Advisory);

    assert_eq!(db.increment_confirm(&mem.id, true).expect("confirm 2"), 3);
    let after2 = db.get_memory(&mem.id).expect("get").expect("exists");
    assert_eq!(after2.trust_tier, TrustTier::AgentConfirmed);
    assert_eq!(after2.kind, EntryKind::Lesson);
    assert_eq!(
        db.get_confirm_count(&mem.id).expect("confirm count"),
        Some(3)
    );

    // Updating the memory preserves confirm_count and keeps FTS5 consistent.
    let mut updated = after2;
    updated.title = "Updated Cargo workspace lock lesson".to_string();
    db.upsert_memory(&updated).expect("re-upsert");
    assert_eq!(
        db.get_confirm_count(&mem.id).expect("confirm count"),
        Some(3)
    );

    // SQLite FTS5 internal integrity check must pass.
    db.connection()
        .execute(
            "INSERT INTO memories_fts(memories_fts) VALUES('integrity-check')",
            [],
        )
        .expect("fts5 integrity-check");
}

#[test]
fn fts5_symbol_search_punctuation_safety_and_ranking() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("index.sqlite");
    let mut rw = IndexDb::open_read_write(&db_path).expect("open rw");

    let mut m_cargo_deny = sample_memory(
        "mem_01",
        Scope::Project,
        Lane::B,
        "Enforce cargo-deny supply chain policy",
        "Run cargo-deny check advisories licenses bans in CI. Rule SD-01 forbids openssl.",
    );
    m_cargo_deny.tags = vec!["cargo-deny".to_string(), "SD-01".to_string()];

    let mut m_auth = sample_memory(
        "mem_02",
        Scope::Project,
        Lane::A,
        "Auth middleware lives in src/auth.rs",
        "Token verification happens in src/auth.rs. Rust path foo::bar handles a-b edge cases.",
    );
    m_auth.anchors = vec![FileAnchor {
        kind: "file".to_string(),
        path: "src/auth.rs".to_string(),
        blake3: Some("aa".repeat(32)),
        commit: Some("1234567".to_string()),
    }];

    let m_stale = {
        let mut m = sample_memory(
            "mem_03",
            Scope::Project,
            Lane::A,
            "Auth middleware lives in src/auth.rs",
            "Older stale observation referencing src/auth.rs and foo::bar",
        );
        m.freshness = Freshness::Stale;
        m
    };

    let m_superseded = {
        let mut m = sample_memory(
            "mem_04",
            Scope::Project,
            Lane::B,
            "Legacy cargo-deny rule",
            "Superseded policy for cargo-deny",
        );
        m.status = EntryStatus::Superseded;
        m
    };

    let m_expired = {
        let mut m = sample_memory(
            "mem_05",
            Scope::Project,
            Lane::A,
            "Expired cargo-deny check",
            "Expired fact mentioning cargo-deny",
        );
        m.freshness = Freshness::Expired;
        m
    };

    let m_invalidated = {
        let mut m = sample_memory(
            "mem_06",
            Scope::Project,
            Lane::A,
            "Invalidated cargo-deny check",
            "Invalidated fact mentioning cargo-deny",
        );
        m.status = EntryStatus::Invalidated;
        m
    };

    let m_global_advisory = sample_memory(
        "mem_07",
        Scope::Global,
        Lane::C,
        "Unclosed quote and C++ notes",
        "Handle unclosed strings and C++ bindings safely.",
    );

    rw.upsert_memories_batch(&[
        m_cargo_deny,
        m_auth,
        m_stale,
        m_superseded,
        m_expired,
        m_invalidated,
        m_global_advisory,
    ])
    .expect("batch upsert");
    drop(rw);

    // Run all recall queries through strict read-only connection!
    let ro = IndexDb::open_read_only(&db_path).expect("open ro");

    // 1. Symbol search: `cargo-deny` (excludes superseded, invalidated, expired by default!)
    let hits = ro
        .search_fts(&RecallQuery {
            query: "cargo-deny".to_string(),
            project_id: Some("proj_alpha001".to_string()),
            ..RecallQuery::default()
        })
        .expect("search cargo-deny");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].entry.id, "mem_01");
    assert!(hits[0].score > 0.0);

    // 2. With `include_history = true`, superseded/expired/invalidated are included.
    let hist_hits = ro
        .search_fts(&RecallQuery {
            query: "cargo-deny".to_string(),
            project_id: Some("proj_alpha001".to_string()),
            include_history: true,
            ..RecallQuery::default()
        })
        .expect("search cargo-deny with history");
    assert_eq!(hist_hits.len(), 4);
    assert_eq!(hist_hits[0].entry.id, "mem_01");

    // 3. Symbol search: `src/auth.rs` — FRESH mem_02 must outrank STALE mem_03.
    let auth_hits = ro
        .search_fts(&RecallQuery {
            query: "src/auth.rs".to_string(),
            project_id: Some("proj_alpha001".to_string()),
            include_stale: true,
            ..RecallQuery::default()
        })
        .expect("search src/auth.rs");
    assert_eq!(auth_hits.len(), 2);
    assert_eq!(auth_hits[0].entry.id, "mem_02");
    assert_eq!(auth_hits[1].entry.id, "mem_03");
    assert!(auth_hits[0].score > auth_hits[1].score);

    // 4. `include_stale = false` filters out mem_03.
    let fresh_only = ro
        .search_fts(&RecallQuery {
            query: "src/auth.rs".to_string(),
            project_id: Some("proj_alpha001".to_string()),
            include_stale: false,
            ..RecallQuery::default()
        })
        .expect("search fresh only");
    assert_eq!(fresh_only.len(), 1);
    assert_eq!(fresh_only[0].entry.id, "mem_02");

    // 5. Symbol search: `SD-01`
    let sd_hits = ro
        .search_fts(&RecallQuery {
            query: "SD-01".to_string(),
            ..RecallQuery::default()
        })
        .expect("search SD-01");
    assert_eq!(sd_hits.len(), 1);
    assert_eq!(sd_hits[0].entry.id, "mem_01");

    // 6. Weird punctuation queries MUST NEVER crash FTS5!
    let weird_queries = [
        "foo::bar",
        "c++",
        "\"unclosed",
        "a-b",
        "AND OR NOT NEAR",
        "foo (bar) ^baz*",
        "\"\"\" +++ --- ??? ::: ()",
        "a:b:c::d///e---f",
    ];
    for q in weird_queries {
        let res = ro.search_fts(&RecallQuery {
            query: q.to_string(),
            ..RecallQuery::default()
        });
        assert!(res.is_ok(), "query '{q}' must not error: {res:?}");
    }

    // Verify specific weird punctuation queries match expected entries.
    let foo_bar = ro
        .search_fts(&RecallQuery {
            query: "foo::bar".to_string(),
            include_stale: false,
            ..RecallQuery::default()
        })
        .expect("foo::bar");
    assert_eq!(foo_bar.len(), 1);
    assert_eq!(foo_bar[0].entry.id, "mem_02");

    let ab_hits = ro
        .search_fts(&RecallQuery {
            query: "a-b".to_string(),
            ..RecallQuery::default()
        })
        .expect("a-b");
    assert_eq!(ab_hits.len(), 1);
    assert_eq!(ab_hits[0].entry.id, "mem_02");

    let unclosed_hits = ro
        .search_fts(&RecallQuery {
            query: "\"unclosed".to_string(),
            ..RecallQuery::default()
        })
        .expect("unclosed");
    assert_eq!(unclosed_hits.len(), 1);
    assert_eq!(unclosed_hits[0].entry.id, "mem_07");

    // 7. Empty-query top-active fallback returns active non-expired memories ordered by lane/freshness weight.
    let fallback = ro
        .search_fts(&RecallQuery {
            query: "   ".to_string(),
            project_id: Some("proj_alpha001".to_string()),
            include_stale: true,
            ..RecallQuery::default()
        })
        .expect("empty fallback");
    // Active non-expired entries: mem_01 (Lane B, proj), mem_02 (Lane A fresh, proj),
    // mem_07 (Lane C advisory, global), mem_03 (Lane A stale, proj).
    assert_eq!(fallback.len(), 4);
    assert_eq!(fallback[0].entry.id, "mem_01");
    assert_eq!(fallback[1].entry.id, "mem_02");
}

#[test]
fn lineage_dag_cycle_rejection_and_recursive_stale_cascade() {
    let dir = TempDir::new().expect("tempdir");
    let mut db = IndexDb::open_read_write(&dir.path().join("index.sqlite")).expect("open");

    let now = "2026-12-24T11:00:00Z";
    let edge = |from: &str, to: &str, relation: LineageRelation| LineageEdge {
        from_id: from.to_string(),
        to_id: to.to_string(),
        relation,
        created_at: now.to_string(),
    };

    // Self-loop rejected.
    let self_err = db
        .add_lineage_edge(&edge("A", "A", LineageRelation::DerivedFrom))
        .expect_err("self-loop must fail");
    assert!(matches!(self_err, MemolatchError::CycleDetected(_)));

    // Multi-node cycle: A -> B -> C -> A must reject C -> A with CycleDetected.
    db.add_lineage_edge(&edge("A", "B", LineageRelation::DerivedFrom))
        .expect("A->B");
    db.add_lineage_edge(&edge("B", "C", LineageRelation::DerivedFrom))
        .expect("B->C");
    let cycle_err = db
        .add_lineage_edge(&edge("C", "A", LineageRelation::DerivedFrom))
        .expect_err("C->A must be rejected as cycle");
    assert!(matches!(cycle_err, MemolatchError::CycleDetected(_)));

    // Build a realistic DAG for WITH RECURSIVE stale cascade:
    //   ev_root --grounds--> mem_a <--derived_from-- mem_b <--derived_from-- mem_d
    //                              <--derived_from-- mem_c <--derived_from-- mem_d (diamond!)
    //   mem_newer --supersedes--> mem_a (MUST NOT cascade!)
    //   mem_unrelated (isolated, MUST NOT cascade!)
    let memories = vec![
        sample_memory(
            "mem_a",
            Scope::Project,
            Lane::A,
            "Fact A",
            "Grounded by ev_root",
        ),
        sample_memory("mem_b", Scope::Project, Lane::A, "Fact B", "Derived from A"),
        sample_memory(
            "mem_c",
            Scope::Project,
            Lane::C,
            "Lesson C",
            "Derived from A",
        ),
        sample_memory(
            "mem_d",
            Scope::Project,
            Lane::C,
            "Advisory D",
            "Derived from B and C",
        ),
        sample_memory(
            "mem_newer",
            Scope::Project,
            Lane::B,
            "Superseding decision",
            "Replaces A",
        ),
        sample_memory(
            "mem_unrelated",
            Scope::Project,
            Lane::A,
            "Unrelated",
            "Independent fact",
        ),
    ];
    db.upsert_memories_batch(&memories).expect("upsert");

    db.add_lineage_edge(&edge("ev_root", "mem_a", LineageRelation::Grounds))
        .expect("ev->a");
    db.add_lineage_edge(&edge("mem_b", "mem_a", LineageRelation::DerivedFrom))
        .expect("b->a");
    db.add_lineage_edge(&edge("mem_c", "mem_a", LineageRelation::DerivedFrom))
        .expect("c->a");
    db.add_lineage_edge(&edge("mem_d", "mem_b", LineageRelation::DerivedFrom))
        .expect("d->b");
    db.add_lineage_edge(&edge("mem_d", "mem_c", LineageRelation::DerivedFrom))
        .expect("d->c");
    db.add_lineage_edge(&edge("mem_newer", "mem_a", LineageRelation::Supersedes))
        .expect("newer supersedes a");

    // Verify WITH RECURSIVE descendants from evidence root and from mem_a.
    assert_eq!(
        db.get_descendants_recursive("ev_root")
            .expect("desc ev_root"),
        vec!["mem_a", "mem_b", "mem_c", "mem_d"]
    );
    assert_eq!(
        db.get_descendants_recursive("mem_a").expect("desc mem_a"),
        vec!["mem_b", "mem_c", "mem_d"]
    );

    // Execute atomic stale cascade starting from ev_root.
    let marked = db
        .mark_stale_cascade(
            &["ev_root".to_string()],
            "upstream test evidence revoked",
            "claude-code",
            "2026-12-24T12:00:00Z",
        )
        .expect("mark_stale_cascade");
    assert_eq!(marked, vec!["mem_a", "mem_b", "mem_c", "mem_d"]);

    for id in ["mem_a", "mem_b", "mem_c", "mem_d"] {
        let entry = db.get_memory(id).expect("get").expect("exists");
        assert_eq!(entry.freshness, Freshness::Stale, "{id} should be STALE");
    }
    assert_eq!(
        db.get_memory("mem_newer")
            .expect("get")
            .expect("exists")
            .freshness,
        Freshness::Fresh
    );
    assert_eq!(
        db.get_memory("mem_unrelated")
            .expect("get")
            .expect("exists")
            .freshness,
        Freshness::Fresh
    );

    // Audit ledger recorded the cascade and chain verifies cleanly.
    let (count, valid) = db.verify_audit_chain().expect("verify audit");
    assert_eq!(count, 1);
    assert!(valid);
    let entries = db.list_audit_entries(10).expect("list audit");
    assert_eq!(entries[0].action, "stale_cascade");
}

#[test]
fn audit_ledger_sha256_hash_chain_verification_and_tamper_detection() {
    let dir = TempDir::new().expect("tempdir");
    let mut db = IndexDb::open_read_write(&dir.path().join("index.sqlite")).expect("open");

    // Empty chain verifies cleanly as (0, true).
    assert_eq!(db.verify_audit_chain().expect("empty chain"), (0, true));

    // Append 3 entries (deliberately unsorted nested keys to test canonicalization).
    let e1 = db
        .append_audit(
            "2026-12-24T10:00:00Z",
            "save",
            "claude-code",
            &json!({"z": 2, "a": {"d": 4, "b": 1}, "target_id": "mem_1"}),
        )
        .expect("append 1");
    assert_eq!(e1.seq, 1);
    assert_eq!(e1.prev_hash, GENESIS_PREV_HASH);

    // Independently recompute canonical length-prefixed SHA-256 over all 6 immutable fields:
    // (seq, timestamp_utc, event_type, harness, prev_hash, canonical_payload_json).
    let expected_payload_1 = r#"{"a":{"b":1,"d":4},"target_id":"mem_1","z":2}"#;
    let mut manual = Sha256::new();
    manual.update(b"memolatch:audit:v1\0");
    for field in [
        "1",
        "2026-12-24T10:00:00Z",
        "save",
        "claude-code",
        GENESIS_PREV_HASH,
        expected_payload_1,
        "mem_1",
        "",
        "",
    ] {
        manual.update(format!("{}:{field}\n", field.len()).as_bytes());
    }
    let expected_hash_1 = hex::encode(manual.finalize());
    assert_eq!(e1.entry_hash, expected_hash_1);
    assert_eq!(
        e1.entry_hash,
        compute_audit_entry_hash(
            1,
            "2026-12-24T10:00:00Z",
            "save",
            "claude-code",
            GENESIS_PREV_HASH,
            expected_payload_1,
            "mem_1",
            None,
            None,
        )
    );

    let e2 = db
        .append_audit(
            "2026-12-24T10:01:00Z",
            "supersede",
            "codex",
            &json!({"target_id": "mem_2", "replaces": "mem_1"}),
        )
        .expect("append 2");
    assert_eq!(e2.seq, 2);
    assert_eq!(e2.prev_hash, e1.entry_hash);

    let e3 = db
        .append_audit(
            "2026-12-24T10:02:00Z",
            "invalidate",
            "antigravity",
            &json!({"target_id": "mem_2", "reason": "commit drift"}),
        )
        .expect("append 3");
    assert_eq!(e3.seq, 3);
    assert_eq!(e3.prev_hash, e2.entry_hash);

    assert_eq!(db.verify_audit_chain().expect("intact chain"), (3, true));

    // list_audit_entries returns newest-first and honors limit.
    let recent = db.list_audit_entries(2).expect("list 2");
    assert_eq!(recent.len(), 2);
    assert_eq!(recent[0].seq, 3);
    assert_eq!(recent[1].seq, 2);

    // Tamper test 1: mutate timestamp_utc on seq=2 -> MUST fail verify_audit_chain().
    db.connection()
        .execute(
            "UPDATE audit_ledger SET timestamp_utc = '2026-12-24T10:59:59Z' WHERE seq = 2",
            [],
        )
        .expect("tamper timestamp_utc");
    assert_eq!(
        db.verify_audit_chain().expect("verify tampered ts"),
        (3, false)
    );
    db.connection()
        .execute(
            "UPDATE audit_ledger SET timestamp_utc = '2026-12-24T10:01:00Z' WHERE seq = 2",
            [],
        )
        .expect("restore timestamp_utc");
    assert_eq!(db.verify_audit_chain().expect("restored ts"), (3, true));

    // Tamper test 2: mutate event_type on seq=2 -> MUST fail verify_audit_chain().
    db.connection()
        .execute(
            "UPDATE audit_ledger SET event_type = 'save' WHERE seq = 2",
            [],
        )
        .expect("tamper event_type");
    assert_eq!(
        db.verify_audit_chain().expect("verify tampered event_type"),
        (3, false)
    );
    db.connection()
        .execute(
            "UPDATE audit_ledger SET event_type = 'supersede' WHERE seq = 2",
            [],
        )
        .expect("restore event_type");
    assert_eq!(
        db.verify_audit_chain().expect("restored event_type"),
        (3, true)
    );

    // Tamper test 3: mutate harness on seq=2 -> MUST fail verify_audit_chain().
    db.connection()
        .execute(
            "UPDATE audit_ledger SET harness = 'rogue-agent' WHERE seq = 2",
            [],
        )
        .expect("tamper harness");
    assert_eq!(
        db.verify_audit_chain().expect("verify tampered harness"),
        (3, false)
    );
    db.connection()
        .execute(
            "UPDATE audit_ledger SET harness = 'codex' WHERE seq = 2",
            [],
        )
        .expect("restore harness");
    assert_eq!(
        db.verify_audit_chain().expect("restored harness"),
        (3, true)
    );

    // Tamper test 4: mutate payload_json of seq=2 directly in SQLite!
    db.connection()
        .execute(
            "UPDATE audit_ledger SET payload_json = '{\"tampered\":true}' WHERE seq = 2",
            [],
        )
        .expect("tamper payload");
    let (count, valid) = db.verify_audit_chain().expect("verify tampered");
    assert_eq!(count, 3);
    assert!(!valid, "tampered payload_json MUST invalidate audit chain");

    // Tamper test 5: deleting a middle row breaks contiguous seq and prev_hash link on seq=3!
    db.connection()
        .execute("DELETE FROM audit_ledger WHERE seq = 2", [])
        .expect("delete middle row");
    let (count_after_del, valid_after_del) = db.verify_audit_chain().expect("verify gap");
    assert_eq!(count_after_del, 2);
    assert!(
        !valid_after_del,
        "deleted ledger row MUST break prev_hash chain"
    );
}

#[test]
fn open_read_write_skips_write_tx_when_initialized_and_lists_by_file() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("fast_open.sqlite");

    let mut db1 = IndexDb::open_read_write(&db_path).expect("first open");
    let mut m1 = sample_memory("m_f1", Scope::Global, Lane::B, "First", "Body 1");
    m1.source_file = Some("global/decisions.md".to_string());
    let mut m2 = sample_memory("m_f2", Scope::Global, Lane::B, "Second", "Body 2");
    m2.source_file = Some("global/decisions.md".to_string());
    m2.status = EntryStatus::Superseded;
    let mut m3 = sample_memory("m_other", Scope::Global, Lane::C, "Other", "Body 3");
    m3.source_file = Some("global/lessons.md".to_string());
    db1.upsert_memories_batch(&[m1, m2, m3]).expect("batch");
    drop(db1);

    // Re-opening an already-initialized WAL database MUST perform 0 write changes.
    let db2 = IndexDb::open_read_write(&db_path).expect("second open");
    assert_eq!(db2.connection().total_changes(), 0);

    // Single-query list_memories_by_file returns all entries for the target file only.
    let file_entries = db2
        .list_memories_by_file("global/decisions.md")
        .expect("list_memories_by_file");
    assert_eq!(file_entries.len(), 2);
    assert_eq!(file_entries[0].id, "m_f1");
    assert_eq!(file_entries[1].id, "m_f2");
}

#[test]
fn hook_dedup_idempotency_and_256_row_pruning() {
    let dir = TempDir::new().expect("tempdir");
    let mut db = IndexDb::open_read_write(&dir.path().join("index.sqlite")).expect("open");

    // Idempotency check: first time is fresh (false), second time is duplicate (true).
    assert!(!db.check_and_record_dedup("evt_000", 1_000).expect("first"));
    assert!(db.check_and_record_dedup("evt_000", 1_001).expect("dup"));
    assert_eq!(db.count_dedup_rows().expect("count"), 1);

    // Insert 300 distinct keys with monotonically increasing timestamps.
    for i in 1..=300_i64 {
        let key = format!("evt_{i:04}");
        let seen = db
            .check_and_record_dedup(&key, 2_000 + i)
            .expect("insert dedup");
        assert!(!seen, "key {key} should be fresh on first sight");
    }

    // Ring must stay bounded at exactly HOOK_DEDUP_MAX_ROWS (256).
    assert_eq!(db.count_dedup_rows().expect("count"), HOOK_DEDUP_MAX_ROWS);

    // The newest 256 keys (evt_0045 ..= evt_0300) must still register as duplicates.
    assert!(
        db.check_and_record_dedup("evt_0300", 9_000)
            .expect("newest dup")
    );
    assert!(
        db.check_and_record_dedup("evt_0045", 9_001)
            .expect("boundary dup")
    );

    // An old evicted key (evt_0001) is no longer present, so it registers as fresh (false).
    assert!(
        !db.check_and_record_dedup("evt_0001", 9_002)
            .expect("evicted fresh")
    );
    assert_eq!(
        db.count_dedup_rows().expect("count still 256"),
        HOOK_DEDUP_MAX_ROWS
    );
}

#[test]
fn harness_state_clear_derived_tables_and_status_counts() {
    let dir = TempDir::new().expect("tempdir");
    let mut db = IndexDb::open_read_write(&dir.path().join("index.sqlite")).expect("open");

    // Harness state CRUD
    let h1 = HarnessStateRecord {
        harness_id: "claude-code".to_string(),
        config_path: "/home/user/.claude/settings.json".to_string(),
        wired_mode: "hooks+skill".to_string(),
        installed_blake3: "aa".repeat(32),
        wired_at: "2026-12-24T12:00:00Z".to_string(),
    };
    let h2 = HarnessStateRecord {
        harness_id: "antigravity".to_string(),
        config_path: "/home/user/.gemini/config/hooks.json".to_string(),
        wired_mode: "hooks+skill".to_string(),
        installed_blake3: "bb".repeat(32),
        wired_at: "2026-12-24T12:00:00Z".to_string(),
    };
    db.upsert_harness_state(&h1).expect("upsert h1");
    db.upsert_harness_state(&h2).expect("upsert h2");
    assert_eq!(
        db.list_harness_states().expect("list"),
        vec![h2.clone(), h1.clone()]
    );

    // Seed diverse memories + audit + evidence + vault_files + dedup.
    let mut m_g_b = sample_memory("m_gb", Scope::Global, Lane::B, "Global B", "Rule");
    m_g_b.freshness = Freshness::Fresh;

    let mut m_p1_a_fresh = sample_memory("m_p1_af", Scope::Project, Lane::A, "P1 A fresh", "Fact");
    m_p1_a_fresh.project_id = Some("proj_1".to_string());

    let mut m_p1_a_stale = sample_memory("m_p1_as", Scope::Project, Lane::A, "P1 A stale", "Stale");
    m_p1_a_stale.project_id = Some("proj_1".to_string());
    m_p1_a_stale.freshness = Freshness::Stale;

    let mut m_p1_c = sample_memory("m_p1_c", Scope::Project, Lane::C, "P1 C", "Advisory");
    m_p1_c.project_id = Some("proj_1".to_string());

    let mut m_p2_a = sample_memory("m_p2_a", Scope::Project, Lane::A, "P2 A", "Other project");
    m_p2_a.project_id = Some("proj_2".to_string());

    let mut m_superseded = sample_memory("m_sup", Scope::Project, Lane::B, "Old", "Old");
    m_superseded.project_id = Some("proj_1".to_string());
    m_superseded.status = EntryStatus::Superseded;

    db.upsert_memories_batch(&[
        m_g_b,
        m_p1_a_fresh,
        m_p1_a_stale,
        m_p1_c,
        m_p2_a,
        m_superseded,
    ])
    .expect("batch");

    // Counts for proj_1: global=1, project=3, laneA=2, laneB=1, laneC=1, fresh=3, stale=1
    assert_eq!(
        db.compute_status_counts(Some("proj_1"))
            .expect("proj_1 counts"),
        (1, 3, 2, 1, 1, 3, 1)
    );
    // Counts across all projects: global=1, project=4, laneA=3, laneB=1, laneC=1, fresh=4, stale=1
    assert_eq!(
        db.compute_status_counts(None).expect("all counts"),
        (1, 4, 3, 1, 1, 4, 1)
    );

    db.upsert_vault_file(&VaultFileRecord {
        rel_path: "global/rules.md".to_string(),
        blake3_hex: "cc".repeat(32),
        mtime_ns: 1,
        byte_len: 10,
        last_synced_ms: 1,
    })
    .expect("vault file");
    db.insert_evidence_ref(&sample_evidence("ev_keep"))
        .expect("ev");
    db.append_audit(
        "2026-12-24T12:00:00Z",
        "save",
        "cli",
        &json!({"id": "m_gb"}),
    )
    .expect("audit");
    db.check_and_record_dedup("dedup_keep", 100).expect("dedup");
    db.add_lineage_edge(&LineageEdge {
        from_id: "m_p1_c".to_string(),
        to_id: "m_p1_af".to_string(),
        relation: LineageRelation::DerivedFrom,
        created_at: "2026-12-24T12:00:00Z".to_string(),
    })
    .expect("edge");

    // clear_derived_tables clears memories/vault_files/lineage_edges while preserving
    // meta, audit_ledger, evidence_refs, harness_state, and hook_dedup.
    db.clear_derived_tables().expect("clear derived");
    assert_eq!(
        db.compute_status_counts(None).expect("empty"),
        (0, 0, 0, 0, 0, 0, 0)
    );
    assert_eq!(db.list_vault_files().expect("vault files"), Vec::new());
    assert_eq!(db.list_lineage_edges("m_p1_c").expect("edges"), Vec::new());
    assert_eq!(db.schema_version().expect("meta preserved"), SCHEMA_VERSION);
    assert_eq!(db.verify_audit_chain().expect("audit preserved"), (1, true));
    assert_eq!(db.count_evidence_refs().expect("evidence preserved"), 1);
    assert_eq!(
        db.list_harness_states().expect("harness preserved").len(),
        2
    );
    assert_eq!(db.count_dedup_rows().expect("dedup preserved"), 1);

    assert!(
        db.delete_harness_state("claude-code")
            .expect("delete harness")
    );
    assert!(
        !db.delete_harness_state("claude-code")
            .expect("delete missing")
    );

    // FTS5 integrity check remains clean after clear_derived_tables.
    db.connection()
        .execute(
            "INSERT INTO memories_fts(memories_fts) VALUES('integrity-check')",
            [],
        )
        .expect("fts5 integrity after clear");
}

#[test]
fn concurrent_wal_readers_and_writer_without_busy_errors() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("concurrent.sqlite");
    let mut seed = IndexDb::open_read_write(&db_path).expect("seed rw");
    seed.upsert_memory(&sample_memory(
        "mem_seed",
        Scope::Global,
        Lane::B,
        "Seed rule",
        "Initial concurrent WAL rule",
    ))
    .expect("seed upsert");
    drop(seed);

    let mut handles = Vec::new();
    for reader_id in 0..4 {
        let p = db_path.clone();
        handles.push(thread::spawn(move || {
            let ro = IndexDb::open_read_only(&p).expect("reader open");
            for _ in 0..25 {
                let hits = ro
                    .search_fts(&RecallQuery {
                        query: "WAL".to_string(),
                        ..RecallQuery::default()
                    })
                    .expect("reader search");
                assert!(!hits.is_empty(), "reader {reader_id} should see seed entry");
            }
        }));
    }

    let writer_path = db_path.clone();
    let writer = thread::spawn(move || {
        let mut rw = IndexDb::open_read_write(&writer_path).expect("writer open");
        for i in 0..25 {
            let mem = sample_memory(
                &format!("mem_w_{i}"),
                Scope::Project,
                Lane::A,
                &format!("Concurrent WAL fact {i}"),
                "Written under BEGIN IMMEDIATE while readers scan FTS5",
            );
            rw.upsert_memory(&mem).expect("writer upsert");
            rw.append_audit(
                "2026-12-24T12:00:00Z",
                "save",
                "cli",
                &json!({"id": mem.id}),
            )
            .expect("writer audit");
        }
    });

    writer.join().expect("writer join");
    for h in handles {
        h.join().expect("reader join");
    }

    let ro = IndexDb::open_read_only(&db_path).expect("final ro");
    let (audit_count, chain_valid) = ro.verify_audit_chain().expect("final verify");
    assert_eq!(audit_count, 25);
    assert!(chain_valid);
}

#[test]
fn fts5_stemming_tags_anchors_filters_and_lane_ranking() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("index.sqlite");
    let mut db = IndexDb::open_read_write(&db_path).expect("open");

    let mut m_stem = sample_memory(
        "mem_stem",
        Scope::Project,
        Lane::A,
        "Running database migrations safely",
        "Always validate schema before applying.",
    );
    m_stem.tags = vec!["release-gate".to_string()];
    m_stem.anchors = vec![FileAnchor {
        kind: "file".to_string(),
        path: "src/billing/stripe.rs".to_string(),
        blake3: Some("12".repeat(32)),
        commit: Some("aaaaaaa".to_string()),
    }];
    m_stem.created_at = "2026-12-20T00:00:00Z".to_string();

    let mut m_lane_c = sample_memory(
        "mem_c1",
        Scope::Project,
        Lane::C,
        "Retry backoff policy",
        "Use exponential backoff for transient errors.",
    );
    m_lane_c.created_at = "2026-12-22T00:00:00Z".to_string();

    let mut m_lane_b = sample_memory(
        "mem_b1",
        Scope::Project,
        Lane::B,
        "Retry backoff policy",
        "Use exponential backoff for transient errors.",
    );
    m_lane_b.created_at = "2026-12-22T00:00:00Z".to_string();

    db.upsert_memories_batch(&[m_stem, m_lane_c, m_lane_b])
        .expect("batch");
    drop(db);

    let ro = IndexDb::open_read_only(&db_path).expect("open ro");

    // Porter stemming: "migration" matches "migrations".
    let stem_hits = ro
        .search_fts(&RecallQuery {
            query: "migration".to_string(),
            ..RecallQuery::default()
        })
        .expect("stem query");
    assert_eq!(stem_hits.len(), 1);
    assert_eq!(stem_hits[0].entry.id, "mem_stem");

    // Tags-only match (both exact compound and sub-token).
    let tag_hits = ro
        .search_fts(&RecallQuery {
            query: "release-gate".to_string(),
            ..RecallQuery::default()
        })
        .expect("tag query");
    assert_eq!(tag_hits.len(), 1);
    assert_eq!(tag_hits[0].entry.id, "mem_stem");

    // Anchors-only match (full path, basename, and stem).
    for q in ["src/billing/stripe.rs", "stripe.rs", "stripe"] {
        let anchor_hits = ro
            .search_fts(&RecallQuery {
                query: q.to_string(),
                ..RecallQuery::default()
            })
            .expect("anchor query");
        assert_eq!(anchor_hits.len(), 1, "query '{q}' should match mem_stem");
        assert_eq!(anchor_hits[0].entry.id, "mem_stem");
    }

    // Lane B human rule strictly outranks equal-text Lane C advisory, with 0 writes on reads.
    let rank_hits = ro
        .search_fts(&RecallQuery {
            query: "exponential backoff".to_string(),
            lanes: vec![Lane::B, Lane::C],
            since: Some("2026-12-21T00:00:00Z".to_string()),
            until: Some("2026-12-23T00:00:00Z".to_string()),
            ..RecallQuery::default()
        })
        .expect("rank query");
    assert_eq!(rank_hits.len(), 2);
    assert_eq!(rank_hits[0].entry.id, "mem_b1");
    assert_eq!(rank_hits[1].entry.id, "mem_c1");
    assert!(rank_hits[0].score > rank_hits[1].score);
    assert_eq!(ro.connection().total_changes(), 0);
}

#[test]
fn active_listing_status_transitions_file_delete_and_memory_root_cascade() {
    let dir = TempDir::new().expect("tempdir");
    let mut db = IndexDb::open_read_write(&dir.path().join("index.sqlite")).expect("open");

    let g1 = sample_memory("m_g1", Scope::Global, Lane::B, "Global rule", "Use LF");
    let mut p1 = sample_memory("m_p1", Scope::Project, Lane::A, "Root fact", "Root");
    p1.source_file = Some("projects/alpha/root.md".to_string());
    let mut p2 = sample_memory("m_p2", Scope::Project, Lane::C, "Child fresh", "Child");
    p2.source_file = Some("projects/alpha/child.md".to_string());
    let mut p3 = sample_memory("m_p3", Scope::Project, Lane::A, "Child expired", "Expired");
    p3.freshness = Freshness::Expired;
    p3.source_file = Some("projects/alpha/child.md".to_string());
    let mut p_other = sample_memory("m_p_other", Scope::Project, Lane::A, "Other proj", "Other");
    p_other.project_id = Some("proj_beta002".to_string());

    db.upsert_memories_batch(&[g1, p1, p2, p3, p_other])
        .expect("batch");

    // list_active_memories scope/project filtering.
    let globals = db
        .list_active_memories(Some(Scope::Global), None)
        .expect("globals");
    assert_eq!(globals.len(), 1);
    assert_eq!(globals[0].id, "m_g1");

    let alpha_only = db
        .list_active_memories(Some(Scope::Project), Some("proj_alpha001"))
        .expect("alpha");
    assert_eq!(alpha_only.len(), 3);

    let alpha_plus_global = db
        .list_active_memories(None, Some("proj_alpha001"))
        .expect("alpha+global");
    assert_eq!(alpha_plus_global.len(), 4);

    // Wire derived_from edges and cascade directly from memory root `m_p1`.
    let now = "2026-12-24T13:00:00Z";
    db.add_lineage_edge(&LineageEdge {
        from_id: "m_p2".to_string(),
        to_id: "m_p1".to_string(),
        relation: LineageRelation::DerivedFrom,
        created_at: now.to_string(),
    })
    .expect("edge p2->p1");
    db.add_lineage_edge(&LineageEdge {
        from_id: "m_p3".to_string(),
        to_id: "m_p1".to_string(),
        relation: LineageRelation::DerivedFrom,
        created_at: now.to_string(),
    })
    .expect("edge p3->p1");

    // Expired descendant `m_p3` must remain Expired, while Fresh `m_p1` & `m_p2` become Stale.
    let cascaded = db
        .mark_stale_cascade(&["m_p1".to_string()], "file hash changed", "cli", now)
        .expect("cascade");
    assert_eq!(cascaded, vec!["m_p1", "m_p2"]);
    assert_eq!(
        db.get_memory("m_p3")
            .expect("get")
            .expect("exists")
            .freshness,
        Freshness::Expired
    );

    // mark_memory_status updates status and returns NotFound for unknown IDs.
    db.mark_memory_status(
        "m_p1",
        EntryStatus::Superseded,
        Freshness::Stale,
        Some(now),
        Some(now),
    )
    .expect("mark status");
    let sup = db.get_memory("m_p1").expect("get").expect("exists");
    assert_eq!(sup.status, EntryStatus::Superseded);
    assert_eq!(sup.expires_at.as_deref(), Some(now));

    let missing_err = db
        .mark_memory_status(
            "m_missing",
            EntryStatus::Invalidated,
            Freshness::Stale,
            None,
            None,
        )
        .expect_err("missing must error");
    assert!(matches!(missing_err, MemolatchError::NotFound(_)));

    // delete_memories_by_file removes matching rows and keeps FTS5 consistent.
    let removed = db
        .delete_memories_by_file("projects/alpha/child.md")
        .expect("delete by file");
    assert_eq!(removed, 2);
    assert!(db.get_memory("m_p2").expect("get").is_none());
    assert!(db.get_memory("m_p3").expect("get").is_none());
    db.connection()
        .execute(
            "INSERT INTO memories_fts(memories_fts) VALUES('integrity-check')",
            [],
        )
        .expect("fts5 integrity after delete_memories_by_file");
}

#[test]
fn session_confirmations_dedup_same_session_and_offset_expires_normalized() {
    let dir = TempDir::new().expect("tempdir");
    let mut db = IndexDb::open_read_write(&dir.path().join("wave4.sqlite")).expect("open");

    // 1. Entry created in `sess-1` starts with confirm_count = 1 in entry_confirmations.
    let mut adv = sample_memory(
        "mem_adv_sess",
        Scope::Global,
        Lane::C,
        "Advisory needing two sessions",
        "Wait for second session before promotion.",
    );
    adv.confirmed_sessions = vec!["sess-1".to_string()];
    db.upsert_memory(&adv).expect("upsert adv");

    // Repeated confirm from SAME `sess-1` is idempotent: count stays 1, NOT promoted!
    let (count1, was_new1, promoted1) = db
        .record_session_confirmation(&adv.id, "sess-1", "2026-12-24T12:00:00Z", 2, false)
        .expect("confirm same session");
    assert_eq!(count1, 1);
    assert!(!was_new1);
    assert!(!promoted1);
    assert_eq!(
        db.get_confirm_count(&adv.id).expect("confirm count"),
        Some(1)
    );

    // Confirm from DISTINCT `sess-2` increments to 2 and promotes!
    let (count2, was_new2, promoted2) = db
        .record_session_confirmation(&adv.id, "sess-2", "2026-12-24T12:05:00Z", 2, false)
        .expect("confirm second session");
    assert_eq!(count2, 2);
    assert!(was_new2);
    assert!(promoted2);
    let after = db.get_memory(&adv.id).expect("get").expect("exists");
    assert_eq!(after.kind, EntryKind::Lesson);
    assert_eq!(after.trust_tier, TrustTier::AgentConfirmed);

    // 2. Read-only validate_lineage_edges detects cycles inside candidate batch without mutating DB.
    let batch_cycle = vec![
        LineageEdge {
            from_id: "node_x".to_string(),
            to_id: "node_y".to_string(),
            relation: LineageRelation::DerivedFrom,
            created_at: "2026-12-24T12:00:00Z".to_string(),
        },
        LineageEdge {
            from_id: "node_y".to_string(),
            to_id: "node_x".to_string(),
            relation: LineageRelation::DerivedFrom,
            created_at: "2026-12-24T12:00:00Z".to_string(),
        },
    ];
    let err = db
        .validate_lineage_edges(&batch_cycle)
        .expect_err("batch cycle must fail read-only validation");
    assert!(matches!(err, MemolatchError::CycleDetected(_)));
    assert_eq!(
        db.list_lineage_edges("node_x").expect("no ghost edges"),
        Vec::new()
    );

    // 3. Non-UTC offset expires_at is normalized to canonical UTC in SQLite valid_to.
    let mut past_offset = sample_memory(
        "mem_exp_offset",
        Scope::Global,
        Lane::A,
        "Past offset fact",
        "Expired with +05:30 offset.",
    );
    past_offset.expires_at = Some("2020-01-01T05:30:00.500+05:30".to_string());
    db.upsert_memory(&past_offset).expect("upsert past offset");

    let stored_exp = db
        .get_memory(&past_offset.id)
        .expect("get")
        .expect("exists")
        .expires_at;
    assert_eq!(stored_exp.as_deref(), Some("2020-01-01T00:00:00Z"));

    // Default search excludes expired offset entry; history search flags Freshness::Expired.
    let default_hits = db
        .search_fts(&RecallQuery {
            query: "Past offset fact".to_string(),
            include_history: false,
            ..RecallQuery::default()
        })
        .expect("default search");
    assert_eq!(default_hits, Vec::new());

    let hist_hits = db
        .search_fts(&RecallQuery {
            query: "Past offset fact".to_string(),
            include_history: true,
            ..RecallQuery::default()
        })
        .expect("hist search");
    assert_eq!(hist_hits.len(), 1);
    assert_eq!(hist_hits[0].effective_freshness, Freshness::Expired);
}

#[test]
fn audit_ledger_tamper_detection_covers_target_orchestrator_session_and_empty_sha256() {
    let dir = TempDir::new().expect("tempdir");
    let mut db = IndexDb::open_read_write(&dir.path().join("index.sqlite")).expect("open");

    let e1 = db
        .append_audit(
            "2026-12-24T12:00:00Z",
            "save",
            "claude-code",
            &json!({
                "target_id": "mem_target_1",
                "orchestrator": "orch-alpha",
                "session_id": "sess-1"
            }),
        )
        .expect("append");
    assert_eq!(e1.seq, 1);
    assert_eq!(db.verify_audit_chain().expect("intact"), (1, true));

    // Tamper target_id -> MUST fail verify_audit_chain.
    db.connection()
        .execute(
            "UPDATE audit_ledger SET target_id = 'mem_spoofed' WHERE seq = 1",
            [],
        )
        .expect("tamper target_id");
    assert_eq!(
        db.verify_audit_chain().expect("tampered target"),
        (1, false)
    );
    db.connection()
        .execute(
            "UPDATE audit_ledger SET target_id = 'mem_target_1' WHERE seq = 1",
            [],
        )
        .expect("restore target_id");
    assert_eq!(db.verify_audit_chain().expect("restored target"), (1, true));

    // Tamper orchestrator -> MUST fail verify_audit_chain.
    db.connection()
        .execute(
            "UPDATE audit_ledger SET orchestrator = 'orch-evil' WHERE seq = 1",
            [],
        )
        .expect("tamper orchestrator");
    assert_eq!(
        db.verify_audit_chain().expect("tampered orchestrator"),
        (1, false)
    );
    db.connection()
        .execute(
            "UPDATE audit_ledger SET orchestrator = 'orch-alpha' WHERE seq = 1",
            [],
        )
        .expect("restore orchestrator");
    assert_eq!(
        db.verify_audit_chain().expect("restored orchestrator"),
        (1, true)
    );

    // Tamper session_id -> MUST fail verify_audit_chain.
    db.connection()
        .execute(
            "UPDATE audit_ledger SET session_id = 'sess-spoof' WHERE seq = 1",
            [],
        )
        .expect("tamper session_id");
    assert_eq!(
        db.verify_audit_chain().expect("tampered session_id"),
        (1, false)
    );
    db.connection()
        .execute(
            "UPDATE audit_ledger SET session_id = 'sess-1' WHERE seq = 1",
            [],
        )
        .expect("restore session_id");
    assert_eq!(
        db.verify_audit_chain().expect("restored session_id"),
        (1, true)
    );

    // Clear payload_sha256 -> MUST fail verify_audit_chain.
    db.connection()
        .execute(
            "UPDATE audit_ledger SET payload_sha256 = '' WHERE seq = 1",
            [],
        )
        .expect("clear payload_sha256");
    assert_eq!(
        db.verify_audit_chain().expect("empty payload_sha256"),
        (1, false)
    );
}

#[test]
fn recall_limit_fts_token_len_and_lineage_depth_caps() {
    let dir = TempDir::new().expect("tempdir");
    let mut db = IndexDb::open_read_write(&dir.path().join("index.sqlite")).expect("open");

    // Insert 270 memories and verify RecallQuery::limit is capped at <= 256.
    let entries: Vec<_> = (0..270)
        .map(|i| {
            sample_memory(
                &format!("mem_cap_{i:04}"),
                Scope::Global,
                Lane::B,
                &format!("Captest entry {i}"),
                "Common captest keyword for limit bound testing.",
            )
        })
        .collect();
    db.upsert_memories_batch(&entries).expect("batch upsert");

    let fts_hits = db
        .search_fts(&RecallQuery {
            query: "captest".to_string(),
            limit: 1000,
            ..RecallQuery::default()
        })
        .expect("fts search");
    assert_eq!(fts_hits.len(), 256);

    let fallback_hits = db
        .search_fts(&RecallQuery {
            query: String::new(),
            limit: 1000,
            ..RecallQuery::default()
        })
        .expect("fallback search");
    assert_eq!(fallback_hits.len(), 256);

    // Huge single token (>128 bytes) and many tokens (>32) must not error or stall.
    let long_token = "a".repeat(512);
    let many_tokens = (0..80)
        .map(|i| format!("tok{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    let _ = db
        .search_fts(&RecallQuery {
            query: format!("{long_token} {many_tokens}"),
            limit: 10,
            ..RecallQuery::default()
        })
        .expect("long/many tokens must succeed safely");

    // Build a 70-node linear lineage chain and verify recursive descendants stop at depth <= 64.
    for i in 0..70 {
        db.add_lineage_edge(&LineageEdge {
            from_id: format!("chain_{i:03}"),
            to_id: format!("chain_{:03}", i + 1),
            relation: LineageRelation::Grounds,
            created_at: "2026-12-24T12:00:00Z".to_string(),
        })
        .expect("add chain edge");
    }
    let descendants = db
        .get_descendants_recursive("chain_000")
        .expect("descendants");
    assert_eq!(descendants.len(), 64);
    assert!(descendants.contains(&"chain_064".to_string()));
    assert!(!descendants.contains(&"chain_065".to_string()));
}

#[test]
fn fts5_code_token_expansion_clean_anchors_query_trimming_and_or_stopwords() {
    // 1. Direct unit checks on deterministic `expand_code_tokens_for_fts`.
    assert_eq!(
        expand_code_tokens_for_fts("handleHook"),
        "handleHook handle hook"
    );
    assert_eq!(
        expand_code_tokens_for_fts("VaultMutation"),
        "VaultMutation vault mutation"
    );
    assert_eq!(
        expand_code_tokens_for_fts("HTTPSClient"),
        "HTTPSClient https client"
    );
    assert_eq!(
        expand_code_tokens_for_fts("SQLITE_BUSY"),
        "SQLITE_BUSY sqlite busy"
    );
    assert_eq!(
        expand_code_tokens_for_fts("cargo-deny"),
        "cargo-deny cargo deny"
    );
    assert_eq!(
        expand_code_tokens_for_fts("Vault::save"),
        "Vault::save vault save"
    );
    let expanded_path = expand_code_tokens_for_fts("src/auth/jwt.ts");
    assert!(expanded_path.starts_with("src/auth/jwt.ts "));
    for tok in ["src", "auth", "jwt.ts", "jwt", "ts"] {
        assert!(
            expanded_path.split_whitespace().any(|w| w == tok),
            "expected '{tok}' in '{expanded_path}'"
        );
    }

    // 2. End-to-end FTS5 retrieval across compound tokens, sub-tokens, anchors, and query trimming.
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("code_tokens.sqlite");
    let mut rw = IndexDb::open_read_write(&db_path).expect("open rw");

    let mut m_jwt = sample_memory(
        "mem_jwt",
        Scope::Project,
        Lane::A,
        "Token verification pipeline",
        "Verifies bearer signatures and refreshes expiring tokens.",
    );
    m_jwt.tags = vec!["cargo-deny".to_string()];
    m_jwt.anchors = vec![FileAnchor {
        kind: "file".to_string(),
        path: "src/auth/jwt.ts".to_string(),
        blake3: Some("ab".repeat(32)),
        commit: Some("deadbeef".to_string()),
    }];

    let m_busy = sample_memory(
        "mem_busy",
        Scope::Project,
        Lane::B,
        "Avoid SQLITE_BUSY under parallel writes",
        "Use VaultMutation inside BEGIN IMMEDIATE and Vault::save with --max-tokens budget.",
    );

    let m_hook = sample_memory(
        "mem_hook",
        Scope::Project,
        Lane::B,
        "Dispatch via handleHook and HTTPSClient",
        "Normalized path lives at src/auth.rs without external daemons.",
    );

    let m_noise = sample_memory(
        "mem_noise",
        Scope::Global,
        Lane::B,
        "How this guide does formatting",
        "What is the best way to write notes for this project from scratch?",
    );

    rw.upsert_memories_batch(&[m_jwt, m_busy, m_hook, m_noise])
        .expect("batch upsert");
    rw.connection()
        .execute(
            "INSERT INTO memories_fts(memories_fts) VALUES('integrity-check')",
            [],
        )
        .expect("fts5 integrity-check");
    drop(rw);

    let ro = IndexDb::open_read_only(&db_path).expect("open ro");

    // Anchor path `src/auth/jwt.ts` matched by `jwt`, `jwt.ts`, and `src/auth/jwt.ts`.
    for q in ["jwt", "jwt.ts", "src/auth/jwt.ts"] {
        let hits = ro
            .search_fts(&RecallQuery {
                query: q.to_string(),
                ..RecallQuery::default()
            })
            .expect("jwt search");
        assert_eq!(hits.len(), 1, "query '{q}' should match mem_jwt");
        assert_eq!(hits[0].entry.id, "mem_jwt");
    }

    // Raw anchor JSON keys and 64-char hashes MUST NOT spuriously match anchored entries!
    for spurious in ["blake3", "file", "kind", "commit", &"ab".repeat(32)] {
        let hits = ro
            .search_fts(&RecallQuery {
                query: spurious.to_string(),
                ..RecallQuery::default()
            })
            .expect("spurious anchor key search");
        assert!(
            !hits.iter().any(|h| h.entry.id == "mem_jwt"),
            "query '{spurious}' must NOT spuriously match anchored mem_jwt"
        );
    }

    // Compound code-token sub-token searches: SQLITE_BUSY, VaultMutation, cargo-deny, Vault::save, handleHook, HTTPSClient.
    for (q, expected_id) in [
        ("busy", "mem_busy"),
        ("SQLITE_BUSY", "mem_busy"),
        ("mutation", "mem_busy"),
        ("VaultMutation", "mem_busy"),
        ("save", "mem_busy"),
        ("Vault::save", "mem_busy"),
        ("deny", "mem_jwt"),
        ("cargo-deny", "mem_jwt"),
        ("hook", "mem_hook"),
        ("https", "mem_hook"),
        ("client", "mem_hook"),
        ("./src/auth.rs", "mem_hook"),
        ("/src/auth.rs", "mem_hook"),
        ("--max-tokens", "mem_busy"),
        ("::Vault::save:", "mem_busy"),
    ] {
        let hits = ro
            .search_fts(&RecallQuery {
                query: q.to_string(),
                ..RecallQuery::default()
            })
            .expect("code token search");
        assert_eq!(
            hits.first().map(|h| h.entry.id.as_str()),
            Some(expected_id),
            "query '{q}' expected top hit '{expected_id}', got {:?}",
            hits.iter().map(|h| &h.entry.id).collect::<Vec<_>>()
        );
    }

    // Recall snippets MUST run over clean real `body` text and NEVER contain
    // appended synthetic sub-tokens when matching via `fts_expanded` or `anchors_text`!
    let busy_snippet = ro
        .search_fts(&RecallQuery {
            query: "mutation".to_string(),
            ..RecallQuery::default()
        })
        .expect("mutation search")[0]
        .snippet
        .clone()
        .expect("real body snippet for sub-token match");
    assert!(busy_snippet.contains("VaultMutation"));
    assert!(
        !busy_snippet.contains("vault mutation") && !busy_snippet.contains("sqlite busy"),
        "snippet leaked synthetic expanded sub-tokens: {busy_snippet}"
    );

    let jwt_snippet = ro
        .search_fts(&RecallQuery {
            query: "jwt".to_string(),
            ..RecallQuery::default()
        })
        .expect("jwt search")[0]
        .snippet
        .clone()
        .expect("real body snippet for anchor sub-token match");
    assert!(jwt_snippet.contains("Verifies bearer signatures"));
    assert!(
        !jwt_snippet.contains("src auth jwt"),
        "snippet leaked synthetic anchor sub-tokens: {jwt_snippet}"
    );

    // Natural-language query falling back to OR mode MUST skip trivial English stopwords
    // so `mem_noise` (matching only `how`, `does`, `this`) is NOT returned!
    let nl_hits = ro
        .search_fts(&RecallQuery {
            query: "how does jwt work in this repo".to_string(),
            ..RecallQuery::default()
        })
        .expect("natural language search");
    assert_eq!(nl_hits.len(), 1);
    assert_eq!(nl_hits[0].entry.id, "mem_jwt");

    // All-stopword multi-word query with no exact AND match returns empty in OR mode (no stopword noise).
    let stopword_only = ro
        .search_fts(&RecallQuery {
            query: "why are that this on at by".to_string(),
            ..RecallQuery::default()
        })
        .expect("stopword only search");
    assert_eq!(stopword_only, Vec::new());
}

#[test]
fn legacy_v1_index_sqlite_auto_upgrades_to_v2_schema_preserving_audit_and_evidence() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("legacy_v1.sqlite");

    // Construct a legacy v1 database (with `usefulness_hits`, raw `anchors_json` in FTS5,
    // `meta.schema_version = 1`, and NO `index_schema_version`).
    {
        let conn = rusqlite::Connection::open(&db_path).expect("open raw sqlite");
        conn.execute_batch(
            "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             INSERT INTO meta (key, value) VALUES ('schema_version', '1');
             CREATE TABLE vault_files (
                 rel_path TEXT PRIMARY KEY,
                 blake3_hex TEXT NOT NULL,
                 mtime_ns INTEGER NOT NULL,
                 byte_len INTEGER NOT NULL,
                 last_synced_ms INTEGER NOT NULL
             );
             INSERT INTO vault_files VALUES ('global/rules.md', 'aa', 1, 10, 1);
             CREATE TABLE memories (
                 rowid INTEGER PRIMARY KEY AUTOINCREMENT,
                 id TEXT UNIQUE NOT NULL,
                 title TEXT NOT NULL,
                 body TEXT NOT NULL,
                 tags_json TEXT NOT NULL,
                 anchors_json TEXT NOT NULL,
                 usefulness_hits INTEGER NOT NULL DEFAULT 0
             );
             CREATE VIRTUAL TABLE memories_fts USING fts5(
                 title, tags_json, body, anchors_json,
                 content='memories', content_rowid='rowid',
                 tokenize=\"porter unicode61 tokenchars '-_./:'\"
             );
             CREATE TABLE audit_ledger (
                 seq INTEGER PRIMARY KEY AUTOINCREMENT,
                 timestamp_utc TEXT NOT NULL,
                 event_type TEXT NOT NULL,
                 harness TEXT NOT NULL,
                 payload_json TEXT NOT NULL,
                 prev_hash TEXT NOT NULL,
                 entry_hash TEXT NOT NULL,
                 target_id TEXT NOT NULL DEFAULT '',
                 orchestrator TEXT,
                 session_id TEXT,
                 payload_sha256 TEXT NOT NULL DEFAULT ''
             );",
        )
        .expect("seed v1 schema");
    }

    // Read-only open detects the outdated index schema cleanly without mutating.
    let ro_old = IndexDb::open_read_only(&db_path).expect("open ro v1");
    assert!(!ro_old.is_index_schema_current());
    assert!(ro_old.needs_full_rebuild().expect("v1 needs rebuild"));
    assert_eq!(ro_old.index_schema_version().expect("v1 index ver"), 1);
    drop(ro_old);

    // Read-write open auto-recreates the v2 derived tables cleanly AND records
    // `needs_full_rebuild = '1'` until a full Vault rebuild explicitly clears it.
    let mut rw = IndexDb::open_read_write(&db_path).expect("open rw upgrade");
    assert!(rw.is_index_schema_current());
    assert!(
        rw.needs_full_rebuild()
            .expect("upgraded v2 must stay flagged until rebuild clears it")
    );
    assert_eq!(rw.schema_version().expect("schema_version"), SCHEMA_VERSION);
    assert_eq!(
        rw.index_schema_version().expect("index_schema_version"),
        INDEX_SCHEMA_VERSION
    );
    assert_eq!(
        rw.list_vault_files().expect("vault_files reset"),
        Vec::new()
    );
    rw.clear_needs_full_rebuild().expect("clear rebuild flag");
    assert!(!rw.needs_full_rebuild().expect("cleared rebuild flag"));

    let mem = sample_memory(
        "mem_upgraded",
        Scope::Project,
        Lane::A,
        "VaultMutation upgraded",
        "Auto-upgraded index indexes SQLITE_BUSY sub-tokens.",
    );
    rw.upsert_memory(&mem).expect("upsert after upgrade");
    let hits = rw
        .search_fts(&RecallQuery {
            query: "mutation".to_string(),
            ..RecallQuery::default()
        })
        .expect("search upgraded");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].entry.id, "mem_upgraded");
    let upgraded_snip = hits[0].snippet.as_deref().expect("upgraded snippet");
    assert!(
        !upgraded_snip.contains("sqlite busy"),
        "upgraded snippet must not include synthetic sub-tokens: {upgraded_snip}"
    );

    rw.connection()
        .execute(
            "INSERT INTO memories_fts(memories_fts) VALUES('integrity-check')",
            [],
        )
        .expect("fts5 integrity-check after v1->v2 upgrade");
}

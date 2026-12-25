---
name: memolatch
description: Use the shared local MemoLatch Markdown vault (~/.memolatch) to recall project decisions, verified tool/git facts, and cross-session lessons via fast local BM25/FTS5 search without burning context tokens.
---

# MemoLatch — Universal Coding Agent Memory

MemoLatch is a local, zero-LLM, Obsidian-style memory vault (`~/.memolatch`) shared across every coding agent on this machine.

## Core Rules (Save Context, Stay Accurate)

1. **Start light (L0/L1):** Run `memolatch context --json` at session start if your harness did not already inject it. Never read entire Markdown vault directories into context.
2. **Search on demand (L2):** Before asking the user to repeat a rule, architecture choice, or test flag, run:
   ```bash
   memolatch recall "<keywords>" --scope all --json
   ```
3. **Save into the right Trust Lane:**
   - **Lane A (`fact`):** Verified tool/test/build/git facts with file or commit anchors:
     ```bash
     memolatch save --lane fact --text "<concise verified fact>" --anchor <file_or_commit>
     ```
   - **Lane B (`decision`):** User preferences, conventions, or architectural choices (add `--scope global` for cross-project preferences):
     ```bash
     memolatch save --lane decision --text "<concise rule>" [--scope global]
     ```
   - **Lane C (`advisory`):** Unverified discoveries you made during a run (always verify `[advisory]` notes against live code; confirming an advisory across sessions automatically promotes it to a durable global lesson):
     ```bash
     memolatch save --lane advisory --text "<concise observation>"
     ```
4. **Revise instead of duplicating:** When a prior decision changes, supersede it cleanly:
   ```bash
   memolatch supersede <old_id> --text "<updated decision>"
   ```
5. **Invalidate stale facts:** When refactoring a file that invalidates recorded Lane-A facts, mark them stale:
   ```bash
   memolatch invalidate --file <path>
   ```
6. **Drill into raw evidence only when needed:**
   ```bash
   memolatch read-ref <ref_id>
   ```

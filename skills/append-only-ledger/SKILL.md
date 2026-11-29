---
name: append-only-ledger
description: Plan, execute, and verify lossless Git union-merge-safe archival rotation for append-only Markdown ledgers without editing frozen shards.
---

# Append-Only Ledger Rotation Procedure

Use this skill whenever an append-only Markdown ledger (`docs/decisions/DECISIONS.md`, `STATUS.md`, `CHANGELOG.md`, or configured `live_ledger`) approaches or exceeds `max_live_lines`, or when `git-ledger-rotate verify` / `pre-commit` reports a ledger issue.

## Workflow

1. **Inspect Current State (Dry Run)**
   Run:
   ```bash
   git-ledger-rotate --plan
   ```
   Review:
   - Current `live_lines` vs. `max_live_lines`
   - Candidate finished `--through YYYY-MM-DD` cutoffs (unfinished days and the current day are excluded by default)
   - Any active Git worktree branches or dormant unmerged branches flagged by the retained-anchor check

2. **Resolve Active Worktree Hazards First**
   - If the recommended cutoff clears `max_live_lines` with zero unsafe active worktrees, use that exact `--through YYYY-MM-DD`.
   - If an active worktree branch blocks all cutoffs needed to get under `max_live_lines`, merge or rebase the active worktree branch before rotating so Git `merge=union` cannot resurrect archived entries.

3. **Execute Atomic Rotation**
   Run either a date-bounded cutoff or an earliest-finished-month rotation:
   ```bash
   git-ledger-rotate rotate --through YYYY-MM-DD
   # or, when archiving the earliest finished calendar month:
   git-ledger-rotate rotate --month YYYY-MM
   ```
   The tool atomically creates the sealed frozen shard, updates `ledger_frozen.toml` with its SHA-256 digest, inserts a `- Frozen shard:` pointer bullet above `records_start_marker`, retains all `preserved_sentinels` outside code fences, and trims the live ledger.

4. **Verify Integrity & Immutability**
   Run:
   ```bash
   git-ledger-rotate pre-commit
   ```
   Confirm exit code `0` (all frozen shard SHA-256 digests match, zero unlisted shards, all sentinels present, live lines within cap, and no `HEAD` manifest tampering).

5. **Correcting Historical Records**
   Never modify a sealed frozen shard directly. Append a new dated correction record to the live ledger referencing the original date and frozen shard path.

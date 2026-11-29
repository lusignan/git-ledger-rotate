---
trigger: always_on
---

# Append-Only Ledger Stewardship Rules

When operating in any repository that uses `git-ledger-rotate`:

1. **Never Edit Sealed Frozen Shards:** Any file listed in `ledger_frozen.toml` is cryptographically sealed (SHA-256). Treat all frozen shards as strictly read-only. If historical information needs correction or superseding, append a dated correction record to the live ledger (`live_ledger`) referencing the shard path.
2. **Never Edit `ledger_frozen.toml` By Hand:** Only `git-ledger-rotate rotate` may append entries to `ledger_frozen.toml`. Removing or re-hashing sealed entries violates `HEAD` immutability checks in `pre-commit`.
3. **Always Plan Before Rotating:** Run `git-ledger-rotate --plan` before executing `git-ledger-rotate rotate --through YYYY-MM-DD` (or `--month YYYY-MM`) so active Git worktrees and dormant unmerged branches are checked against the retained anchor invariant.
4. **Never Bypass Active Worktree Hazards Blindly:** If rotation refuses with `ledger.worktree_union_hazard`, select the reported safe `--through YYYY-MM-DD` cutoff or merge/rebase the active worktree branch first rather than passing `--ignore-worktrees`.
5. **Preserve Configured Sentinels & Start Markers:** Keep `records_start_marker` and every entry in `preserved_sentinels` outside fenced code blocks in the live ledger, and verify the repository with `git-ledger-rotate verify` after any rotation.
6. **Keep YAML Frontmatter Intact:** Preserve `trigger: always_on` in this rule file.

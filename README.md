<p align="left">
  <a href="#readme"><img alt="git-ledger-rotate" src="assets/logo.svg" height="72"></a>
</p>

# Git Ledger Rotate

Zero-dependency Python 3.9+ stdlib archival rotator (`v0.2.1`, `mypy --strict`, `0` LLM tokens) for **Claude Code** and **Google Antigravity (`agy`)** that rotates append-only `merge=union` Markdown decision and experiment ledgers across concurrent `git worktree` branches using retained merge-base anchors, atomic `os.replace()` swaps, and SHA-256 `ledger_frozen.toml` seals.

## Why this exists

- **Unbounded `merge=union` ledger growth:** Marking append-only Markdown ledgers `merge=union` in `.gitattributes` eliminates branch merge conflicts across parallel coding agents, but live files quickly grow past thousands of lines and blow out agent context windows.
- **Silent line resurrection on naive truncation:** If one branch truncates an oversized `merge=union` file without preserving a shared merge-base anchor across active git worktrees, Git's three-way union merge silently resurrects every archived line the moment a sibling worktree merges back.
- **Torn archival writes & silent history edits:** Non-atomic multi-step file renames risk leaving the live ledger missing on mid-rotation crash, and unsealed archive shards allow silent retroactive edits to historical experiment records.

## Benchmarks and runtime overhead

Measured on **Python 3.14.3 (`Darwin arm64`)** via `PYTHONPATH=src python3 benchmarks/bench_ledger.py --iterations 50 --assert-p50-ms 15.0 --assert-p99-ms 75.0` (`33` unit tests, `mypy --strict`, `0` LLM tokens):

| Execution Mode | Runs | Median (p50) | p95 | p99 |
| --- | ---: | ---: | ---: | ---: |
| Warm in-process `verify_repository` seal verification (10,000 live lines, 24 frozen shards) | 50 | `2.676 ms` | `2.766 ms` | `2.786 ms` |
| Cold CLI subprocess invocation (includes OS spawn and CPython startup) | 20 | `19.306 ms` | `20.401 ms` | `20.952 ms` |

## How it works

1. **Cross-worktree ref inspection & retained anchor calculation:** Inspects active branches and linked `git worktree` HEADs (`git for-each-ref`) prior to rotation, computing a retained tail anchor newer than all active merge bases so `merge=union` never resurrects rotated entries.
2. **Fsynced staging & atomic POSIX `os.replace()` overwrite:** Writes the frozen shard and updated `ledger_frozen.toml` SHA-256 manifest, flushes file descriptors and parent directory metadata via `os.fsync()`, and overwrites the active ledger in a single atomic VFS `os.replace(staging, active)` call backed by startup recovery checks.
3. **Pre-commit / `Stop` seal & anchor verification:** Verifies every frozen shard against its recorded SHA-256 digest and blocks merges from stale branches whose merge base precedes the last retained anchor without explicit rebase.

```mermaid
flowchart TD
    A["Merge-base C0: Day 1, Day 2, Day 3"] --> B["Feature branch appends Day 4 (branch)"]
    A --> C["Main appends Day 4 (main)"]
    C --> D{"Rotation cutoff on main"}
    D -->|"Unsafe: --through Day 3 (first retained = Day 4 main, NOT in C0)"| E["Top deletion hunk coalesces with EOF append hunk"]
    E --> F["git merge with merge=union RESURRECTS Day 1 to 3"]
    D -->|"Safe: --through Day 2 (first retained = Day 3, PRESENT in C0)"| G["Unchanged Day 3 separates top deletion from EOF append"]
    G --> H["git merge keeps Day 3 and both Day 4 entries, ZERO resurrections"]
```

For every unmerged branch `B`, the merge-base ledger (`git show <merge-base(HEAD, B)>:<live_ledger>`) must contain the first retained record header verbatim. Branches that violate this block rotation (exit `2`) and report the latest safe `--through YYYY-MM-DD` cutoff.

Configuration is discovered in this order: explicit `--config PATH` or `GIT_LEDGER_ROTATE_CONFIG`, then `<repo>/.agents/ledger-rotate.json`, then `[tool.git-ledger-rotate]` in `<repo>/pyproject.toml`, then the main repository's config when run inside a linked worktree, then built-in defaults (`docs/decisions/DECISIONS.md`, `max_live_lines = 5000`).

Typical rotation session (dry-run first, then rotate, then verify):

```bash
git-ledger-rotate plan --json
git-ledger-rotate rotate --through 2026-11-11
git-ledger-rotate verify --json
git-ledger-rotate search "retry budget" --since 2026-10-01
```

Config options beyond the quickstart snippet: `archive_dir`, `archive_prefix`, `records_start_marker`, `preserved_sentinels`, `record_date_patterns`, and `enforce_shard_pointers` (see [`examples/ledger-rotate.example.json`](examples/ledger-rotate.example.json)).

Every subcommand below was checked against `git-ledger-rotate --help`. Common flags: `--config PATH`, `--root DIR`, `--json`.

| Command or code | Kind | Meaning |
| --- | --- | --- |
| `git-ledger-rotate plan` | Command | Dry-run analysis of finished cutoffs, line counts, and branch hazards (exit `0`, or `2` on error) |
| `git-ledger-rotate rotate --through YYYY-MM-DD` | Command | Archives head records dated up to the cutoff into a sealed shard |
| `git-ledger-rotate rotate --month YYYY-MM` | Command | Archives the earliest finished calendar month |
| `git-ledger-rotate verify` | Command | Checks shard digests, chronology, sentinels, and the live line cap (exit `1` on failure) |
| `git-ledger-rotate pre-commit` | Command | Runs `verify` plus the `HEAD` manifest immutability check |
| `git-ledger-rotate search PATTERN` | Command | Searches records across sealed shards and the live ledger |
| `ledger.frozen_manifest_immutable` | Hook rule | Denies edits to `ledger_frozen.toml` |
| `ledger.frozen_shard_immutable` | Hook rule | Denies edits to sealed shards |
| `ledger.pre_merge_anchor_missing` | Hook rule | Denies `git merge` of branches lacking the retained anchor |
| `ledger.live_line_cap_advisory` | Hook rule | Warns near `advisory_warn_fraction` of `max_live_lines` |
| `sha256_mismatch` | Verify code | A sealed shard no longer matches its recorded digest |
| `manifest_tampered` | Verify code | The manifest differs from the one in `HEAD` |
| `unlisted_shard` | Verify code | A shard exists on disk but not in the manifest |
| `missing_shard` | Verify code | A manifest entry has no shard file |
| `overlapping_shard_dates` | Verify code | Shard date ranges overlap or run out of order |
| `resurrected_sealed_record` | Verify code | A sealed record reappeared in the live ledger |
| `interleaved_record` | Verify code | Records are not contiguous (grandfathered for `HEAD`-sealed shards) |
| `line_cap_exceeded` | Verify code | The live ledger exceeds `max_live_lines` |

## Quickstart and hook setup

### 1. Install and configure (`pip` or `uv`, zero runtime dependencies)

```bash
git clone https://github.com/lusignan/git-ledger-rotate.git && cd git-ledger-rotate
python3 -m pip install -e .
```

Configure `.gitattributes` for your append-only ledger and add `.agents/ledger-rotate.json` at the repository root:

```gitattributes
docs/decisions/DECISIONS.md merge=union
```

```json
{
  "live_ledger": "docs/decisions/DECISIONS.md",
  "frozen_manifest": "docs/decisions/ledger_frozen.toml",
  "max_live_lines": 5000,
  "advisory_warn_fraction": 0.90,
  "enforce_pre_merge_anchor_check": true
}
```

```bash
git-ledger-rotate plan
```

### 2. Register in Claude Code, Google Antigravity, and Git pre-commit

**Claude Code (`.claude/settings.json`):**

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Edit|MultiEdit|Write|NotebookEdit|Bash",
        "hooks": [{"type": "command", "command": "python3 /path/to/git-ledger-rotate/hooks/ledger_guard.py", "timeout": 10}]
      }
    ]
  }
}
```

**Google Antigravity:** clone into `~/.gemini/config/plugins/git-ledger-rotate`. Antigravity loads `plugin.json`, `rules/AGENTS.md`, and the root `hooks.json` below automatically:

```json
{
  "git-ledger-rotate": {
    "PreToolUse": [
      {
        "matcher": "edit_file|write_file|replace_file_content|multi_replace_file_content|write_to_file|run_command|Edit|MultiEdit|Write|NotebookEdit|Bash",
        "hooks": [{"type": "command", "command": "python3 ./hooks/ledger_guard.py", "timeout": 10}]
      }
    ]
  }
}
```

**Git `.git/hooks/pre-commit`:**

```bash
#!/usr/bin/env sh
exec python3 ./hooks/ledger_guard.py --pre-commit
```

## Explicit non-goals and limitations

- **Single-file atomic `os.replace()` vs. multi-file POSIX transactions:** `os.replace(staging, active)` atomically updates the live ledger path so readers never observe a missing or half-written `DECISIONS.md`, whereas writing the new archive shard, `ledger_frozen.toml`, and `active` spans three filesystem paths reconciled via deterministic startup recovery if power drops mid-sequence.
- **Concurrent commit race window without cross-worktree lease:** If an unguarded background worktree commits between `git for-each-ref` inspection and rotation completion, its merge base can shift; callers running parallel agents must acquire the cross-repo lease and re-verify `git for-each-ref` commit SHAs before finalizing rotation.
- **Line-oriented append-only Markdown only:** `merge=union` rotation is designed strictly for append-only line/entry ledgers, not structured JSON/YAML files where union merges corrupt syntax.

## Architecture docs and provenance

See [`docs/`](docs/) for `merge=union` three-way merge proofs, crash-recovery state transitions, and `ledger_frozen.toml` schema definitions.

Architected and specified by Zac de Lusignan under deterministic AST, `mypy --strict`, and invariant test gates. Zero-dependency Python 3.9+ stdlib implementation synthesized with coding-agent assistance and verified against reproducible local benchmarks.

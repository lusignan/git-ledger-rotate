<p align="left">
  <a href="#readme"><img alt="git-ledger-rotate" src="assets/logo.svg" height="72"></a>
</p>

# Git Ledger Rotate

**Lossless, Git `merge=union`-safe archival rotation and SHA-256 immutability guards for append-only Markdown ledgers in Google Antigravity, Claude Code, Gemini CLI, and `pre-commit` (`0` LLM tokens, pure Python 3.9+ stdlib).**

<p align="left">
  <a href="https://github.com/lusignan/git-ledger-rotate/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/lusignan/git-ledger-rotate/ci.yml?branch=main&style=flat-square&label=ci&labelColor=1E292D&color=9FBBCD" alt="CI"></a>
  <a href="#quick-start"><img src="https://img.shields.io/badge/harnesses-Antigravity%20%7C%20Claude%20Code%20%7C%20Gemini%20CLI-9FBBCD?style=flat-square&labelColor=1E292D" alt="Harnesses: Antigravity | Claude Code | Gemini CLI"></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/python-3.9%2B-9FBBCD?style=flat-square&labelColor=1E292D" alt="Python 3.9+"></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/dependencies-0%20(stdlib%20only)-9FBBCD?style=flat-square&labelColor=1E292D" alt="Zero Dependencies"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-9FBBCD?style=flat-square&labelColor=1E292D" alt="MIT License"></a>
</p>

- **Pure Python 3.9+ stdlib** (`dependencies = []`, zero runtime dependencies, zero unconditional `tomllib` imports)
- **Union-merge safe**: detects active Git worktrees and dormant unmerged branches whose `<merge-base>` lacks the first retained anchor record before rotating
- **Lossless and atomic**: byte-for-byte record conservation assertion, CommonMark fenced-code-block immunity, preserved sentinel extraction, and atomic 3-file sibling-temp swap with full rollback
- **Cryptographically sealed**: deterministic `ledger_frozen.toml` SHA-256 manifest, unlisted-shard detection, HEAD manifest immutability check in `pre-commit`, and tri-harness `PreToolUse`/`BeforeTool` hooks for Antigravity, Claude Code, and Gemini CLI with `posixpath.normpath` path-traversal protection

## Why `merge=union` Needs a Retained Anchor

Append-only Markdown ledgers commonly use `merge=union` in `.gitattributes` so concurrent branches appending entries at EOF merge cleanly without conflicts. However, pruning old entries from the top of the live ledger while another branch is still open creates a subtle resurrection hazard:

```mermaid
flowchart TD
    A["Merge-base C0: Day 1, Day 2, Day 3"] --> B["Feature branch appends Day 4 (branch)"]
    A --> C["Main appends Day 4 (main)"]
    C --> D{"Rotation cutoff on main"}
    D -->|"Unsafe: --through Day 3 (first retained = Day 4 main, NOT in C0)"| E["Top deletion hunk coalesces with EOF append hunk"]
    E --> F["git merge --no-edit with merge=union RESURRECTS Day 1..3"]
    D -->|"Safe: --through Day 2 (first retained = Day 3, PRESENT in C0)"| G["Unchanged Day 3 separates top deletion from EOF append"]
    G --> H["git merge --no-edit keeps Day 3 + both Day 4 entries, ZERO resurrections"]
```

`git-ledger-rotate` enforces the **Retained Anchor Invariant**: for every unmerged branch `B`, its merge-base ledger `<merge-base(HEAD, B)>:<live_ledger>` must contain the first retained record header line verbatim. Active worktree branches that violate this invariant block rotation (`exit 2`) and report the exact latest safe `--through YYYY-MM-DD` cutoff.

## Quick Start

Install in editable or standard mode (Python 3.9+):

```bash
python3 -m pip install -e .
```

Or run directly from source without installation:

```bash
PYTHONPATH=src python3 -m git_ledger_rotate --plan
```

Configure `.gitattributes` for your live append-only ledger:

```gitattributes
docs/decisions/DECISIONS.md merge=union
```

Copy [examples/ledger-rotate.example.json](examples/ledger-rotate.example.json) to `.agents/ledger-rotate.json` (or configure `[tool.git-ledger-rotate]` in `pyproject.toml`).

## CLI Reference

| Command | Description | Exit Codes |
|---|---|---|
| `git-ledger-rotate plan` (alias `--plan`) | Dry-run analysis of finished cutoffs, line counts, and Git branch hazards | `0` ok, `2` config/ledger error |
| `git-ledger-rotate rotate --through YYYY-MM-DD` | Atomically archive contiguous head records dated `<= YYYY-MM-DD` into `<prefix>_YYYY-MM-DD_to_YYYY-MM-DD.md` | `0` ok, `2` safety/precondition refusal |
| `git-ledger-rotate rotate --month YYYY-MM` | Atomically archive earliest finished calendar month `YYYY-MM` (including remainder-of-month splits after an earlier intra-month `--through` shard) into `<prefix>_YYYY-MM.md` | `0` ok, `2` safety/precondition refusal |
| `git-ledger-rotate verify` | Verify frozen shard SHA-256 digests, date bounds/chronology (allowing `span_start == prev_end` boundary handoffs with disjoint headers), resurrection checks, pointer sync, unlisted shards, sentinels, and `max_live_lines` | `0` ok, `1` verify failure, `2` config error |
| `git-ledger-rotate pre-commit` (alias `--pre-commit`) | Run `verify` plus `HEAD` frozen-manifest immutability check | `0` ok, `1` verify failure, `2` config error |
| `git-ledger-rotate search PATTERN` | Search dated records chronologically across all sealed shards and the live ledger (`--regex`, `-i`/`--ignore-case`, `--since`, `--until`) | `0` ok, `2` invalid pattern/range/manifest or missing shard |

Common flags on all subcommands: `--config PATH`, `--root DIR`, `--json`.
Rotation flags: `--allow-today`, `--ignore-worktrees`.
Opt-in config booleans (default `false` for backwards compatibility):
- `enforce_shard_pointers`: require every sealed shard in `ledger_frozen.toml` to have a `- Frozen shard:` pointer bullet in `live_ledger` (`missing_shard_pointer`) and reject unsealed pointer bullets (`orphan_shard_pointer`).
- `enforce_pre_merge_anchor_check`: enable `PreToolUse` shell inspection for `git merge` commands (`run_command`, `Bash`) to deny merges lacking the first retained anchor (`ledger.pre_merge_anchor_missing`) with a safe recovery recipe.

Verification issue codes reported by `verify` and `pre-commit`: `invalid_manifest`, `duplicate_shard`, `missing_shard`, `sha256_mismatch`, `shard_date_mismatch`, `overlapping_shard_dates`, `unlisted_shard`, `manifest_tampered`, `missing_live_ledger`, `missing_shard_pointer`, `orphan_shard_pointer`, `resurrected_sealed_record`, `missing_sentinel`, and `line_cap_exceeded`.

Note on intra-month splits and remainder shards: a repository may rotate an intra-month slice with `--through 2026-11-11` (`<prefix>_2026-11-01_to_2026-11-11.md`) and later seal the remainder of that month with `--month 2026-11` (`<prefix>_2026-11.md`). Both `rotate` and `verify` permit consecutive shards sharing a single boundary date (`span_start == prev_end`, e.g., a late-merged `2026-11-11` entry) if and only if their record header lines are strictly disjoint, while rejecting interior overlaps (`span_start < prev_end`), reversed chronology (`span_start < prev_start`), and cross-shard duplicate record headers as `overlapping_shard_dates`.

## Configuration Discovery Precedence

1. Explicit `--config PATH` or `GIT_LEDGER_ROTATE_CONFIG` environment variable (`.json` or `.toml`)
2. `<repo>/.agents/ledger-rotate.json`
3. `<repo>/pyproject.toml` table `[tool.git-ledger-rotate]`
4. Main repository `.agents/ledger-rotate.json` or `pyproject.toml` when invoked inside a linked Git worktree
5. Built-in defaults (`docs/decisions/DECISIONS.md`, `max_live_lines = 5000`, `<!-- ledger:records -->`)

## Hook & Pre-Commit Wiring

### Git `.git/hooks/pre-commit`

```bash
#!/usr/bin/env sh
exec python3 ./hooks/ledger_guard.py --pre-commit
```

### Antigravity, Claude Code & Gemini CLI Hooks (`plugin.json` / `hooks.json`)

The repository ships a ready-to-use Antigravity plugin bundle (`plugin.json`, `hooks.json`, `rules/AGENTS.md`, `skills/append-only-ledger/SKILL.md`). `hooks/ledger_guard.py` supports `--pre-commit`, `--verify`, and auto-detects Antigravity (`PreToolUse`), Claude Code (`PreToolUse`), and Gemini CLI (`BeforeTool`/`AfterTool`) payloads:
- Canonicalizes target paths with `posixpath.normpath` before resolving so dot-segment traversals (`docs/../frozen_shard.md`) cannot bypass immutability checks
- Denies direct mutations to `ledger_frozen.toml` (`rule_id = "ledger.frozen_manifest_immutable"`) and any sealed shard listed in it (`rule_id = "ledger.frozen_shard_immutable"`)
- Emits a non-blocking advisory warning when `live_ledger` exceeds `max_live_lines` (`rule_id = "ledger.live_line_cap_advisory"`)
- When `enforce_pre_merge_anchor_check` is `true`, inspects shell commands (`run_command`, `Bash`, `run_shell_command`) for `git merge` invocations whose target branch lacks the retained anchor and denies with a safe recovery recipe (`rule_id = "ledger.pre_merge_anchor_missing"`)
- Stays lean on benign non-ledger tool calls (non-mutation tools, non-merge shell commands, and `PostToolUse`/`AfterTool` events exit via a zero-import stdlib fast path) and fails open on malformed JSON or configuration errors (`{}` for Claude Code and Gemini CLI, `{"decision": "allow"}` for Antigravity)

### Claude Code `PreToolUse` Settings

Add to `.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Edit|MultiEdit|Write|NotebookEdit|Bash",
        "hooks": [
          {
            "type": "command",
            "command": "python3 /path/to/git-ledger-rotate/hooks/ledger_guard.py",
            "timeout": 10
          }
        ]
      }
    ]
  }
}
```

## Architecture & Verification

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the parser state machine, atomic 3-file swap protocol, pure-stdlib TOML codec, and benchmark methodology.

Run tests and latency benchmarks locally:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 benchmarks/bench_ledger.py --assert-p50-ms 15.0 --assert-p99-ms 75.0
```

## Related Control-Plane Packages

| Package | Lifecycle Boundary | Deterministic Guarantee (`0` LLM Tokens) |
|---|---|---|
| [`eutectic`](https://github.com/lusignan/eutectic) | `PreToolUse` / `PostToolUse` / `BeforeTool` | Role-separated multi-LLM alloy assignment, Layer-3 POLA & test locks, `Builder != Auditor` AST audit packets, cache hysteresis & pace-deficit quota state machine |
| [`execution-governor`](https://github.com/lusignan/execution-governor) | `PreInvocation` / `PreToolUse` / `Stop` | Cross-repo CPU/RAM lease broker, live RSS watchdog, SHA-256 preflight gate, ratchet stall circuit breaker, worktree port isolation & Dual-ETA clock |
| [`epistemic-hooks`](https://github.com/lusignan/epistemic-hooks) | `PreToolUse` / `PostToolUse` / `Stop` / CI | Holdout data vault lock, monotonic trial counter + deflated z-hurdles, session numeric-provenance verification, query-first guards & 15-check Git-preregistered auditing |
| [`ast-merge-gate`](https://github.com/lusignan/ast-merge-gate) | `PreToolUse` / `BeforeTool` / Merge CLI | Comment/docstring-invariant AST symbol diffing, `<25 ms` 1-hop reverse test index, anti-Goodhart test-integrity gate, LOC delta budget & detached `git worktree` trial-merge receipts |
| **[`git-ledger-rotate`](https://github.com/lusignan/git-ledger-rotate)** | `PreToolUse` / `BeforeTool` / `pre-commit` | `merge=union` Retained-Anchor archival rotation across unmerged branches, path-contained manifest checks & SHA-256 frozen-shard immutability guards |

## License

MIT (see [`LICENSE`](LICENSE)).

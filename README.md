<p align="left">
  <a href="#readme"><img alt="git-ledger-rotate" src="assets/logo.svg" height="72"></a>
</p>

# Git Ledger Rotate

Rotating append-only Markdown decision or experiment ledgers configured with `.gitattributes` `merge=union` silently resurrects archived records whenever an open agent worktree or unmerged branch merges back into `main`. **`git-ledger-rotate`** (`v0.2.1`) is a zero-dependency Python 3.9+ stdlib CLI, `pre-commit` verifier, and `PreToolUse` / `BeforeTool` guard that preserves `<merge-base(HEAD, B)>` anchor records across active worktrees and branches, rotates via atomic 3-file swaps, and seals frozen shards under SHA-256 manifests at **`2.766 ms` repository verify p50** and **`0` LLM tokens**.

<p align="left">
  <a href="https://github.com/lusignan/git-ledger-rotate/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/lusignan/git-ledger-rotate/ci.yml?branch=main&style=flat-square&label=ci&labelColor=1E292D&color=9FBBCD" alt="CI"></a>
  <a href="#quickstart-and-hook-setup"><img src="https://img.shields.io/badge/harnesses-Claude%20Code%20%7C%20Google%20Antigravity%20%7C%20Gemini%20CLI-9FBBCD?style=flat-square&labelColor=1E292D" alt="Harnesses: Claude Code | Google Antigravity | Gemini CLI"></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/python-3.9%2B-9FBBCD?style=flat-square&labelColor=1E292D" alt="Python 3.9+"></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/dependencies-0%20(stdlib%20only)-9FBBCD?style=flat-square&labelColor=1E292D" alt="Zero Dependencies"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-9FBBCD?style=flat-square&labelColor=1E292D" alt="MIT License"></a>
</p>

- **Pure Python 3.9+ stdlib** (`dependencies = []`, zero runtime dependencies, zero unconditional `tomllib` imports)
- **Union-merge safe**: detects active Git worktrees and dormant unmerged branches whose `<merge-base>` lacks the first retained anchor record before rotating
- **Lossless and atomic**: byte-for-byte record conservation assertion, CommonMark fenced-code-block immunity, preserved sentinel extraction, and atomic 3-file sibling-temp swap with full rollback
- **Cryptographically sealed**: deterministic `ledger_frozen.toml` SHA-256 manifest, unlisted-shard detection, HEAD manifest immutability check in `pre-commit`, and tri-harness `PreToolUse` / `BeforeTool` hooks for **Claude Code**, **Google Antigravity**, and **Gemini CLI** with `posixpath.normpath` path-traversal protection

---

## Benchmarks and runtime overhead

Measured live on **Python 3.14.3 (`Darwin arm64`, 10,000 live lines and 24 frozen shards, 25 warm samples)** via `PYTHONPATH=src python3 benchmarks/bench_ledger.py --assert-p50-ms 15.0 --assert-p99-ms 75.0` for `git-ledger-rotate v0.2.1` (`33` unit tests, `7,695` canonical `src/git_ledger_rotate/` LOC, `mypy --strict` across `10` modules, **`0` LLM tokens**):

| Benchmark Scope | Samples | Median (p50, ms) | p99 (ms) | Gate Threshold | LLM Tokens |
|---|---:|---:|---:|---|---:|
| Full repository and 24-shard SHA-256 verification (`verify_repository`) | 25 | 2.766 | 2.918 | `<= 15.0 ms` p50 / `<= 75.0 ms` p99 (PASS) | 0 |
| Worst operation across all 5 benchmarked paths | 25 | 2.782 | 2.959 | `<= 15.0 ms` p50 / `<= 75.0 ms` p99 (PASS) | 0 |

*Scope: measured on `Python 3.14.3` (`Darwin arm64`) with `10,000` live ledger lines and `24` sealed frozen shards (`25` warm samples per operation, `0` LLM tokens). The five benchmarked paths cover live-ledger parsing, dry-run rotation planning, full repository and shard verification, cross-shard search, and `PreToolUse` frozen-shard denial.*

---

## Quickstart and hook setup

### 1. Install and initialize

Install in editable or standard mode (Python 3.9+):

```bash
git clone https://github.com/lusignan/git-ledger-rotate.git && cd git-ledger-rotate
python3 -m pip install -e .
```

Or run directly from source without installation:

```bash
PYTHONPATH=src python3 -m git_ledger_rotate plan
```

Configure `.gitattributes` for your live append-only ledger:

```gitattributes
docs/decisions/DECISIONS.md merge=union
```

Copy [examples/ledger-rotate.example.json](examples/ledger-rotate.example.json) to `.agents/ledger-rotate.json` (or configure `[tool.git-ledger-rotate]` in `pyproject.toml`):

```json
{
  "live_ledger": "docs/decisions/DECISIONS.md",
  "archive_dir": "docs/decisions",
  "frozen_manifest": "docs/decisions/ledger_frozen.toml",
  "max_live_lines": 5000,
  "enforce_pre_merge_anchor_check": true
}
```

### 2. Register in Claude Code, Google Antigravity, and Gemini CLI

- **Claude Code (`.claude/settings.json`):**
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
- **Google Antigravity:** Clone into `~/.gemini/config/plugins/git-ledger-rotate`. Antigravity loads `plugin.json`, `hooks.json`, `rules/AGENTS.md`, and `skills/append-only-ledger/SKILL.md` automatically.
- **Gemini CLI (`.gemini/settings.json`):**
  ```json
  {
    "hooks": {
      "BeforeTool": [
        {
          "matcher": ".*",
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
- **Git `.git/hooks/pre-commit`:**
  ```bash
  #!/usr/bin/env sh
  exec python3 ./hooks/ledger_guard.py --pre-commit
  ```

---

## CLI reference and configuration

| Command | Description | Exit Codes |
|---|---|---|
| `git-ledger-rotate plan` (alias `--plan`) | Dry-run analysis of finished cutoffs, line counts, and Git branch hazards | `0` ok, `2` config/ledger error |
| `git-ledger-rotate rotate --through YYYY-MM-DD` | Atomically archive contiguous head records dated `<= YYYY-MM-DD` into `<prefix>_YYYY-MM-DD_to_YYYY-MM-DD.md` | `0` ok, `2` safety/precondition refusal |
| `git-ledger-rotate rotate --month YYYY-MM` | Atomically archive earliest finished calendar month `YYYY-MM` (including remainder-of-month splits after an earlier intra-month `--through` shard) into `<prefix>_YYYY-MM.md` | `0` ok, `2` safety/precondition refusal |
| `git-ledger-rotate verify` | Verify frozen shard SHA-256 digests, date bounds and chronology (allowing boundary handoffs where a shard starts on the prior shard's end date with disjoint headers), resurrection checks, pointer sync, unlisted shards, sentinels, live line caps (`max_live_lines`), and `HEAD`-digest-verified historical frozen-shard `interleaved_record` grandfathering under `grandfathered_issues` in `--json` | `0` ok, `1` verify failure, `2` config error |
| `git-ledger-rotate pre-commit` (alias `--pre-commit`) | Run `verify` plus `HEAD` frozen-manifest immutability check | `0` ok, `1` verify failure, `2` config error |
| `git-ledger-rotate search PATTERN` | Search dated records chronologically across all sealed shards and the live ledger (`--regex`, `-i`/`--ignore-case`, `--since`, `--until`) | `0` ok, `2` invalid pattern/range/manifest or missing shard |

Common flags on all subcommands: `--config PATH`, `--root DIR`, `--json`.
Rotation flags: `--allow-today`, `--ignore-worktrees`.
Config options:
- `advisory_warn_fraction` (default `0.90`): fraction of `max_live_lines` at which hooks emit an early `ledger.live_line_cap_advisory` rotation reminder before crossing the cap.
- `enforce_shard_pointers` (default `false`): require every sealed shard in `ledger_frozen.toml` to have a `- Frozen shard:` pointer bullet in `live_ledger` (`missing_shard_pointer`) and reject unsealed pointer bullets (`orphan_shard_pointer`).
- `enforce_pre_merge_anchor_check` (default `false`): enable `PreToolUse` / `BeforeTool` shell inspection for `git merge` commands (`Bash`, `run_command`, `run_shell_command`) to deny merges lacking the first retained anchor (`ledger.pre_merge_anchor_missing`) with a recovery recipe.

**Configuration Discovery Precedence:**
1. Explicit `--config PATH` or `GIT_LEDGER_ROTATE_CONFIG` environment variable (`.json` or `.toml`)
2. `<repo>/.agents/ledger-rotate.json`
3. `<repo>/pyproject.toml` table `[tool.git-ledger-rotate]`
4. Main repository `.agents/ledger-rotate.json` or `pyproject.toml` when invoked inside a linked Git worktree
5. Built-in defaults (`docs/decisions/DECISIONS.md`, `max_live_lines = 5000`, `<!-- ledger:records -->`)

---

## Architecture and internals deep dive

### Why `merge=union` needs a retained anchor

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

### Hook enforcement and verification codes

`hooks/ledger_guard.py` supports `--pre-commit`, `--verify`, and auto-detects **Claude Code** (`PreToolUse`), **Google Antigravity** (`PreToolUse`), and **Gemini CLI** (`BeforeTool`/`AfterTool`) payloads:
- Canonicalizes target paths with `posixpath.normpath` before resolving so dot-segment traversals (`docs/../frozen_shard.md`) cannot bypass immutability checks
- Denies direct mutations to `ledger_frozen.toml` (`rule_id = "ledger.frozen_manifest_immutable"`) and any sealed shard listed in it (`rule_id = "ledger.frozen_shard_immutable"`)
- Emits a non-blocking advisory warning when `live_ledger` reaches `advisory_warn_fraction * max_live_lines` or exceeds `max_live_lines` (`rule_id = "ledger.live_line_cap_advisory"`)
- When `enforce_pre_merge_anchor_check` is `true`, inspects shell commands (`Bash`, `run_command`, `run_shell_command`) for `git merge` invocations whose target branch lacks the retained anchor and denies with a safe recovery recipe (`rule_id = "ledger.pre_merge_anchor_missing"`)
- Stays lean on benign non-ledger tool calls (non-mutation tools, non-merge shell commands, and `PostToolUse`/`AfterTool` events exit via a zero-import stdlib fast path) and fails open on malformed JSON or configuration errors (`{}` for Claude Code, `{"decision": "allow"}` for Google Antigravity, and `{}` for Gemini CLI)

Verification issue codes reported by `verify` and `pre-commit`: `invalid_manifest`, `duplicate_shard`, `missing_shard`, `sha256_mismatch`, `shard_date_mismatch`, `overlapping_shard_dates`, `unlisted_shard`, `manifest_tampered`, `missing_live_ledger`, `missing_shard_pointer`, `orphan_shard_pointer`, `resurrected_sealed_record`, `broken_record_block`, `interleaved_record`, `missing_sentinel`, and `line_cap_exceeded`.

In `v0.2.1`, when a non-duplicate frozen shard listed in `ledger_frozen.toml` has an on-disk SHA-256 matching both the working-tree and `HEAD` sealed `sha256` digest, historical post-seal `interleaved_record` contiguity findings on that immutable shard are grandfathered under the non-blocking `grandfathered_issues` array in `--json` (exiting `0` with `ok: true` and empty `issues`). Fail-closed SHA-256 seal integrity (`sha256_mismatch`), `HEAD` manifest immutability (`manifest_tampered`), conflict-marker blocks (`broken_record_block`), unlisted or duplicate shards, and all live-ledger contiguity, sentinel, and line-cap checks remain strictly enforced.

Note on intra-month splits and remainder shards: a repository may rotate an intra-month slice with `--through 2026-11-11` (`<prefix>_2026-11-01_to_2026-11-11.md`) and later seal the remainder of that month with `--month 2026-11` (`<prefix>_2026-11.md`). Both `rotate` and `verify` permit consecutive shards sharing a single boundary date (`span_start == prev_end`, e.g., a late-merged `2026-11-11` entry) if and only if their record header lines are strictly disjoint, while rejecting interior overlaps (`span_start < prev_end`), reversed chronology (`span_start < prev_start`), and cross-shard duplicate record headers as `overlapping_shard_dates`.

### Cloud CI/CD, MCP interoperability, and verification

- **Containerized CI/CD & Pre-Commit Enforcement:** Pure Python 3.9+ stdlib (`dependencies = []`, `mypy --strict` across `10` source modules) runs `git-ledger-rotate pre-commit --json` and `git-ledger-rotate verify --json` identically across local `pre-commit` hooks, `GitHub Actions`, `Azure DevOps`, and `Docker` CI containers.
- **MCP Tool-Server Coexistence:** Protects immutable audit shards during file and shell tool invocations alongside `MCP` tool servers, exiting via a zero-import fast path on unrelated tools or running in-process inside [`eutectic/hooks/suite_dispatch.py`](https://github.com/lusignan/eutectic/blob/main/hooks/suite_dispatch.py).

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the parser state machine, atomic 3-file swap protocol, pure-stdlib TOML codec, and benchmark methodology.

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
mypy --strict src tests benchmarks hooks
ruff check src tests benchmarks hooks
PYTHONPATH=src python3 benchmarks/bench_ledger.py --assert-p50-ms 15.0 --assert-p99-ms 75.0
```

---

## Composable control-plane suite ([`github.com/lusignan`](https://github.com/lusignan))

All five packages under [`github.com/lusignan`](https://github.com/lusignan) total **`78,326` canonical `src/` LOC**, **`61` `.py` modules**, and **`511` unit tests** with zero external runtime dependencies and `0` LLM tokens:

| Package | Lifecycle Boundary | What It Enforces (`0` LLM Tokens) | Canonical `src/` Size | Median Latency (p50) and Tests |
|---|---|---|---|---|
| [`eutectic`](https://github.com/lusignan/eutectic) (`v0.4.2`) | `PreToolUse` / `PostToolUse` / `BeforeTool` | Configurable multi-model routing, prompt-cache preservation, monotonic Turn-1 delta worker horizons, `16 MiB` C11 daemon transport with fallback, read/test sandboxes, isolated AST diff audits, and JSONL replay | `27,053` LOC (`+530` shim), `18` modules | `0.292 ms` warm router (`2.455 ms` 5-stage C-shim CLI), `227` tests |
| [`ast-merge-gate`](https://github.com/lusignan/ast-merge-gate) (`v0.2.1`) | `PreToolUse` / `BeforeTool` / Merge CLI | Docstring-invariant AST symbol diffing, mock-aware reverse test selection, test-tampering guard, and isolated `git worktree` trial merges | `10,347` LOC, `9` modules | `2.227 ms` warm 3-module p50, `57` tests |
| [`epistemic-hooks`](https://github.com/lusignan/epistemic-hooks) (`v0.3.2`) | `PreToolUse` / `PostToolUse` / `Stop` / CI | Holdout-directory locks, entity- and metric-scoped numeric lineage, `git reset`-proof multi-trial hurdles with executed-entrypoint recording and delta `brief_hashes` compaction, scientific loop, harvester PDF title guards, and 15-check Git eval auditing | `20,871` LOC, `15` modules | `0.627 ms` warm `decide()` p50, `122` tests |
| [`execution-governor`](https://github.com/lusignan/execution-governor) (`v0.2.3`) | `UserPromptSubmit` / `PreToolUse` / `Stop` | Cross-repo `fcntl`/`msvcrt` CPU and RAM lease broker, `live-rss` and `lifetime-peak-sum` RSS watchdog, SHA-256 preflight gate with dry-run exemptions, AST outcome-sweep and cross-worker unedited probe breakers, trial/discard stall breaker, and worktree port isolation | `12,360` LOC, `9` modules | `0.404 ms` warm `decide()` p50, `72` tests |
| **[`git-ledger-rotate`](https://github.com/lusignan/git-ledger-rotate)** (`v0.2.1`) | `PreToolUse` / `BeforeTool` / `pre-commit` | Lossless `merge=union` ledger rotation preserving unmerged branch anchors, path-safe manifest checks, `HEAD`-verified shard grandfathering, and SHA-256 frozen-shard seals | `7,695` LOC, `10` modules | `2.766 ms` repository verify p50, `33` tests |
| **Suite total (5 packages)** | **Full agent lifecycle** | **Zero-dependency Python 3.9+ stdlib control planes across Claude Code, Google Antigravity, Gemini CLI** | **`78,326` LOC, `61` modules** | **`511` unit tests** |

---

## License

MIT (see [`LICENSE`](LICENSE)).

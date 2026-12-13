# Architecture: `git-ledger-rotate` (`v0.2.1`)

`git-ledger-rotate` (`v0.2.1`) spans `7,695` canonical lines of code (LOC) across `10` `.py` modules in `src/git_ledger_rotate/`, verified by `33` unit tests and `mypy --strict`.

## Design Goals

1. **Zero external runtime dependencies**: pure Python 3.9+ standard library (`dependencies = []`), including a deterministic TOML subset reader/writer so Python 3.9 and 3.10 work without `tomllib`.
2. **Byte-for-byte record conservation**: archival splits never drop, reformat, or alter line endings inside dated records.
3. **Git `merge=union` resurrection immunity**: rotation refuses cutoffs that would allow Git's 3-way union merge driver to re-insert archived records from active unmerged worktree branches.
4. **Atomic multi-file commits with rollback**: creating the shard, updating `ledger_frozen.toml`, and trimming the live ledger either all land cleanly or roll back to the pre-rotation state.
5. **Sub-15 ms warm latency**: single-pass scanning with C-level pre-filtering keeps 10,000-line x 24-shard verification and planning fast enough for synchronous `PreToolUse` and `pre-commit` hooks.

## Module Decomposition

- `src/git_ledger_rotate/config.py`: `LedgerConfig` (including opt-in `enforce_shard_pointers` and `enforce_pre_merge_anchor_check`), `FrozenShardEntry`, `LedgerError`, POSIX path normalization and traversal rejection, pure-stdlib TOML parser/serializer, and worktree-aware config discovery.
- `src/git_ledger_rotate/parser.py`: CommonMark backtick-fence tracker, fast-path dated record parser (`DatedRecord`, `ParsedLedger`, `parse_shard_records`), sentinel extractor, explicit runtime lossless assertion (`split_for_rotation`), and unfinished-period guard.
- `src/git_ledger_rotate/git_safety.py`: unmerged branch and worktree porcelain snapshotter (`collect_unmerged_branch_snapshots`), retained-anchor evaluator (`check_branch_safety`), active worktree enforcement (`enforce_worktree_safety`), and pre-merge branch anchor checker (`MergeAnchorHazard`, `check_merge_anchor_safety`).
- `src/git_ledger_rotate/archiver.py`: O(N) prefix-sum dry-run planner (`plan_rotation`) and atomic 3-file sibling-temp rotator with month-boundary, non-overlapping span / boundary-day header-disjointness guards, and rollback (`rotate_ledger`).
- `src/git_ledger_rotate/verify.py`: SHA-256 shard digest verifier, shard date-range and non-decreasing sequence checker (`shard_date_mismatch`, `overlapping_shard_dates`, permitting `span_start == prev_end` boundary handoffs only with zero duplicate headers), sealed-record resurrection detector (`resurrected_sealed_record`), opt-in bidirectional pointer sync (`missing_shard_pointer`, `orphan_shard_pointer`), disk and pointer-bullet unlisted-shard scanner, `HEAD` manifest tamper detector, `HEAD`-digest-verified historical frozen-shard `interleaved_record` grandfathering (`VerifyReport.grandfathered_issues`), conflict-marker (`broken_record_block`) and live-ledger contiguity checker, non-fenced sentinel checker, and live line-cap enforcer (`verify_repository`).
- `src/git_ledger_rotate/search.py`: chronological record-aware search (`SearchMatch`, `SearchReport`, `search_ledgers`) across all sealed shards and `live_ledger` with regex, case-folding, `--since`/`--until` date filters, and loud exit-2 failures on missing shards or corrupted manifests.
- `src/git_ledger_rotate/adapters.py`: tri-harness `PreToolUse`/`BeforeTool` adapter (`detect_harness`, `decide_hook`) supporting **Claude Code**, **Google Antigravity**, and **Gemini CLI** (`BeforeTool`/`AfterTool`/`BeforeToolSelection`) file mutation tools with `posixpath.normpath` lexical dot-segment canonicalization against both `frozen_manifest` (`ledger.frozen_manifest_immutable`) and sealed frozen shards (`ledger.frozen_shard_immutable`), plus opt-in `git merge` shell inspection (`run_command`, `Bash`, `run_shell_command`) via POSIX `shlex` tokenization.
- `src/git_ledger_rotate/cli.py` & `__main__.py`: CLI dispatcher supporting `plan`, `rotate`, `verify`, `pre-commit`, `search`, and top-level `--plan` / `--pre-commit` convenience aliases.
- `hooks/ledger_guard.py`: thin executable hook entrypoint dispatching `--pre-commit` and `--verify` to `cli.main` (lazy-imported) and stdin JSON to `adapters.decide_hook`, with a zero-import stdlib fast path on benign non-ledger tool calls and non-merge shell commands.

## The `merge=union` EOF Hunk-Coalescing Hazard

When a live ledger carries `merge=union` in `.gitattributes`, Git runs a 3-way line-level diff between `base = merge-base(HEAD, branch)`, `ours = HEAD`, and `theirs = branch`:

```mermaid
sequenceDiagram
    participant Base as Merge-Base C0
    participant Main as Main Branch (HEAD)
    participant WT as Active Worktree Branch
    Base->>WT: Fork containing Day 1, Day 2, Day 3
    WT->>WT: Append Day 4 (branch) at EOF
    Base->>Main: Append Day 4 (main) at EOF
    Note over Main: Unsafe rotation deletes Day 1..3 so first retained line is Day 4 (main)
    Main->>Main: Top deletion touches EOF append hunk (zero shared anchor lines)
    WT->>Main: git merge with merge=union
    Note over Main: Conflict hunk emits ours [Day 4 main] + theirs [Day 1..3, Day 4 branch]
    Note over Main: Safe rotation stops at Day 2 so Day 3 stays unchanged in C0, Main, and WT
```

### Retained Anchor Invariant

Let `anchor = first_retained_header_line.rstrip("\r\n")`.
A branch `B` is guaranteed immune to EOF hunk coalescing when:

1. `anchor is not None`, and
2. `anchor` appears verbatim in `<merge-base(HEAD, B)>:<live_ledger>`.

Because `anchor` is preserved unmodified in `base`, `ours`, and `theirs`, Git's diff engine terminates the top archival deletion hunk strictly before `anchor` and starts any EOF append hunk strictly after `anchor`. The two hunks remain disjoint, so `merge=union` emits only the net-new EOF entries from both branches and resurrects zero archived records.

If an unmerged branch is checked out in an active Git worktree and violates this invariant, `rotate_ledger` exits `2` (`ledger.worktree_union_hazard`) and reports:
- the exact branch name and worktree path,
- the latest safe `--through YYYY-MM-DD` cutoff whose retained anchor still exists in that branch's merge-base, and
- merge/rebase commands plus a manual non-resurrecting merge recipe.

Dormant local branches (not checked out in an active worktree) emit structured warnings containing the same safe merge recipe.

## Lossless Parsing & Sentinel Conservation

`parse_ledger` executes a single pass over `text.splitlines(keepends=True)`:

1. **CommonMark Backtick Fences**: outside a fence, `^ {0,3}(`{3,})` opens a fence of length `N`. All lines until a closing fence `^ {0,3}`{N,}\s*$` are opaque to `records_start_marker`, `record_date_patterns`, and `preserved_sentinels`.
2. **Pre-Filter Fast Path**: when all configured `record_date_patterns` require `20\d{2}-\d{2}-\d{2}`, lines without `"20"` bypass regex evaluation entirely.
3. **Calendar Validation**: matched `YYYY-MM-DD` strings are verified through `datetime.date.fromisoformat` (cached per parse), rejecting impossible dates such as `2026-02-30`.
4. **Runtime Conservation Check**: `split_for_rotation` extracts non-fenced `preserved_sentinels` from `pre_record_lines` and `moved_records` (deduplicated once right below `records_start_marker`) and explicitly asserts byte-for-byte equality:
   `"".join(shard_record_lines) + "".join(non_sentinel_retained_record_lines) == "".join(original_non_sentinel_record_lines)`.

## Atomic 3-File Swap & Rollback

`rotate_ledger` stages all three outputs into sibling temporary files inside their target directories with `flush()` + `os.fsync()` before executing any replacement:

1. Replace `tmp_shard -> shard_path`
2. Replace `tmp_manifest -> manifest_path`
3. Replace `tmp_live -> live_path`

If any step raises an exception, `rotate_ledger` unlinks leftover temporary files, atomically restores original bytes for `live_path` and `manifest_path` (or removes newly created `manifest_path`), unlinks `shard_path`, and re-raises the original exception.

## Cryptographic Sealing & Defense in Depth

1. **Manifest (`ledger_frozen.toml`)**: deterministic `schema_version = 1` TOML storing POSIX `path`, `first_date`, `last_date`, `records`, `lines`, full 64-hex `sha256`, and UTC `frozen_at`.
2. **Static Verification (`verify`)**: recomputes SHA-256 for every listed shard, validates actual shard dates against manifest metadata and filename bounds (`shard_date_mismatch`), enforces non-decreasing chronology (`overlapping_shard_dates`) where intra-month range splits (`YYYY-MM-DD_to_YYYY-MM-DD`) followed by month-end remainder shards (`YYYY-MM`) may share a single boundary day (`span_start == prev_end`) if and only if their record headers are strictly disjoint across all earlier shards (while interior overlaps `span_start < prev_end`, reversed chronology `span_start < prev_start`, and cross-shard duplicate headers fail closed), detects resurrected sealed headers outside code fences (`resurrected_sealed_record`), enforces opt-in bidirectional pointer sync (`missing_shard_pointer`, `orphan_shard_pointer`), flags unlisted shards on disk or referenced in `- Frozen shard:` bullets, verifies non-fenced `preserved_sentinels`, and checks `live_lines <= max_live_lines`. When a non-duplicate frozen shard's on-disk SHA-256 matches both the working-tree and `HEAD` sealed `sha256` digest in `ledger_frozen.toml`, historical post-seal `interleaved_record` contiguity findings on that immutable shard are grandfathered into `VerifyReport.grandfathered_issues` (emitted under `grandfathered_issues` in `--json`, exiting `0` with `ok: true` and empty `issues`), while SHA-256 seal integrity, `HEAD` manifest immutability, conflict-marker blocks (`broken_record_block`), and all live-ledger contiguity, sentinel, and line-cap checks remain strictly fail-closed.
3. **Pre-Commit Immutability (`pre-commit`)**: runs `verify` plus compares `HEAD:<frozen_manifest>` against the working-tree manifest so previously sealed shards cannot be silently removed or re-hashed.
4. **Live Agent Guard (`hooks/ledger_guard.py`)**: blocks `PreToolUse`/`BeforeTool` edits to `frozen_manifest` (`ledger.frozen_manifest_immutable`) and sealed shards (`ledger.frozen_shard_immutable`) across **Claude Code**, **Google Antigravity**, and **Gemini CLI** after canonicalizing target paths with `posixpath.normpath` to defeat dot-segment traversal (`docs/../frozen_shard.md`), issues non-blocking rotation advisories when the live ledger exceeds `max_live_lines`, short-circuits benign non-ledger calls without importing package modules, and when `enforce_pre_merge_anchor_check` is enabled, blocks hazardous `git merge` shell commands (`run_command`, `Bash`, `run_shell_command`) unless accompanied by `--no-commit` plus a `git checkout`/`git restore` recovery of `live_ledger`.

## Measured verification profile (`benchmarks/bench_ledger.py`)

Measured live on **Python 3.14.3 (`Darwin arm64`)** across `10,000` live ledger lines and `24` frozen shards (`25` warm samples, `0` LLM tokens): `verify_repository` measures **`2.766 ms` p50** and **`2.918 ms` p99**, with worst-case operation latency across all five benchmarked paths (`parse_ledger`, `plan_rotation`, `verify_repository`, `search_ledgers`, `decide_hook`) at **`2.782 ms` p50** and **`2.959 ms` p99** (passing the `<= 15.0 ms` p50 and `<= 75.0 ms` p99 CI gate).

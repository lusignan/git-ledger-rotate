from __future__ import annotations

import bisect
import contextlib
import datetime
import hashlib
import os
import sys
import tempfile
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

if sys.platform != "win32":
    import fcntl
else:
    import msvcrt

from git_ledger_rotate.config import (
    FrozenShardEntry,
    LedgerConfig,
    LedgerError,
    load_config,
    parse_frozen_manifest,
    serialize_frozen_manifest,
)
from git_ledger_rotate.git_safety import (
    BranchSafetyReport,
    check_branch_safety,
    collect_unmerged_branch_snapshots,
    enforce_worktree_safety,
)
from git_ledger_rotate.parser import (
    DatedRecord,
    ParsedLedger,
    check_markdown_contiguity,
    check_structured_format,
    check_unfinished_period,
    extract_record_uids,
    get_today_local,
    ledger_extension,
    ledger_format,
    parse_ledger,
    scan_shard_headers,
    split_for_rotation,
    update_fence_state,
    validate_iso_date,
    validate_iso_month,
)


@dataclass(frozen=True)
class CutoffCandidate:
    """Evaluated rotation cutoff metrics for a single finished date."""

    through_date: str
    moved_records: int
    moved_lines: int
    retained_records: int
    retained_lines: int
    out_of_order_retained_count: int
    within_line_cap: bool
    unsafe_worktrees: tuple[str, ...]
    unsafe_dormant: tuple[str, ...]

    @property
    def is_safe(self) -> bool:
        return not self.unsafe_worktrees and not self.unsafe_dormant

    def to_dict(self) -> dict[str, Any]:
        return {
            "through_date": self.through_date,
            "moved_records": self.moved_records,
            "moved_lines": self.moved_lines,
            "retained_records": self.retained_records,
            "retained_lines": self.retained_lines,
            "out_of_order_retained_count": self.out_of_order_retained_count,
            "within_line_cap": self.within_line_cap,
            "unsafe_worktrees": list(self.unsafe_worktrees),
            "unsafe_dormant": list(self.unsafe_dormant),
            "is_safe": self.is_safe,
        }


@dataclass(frozen=True)
class PlanReport:
    """Dry-run rotation plan with branch-safety analysis across candidate cutoffs."""

    live_ledger: str
    live_lines: int
    max_live_lines: int
    total_records: int
    today_local: str
    is_git_repo: bool
    candidates: tuple[CutoffCandidate, ...]
    recommended_through: str | None
    branch_hazards_at_recommended: BranchSafetyReport | None
    notes: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        hazards: dict[str, Any] | None = None
        if self.branch_hazards_at_recommended is not None:
            hazards = {
                "head_sha": self.branch_hazards_at_recommended.head_sha,
                "safe_unmerged_branches": list(self.branch_hazards_at_recommended.safe_unmerged_branches),
                "unsafe_worktree_branches": [
                    {
                        "branch": h.branch,
                        "worktree_path": h.worktree_path,
                        "latest_safe_through": h.latest_safe_through,
                        "safe_merge_recipe": h.safe_merge_recipe,
                    }
                    for h in self.branch_hazards_at_recommended.unsafe_worktree_branches
                ],
                "unsafe_dormant_branches": [
                    {
                        "branch": h.branch,
                        "latest_safe_through": h.latest_safe_through,
                        "safe_merge_recipe": h.safe_merge_recipe,
                    }
                    for h in self.branch_hazards_at_recommended.unsafe_dormant_branches
                ],
            }
        return {
            "live_ledger": self.live_ledger,
            "live_lines": self.live_lines,
            "max_live_lines": self.max_live_lines,
            "total_records": self.total_records,
            "today_local": self.today_local,
            "is_git_repo": self.is_git_repo,
            "recommended_through": self.recommended_through,
            "candidates": [c.to_dict() for c in self.candidates],
            "branch_hazards_at_recommended": hazards,
            "notes": list(self.notes),
        }

    def format_text(self) -> str:
        lines: list[str] = [
            f"Ledger rotation plan for {self.live_ledger}",
            (
                f"  Live lines: {self.live_lines} / {self.max_live_lines} max | "
                f"Records: {self.total_records} | Today: {self.today_local}"
            ),
        ]
        if self.recommended_through is not None:
            lines.append(
                f"  Recommended cutoff: git-ledger-rotate rotate --through {self.recommended_through}"
            )
        else:
            lines.append("  Recommended cutoff: none (no safe finished cutoff available)")

        if self.candidates:
            lines.append("")
            lines.append(
                "  Cutoff      MovedRecs  MovedLines  RetainedLines  "
                "CapOK  OutOfOrder  UnsafeWT  UnsafeDormant"
            )
            for cand in self.candidates:
                cap_flag = "yes" if cand.within_line_cap else "no"
                lines.append(
                    f"  {cand.through_date}  {cand.moved_records:>9}  {cand.moved_lines:>10}  "
                    f"{cand.retained_lines:>13}  {cap_flag:>5}  "
                    f"{cand.out_of_order_retained_count:>10}  "
                    f"{len(cand.unsafe_worktrees):>8}  {len(cand.unsafe_dormant):>13}"
                )
        for note in self.notes:
            lines.append(f"  Note: {note}")
        return "\n".join(lines)


@dataclass(frozen=True)
class RotationResult:
    """Outcome summary of an atomic ledger archival rotation."""

    shard_path: str
    first_date: str
    last_date: str
    moved_records: int
    retained_records: int
    shard_lines: int
    shard_sha256: str
    live_lines_before: int
    live_lines_after: int
    frozen_at: str
    preserved_sentinels: tuple[str, ...]
    warnings: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": True,
            "shard_path": self.shard_path,
            "first_date": self.first_date,
            "last_date": self.last_date,
            "moved_records": self.moved_records,
            "retained_records": self.retained_records,
            "shard_lines": self.shard_lines,
            "shard_sha256": self.shard_sha256,
            "live_lines_before": self.live_lines_before,
            "live_lines_after": self.live_lines_after,
            "frozen_at": self.frozen_at,
            "preserved_sentinels": list(self.preserved_sentinels),
            "warnings": list(self.warnings),
        }

    def format_text(self) -> str:
        lines: list[str] = [
            (
                f"Rotated {self.moved_records} record(s) "
                f"[{self.first_date} .. {self.last_date}] into {self.shard_path}"
            ),
            f"  Shard lines: {self.shard_lines} | sha256: {self.shard_sha256}",
            (
                f"  Live lines: {self.live_lines_before} -> {self.live_lines_after} "
                f"(retained records: {self.retained_records})"
            ),
        ]
        for warn in self.warnings:
            lines.append(f"  WARNING: {warn}")
        return "\n".join(lines)


def _contiguous_prefix_count_through(records: Sequence[DatedRecord], through_date: str) -> int:
    count = 0
    for rec in records:
        if rec.iso_date > through_date:
            break
        count += 1
    return count


def _contiguous_prefix_count_month(records: Sequence[DatedRecord], month: str) -> int:
    count = 0
    for rec in records:
        if rec.iso_date[:7] > month:
            break
        count += 1
    return count


def _collect_finished_cutoff_specs(
    parsed: ParsedLedger,
    *,
    today_local: str,
    allow_today: bool,
) -> list[tuple[str, int, str | None]]:
    distinct_dates = sorted(
        {rec.iso_date for rec in parsed.records if allow_today or rec.iso_date < today_local}
    )
    specs: list[tuple[str, int, str | None]] = []
    records = parsed.records
    n_records = len(records)
    split_idx = 0
    for day in distinct_dates:
        while split_idx < n_records and records[split_idx].iso_date <= day:
            split_idx += 1
        if split_idx == 0:
            continue
        first_retained_hdr = records[split_idx].raw_lines[0] if split_idx < n_records else None
        specs.append((day, split_idx, first_retained_hdr))
    return specs


def plan_rotation(
    root: Path,
    cfg: LedgerConfig | None = None,
    *,
    today: str | None = None,
    allow_today: bool = False,
) -> PlanReport:
    """Compute a dry-run rotation plan across all finished dates without mutating files."""
    effective_cfg = cfg if cfg is not None else load_config(root)
    today_local = get_today_local(today)
    live_path = root / effective_cfg.live_ledger
    if not live_path.is_file():
        raise LedgerError(
            f"Live ledger file does not exist: {effective_cfg.live_ledger}",
            exit_code=2,
            rule_id="ledger.missing_live_ledger",
        )

    live_text = live_path.read_text(encoding="utf-8")
    parsed = parse_ledger(live_text, effective_cfg)
    branch_snap = collect_unmerged_branch_snapshots(root, effective_cfg.live_ledger)
    cutoff_specs = _collect_finished_cutoff_specs(
        parsed,
        today_local=today_local,
        allow_today=allow_today,
    )
    candidate_header_pairs = [(day, hdr) for day, _idx, hdr in cutoff_specs]

    # Precompute sentinel counts and prefix line totals in O(N), skipping record scans when no
    # non-fenced sentinels occur inside records.
    sentinel_set = frozenset(effective_cfg.preserved_sentinels)
    fence_len = 0
    preamble_sentinel_hits = 0
    for line in parsed.preamble_lines:
        fence_len, is_fenced = update_fence_state(line, fence_len)
        if not is_fenced and sentinel_set and line.strip() in sentinel_set:
            preamble_sentinel_hits += 1

    pre_sentinels: set[str] = set()
    pre_sentinel_hits = 0
    non_sentinel_pre_count = 0
    for line in parsed.pre_record_lines:
        fence_len, is_fenced = update_fence_state(line, fence_len)
        stripped = line.strip()
        if not is_fenced and sentinel_set and stripped in sentinel_set:
            pre_sentinels.add(stripped)
            pre_sentinel_hits += 1
        else:
            non_sentinel_pre_count += 1

    prefix_lines: list[int] = [0]
    prefix_sentinel_occurrences: list[int] = [0]
    prefix_distinct_sentinels: list[int] = [len(pre_sentinels)]
    running_sentinels = set(pre_sentinels)
    records_have_sentinels = (
        preamble_sentinel_hits + pre_sentinel_hits < len(parsed.preserved_sentinels_found)
    )

    if records_have_sentinels:
        for rec in parsed.records:
            rec_sent_hits = 0
            for line in rec.raw_lines:
                fence_len, is_fenced = update_fence_state(line, fence_len)
                if not is_fenced and sentinel_set:
                    stripped = line.strip()
                    if stripped in sentinel_set:
                        rec_sent_hits += 1
                        running_sentinels.add(stripped)
            prefix_lines.append(prefix_lines[-1] + len(rec.raw_lines))
            prefix_sentinel_occurrences.append(prefix_sentinel_occurrences[-1] + rec_sent_hits)
            prefix_distinct_sentinels.append(len(running_sentinels))
    else:
        pre_distinct = len(pre_sentinels)
        for rec in parsed.records:
            prefix_lines.append(prefix_lines[-1] + len(rec.raw_lines))
            prefix_sentinel_occurrences.append(0)
            prefix_distinct_sentinels.append(pre_distinct)

    total_record_lines = prefix_lines[-1]
    preamble_count = len(parsed.preamble_lines)
    live_lines = preamble_count + len(parsed.pre_record_lines) + total_record_lines
    total_records = len(parsed.records)
    sorted_record_dates = sorted(rec.iso_date for rec in parsed.records)

    candidates: list[CutoffCandidate] = []
    reports_by_day: dict[str, BranchSafetyReport] = {}
    empty_branch_report = BranchSafetyReport(
        is_git_repo=branch_snap.is_git_repo,
        head_sha=branch_snap.head_sha,
        unsafe_worktree_branches=(),
        unsafe_dormant_branches=(),
        safe_unmerged_branches=(),
    )
    has_unmerged = bool(branch_snap.branches)
    pointer_line_delta = 0 if ledger_format(effective_cfg.live_ledger) in ("jsonl", "csv", "tsv") else 1

    for day, split_idx, first_retained_hdr in cutoff_specs:
        moved_lines = prefix_lines[split_idx] - prefix_sentinel_occurrences[split_idx]
        retained_record_lines = total_record_lines - prefix_lines[split_idx]
        extracted_sentinel_count = prefix_distinct_sentinels[split_idx]
        retained_lines = (
            preamble_count
            + pointer_line_delta
            + extracted_sentinel_count
            + non_sentinel_pre_count
            + retained_record_lines
        )
        ooo_retained = bisect.bisect_right(sorted_record_dates, day) - split_idx
        if has_unmerged:
            branch_report = check_branch_safety(
                root,
                effective_cfg.live_ledger,
                first_retained_hdr,
                candidate_cutoffs=candidate_header_pairs,
                _snapshot=branch_snap,
            )
        else:
            branch_report = empty_branch_report
        reports_by_day[day] = branch_report
        candidates.append(
            CutoffCandidate(
                through_date=day,
                moved_records=split_idx,
                moved_lines=moved_lines,
                retained_records=total_records - split_idx,
                retained_lines=retained_lines,
                out_of_order_retained_count=ooo_retained,
                within_line_cap=retained_lines <= effective_cfg.max_live_lines,
                unsafe_worktrees=tuple(h.branch for h in branch_report.unsafe_worktree_branches),
                unsafe_dormant=tuple(h.branch for h in branch_report.unsafe_dormant_branches),
            )
        )

    recommended: str | None = None
    fully_safe = [c for c in candidates if c.is_safe]
    fully_safe_in_cap = [c for c in fully_safe if c.within_line_cap]
    if fully_safe_in_cap:
        recommended = fully_safe_in_cap[-1].through_date
    elif fully_safe:
        recommended = fully_safe[-1].through_date
    else:
        wt_safe = [c for c in candidates if not c.unsafe_worktrees]
        wt_safe_in_cap = [c for c in wt_safe if c.within_line_cap]
        if wt_safe_in_cap:
            recommended = wt_safe_in_cap[-1].through_date
        elif wt_safe:
            recommended = wt_safe[-1].through_date

    notes: list[str] = []
    if not candidates:
        notes.append(
            f"No finished dated records exist before {today_local} (pass --allow-today to include today)."
        )
    elif recommended is None:
        notes.append(
            "Every finished cutoff conflicts with an active unmerged Git worktree branch; "
            "merge or rebase active worktrees before rotating."
        )
    else:
        rec_report = reports_by_day[recommended]
        if rec_report.unsafe_dormant_branches:
            names = ", ".join(h.branch for h in rec_report.unsafe_dormant_branches)
            notes.append(
                f"Dormant unmerged branch(es) lack the retained anchor at {recommended}: {names}"
            )

    return PlanReport(
        live_ledger=effective_cfg.live_ledger,
        live_lines=live_lines,
        max_live_lines=effective_cfg.max_live_lines,
        total_records=total_records,
        today_local=today_local,
        is_git_repo=branch_snap.is_git_repo,
        candidates=tuple(candidates),
        recommended_through=recommended,
        branch_hazards_at_recommended=reports_by_day.get(recommended) if recommended is not None else None,
        notes=tuple(notes),
    )


def _write_sibling_temp(target: Path, data: bytes) -> Path:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=str(target.parent),
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        return tmp_path
    except Exception:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def _restore_file_atomically(target: Path, data: bytes) -> None:
    tmp_restore = _write_sibling_temp(target, data)
    os.replace(tmp_restore, target)


def _resolve_lock_path(root: Path, live_path: Path) -> Path:
    """Resolve advisory rotation lockfile path under .git/ when available, else ledger parent."""
    path_digest = hashlib.sha256(live_path.resolve().as_posix().encode("utf-8")).hexdigest()[:12]
    dot_git = root / ".git"
    if dot_git.is_dir():
        return dot_git / f"git-ledger-rotate-{path_digest}.lock"
    if dot_git.is_file():
        try:
            content = dot_git.read_text(encoding="utf-8")
        except OSError:
            content = ""
        for line in content.splitlines():
            stripped = line.strip()
            if stripped.lower().startswith("gitdir:"):
                raw_gitdir = stripped.split(":", 1)[1].strip()
                if raw_gitdir:
                    gitdir = Path(raw_gitdir)
                    if not gitdir.is_absolute():
                        gitdir = (root / gitdir).resolve()
                    else:
                        gitdir = gitdir.resolve()
                    if gitdir.is_dir():
                        return gitdir / f"git-ledger-rotate-{path_digest}.lock"
                break
    return live_path.parent / f".{live_path.name}.lock"


@contextlib.contextmanager
def _rotation_lock(lock_path: Path) -> Iterator[None]:
    """Acquire an exclusive advisory lock around ledger rotation and release cleanly on exit."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o666)
    locked = False
    try:
        if sys.platform != "win32":
            fcntl.flock(fd, fcntl.LOCK_EX)
            locked = True
        else:
            if os.fstat(fd).st_size == 0:
                os.write(fd, b"0")
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
            locked = True
        yield
    finally:
        try:
            if locked:
                if sys.platform != "win32":
                    fcntl.flock(fd, fcntl.LOCK_UN)
                else:
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        finally:
            os.close(fd)


def _verify_live_cas(live_path: Path, expected_sha256: str, live_rel: str) -> None:
    """Re-read live ledger and abort with concurrent_modification_detected if SHA-256 drifted."""
    try:
        current_bytes = live_path.read_bytes()
    except OSError as exc:
        raise LedgerError(
            f"Live ledger '{live_rel}' became unreadable or was removed concurrently during "
            f"rotation: {exc}",
            exit_code=2,
            rule_id="ledger.concurrent_modification_detected",
        ) from exc
    actual_sha256 = hashlib.sha256(current_bytes).hexdigest()
    if actual_sha256 != expected_sha256:
        raise LedgerError(
            f"Concurrent modification detected on live ledger '{live_rel}' during rotation "
            f"(initial sha256={expected_sha256[:12]}, current sha256={actual_sha256[:12]}). "
            "Aborting without overwriting so concurrent appends are preserved; re-run rotation.",
            exit_code=2,
            rule_id="ledger.concurrent_modification_detected",
        )


def rotate_ledger(
    root: Path,
    cfg: LedgerConfig | None = None,
    *,
    through: str | None = None,
    month: str | None = None,
    allow_today: bool = False,
    ignore_worktrees: bool = False,
    today: str | None = None,
    now_utc: str | None = None,
    _replace_fn: Callable[[Path, Path], None] = os.replace,
) -> RotationResult:
    """Atomically archive a contiguous head slice of dated records into a sealed immutable shard."""
    if (through is None) == (month is None):
        raise LedgerError(
            "Specify exactly one of --through YYYY-MM-DD or --month YYYY-MM.",
            exit_code=2,
            rule_id="ledger.invalid_arguments",
        )

    valid_through = validate_iso_date(through, flag_name="--through") if through is not None else None
    valid_month = validate_iso_month(month, flag_name="--month") if month is not None else None
    today_local = get_today_local(today)

    # Pre-check period guard before disk reads.
    check_unfinished_period(
        through=valid_through,
        month=valid_month,
        moved_records=(),
        today_local=today_local,
        allow_today=allow_today,
    )

    effective_cfg = cfg if cfg is not None else load_config(root)
    live_path = root / effective_cfg.live_ledger
    if not live_path.is_file():
        raise LedgerError(
            f"Live ledger file does not exist: {effective_cfg.live_ledger}",
            exit_code=2,
            rule_id="ledger.missing_live_ledger",
        )

    lock_path = _resolve_lock_path(root, live_path)
    with _rotation_lock(lock_path):
        return _rotate_ledger_locked(
            root=root,
            effective_cfg=effective_cfg,
            live_path=live_path,
            valid_through=valid_through,
            valid_month=valid_month,
            today_local=today_local,
            allow_today=allow_today,
            ignore_worktrees=ignore_worktrees,
            now_utc=now_utc,
            _replace_fn=_replace_fn,
        )


def _rotate_ledger_locked(
    *,
    root: Path,
    effective_cfg: LedgerConfig,
    live_path: Path,
    valid_through: str | None,
    valid_month: str | None,
    today_local: str,
    allow_today: bool,
    ignore_worktrees: bool,
    now_utc: str | None,
    _replace_fn: Callable[[Path, Path], None],
) -> RotationResult:
    if not live_path.is_file():
        raise LedgerError(
            f"Live ledger file does not exist: {effective_cfg.live_ledger}",
            exit_code=2,
            rule_id="ledger.missing_live_ledger",
        )

    orig_live_bytes = live_path.read_bytes()
    initial_live_sha256 = hashlib.sha256(orig_live_bytes).hexdigest()
    live_text = orig_live_bytes.decode("utf-8")
    live_lines_before = len(live_text.splitlines())

    fmt = ledger_format(effective_cfg.live_ledger)
    ext = ledger_extension(effective_cfg.live_ledger)
    is_structured = fmt in ("jsonl", "csv", "tsv")

    if is_structured:
        struct_issues = check_structured_format(live_text, fmt)
        if struct_issues:
            _code, msg = struct_issues[0]
            raise LedgerError(
                f"Refusing to rotate malformed {fmt.upper()} live ledger "
                f"'{effective_cfg.live_ledger}': {msg}",
                exit_code=2,
                rule_id="ledger.invalid_shard_format",
            )
    else:
        contiguity_issues, _live_uids = check_markdown_contiguity(live_text, effective_cfg)
        if contiguity_issues:
            issue_code, msg = contiguity_issues[0]
            raise LedgerError(
                f"Refusing to rotate live ledger '{effective_cfg.live_ledger}' with record "
                f"contiguity error: {msg}",
                exit_code=2,
                rule_id=f"ledger.{issue_code}",
            )

    parsed = parse_ledger(live_text, effective_cfg)
    if not parsed.records:
        raise LedgerError(
            f"No dated records found in live ledger {effective_cfg.live_ledger}.",
            exit_code=2,
            rule_id="ledger.no_records",
        )

    if valid_month is not None:
        head_month = parsed.records[0].iso_date[:7]
        if head_month < valid_month:
            raise LedgerError(
                f"Earliest live record belongs to {head_month}, which precedes --month {valid_month}. "
                f"Rotate --month {head_month} first or use --through YYYY-MM-DD.",
                exit_code=2,
                rule_id="ledger.month_order_violation",
            )
        if head_month > valid_month:
            raise LedgerError(
                f"No contiguous head records match --month {valid_month} "
                f"(earliest live record is {parsed.records[0].iso_date}).",
                exit_code=2,
                rule_id="ledger.no_matching_records",
            )
        split_idx = _contiguous_prefix_count_month(parsed.records, valid_month)
    else:
        assert valid_through is not None
        split_idx = _contiguous_prefix_count_through(parsed.records, valid_through)
        if split_idx == 0:
            raise LedgerError(
                f"No contiguous head records have date <= {valid_through} "
                f"(earliest live record is {parsed.records[0].iso_date}).",
                exit_code=2,
                rule_id="ledger.no_matching_records",
            )

    moved_records = parsed.records[:split_idx]
    check_unfinished_period(
        through=valid_through,
        month=valid_month,
        moved_records=moved_records,
        today_local=today_local,
        allow_today=allow_today,
    )

    first_day = min(rec.iso_date for rec in moved_records)
    last_day = max(rec.iso_date for rec in moved_records)

    if valid_month is not None and (first_day[:7] != valid_month or last_day[:7] != valid_month):
        raise LedgerError(
            f"Contiguous head records for --month {valid_month} span [{first_day} .. {last_day}], "
            f"which crosses month boundary {valid_month}. Use --through YYYY-MM-DD instead.",
            exit_code=2,
            rule_id="ledger.month_boundary_mismatch",
        )

    if valid_month is not None:
        shard_name = f"{effective_cfg.archive_prefix}_{valid_month}{ext}"
    else:
        shard_name = f"{effective_cfg.archive_prefix}_{first_day}_to_{last_day}{ext}"
    shard_rel_path = (
        shard_name
        if effective_cfg.archive_dir in ("", ".")
        else f"{effective_cfg.archive_dir}/{shard_name}"
    )

    manifest_path = root / effective_cfg.frozen_manifest
    orig_manifest_bytes: bytes | None = None
    existing_entries: tuple[FrozenShardEntry, ...] = ()
    if manifest_path.is_file():
        orig_manifest_bytes = manifest_path.read_bytes()
        existing_entries = parse_frozen_manifest(orig_manifest_bytes.decode("utf-8"))

    shard_path = root / shard_rel_path
    if shard_path.exists() or any(
        entry.path == shard_rel_path or PurePosixPath(entry.path).name == shard_name
        for entry in existing_entries
    ):
        raise LedgerError(
            f"Refusing to overwrite existing or already-sealed frozen shard: {shard_rel_path}",
            exit_code=2,
            rule_id="ledger.shard_exists",
        )

    for prev in existing_entries:
        if first_day < prev.first_date:
            raise LedgerError(
                f"Proposed shard range [{first_day} .. {last_day}] precedes already-sealed shard "
                f"'{prev.path}' [{prev.first_date} .. {prev.last_date}].",
                exit_code=2,
                rule_id="ledger.overlapping_shard_dates",
            )
        if first_day < prev.last_date:
            raise LedgerError(
                f"Proposed shard start date {first_day} precedes already-sealed shard "
                f"'{prev.path}' last_date {prev.last_date}.",
                exit_code=2,
                rule_id="ledger.overlapping_shard_dates",
            )

    if existing_entries:
        moved_hdrs = {rec.raw_lines[0].rstrip("\r\n") for rec in moved_records}
        moved_uids: set[str] = set()
        if not is_structured:
            for rec in moved_records:
                moved_uids.update(extract_record_uids(rec.raw_lines))
        valid_date_cache: dict[str, bool] = {}
        for prev in existing_entries:
            prev_file = root / prev.path
            if not prev_file.is_file():
                continue
            prev_text = prev_file.read_text(encoding="utf-8", errors="replace")
            for start_line, _iso_date, hdr in scan_shard_headers(
                prev_text,
                effective_cfg,
                valid_date_cache,
            ):
                if hdr in moved_hdrs:
                    raise LedgerError(
                        f"Proposed rotation duplicates record header {hdr!r} already sealed in "
                        f"'{prev.path}':{start_line}.",
                        exit_code=2,
                        rule_id="ledger.overlapping_shard_dates",
                    )
            if moved_uids and "ledger-uid" in prev_text:
                _prev_issues, prev_uids = check_markdown_contiguity(
                    prev_text,
                    effective_cfg,
                    is_shard=True,
                )
                for uid in sorted(moved_uids):
                    if uid in prev_uids:
                        raise LedgerError(
                            f"Proposed rotation duplicates ledger UID {uid!r} already sealed in "
                            f"'{prev.path}':{prev_uids[uid]}.",
                            exit_code=2,
                            rule_id="ledger.overlapping_shard_dates",
                        )

    split_result = split_for_rotation(parsed, split_idx, effective_cfg)

    cutoff_specs = _collect_finished_cutoff_specs(
        parsed,
        today_local=today_local,
        allow_today=allow_today,
    )
    candidate_header_pairs = [(day, hdr) for day, _idx, hdr in cutoff_specs]
    branch_report = check_branch_safety(
        root,
        effective_cfg.live_ledger,
        split_result.first_retained_header_line,
        candidate_cutoffs=candidate_header_pairs,
    )
    enforce_worktree_safety(branch_report, ignore_worktrees=ignore_worktrees)

    warnings: list[str] = []
    if ignore_worktrees and branch_report.unsafe_worktree_branches:
        for hazard in branch_report.unsafe_worktree_branches:
            warnings.append(
                f"Ignored active worktree branch '{hazard.branch}' ({hazard.worktree_path}). "
                f"Safe merge recipe: {hazard.safe_merge_recipe}"
            )
    for hazard in branch_report.unsafe_dormant_branches:
        safe_hint = (
            f"latest safe cutoff was --through {hazard.latest_safe_through}"
            if hazard.latest_safe_through is not None
            else "no finished cutoff existed before branch fork"
        )
        warnings.append(
            f"Dormant unmerged branch '{hazard.branch}' lacks the retained anchor ({safe_hint}). "
            f"Safe merge recipe: {hazard.safe_merge_recipe}"
        )

    frozen_at_iso = (
        now_utc
        if now_utc is not None
        else datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    )

    if fmt == "jsonl":
        shard_text = "".join(split_result.shard_record_lines)
        shard_bytes = shard_text.encode("utf-8")
        shard_sha256 = hashlib.sha256(shard_bytes).hexdigest()
        shard_lines = len(shard_text.splitlines())
        new_live_text = (
            "".join(parsed.preamble_lines)
            + "".join(split_result.live_pre_record_lines)
            + "".join(split_result.live_retained_lines)
        )
    elif fmt in ("csv", "tsv"):
        shard_text = "".join(parsed.preamble_lines) + "".join(split_result.shard_record_lines)
        shard_bytes = shard_text.encode("utf-8")
        shard_sha256 = hashlib.sha256(shard_bytes).hexdigest()
        shard_lines = len(shard_text.splitlines())
        new_live_text = (
            "".join(parsed.preamble_lines)
            + "".join(split_result.live_pre_record_lines)
            + "".join(split_result.live_retained_lines)
        )
    else:
        shard_header_parts: list[str] = [
            f"# Frozen Ledger Shard: {effective_cfg.archive_prefix} [{first_day} .. {last_day}]\n",
            "\n",
            f"Archived unchanged from `{effective_cfg.live_ledger}` (`frozen_at = {frozen_at_iso}`).\n",
            f"Immutable once sealed in `{effective_cfg.frozen_manifest}`; "
            f"append corrections to `{effective_cfg.live_ledger}`.\n",
            "\n",
        ]
        if effective_cfg.records_start_marker:
            shard_header_parts.append(f"{effective_cfg.records_start_marker}\n")

        shard_text = "".join(shard_header_parts) + "".join(split_result.shard_record_lines)
        shard_bytes = shard_text.encode("utf-8")
        shard_sha256 = hashlib.sha256(shard_bytes).hexdigest()
        shard_lines = len(shard_text.splitlines())

        pointer_line = (
            f"- Frozen shard: {shard_rel_path} "
            f"({first_day}.. {last_day}, sha256={shard_sha256[:12]}...)\n"
        )
        if parsed.has_marker:
            new_preamble = [
                *parsed.preamble_lines[:-1],
                pointer_line,
                parsed.preamble_lines[-1],
            ]
        else:
            new_preamble = [*parsed.preamble_lines, pointer_line]

        new_live_text = (
            "".join(new_preamble)
            + "".join(split_result.extracted_sentinels)
            + "".join(split_result.live_pre_record_lines)
            + "".join(split_result.live_retained_lines)
        )

    new_live_bytes = new_live_text.encode("utf-8")
    live_lines_after = len(new_live_text.splitlines())

    new_entry = FrozenShardEntry(
        path=shard_rel_path,
        first_date=first_day,
        last_date=last_day,
        records=len(split_result.moved_records),
        lines=shard_lines,
        sha256=shard_sha256,
        frozen_at=frozen_at_iso,
    )
    new_manifest_text = serialize_frozen_manifest([*existing_entries, new_entry])
    new_manifest_bytes = new_manifest_text.encode("utf-8")

    # Stage all 3 files as sibling temporary files with fsync before committing.
    tmp_shard: Path | None = None
    tmp_manifest: Path | None = None
    tmp_live: Path | None = None
    shard_committed = False
    manifest_committed = False
    live_committed = False

    try:
        tmp_shard = _write_sibling_temp(shard_path, shard_bytes)
        tmp_manifest = _write_sibling_temp(manifest_path, new_manifest_bytes)
        tmp_live = _write_sibling_temp(live_path, new_live_bytes)

        # CAS check #1: verify live ledger did not change during git safety scan & staging.
        _verify_live_cas(live_path, initial_live_sha256, effective_cfg.live_ledger)

        _replace_fn(tmp_shard, shard_path)
        shard_committed = True
        tmp_shard = None

        _replace_fn(tmp_manifest, manifest_path)
        manifest_committed = True
        tmp_manifest = None

        # CAS check #2: re-verify live ledger SHA-256 immediately before replacing it.
        _verify_live_cas(live_path, initial_live_sha256, effective_cfg.live_ledger)

        _replace_fn(tmp_live, live_path)
        live_committed = True
        tmp_live = None
    except Exception:
        for leftover in (tmp_shard, tmp_manifest, tmp_live):
            if leftover is not None and leftover.exists():
                try:
                    leftover.unlink()
                except OSError:
                    pass
        if live_committed:
            try:
                _restore_file_atomically(live_path, orig_live_bytes)
            except OSError:
                pass
        if manifest_committed:
            try:
                if orig_manifest_bytes is not None:
                    _restore_file_atomically(manifest_path, orig_manifest_bytes)
                elif manifest_path.exists():
                    manifest_path.unlink()
            except OSError:
                pass
        if shard_committed and shard_path.exists():
            try:
                shard_path.unlink()
            except OSError:
                pass
        raise

    return RotationResult(
        shard_path=shard_rel_path,
        first_date=first_day,
        last_date=last_day,
        moved_records=len(split_result.moved_records),
        retained_records=len(split_result.retained_records),
        shard_lines=shard_lines,
        shard_sha256=shard_sha256,
        live_lines_before=live_lines_before,
        live_lines_after=live_lines_after,
        frozen_at=frozen_at_iso,
        preserved_sentinels=tuple(s.strip() for s in split_result.extracted_sentinels),
        warnings=tuple(warnings),
    )

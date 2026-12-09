from __future__ import annotations

import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from git_ledger_rotate.config import LedgerConfig, LedgerError, parse_frozen_manifest
from git_ledger_rotate.parser import parse_ledger


@dataclass(frozen=True)
class MergeAnchorHazard:
    """Hazard when merging a branch whose merge-base lacks the live ledger's first retained anchor."""

    branch: str
    head_sha: str
    branch_sha: str
    merge_base: str
    live_ledger: str
    first_retained_anchor: str | None
    safe_merge_recipe: str


@dataclass(frozen=True)
class BranchHazard:
    """An unmerged branch whose merge-base lacks the first retained ledger anchor line."""

    branch: str
    merge_base: str
    is_active_worktree: bool
    worktree_path: str | None
    latest_safe_through: str | None
    safe_merge_recipe: str


@dataclass(frozen=True)
class BranchSafetyReport:
    """Summary of unmerged branch union-merge safety for a proposed rotation cutoff."""

    is_git_repo: bool
    head_sha: str
    unsafe_worktree_branches: tuple[BranchHazard, ...]
    unsafe_dormant_branches: tuple[BranchHazard, ...]
    safe_unmerged_branches: tuple[str, ...]


@dataclass(frozen=True)
class UnmergedBranchSnapshot:
    """Cached merge-base ledger line set for a single unmerged local branch."""

    branch: str
    merge_base: str
    worktree_path: str | None
    base_lines: frozenset[str] | None


@dataclass(frozen=True)
class RepoBranchState:
    """Cached repository snapshot of unmerged branches and active worktrees."""

    is_git_repo: bool
    head_sha: str
    ledger_rel_path: str
    branches: tuple[UnmergedBranchSnapshot, ...]


def _run_git(root: Path, args: Sequence[str]) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(
            ["git", "-C", str(root), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except (FileNotFoundError, OSError):
        return None


def _parse_worktree_porcelain(output: str) -> dict[str, str]:
    """Map local branch short name -> active worktree filesystem path."""
    mapping: dict[str, str] = {}
    current_path: str | None = None
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            current_path = None
            continue
        if line.startswith("worktree "):
            current_path = line[len("worktree ") :].strip()
        elif line.startswith("branch refs/heads/") and current_path is not None:
            branch_short = line[len("branch refs/heads/") :].strip()
            if branch_short:
                mapping[branch_short] = current_path
    return mapping


def _has_enclosing_git_dir(root: Path) -> bool:
    cur = root.resolve()
    for parent in (cur, *cur.parents):
        if (parent / ".git").exists():
            return True
    return False


def collect_unmerged_branch_snapshots(root: Path, ledger_rel_path: str) -> RepoBranchState:
    """Collect merge-base ledger line sets for all local branches unmerged into HEAD."""
    ledger_posix = ledger_rel_path.replace("\\", "/")
    if not _has_enclosing_git_dir(root):
        return RepoBranchState(
            is_git_repo=False,
            head_sha="",
            ledger_rel_path=ledger_posix,
            branches=(),
        )
    head_proc = _run_git(root, ["rev-parse", "--verify", "HEAD"])
    if head_proc is None or head_proc.returncode != 0:
        return RepoBranchState(
            is_git_repo=False,
            head_sha="",
            ledger_rel_path=ledger_posix,
            branches=(),
        )
    head_sha = head_proc.stdout.strip()

    branches_proc = _run_git(root, ["branch", "--no-merged", "HEAD", "--format=%(refname:short)"])
    if branches_proc is None or branches_proc.returncode != 0:
        return RepoBranchState(
            is_git_repo=True,
            head_sha=head_sha,
            ledger_rel_path=ledger_posix,
            branches=(),
        )
    unmerged_names = [line.strip() for line in branches_proc.stdout.splitlines() if line.strip()]
    if not unmerged_names:
        return RepoBranchState(
            is_git_repo=True,
            head_sha=head_sha,
            ledger_rel_path=ledger_posix,
            branches=(),
        )

    wt_proc = _run_git(root, ["worktree", "list", "--porcelain"])
    worktree_map = (
        _parse_worktree_porcelain(wt_proc.stdout)
        if wt_proc is not None and wt_proc.returncode == 0
        else {}
    )

    snapshots: list[UnmergedBranchSnapshot] = []
    for branch in unmerged_names:
        mb_proc = _run_git(root, ["merge-base", "HEAD", branch])
        if mb_proc is None or mb_proc.returncode != 0:
            snapshots.append(
                UnmergedBranchSnapshot(
                    branch=branch,
                    merge_base="",
                    worktree_path=worktree_map.get(branch),
                    base_lines=None,
                )
            )
            continue
        merge_base = mb_proc.stdout.strip()
        show_proc = _run_git(root, ["show", f"{merge_base}:{ledger_posix}"])
        if show_proc is not None and show_proc.returncode == 0:
            base_lines: frozenset[str] | None = frozenset(
                ln.rstrip("\r\n") for ln in show_proc.stdout.splitlines()
            )
        else:
            base_lines = None
        snapshots.append(
            UnmergedBranchSnapshot(
                branch=branch,
                merge_base=merge_base,
                worktree_path=worktree_map.get(branch),
                base_lines=base_lines,
            )
        )

    return RepoBranchState(
        is_git_repo=True,
        head_sha=head_sha,
        ledger_rel_path=ledger_posix,
        branches=tuple(snapshots),
    )


def check_branch_safety(
    root: Path,
    ledger_rel_path: str,
    first_retained_header_line: str | None,
    candidate_cutoffs: Sequence[tuple[str, str | None]] = (),
    _snapshot: RepoBranchState | None = None,
) -> BranchSafetyReport:
    """Evaluate union-merge safety for all unmerged branches given the first retained record anchor."""
    snap = (
        _snapshot
        if _snapshot is not None
        else collect_unmerged_branch_snapshots(root, ledger_rel_path)
    )
    if not snap.is_git_repo:
        return BranchSafetyReport(
            is_git_repo=False,
            head_sha="",
            unsafe_worktree_branches=(),
            unsafe_dormant_branches=(),
            safe_unmerged_branches=(),
        )

    anchor = first_retained_header_line.rstrip("\r\n") if first_retained_header_line is not None else None
    head_ref = snap.head_sha[:12] if snap.head_sha else "HEAD"

    unsafe_worktrees: list[BranchHazard] = []
    unsafe_dormant: list[BranchHazard] = []
    safe_branches: list[str] = []

    for item in snap.branches:
        if anchor is not None and item.base_lines is not None and anchor in item.base_lines:
            safe_branches.append(item.branch)
            continue

        latest_safe: str | None = None
        if item.base_lines is not None:
            for day, candidate_hdr in candidate_cutoffs:
                if candidate_hdr is not None and candidate_hdr.rstrip("\r\n") in item.base_lines:
                    if latest_safe is None or day > latest_safe:
                        latest_safe = day

        mb_ref = item.merge_base[:12] if item.merge_base else "<merge-base>"
        recipe = (
            f"git merge --no-commit {item.branch} && "
            f"git checkout {head_ref} -- {snap.ledger_rel_path}  "
            f"# then re-append net-new entries from "
            f"git diff {mb_ref}..{item.branch} -- {snap.ledger_rel_path}"
        )

        hazard = BranchHazard(
            branch=item.branch,
            merge_base=item.merge_base,
            is_active_worktree=item.worktree_path is not None,
            worktree_path=item.worktree_path,
            latest_safe_through=latest_safe,
            safe_merge_recipe=recipe,
        )
        if hazard.is_active_worktree:
            unsafe_worktrees.append(hazard)
        else:
            unsafe_dormant.append(hazard)

    return BranchSafetyReport(
        is_git_repo=True,
        head_sha=snap.head_sha,
        unsafe_worktree_branches=tuple(unsafe_worktrees),
        unsafe_dormant_branches=tuple(unsafe_dormant),
        safe_unmerged_branches=tuple(safe_branches),
    )


def enforce_worktree_safety(report: BranchSafetyReport, *, ignore_worktrees: bool = False) -> None:
    """Refuse rotation when any active worktree branch would resurrect archived rows under merge=union."""
    if not report.unsafe_worktree_branches or ignore_worktrees:
        return

    lines: list[str] = [
        "Refusing rotation: active Git worktree branch(es) forked before the proposed first retained "
        "record anchor. Rotating past their merge-base will cause Git merge=union to resurrect "
        "archived entries when those branches merge back:",
    ]
    for hazard in report.unsafe_worktree_branches:
        wt_display = hazard.worktree_path or "<unknown-worktree>"
        if hazard.latest_safe_through is not None:
            cutoff_hint = f"latest safe cutoff: --through {hazard.latest_safe_through}"
        else:
            cutoff_hint = "no finished --through cutoff exists before this branch's fork point"
        lines.append(
            f"  - branch '{hazard.branch}' (worktree: {wt_display}): {cutoff_hint}"
        )
        lines.append(
            f"    merge or rebase first: git merge {hazard.branch}  "
            f"OR  git -C {wt_display} rebase HEAD"
        )
        lines.append(f"    safe manual merge recipe: {hazard.safe_merge_recipe}")
    lines.append(
        "Resolve by using an earlier safe --through YYYY-MM-DD cutoff, merging/rebasing the active "
        "worktree branch(es) first, or passing --ignore-worktrees if you accept manual merge recovery."
    )
    raise LedgerError(
        "\n".join(lines),
        exit_code=2,
        rule_id="ledger.worktree_union_hazard",
    )


def resolve_git_commit(root: Path, ref: str) -> str | None:
    """Resolve a Git revision to a commit SHA, or return None if invalid or outside a repo."""
    if not _has_enclosing_git_dir(root):
        return None
    proc = _run_git(root, ["rev-parse", "--verify", f"{ref}^{{commit}}"])
    if proc is None or proc.returncode != 0:
        return None
    sha = proc.stdout.strip()
    return sha if sha else None


def get_current_branch_name(root: Path) -> str | None:
    """Return the checked-out short branch name, or None on detached HEAD / non-repo."""
    if not _has_enclosing_git_dir(root):
        return None
    proc = _run_git(root, ["symbolic-ref", "--short", "HEAD"])
    if proc is None or proc.returncode != 0:
        return None
    name = proc.stdout.strip()
    return name if name else None


def get_upstream_ref(root: Path) -> str | None:
    """Return the configured upstream tracking ref for HEAD (e.g. 'origin/main'), or None."""
    if not _has_enclosing_git_dir(root):
        return None
    proc = _run_git(root, ["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{upstream}"])
    if proc is None or proc.returncode != 0:
        return None
    ref = proc.stdout.strip()
    return ref if ref else None


def detect_base_branch_candidates(root: Path) -> tuple[str, ...]:
    """Return deduplicated resolvable base branch refs (excluding the current branch)."""
    if not _has_enclosing_git_dir(root):
        return ()
    current = get_current_branch_name(root)
    raw_candidates: list[str] = []
    origin_head = _run_git(root, ["symbolic-ref", "--short", "refs/remotes/origin/HEAD"])
    if origin_head is not None and origin_head.returncode == 0:
        sym = origin_head.stdout.strip()
        if sym:
            if sym.startswith("origin/"):
                raw_candidates.append(sym[len("origin/") :])
            raw_candidates.append(sym)
    raw_candidates.extend(["main", "master", "origin/main", "origin/master"])

    resolved: list[str] = []
    seen_refs: set[str] = set()
    for cand in raw_candidates:
        if not cand or cand in seen_refs or (current is not None and cand == current):
            continue
        if resolve_git_commit(root, cand) is not None:
            seen_refs.add(cand)
            resolved.append(cand)
    return tuple(resolved)


def check_merge_anchor_safety(
    root: Path,
    cfg: LedgerConfig,
    branch: str,
    *,
    target_ref: str = "HEAD",
) -> MergeAnchorHazard | None:
    """Return a MergeAnchorHazard if merging branch into target_ref risks merge=union resurrection."""
    if not _has_enclosing_git_dir(root):
        return None

    target_spec = "HEAD" if target_ref == "HEAD" else f"{target_ref}^{{commit}}"
    head_proc = _run_git(root, ["rev-parse", "--verify", target_spec])
    if head_proc is None or head_proc.returncode != 0:
        return None
    head_sha = head_proc.stdout.strip()

    branch_proc = _run_git(root, ["rev-parse", "--verify", f"{branch}^{{commit}}"])
    if branch_proc is None or branch_proc.returncode != 0:
        return None
    branch_sha = branch_proc.stdout.strip()

    mb_proc = _run_git(root, ["merge-base", head_sha, branch_sha])
    if mb_proc is None or mb_proc.returncode != 0:
        return None
    merge_base = mb_proc.stdout.strip()

    if merge_base in (head_sha, branch_sha):
        return None

    ledger_posix = cfg.live_ledger.replace("\\", "/")
    manifest_posix = cfg.frozen_manifest.replace("\\", "/")

    if target_ref == "HEAD":
        live_path = root / cfg.live_ledger
        if not live_path.is_file():
            return None
        try:
            live_text = live_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            return None

        has_sealed_shards = False
        manifest_path = root / cfg.frozen_manifest
        if manifest_path.is_file():
            try:
                entries = parse_frozen_manifest(manifest_path.read_text(encoding="utf-8"))
                has_sealed_shards = len(entries) > 0
            except (LedgerError, OSError, UnicodeDecodeError):
                has_sealed_shards = False
    else:
        target_live_proc = _run_git(root, ["show", f"{head_sha}:{ledger_posix}"])
        if target_live_proc is None or target_live_proc.returncode != 0:
            return None
        live_text = target_live_proc.stdout

        has_sealed_shards = False
        target_manifest_proc = _run_git(root, ["show", f"{head_sha}:{manifest_posix}"])
        if target_manifest_proc is not None and target_manifest_proc.returncode == 0:
            try:
                entries = parse_frozen_manifest(target_manifest_proc.stdout)
                has_sealed_shards = len(entries) > 0
            except LedgerError:
                has_sealed_shards = False

    parsed_live = parse_ledger(live_text, cfg)
    anchor: str | None = (
        parsed_live.records[0].raw_lines[0].rstrip("\r\n") if parsed_live.records else None
    )

    show_proc = _run_git(root, ["show", f"{merge_base}:{ledger_posix}"])
    if show_proc is not None and show_proc.returncode == 0:
        base_text = show_proc.stdout
        base_lines: frozenset[str] = frozenset(ln.rstrip("\r\n") for ln in base_text.splitlines())
        base_has_records = len(parse_ledger(base_text, cfg).records) > 0
    else:
        base_lines = frozenset()
        base_has_records = False

    if not has_sealed_shards and not base_has_records:
        return None

    if anchor is not None and anchor in base_lines:
        return None

    recipe = (
        f"git merge --no-commit {branch} && "
        f"git checkout {head_sha[:12]} -- {cfg.live_ledger}  "
        f"# then re-append net-new entries from "
        f"git diff {merge_base[:12]}..{branch} -- {cfg.live_ledger}"
    )
    return MergeAnchorHazard(
        branch=branch,
        head_sha=head_sha,
        branch_sha=branch_sha,
        merge_base=merge_base,
        live_ledger=cfg.live_ledger,
        first_retained_anchor=anchor,
        safe_merge_recipe=recipe,
    )

from __future__ import annotations

from git_ledger_rotate.archiver import (
    CutoffCandidate,
    PlanReport,
    RotationResult,
    plan_rotation,
    rotate_ledger,
)
from git_ledger_rotate.config import (
    FrozenShardEntry,
    LedgerConfig,
    LedgerError,
    load_config,
    parse_frozen_manifest,
    parse_toml,
    resolve_repo_root,
    serialize_frozen_manifest,
)
from git_ledger_rotate.git_safety import (
    BranchHazard,
    BranchSafetyReport,
    MergeAnchorHazard,
    RepoBranchState,
    check_branch_safety,
    check_merge_anchor_safety,
    collect_unmerged_branch_snapshots,
)
from git_ledger_rotate.parser import (
    DatedRecord,
    ParsedLedger,
    SplitResult,
    parse_ledger,
    parse_shard_records,
    split_for_rotation,
)
from git_ledger_rotate.search import SearchMatch, SearchReport, search_ledgers
from git_ledger_rotate.verify import VerifyIssue, VerifyReport, verify_repository

__version__ = "0.1.0"

__all__ = [
    "BranchHazard",
    "BranchSafetyReport",
    "CutoffCandidate",
    "DatedRecord",
    "FrozenShardEntry",
    "LedgerConfig",
    "LedgerError",
    "MergeAnchorHazard",
    "ParsedLedger",
    "PlanReport",
    "RepoBranchState",
    "RotationResult",
    "SearchMatch",
    "SearchReport",
    "SplitResult",
    "VerifyIssue",
    "VerifyReport",
    "__version__",
    "check_branch_safety",
    "check_merge_anchor_safety",
    "collect_unmerged_branch_snapshots",
    "load_config",
    "parse_frozen_manifest",
    "parse_ledger",
    "parse_shard_records",
    "parse_toml",
    "plan_rotation",
    "resolve_repo_root",
    "rotate_ledger",
    "search_ledgers",
    "serialize_frozen_manifest",
    "split_for_rotation",
    "verify_repository",
]

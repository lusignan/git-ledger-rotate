from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from git_ledger_rotate.archiver import plan_rotation, rotate_ledger
from git_ledger_rotate.config import LedgerError, load_config, resolve_repo_root
from git_ledger_rotate.search import search_ledgers
from git_ledger_rotate.verify import verify_repository

__version__ = "0.1.0"

_SUBCOMMANDS = frozenset({"plan", "rotate", "verify", "pre-commit", "search"})


def _normalize_argv(argv: Sequence[str]) -> list[str]:
    """Translate top-level --plan and --pre-commit convenience flags into subcommands."""
    args = list(argv)
    if not args:
        return args
    if any(tok in _SUBCOMMANDS for tok in args):
        return args
    if "--plan" in args:
        idx = args.index("--plan")
        return ["plan", *args[:idx], *args[idx + 1 :]]
    if "--pre-commit" in args:
        idx = args.index("--pre-commit")
        return ["pre-commit", *args[:idx], *args[idx + 1 :]]
    return args


def _add_common_flags(sub: argparse.ArgumentParser) -> None:
    sub.add_argument("--config", type=Path, default=None, help="Path to JSON or TOML config file.")
    sub.add_argument("--root", type=Path, default=None, help="Repository root directory.")
    sub.add_argument("--json", action="store_true", help="Emit machine-readable JSON output.")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="git-ledger-rotate",
        description=(
            "Lossless, union-merge-safe archival rotation and SHA-256 immutability verification "
            "for append-only Markdown ledgers in Git."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True)

    p_plan = subparsers.add_parser(
        "plan",
        help="Analyze finished cutoffs and branch union-merge safety without modifying files.",
    )
    _add_common_flags(p_plan)
    p_plan.add_argument(
        "--allow-today",
        action="store_true",
        help="Include today's date as a candidate cutoff.",
    )

    p_rotate = subparsers.add_parser(
        "rotate",
        help="Atomically archive a contiguous head slice of dated records into a sealed frozen shard.",
    )
    _add_common_flags(p_rotate)
    cutoff_group = p_rotate.add_mutually_exclusive_group(required=True)
    cutoff_group.add_argument(
        "--through",
        type=str,
        default=None,
        metavar="YYYY-MM-DD",
        help="Archive contiguous head records dated <= YYYY-MM-DD.",
    )
    cutoff_group.add_argument(
        "--month",
        type=str,
        default=None,
        metavar="YYYY-MM",
        help="Archive contiguous head records belonging to calendar month YYYY-MM.",
    )
    p_rotate.add_argument(
        "--allow-today",
        action="store_true",
        help="Allow archiving records dated today or within the current month.",
    )
    p_rotate.add_argument(
        "--ignore-worktrees",
        action="store_true",
        help="Downgrade active worktree union-merge hazards to warnings.",
    )

    p_verify = subparsers.add_parser(
        "verify",
        help="Verify frozen shard SHA-256 digests, unlisted shards, sentinels, and live line cap.",
    )
    _add_common_flags(p_verify)

    p_precommit = subparsers.add_parser(
        "pre-commit",
        help="Run verify plus HEAD frozen-manifest immutability check suitable for Git pre-commit.",
    )
    _add_common_flags(p_precommit)

    p_search = subparsers.add_parser(
        "search",
        help="Search dated records chronologically across sealed frozen shards and the live ledger.",
    )
    _add_common_flags(p_search)
    p_search.add_argument("pattern", type=str, help="Substring or regular expression pattern to search.")
    p_search.add_argument(
        "--regex",
        action="store_true",
        help="Interpret pattern as a Python regular expression.",
    )
    p_search.add_argument(
        "-i",
        "--ignore-case",
        action="store_true",
        help="Perform case-insensitive matching.",
    )
    p_search.add_argument(
        "--since",
        type=str,
        default=None,
        metavar="YYYY-MM-DD",
        help="Include only records dated >= YYYY-MM-DD.",
    )
    p_search.add_argument(
        "--until",
        type=str,
        default=None,
        metavar="YYYY-MM-DD",
        help="Include only records dated <= YYYY-MM-DD.",
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning process exit code (0=ok, 1=verify fail, 2=safety/usage error)."""
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    normalized = _normalize_argv(raw_argv)
    parser = _build_parser()

    try:
        ns = parser.parse_args(normalized)
    except SystemExit as exc:
        code = exc.code
        return int(code) if isinstance(code, int) else 2

    use_json = bool(getattr(ns, "json", False))
    try:
        root = resolve_repo_root(ns.root if ns.root is not None else Path.cwd())
        cfg = load_config(root, config_path=ns.config)

        if ns.command == "plan":
            plan_rep = plan_rotation(root, cfg, allow_today=bool(ns.allow_today))
            if use_json:
                sys.stdout.write(json.dumps(plan_rep.to_dict(), indent=2) + "\n")
            else:
                sys.stdout.write(plan_rep.format_text() + "\n")
            return 0

        if ns.command == "rotate":
            rot_res = rotate_ledger(
                root,
                cfg,
                through=ns.through,
                month=ns.month,
                allow_today=bool(ns.allow_today),
                ignore_worktrees=bool(ns.ignore_worktrees),
            )
            if use_json:
                sys.stdout.write(json.dumps(rot_res.to_dict(), indent=2) + "\n")
            else:
                sys.stdout.write(rot_res.format_text() + "\n")
            return 0

        if ns.command in ("verify", "pre-commit"):
            check_head = ns.command == "pre-commit"
            verify_rep = verify_repository(
                root,
                cfg,
                check_git_head_immutability=check_head,
            )
            if use_json:
                sys.stdout.write(json.dumps(verify_rep.to_dict(), indent=2) + "\n")
            elif verify_rep.ok:
                sys.stdout.write(verify_rep.format_text() + "\n")
            else:
                sys.stderr.write(verify_rep.format_text() + "\n")
            return 0 if verify_rep.ok else 1

        if ns.command == "search":
            search_rep = search_ledgers(
                root,
                cfg,
                pattern=ns.pattern,
                regex=bool(ns.regex),
                ignore_case=bool(ns.ignore_case),
                since=ns.since,
                until=ns.until,
            )
            if use_json:
                sys.stdout.write(json.dumps(search_rep.to_dict(), indent=2) + "\n")
            else:
                text_out = search_rep.format_text()
                if text_out:
                    sys.stdout.write(text_out + "\n")
            return 0

        raise LedgerError(f"Unknown command: {ns.command}", exit_code=2, rule_id="ledger.unknown_command")
    except LedgerError as exc:
        if use_json:
            sys.stdout.write(
                json.dumps(
                    {
                        "ok": False,
                        "rule_id": exc.rule_id,
                        "error": exc.message,
                    },
                    indent=2,
                )
                + "\n"
            )
        else:
            sys.stderr.write(f"error [{exc.rule_id}]: {exc.message}\n")
        return exc.exit_code

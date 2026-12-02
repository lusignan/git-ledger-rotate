#!/usr/bin/env python3
from __future__ import annotations

import json
import sys
from pathlib import Path

_SRC_DIR = str(Path(__file__).resolve().parents[1] / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from git_ledger_rotate.adapters import decide_hook  # noqa: E402
from git_ledger_rotate.cli import main as cli_main  # noqa: E402


def _fail_open_for_raw(raw: str) -> str:
    if '"PostToolUse"' in raw or '"hook_event_name"' in raw or '"tool_name"' in raw:
        return "{}"
    return '{"decision": "allow"}'


def main(argv: list[str] | None = None) -> int:
    """Run either Git pre-commit ledger verification or PreToolUse JSON hook filtering."""
    args = list(sys.argv[1:] if argv is None else argv)
    if "--pre-commit" in args:
        idx = args.index("--pre-commit")
        remaining = [*args[:idx], *args[idx + 1 :]]
        return cli_main(["pre-commit", *remaining])
    if "--verify" in args:
        idx = args.index("--verify")
        remaining = [*args[:idx], *args[idx + 1 :]]
        return cli_main(["verify", *remaining])

    raw = sys.stdin.read()
    try:
        payload = json.loads(raw)
    except ValueError:
        sys.stdout.write(_fail_open_for_raw(raw) + "\n")
        return 0

    if not isinstance(payload, dict):
        sys.stdout.write(_fail_open_for_raw(raw) + "\n")
        return 0

    decision = decide_hook(payload)
    sys.stdout.write(json.dumps(decision) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

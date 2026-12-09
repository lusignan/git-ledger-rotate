#!/usr/bin/env python3
from __future__ import annotations

import json
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

_SRC_DIR = str(Path(__file__).resolve().parents[1] / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

_NON_PRETOOL_EVENTS = frozenset(
    {
        "PostToolUse",
        "AfterTool",
        "BeforeToolSelection",
        "Stop",
        "SubagentStop",
        "PreInvocation",
        "UserPromptSubmit",
    }
)
_GEMINI_CLI_EVENTS = frozenset({"BeforeTool", "AfterTool", "BeforeToolSelection"})
_WATCHED_MUTATION_TOOLS = frozenset(
    {
        "edit_file",
        "write_file",
        "replace",
        "replace_file_content",
        "multi_replace_file_content",
        "write_to_file",
        "Edit",
        "MultiEdit",
        "Write",
        "NotebookEdit",
    }
)
_WATCHED_SHELL_TOOLS = frozenset(
    {"run_command", "execute_command", "run_shell_command", "Bash", "bash", "shell"}
)
_SHELL_CMD_KEYS = ("CommandLine", "command", "cmd", "Command")


def _fail_open_for_raw(raw: str) -> str:
    if (
        '"PostToolUse"' in raw
        or '"AfterTool"' in raw
        or '"BeforeTool"' in raw
        or '"BeforeToolSelection"' in raw
        or '"hook_event_name"' in raw
        or '"tool_name"' in raw
    ):
        return "{}"
    return '{"decision": "allow"}'


def _fast_allow_str(payload: Mapping[str, Any]) -> str:
    raw_event = str(
        payload.get("hook_event_name")
        or payload.get("hookEventName")
        or payload.get("event")
        or ""
    ).strip()
    if raw_event in _NON_PRETOOL_EVENTS or raw_event in _GEMINI_CLI_EVENTS:
        return "{}"
    if "toolCall" in payload or "hookEventName" in payload:
        return '{"decision": "allow"}'
    if "tool_name" in payload or "hook_event_name" in payload or "tool_input" in payload:
        return "{}"
    return '{"decision": "allow"}'


def _needs_full_evaluation(payload: Mapping[str, Any]) -> bool:
    raw_event = str(
        payload.get("hook_event_name")
        or payload.get("hookEventName")
        or payload.get("event")
        or ""
    ).strip()
    if raw_event in _NON_PRETOOL_EVENTS:
        return False

    tool_name = ""
    raw_args: Any = None
    if "toolCall" in payload and isinstance(payload["toolCall"], Mapping):
        tc = payload["toolCall"]
        raw_name = tc.get("name") or payload.get("toolName")
        tool_name = raw_name if isinstance(raw_name, str) else ""
        raw_args = tc.get("arguments")
        if raw_args is None:
            raw_args = tc.get("args")
        if raw_args is None:
            raw_args = tc.get("input")
    else:
        raw_name = payload.get("tool_name") or payload.get("toolName")
        tool_name = raw_name if isinstance(raw_name, str) else ""
        raw_args = payload.get("tool_input") if "tool_input" in payload else payload.get("toolInput")
        if raw_args is None:
            raw_args = payload.get("arguments")

    if tool_name in _WATCHED_MUTATION_TOOLS:
        return True
    if tool_name not in _WATCHED_SHELL_TOOLS:
        return False

    if isinstance(raw_args, str):
        return (
            ("git" in raw_args and ("merge" in raw_args or "pull" in raw_args))
            or ("gh" in raw_args and "merge" in raw_args)
        )
    if isinstance(raw_args, Mapping):
        for key in _SHELL_CMD_KEYS:
            val = raw_args.get(key)
            if isinstance(val, str) and (
                ("git" in val and ("merge" in val or "pull" in val))
                or ("gh" in val and "merge" in val)
            ):
                return True
    return False


def main(argv: list[str] | None = None) -> int:
    """Run either Git pre-commit ledger verification or PreToolUse/BeforeTool JSON hook filtering."""
    args = list(sys.argv[1:] if argv is None else argv)
    if "--pre-commit" in args:
        from git_ledger_rotate.cli import main as cli_main

        idx = args.index("--pre-commit")
        remaining = [*args[:idx], *args[idx + 1 :]]
        return cli_main(["pre-commit", *remaining])
    if "--verify" in args:
        from git_ledger_rotate.cli import main as cli_main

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

    if not _needs_full_evaluation(payload):
        sys.stdout.write(_fast_allow_str(payload) + "\n")
        return 0

    from git_ledger_rotate.adapters import decide_hook

    decision = decide_hook(payload)
    sys.stdout.write(json.dumps(decision) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

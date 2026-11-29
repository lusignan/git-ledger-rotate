from __future__ import annotations

import json
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any, TextIO

from git_ledger_rotate.config import (
    LedgerConfig,
    LedgerError,
    load_config,
    parse_frozen_manifest,
    resolve_repo_root,
)

ANTIGRAVITY_MUTATION_TOOLS = frozenset(
    {
        "edit_file",
        "write_file",
        "replace_file_content",
        "multi_replace_file_content",
        "write_to_file",
    }
)
CLAUDE_CODE_MUTATION_TOOLS = frozenset(
    {
        "Edit",
        "MultiEdit",
        "Write",
        "NotebookEdit",
    }
)

_ANTIGRAVITY_PATH_KEYS = (
    "Path",
    "path",
    "TargetFile",
    "target_file",
    "file_path",
    "filePath",
    "AbsolutePath",
)
_CLAUDE_CODE_PATH_KEYS = (
    "file_path",
    "notebook_path",
    "path",
    "Path",
    "filePath",
)


def detect_harness(payload: Mapping[str, Any]) -> str:
    """Detect whether a PreToolUse hook payload originates from Antigravity or Claude Code."""
    if "toolCall" in payload or "hookEventName" in payload:
        return "antigravity"
    if "tool_name" in payload or "hook_event_name" in payload or "tool_input" in payload:
        return "claude-code"
    return "antigravity"


def _allow_response(harness: str) -> dict[str, Any]:
    if harness == "claude-code":
        return {}
    return {"decision": "allow"}


def _extract_tool_and_args(payload: Mapping[str, Any], harness: str) -> tuple[str, dict[str, Any]]:
    if harness == "claude-code":
        tool_name = payload.get("tool_name")
        raw_input = payload.get("tool_input")
        args = dict(raw_input) if isinstance(raw_input, Mapping) else {}
        return (tool_name if isinstance(tool_name, str) else ""), args

    tool_call = payload.get("toolCall")
    if isinstance(tool_call, Mapping):
        raw_name = tool_call.get("name") or payload.get("toolName")
        raw_args = tool_call.get("arguments")
        if raw_args is None:
            raw_args = tool_call.get("args")
        if raw_args is None:
            raw_args = tool_call.get("input")
    else:
        raw_name = payload.get("toolName")
        raw_args = payload.get("arguments")

    if isinstance(raw_args, str):
        try:
            decoded = json.loads(raw_args)
            raw_args = decoded if isinstance(decoded, dict) else {}
        except ValueError:
            raw_args = {}
    args_dict = dict(raw_args) if isinstance(raw_args, Mapping) else {}
    return (raw_name if isinstance(raw_name, str) else ""), args_dict


def _extract_target_path(args: Mapping[str, Any], harness: str) -> str | None:
    keys = _CLAUDE_CODE_PATH_KEYS if harness == "claude-code" else _ANTIGRAVITY_PATH_KEYS
    for key in keys:
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def _resolve_root_and_target(
    payload: Mapping[str, Any],
    raw_target: str,
) -> tuple[Path, Path]:
    cwd_raw = payload.get("cwd")
    cwd_path = Path(cwd_raw).resolve() if isinstance(cwd_raw, str) and cwd_raw.strip() else None

    workspace_dirs: list[Path] = []
    ws_raw = payload.get("workspacePaths")
    if isinstance(ws_raw, list):
        for entry in ws_raw:
            if isinstance(entry, str) and entry.strip():
                workspace_dirs.append(Path(entry).resolve())

    target = Path(raw_target)
    if not target.is_absolute():
        if cwd_path is not None:
            target = (cwd_path / target).resolve()
        elif workspace_dirs:
            target = (workspace_dirs[0] / target).resolve()
        else:
            target = target.resolve()
    else:
        target = target.resolve()

    # Check if an enclosing .git or .agents/ledger-rotate.json exists above target.
    probe = target.parent
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    for current in (probe, *probe.parents):
        if (current / ".git").exists() or (current / ".agents" / "ledger-rotate.json").is_file():
            return current, target

    # Fall back to explicit cwd or workspacePaths if target resides within them.
    for base in ([cwd_path] if cwd_path is not None else []) + workspace_dirs:
        try:
            target.relative_to(base)
            return resolve_repo_root(base), target
        except ValueError:
            continue

    return resolve_repo_root(probe), target


def _estimate_projected_lines(
    tool_name: str,
    args: Mapping[str, Any],
    disk_lines: int,
) -> int:
    if tool_name in ("write_file", "write_to_file", "Write"):
        content = args.get("Content")
        if not isinstance(content, str):
            content = args.get("content")
        if not isinstance(content, str):
            content = args.get("CodeContent")
        if isinstance(content, str):
            new_count = len(content.splitlines())
            if args.get("Append") is True:
                return disk_lines + new_count
            return new_count
        return disk_lines

    if tool_name in ("edit_file", "replace_file_content", "Edit"):
        old_s = args.get("Target")
        if not isinstance(old_s, str):
            old_s = args.get("TargetContent")
        if not isinstance(old_s, str):
            old_s = args.get("old_string")

        new_s = args.get("Replacement")
        if not isinstance(new_s, str):
            new_s = args.get("ReplacementContent")
        if not isinstance(new_s, str):
            new_s = args.get("new_string")

        if isinstance(old_s, str) and isinstance(new_s, str):
            delta = len(new_s.splitlines()) - len(old_s.splitlines())
            return max(0, disk_lines + delta)
        return disk_lines

    if tool_name in ("multi_replace_file_content", "MultiEdit"):
        chunks = args.get("ReplacementChunks")
        if not isinstance(chunks, list):
            chunks = args.get("edits")
        if isinstance(chunks, list):
            delta = 0
            for chunk in chunks:
                if not isinstance(chunk, Mapping):
                    continue
                old_s = chunk.get("TargetContent") or chunk.get("old_string")
                new_s = chunk.get("ReplacementContent") or chunk.get("new_string")
                if isinstance(old_s, str) and isinstance(new_s, str):
                    delta += len(new_s.splitlines()) - len(old_s.splitlines())
            return max(0, disk_lines + delta)
    return disk_lines


def _to_rel_posix(root: Path, target: Path) -> str | None:
    try:
        rel = target.relative_to(root.resolve())
    except ValueError:
        return None
    return rel.as_posix()


def decide_hook(
    payload: Mapping[str, Any],
    *,
    stderr: TextIO | None = None,
) -> dict[str, Any]:
    """Evaluate a PreToolUse hook payload and return the harness-specific decision JSON."""
    harness = detect_harness(payload)
    tool_name, args = _extract_tool_and_args(payload, harness)

    watched_tools = (
        CLAUDE_CODE_MUTATION_TOOLS if harness == "claude-code" else ANTIGRAVITY_MUTATION_TOOLS
    )
    if tool_name not in watched_tools:
        return _allow_response(harness)

    raw_target = _extract_target_path(args, harness)
    if raw_target is None:
        return _allow_response(harness)

    try:
        root, resolved_target = _resolve_root_and_target(payload, raw_target)
        cfg: LedgerConfig = load_config(root)
    except (LedgerError, OSError, ValueError):
        return _allow_response(harness)

    rel_target = _to_rel_posix(root, resolved_target)

    # 1. Frozen shard immutability guard.
    manifest_path = root / cfg.frozen_manifest
    if manifest_path.is_file():
        try:
            entries = parse_frozen_manifest(manifest_path.read_text(encoding="utf-8"))
        except (LedgerError, OSError, UnicodeDecodeError):
            entries = ()
        for entry in entries:
            entry_resolved = (root / entry.path).resolve()
            if (rel_target is not None and rel_target == entry.path) or resolved_target == entry_resolved:
                reason = (
                    f"Frozen ledger shard '{entry.path}' is immutable (sealed sha256="
                    f"{entry.sha256[:12]}... in '{cfg.frozen_manifest}'). "
                    f"Append corrections to '{cfg.live_ledger}' instead."
                )
                if harness == "claude-code":
                    return {
                        "hookSpecificOutput": {
                            "hookEventName": "PreToolUse",
                            "permissionDecision": "deny",
                            "permissionDecisionReason": (
                                f"git-ledger-rotate [ledger.frozen_shard_immutable]: {reason}"
                            ),
                        }
                    }
                return {
                    "decision": "deny",
                    "rule_id": "ledger.frozen_shard_immutable",
                    "reason": reason,
                }

    # 2. Live ledger line-cap advisory guard (non-blocking allow with warning).
    live_path = (root / cfg.live_ledger).resolve()
    if (rel_target is not None and rel_target == cfg.live_ledger) or resolved_target == live_path:
        try:
            disk_lines = (
                len(live_path.read_text(encoding="utf-8", errors="replace").splitlines())
                if live_path.is_file()
                else 0
            )
        except OSError:
            return _allow_response(harness)
        projected_lines = _estimate_projected_lines(tool_name, args, disk_lines)
        if max(disk_lines, projected_lines) > cfg.max_live_lines:
            advisory = (
                f"Live ledger '{cfg.live_ledger}' has {disk_lines} lines on disk "
                f"(projected {projected_lines}), exceeding max_live_lines={cfg.max_live_lines}. "
                "Rotate archived entries with: git-ledger-rotate --plan (or git-ledger-rotate plan)"
            )
            err_stream = stderr if stderr is not None else sys.stderr
            err_stream.write(f"git-ledger-rotate [ledger.live_line_cap_advisory]: {advisory}\n")
            if harness == "claude-code":
                return {
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "allow",
                        "permissionDecisionReason": (
                            f"git-ledger-rotate [ledger.live_line_cap_advisory]: {advisory}"
                        ),
                    }
                }
            return {
                "decision": "allow",
                "rule_id": "ledger.live_line_cap_advisory",
                "warning": advisory,
            }

    return _allow_response(harness)

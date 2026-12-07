from __future__ import annotations

import json
import posixpath
import shlex
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, TextIO

from git_ledger_rotate.config import (
    LedgerConfig,
    LedgerError,
    load_config,
    parse_frozen_manifest,
    resolve_repo_root,
)
from git_ledger_rotate.git_safety import check_merge_anchor_safety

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
GEMINI_CLI_MUTATION_TOOLS = frozenset(
    {
        "write_file",
        "replace",
        "edit_file",
        "replace_file_content",
        "multi_replace_file_content",
        "write_to_file",
        "Edit",
        "MultiEdit",
        "Write",
        "NotebookEdit",
    }
)
ANTIGRAVITY_SHELL_TOOLS = frozenset({"run_command", "execute_command", "bash", "shell"})
CLAUDE_CODE_SHELL_TOOLS = frozenset({"Bash"})
GEMINI_CLI_SHELL_TOOLS = frozenset(
    {"run_shell_command", "run_command", "execute_command", "Bash", "bash", "shell"}
)
_GEMINI_CLI_EVENTS = frozenset({"BeforeTool", "AfterTool", "BeforeToolSelection"})
_NON_PRETOOL_EVENTS = frozenset({"PostToolUse", "AfterTool", "BeforeToolSelection"})

_SHELL_CMD_KEYS = ("CommandLine", "command", "cmd", "Command")
_GIT_GLOBAL_VALUE_OPTS = frozenset(
    {
        "-C",
        "-c",
        "--git-dir",
        "--work-tree",
        "--namespace",
        "--super-prefix",
        "--config-env",
    }
)
_GIT_MERGE_VALUE_OPTS = frozenset(
    {
        "-s",
        "--strategy",
        "-X",
        "--strategy-option",
        "-m",
        "-F",
        "--file",
        "--into-name",
        "--cleanup",
    }
)
_GIT_MERGE_ABORT_FLAGS = frozenset({"--abort", "--continue", "--quit", "-h", "--help"})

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
_GEMINI_CLI_PATH_KEYS = (
    "file_path",
    "path",
    "Path",
    "TargetFile",
    "target_file",
    "filePath",
    "AbsolutePath",
    "notebook_path",
)


def detect_harness(payload: Mapping[str, Any]) -> str:
    """Detect whether a hook payload originates from Antigravity, Claude Code, or Gemini CLI."""
    event_name = str(payload.get("hook_event_name") or payload.get("event") or "").strip()
    if event_name in _GEMINI_CLI_EVENTS:
        return "gemini-cli"
    if "toolCall" in payload or "hookEventName" in payload:
        return "antigravity"
    if "tool_name" in payload or "hook_event_name" in payload or "tool_input" in payload:
        return "claude-code"
    return "antigravity"


def _allow_response(harness: str) -> dict[str, Any]:
    if harness in ("claude-code", "gemini-cli"):
        return {}
    return {"decision": "allow"}


def _deny_response(harness: str, rule_id: str, reason: str) -> dict[str, Any]:
    if harness == "claude-code":
        return {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": f"git-ledger-rotate [{rule_id}]: {reason}",
            }
        }
    if harness == "gemini-cli":
        return {
            "decision": "deny",
            "reason": f"git-ledger-rotate [{rule_id}]: {reason}",
        }
    return {
        "decision": "deny",
        "rule_id": rule_id,
        "reason": reason,
    }


def _advisory_response(harness: str, rule_id: str, advisory: str) -> dict[str, Any]:
    if harness == "claude-code":
        return {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "allow",
                "permissionDecisionReason": f"git-ledger-rotate [{rule_id}]: {advisory}",
            }
        }
    if harness == "gemini-cli":
        return {}
    return {
        "decision": "allow",
        "rule_id": rule_id,
        "warning": advisory,
    }


def _decode_mapping_args(raw_args: Any) -> dict[str, Any]:
    if isinstance(raw_args, str):
        try:
            decoded = json.loads(raw_args)
            raw_args = decoded if isinstance(decoded, dict) else {}
        except ValueError:
            raw_args = {}
    return dict(raw_args) if isinstance(raw_args, Mapping) else {}


def _extract_tool_and_args(payload: Mapping[str, Any], harness: str) -> tuple[str, dict[str, Any]]:
    if harness == "claude-code":
        tool_name = payload.get("tool_name")
        args = _decode_mapping_args(payload.get("tool_input"))
        return (tool_name if isinstance(tool_name, str) else ""), args

    if harness == "gemini-cli":
        tool_name = payload.get("tool_name") or payload.get("toolName")
        raw_input = payload.get("tool_input") if "tool_input" in payload else payload.get("toolInput")
        args = _decode_mapping_args(raw_input)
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

    args_dict = _decode_mapping_args(raw_args)
    return (raw_name if isinstance(raw_name, str) else ""), args_dict


def _extract_target_path(args: Mapping[str, Any], harness: str) -> str | None:
    if harness == "claude-code":
        keys: tuple[str, ...] = _CLAUDE_CODE_PATH_KEYS
    elif harness == "gemini-cli":
        keys = _GEMINI_CLI_PATH_KEYS
    else:
        keys = _ANTIGRAVITY_PATH_KEYS
    for key in keys:
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def _normalize_posix_path(raw: str) -> str:
    """Normalize slash separators and collapse lexical dot segments via posixpath.normpath."""
    return posixpath.normpath(raw.strip().replace("\\", "/"))


def _canonicalize_target(raw_target: str, base_dir: Path | None) -> Path:
    """Lexically canonicalize dot segments before resolving against base_dir and symlinks."""
    norm_raw = _normalize_posix_path(raw_target)
    raw_path = Path(norm_raw)
    if raw_path.is_absolute():
        return Path(posixpath.normpath(raw_path.as_posix())).resolve()
    anchor = base_dir if base_dir is not None else Path.cwd().resolve()
    combined = posixpath.normpath(posixpath.join(anchor.as_posix(), norm_raw))
    return Path(combined).resolve()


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

    base_dir = cwd_path if cwd_path is not None else (workspace_dirs[0] if workspace_dirs else None)
    target = _canonicalize_target(raw_target, base_dir)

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

    if tool_name in ("edit_file", "replace_file_content", "replace", "Edit"):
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
    return posixpath.normpath(rel.as_posix())


def _extract_shell_command(args: Mapping[str, Any]) -> str | None:
    for key in _SHELL_CMD_KEYS:
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def _resolve_initial_cwd(payload: Mapping[str, Any]) -> Path:
    cwd_raw = payload.get("cwd")
    if isinstance(cwd_raw, str) and cwd_raw.strip():
        return Path(cwd_raw).resolve()
    ws_raw = payload.get("workspacePaths")
    if isinstance(ws_raw, list):
        for entry in ws_raw:
            if isinstance(entry, str) and entry.strip():
                return Path(entry).resolve()
    return Path.cwd().resolve()


def _parse_shell_segments(raw_cmd: str) -> list[list[str]] | None:
    try:
        lexer = shlex.shlex(raw_cmd, posix=True, punctuation_chars=";&|")
        tokens = list(lexer)
    except ValueError:
        return None
    segments: list[list[str]] = []
    current: list[str] = []
    for tok in tokens:
        if tok and all(ch in ";&|" for ch in tok):
            if current:
                segments.append(current)
                current = []
        else:
            current.append(tok)
    if current:
        segments.append(current)
    return segments


def _extract_cd_target(tokens: Sequence[str]) -> str | None:
    if not tokens or tokens[0] != "cd":
        return None
    for tok in tokens[1:]:
        if tok in ("-L", "-P", "--"):
            continue
        if tok == "-" or tok.startswith("$") or tok.startswith("~"):
            return None
        return tok
    return None


def _parse_git_segment(tokens: Sequence[str], base_cwd: Path) -> tuple[str, list[str], Path] | None:
    idx = 0
    n_tok = len(tokens)
    while idx < n_tok:
        tok = tokens[idx]
        if tok in ("env", "command", "exec", "nohup", "time"):
            idx += 1
            if tok == "env":
                while idx < n_tok and (
                    tokens[idx].startswith("-")
                    or ("=" in tokens[idx] and not tokens[idx].startswith("-"))
                ):
                    if tokens[idx] in ("-u", "--unset", "-C", "--chdir") and idx + 1 < n_tok:
                        idx += 2
                    else:
                        idx += 1
            continue
        if "=" in tok and not tok.startswith("-"):
            key_part = tok.split("=", 1)[0]
            if (
                key_part
                and (key_part[0].isalpha() or key_part[0] == "_")
                and key_part.replace("_", "").isalnum()
            ):
                idx += 1
                continue
        break

    if idx >= n_tok:
        return None
    cmd_name = tokens[idx]
    if cmd_name != "git" and Path(cmd_name).name != "git":
        return None
    idx += 1

    git_cwd = base_cwd
    while idx < n_tok:
        tok = tokens[idx]
        if tok == "--":
            idx += 1
            break
        if tok == "-C" and idx + 1 < n_tok:
            target_dir = Path(tokens[idx + 1])
            git_cwd = target_dir.resolve() if target_dir.is_absolute() else (git_cwd / target_dir).resolve()
            idx += 2
            continue
        if tok.startswith("-C") and len(tok) > 2:
            target_dir = Path(tok[2:])
            git_cwd = target_dir.resolve() if target_dir.is_absolute() else (git_cwd / target_dir).resolve()
            idx += 1
            continue
        if tok in _GIT_GLOBAL_VALUE_OPTS and idx + 1 < n_tok:
            if tok == "--work-tree":
                wt_dir = Path(tokens[idx + 1])
                git_cwd = wt_dir.resolve() if wt_dir.is_absolute() else (git_cwd / wt_dir).resolve()
            idx += 2
            continue
        if tok.startswith("--work-tree="):
            wt_dir = Path(tok.split("=", 1)[1])
            git_cwd = wt_dir.resolve() if wt_dir.is_absolute() else (git_cwd / wt_dir).resolve()
            idx += 1
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        break

    if idx >= n_tok:
        return None
    return tokens[idx], list(tokens[idx + 1 :]), git_cwd


def _parse_merge_args(sub_args: Sequence[str]) -> tuple[list[str], bool]:
    branches: list[str] = []
    has_no_commit = False
    after_ddash = False
    idx = 0
    n_args = len(sub_args)
    while idx < n_args:
        tok = sub_args[idx]
        if after_ddash:
            branches.append(tok)
            idx += 1
            continue
        if tok == "--":
            after_ddash = True
            idx += 1
            continue
        if tok in _GIT_MERGE_ABORT_FLAGS:
            return [], False
        if tok == "--no-commit":
            has_no_commit = True
            idx += 1
            continue
        if tok in _GIT_MERGE_VALUE_OPTS and idx + 1 < n_args:
            idx += 2
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        branches.append(tok)
        idx += 1
    return branches, has_no_commit


def _segment_restores_live_ledger(
    subcmd: str,
    sub_args: Sequence[str],
    git_cwd: Path,
    repo_root: Path,
    live_ledger_rel: str,
) -> bool:
    if subcmd not in ("checkout", "restore"):
        return False
    live_resolved = (repo_root / live_ledger_rel).resolve()
    candidate_paths: list[str] = []
    if "--" in sub_args:
        dd_idx = sub_args.index("--")
        candidate_paths.extend(sub_args[dd_idx + 1 :])
    elif subcmd == "restore":
        idx = 0
        while idx < len(sub_args):
            tok = sub_args[idx]
            if tok in ("-s", "--source", "--conflict") and idx + 1 < len(sub_args):
                idx += 2
                continue
            if tok.startswith("-"):
                idx += 1
                continue
            candidate_paths.append(tok)
            idx += 1
    else:
        pos_args = [tok for tok in sub_args if not tok.startswith("-")]
        if len(pos_args) >= 2:
            candidate_paths.extend(pos_args[1:])

    norm_live = _normalize_posix_path(live_ledger_rel)
    for raw_path in candidate_paths:
        norm = _normalize_posix_path(raw_path)
        if norm == norm_live:
            return True
        resolved = _canonicalize_target(raw_path, git_cwd)
        if resolved == live_resolved:
            return True
    return False


def _evaluate_shell_pre_merge(
    payload: Mapping[str, Any],
    args: Mapping[str, Any],
    harness: str,
) -> dict[str, Any]:
    raw_cmd = _extract_shell_command(args)
    if raw_cmd is None or "git" not in raw_cmd or "merge" not in raw_cmd:
        return _allow_response(harness)

    segments = _parse_shell_segments(raw_cmd)
    if not segments:
        return _allow_response(harness)

    current_cwd = _resolve_initial_cwd(payload)
    parsed_git: list[tuple[int, str, list[str], Path]] = []
    for seg_idx, tokens in enumerate(segments):
        cd_target = _extract_cd_target(tokens)
        if cd_target is not None:
            cd_path = Path(cd_target)
            current_cwd = cd_path.resolve() if cd_path.is_absolute() else (current_cwd / cd_path).resolve()
            continue
        git_info = _parse_git_segment(tokens, current_cwd)
        if git_info is not None:
            subcmd, sub_args, git_cwd = git_info
            parsed_git.append((seg_idx, subcmd, sub_args, git_cwd))

    for pos, (_seg_idx, subcmd, sub_args, git_cwd) in enumerate(parsed_git):
        if subcmd != "merge":
            continue
        branches, has_no_commit = _parse_merge_args(sub_args)
        if not branches:
            continue
        try:
            root = resolve_repo_root(git_cwd)
            cfg = load_config(root)
        except (LedgerError, OSError, ValueError):
            continue
        if not cfg.enforce_pre_merge_anchor_check:
            continue

        if has_no_commit:
            has_recovery_restore = any(
                _segment_restores_live_ledger(
                    next_subcmd,
                    next_args,
                    next_cwd,
                    root,
                    cfg.live_ledger,
                )
                for _next_seg, next_subcmd, next_args, next_cwd in parsed_git[pos + 1 :]
            )
            if has_recovery_restore:
                continue

        for branch in branches:
            hazard = check_merge_anchor_safety(root, cfg, branch)
            if hazard is None:
                continue
            reason = (
                f"Merging branch '{hazard.branch}' into HEAD ({hazard.head_sha[:12]}) risks "
                f"resurrecting archived records in '{hazard.live_ledger}' under merge=union because "
                f"merge-base {hazard.merge_base[:12]} lacks the first retained anchor. "
                f"Use safe manual merge recovery: {hazard.safe_merge_recipe}"
            )
            return _deny_response(harness, "ledger.pre_merge_anchor_missing", reason)

    return _allow_response(harness)


def decide_hook(
    payload: Mapping[str, Any],
    *,
    stderr: TextIO | None = None,
) -> dict[str, Any]:
    """Evaluate a PreToolUse/BeforeTool hook payload and return the harness-specific decision JSON."""
    raw_event = str(
        payload.get("hook_event_name")
        or payload.get("hookEventName")
        or payload.get("event")
        or ""
    ).strip()
    if raw_event in _NON_PRETOOL_EVENTS:
        return {}

    harness = detect_harness(payload)
    tool_name, args = _extract_tool_and_args(payload, harness)

    if harness == "claude-code":
        shell_tools = CLAUDE_CODE_SHELL_TOOLS
        watched_tools = CLAUDE_CODE_MUTATION_TOOLS
    elif harness == "gemini-cli":
        shell_tools = GEMINI_CLI_SHELL_TOOLS
        watched_tools = GEMINI_CLI_MUTATION_TOOLS
    else:
        shell_tools = ANTIGRAVITY_SHELL_TOOLS
        watched_tools = ANTIGRAVITY_MUTATION_TOOLS

    if tool_name in shell_tools:
        return _evaluate_shell_pre_merge(payload, args, harness)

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

    root_resolved = root.resolve()
    rel_target = _to_rel_posix(root_resolved, resolved_target)

    # 1. Frozen manifest immutability guard (canonicalized against dot-segment traversal).
    norm_manifest = _normalize_posix_path(cfg.frozen_manifest)
    manifest_path = Path(posixpath.normpath(posixpath.join(root_resolved.as_posix(), norm_manifest)))
    manifest_resolved = manifest_path.resolve()
    if (manifest_path.is_file() or cfg.config_source != "defaults") and (
        (rel_target is not None and rel_target == norm_manifest)
        or resolved_target == manifest_resolved
    ):
        reason = (
            f"Frozen ledger manifest '{cfg.frozen_manifest}' is managed exclusively by "
            "git-ledger-rotate. Run 'git-ledger-rotate rotate' instead of editing it directly."
        )
        return _deny_response(harness, "ledger.frozen_manifest_immutable", reason)

    # 2. Frozen shard immutability guard.
    if manifest_path.is_file():
        try:
            entries = parse_frozen_manifest(manifest_path.read_text(encoding="utf-8"))
        except (LedgerError, OSError, UnicodeDecodeError):
            entries = ()
        for entry in entries:
            norm_entry = _normalize_posix_path(entry.path)
            entry_resolved = Path(
                posixpath.normpath(posixpath.join(root_resolved.as_posix(), norm_entry))
            ).resolve()
            if (rel_target is not None and rel_target == norm_entry) or resolved_target == entry_resolved:
                reason = (
                    f"Frozen ledger shard '{entry.path}' is immutable (sealed sha256="
                    f"{entry.sha256[:12]}... in '{cfg.frozen_manifest}'). "
                    f"Append corrections to '{cfg.live_ledger}' instead."
                )
                return _deny_response(harness, "ledger.frozen_shard_immutable", reason)

    # 3. Live ledger line-cap advisory guard (non-blocking allow with warning).
    norm_live = _normalize_posix_path(cfg.live_ledger)
    live_path = Path(posixpath.normpath(posixpath.join(root_resolved.as_posix(), norm_live))).resolve()
    if (rel_target is not None and rel_target == norm_live) or resolved_target == live_path:
        try:
            disk_lines = (
                len(live_path.read_text(encoding="utf-8", errors="replace").splitlines())
                if live_path.is_file()
                else 0
            )
        except OSError:
            return _allow_response(harness)
        projected_lines = _estimate_projected_lines(tool_name, args, disk_lines)
        peak_lines = max(disk_lines, projected_lines)
        warn_frac = float(cfg.advisory_warn_fraction)
        warn_threshold = int(cfg.max_live_lines * warn_frac) if 0.0 < warn_frac < 1.0 else cfg.max_live_lines
        if peak_lines > cfg.max_live_lines:
            advisory = (
                f"Live ledger '{cfg.live_ledger}' has {disk_lines} lines on disk "
                f"(projected {projected_lines}), exceeding max_live_lines={cfg.max_live_lines}. "
                "Rotate archived entries with: git-ledger-rotate --plan (or git-ledger-rotate plan)"
            )
            err_stream = stderr if stderr is not None else sys.stderr
            err_stream.write(f"git-ledger-rotate [ledger.live_line_cap_advisory]: {advisory}\n")
            return _advisory_response(harness, "ledger.live_line_cap_advisory", advisory)
        if 0.0 < warn_frac < 1.0 and warn_threshold > 0 and peak_lines >= warn_threshold:
            pct = int(round((peak_lines / cfg.max_live_lines) * 100))
            advisory = (
                f"Live ledger '{cfg.live_ledger}' has {disk_lines} lines on disk "
                f"(projected {projected_lines}; {pct}% of max_live_lines={cfg.max_live_lines}). "
                "Plan archival rotation soon with: git-ledger-rotate --plan (or git-ledger-rotate plan)"
            )
            err_stream = stderr if stderr is not None else sys.stderr
            err_stream.write(f"git-ledger-rotate [ledger.live_line_cap_advisory]: {advisory}\n")
            return _advisory_response(harness, "ledger.live_line_cap_advisory", advisory)

    return _allow_response(harness)

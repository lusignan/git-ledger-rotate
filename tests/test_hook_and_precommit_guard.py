from __future__ import annotations

import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from git_ledger_rotate.adapters import decide_hook, detect_harness
from git_ledger_rotate.archiver import rotate_ledger
from git_ledger_rotate.cli import main as cli_main
from git_ledger_rotate.config import LedgerConfig

REPO_ROOT = Path(__file__).resolve().parents[1]
GUARD_SCRIPT = REPO_ROOT / "hooks" / "ledger_guard.py"


def _git(repo: Path, *args: str) -> None:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr}")


class HookAndPrecommitGuardTests(unittest.TestCase):
    def _seed_rotated_repo(self, root: Path, *, max_live_lines: int = 20) -> tuple[LedgerConfig, Path]:
        _git(root, "init", "-b", "main")
        _git(root, "config", "user.name", "Ledger Test")
        _git(root, "config", "user.email", "ledger-test@example.invalid")

        agents_dir = root / ".agents"
        agents_dir.mkdir()
        (agents_dir / "ledger-rotate.json").write_text(
            json.dumps({"max_live_lines": max_live_lines}),
            encoding="utf-8",
        )
        cfg = LedgerConfig(max_live_lines=max_live_lines)
        live = root / cfg.live_ledger
        live.parent.mkdir(parents=True)
        live.write_text(
            "# Decisions\n<!-- ledger:records -->\n<!-- ledger:sentinel -->\n"
            "### 2026-01-01 - Old Record\n- Body 1.\n\n"
            "### 2026-01-02 - Live Record\n- Body 2.\n\n",
            encoding="utf-8",
        )
        rot = rotate_ledger(root, cfg, through="2026-01-01", today="2026-01-10")
        _git(root, "add", "-A")
        _git(root, "commit", "-m", "Commit sealed shard")
        return cfg, root / rot.shard_path

    def test_antigravity_and_claude_code_pretooluse_decisions(self) -> None:
        with tempfile.TemporaryDirectory(prefix="glr-hook-") as tmp_dir:
            root = Path(tmp_dir)
            cfg, shard_path = self._seed_rotated_repo(root, max_live_lines=10)
            live_path = root / cfg.live_ledger

            # Antigravity deny on frozen shard.
            ag_deny_payload = {
                "hookEventName": "PreToolUse",
                "cwd": str(root),
                "toolCall": {
                    "name": "edit_file",
                    "arguments": {
                        "Path": str(shard_path),
                        "Target": "Body 1.",
                        "Replacement": "Tampered.",
                    },
                },
            }
            self.assertEqual(detect_harness(ag_deny_payload), "antigravity")
            ag_res = decide_hook(ag_deny_payload)
            self.assertEqual(ag_res["decision"], "deny")
            self.assertEqual(ag_res["rule_id"], "ledger.frozen_shard_immutable")

            # Claude Code deny on frozen shard.
            cc_deny_payload = {
                "hook_event_name": "PreToolUse",
                "cwd": str(root),
                "tool_name": "Edit",
                "tool_input": {
                    "file_path": str(shard_path),
                    "old_string": "Body 1.",
                    "new_string": "Tampered.",
                },
            }
            self.assertEqual(detect_harness(cc_deny_payload), "claude-code")
            cc_res = decide_hook(cc_deny_payload)
            out = cc_res["hookSpecificOutput"]
            self.assertEqual(out["permissionDecision"], "deny")
            self.assertIn("ledger.frozen_shard_immutable", out["permissionDecisionReason"])

            # Non-mutation tool on frozen shard is allowed.
            ag_read = {
                "hookEventName": "PreToolUse",
                "cwd": str(root),
                "toolCall": {"name": "read_file", "arguments": {"Path": str(shard_path)}},
            }
            self.assertEqual(decide_hook(ag_read), {"decision": "allow"})

            # Live ledger exceeding max_live_lines emits non-blocking advisory warning on both harnesses.
            live_path.write_text(
                live_path.read_text(encoding="utf-8") + "".join(f"- Line {i}\n" for i in range(15)),
                encoding="utf-8",
            )
            err_ag = io.StringIO()
            ag_adv = decide_hook(
                {
                    "hookEventName": "PreToolUse",
                    "cwd": str(root),
                    "toolCall": {
                        "name": "write_file",
                        "arguments": {"Path": str(live_path), "Content": "a\n" * 20},
                    },
                },
                stderr=err_ag,
            )
            self.assertEqual(ag_adv["decision"], "allow")
            self.assertEqual(ag_adv["rule_id"], "ledger.live_line_cap_advisory")
            self.assertIn("git-ledger-rotate --plan", ag_adv["warning"])
            self.assertIn("git-ledger-rotate --plan", err_ag.getvalue())

            err_cc = io.StringIO()
            cc_adv = decide_hook(
                {
                    "hook_event_name": "PreToolUse",
                    "cwd": str(root),
                    "tool_name": "Write",
                    "tool_input": {"file_path": str(live_path), "content": "a\n" * 20},
                },
                stderr=err_cc,
            )
            cc_out = cc_adv["hookSpecificOutput"]
            self.assertEqual(cc_out["permissionDecision"], "allow")
            self.assertIn("ledger.live_line_cap_advisory", cc_out["permissionDecisionReason"])
            self.assertIn("git-ledger-rotate --plan", cc_out["permissionDecisionReason"])
            self.assertIn("git-ledger-rotate --plan", err_cc.getvalue())

            # Normal unrelated file passes through cleanly.
            self.assertEqual(
                decide_hook(
                    {
                        "hook_event_name": "PreToolUse",
                        "cwd": str(root),
                        "tool_name": "Edit",
                        "tool_input": {"file_path": str(root / "README.md")},
                    }
                ),
                {},
            )

    def test_guard_script_fail_open_and_precommit_blocking(self) -> None:
        # Malformed JSON fails open cleanly on Antigravity and Claude Code shapes.
        proc_ag = subprocess.run(
            [sys.executable, str(GUARD_SCRIPT)],
            input="{malformed json",
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_ag.returncode, 0)
        self.assertEqual(json.loads(proc_ag.stdout), {"decision": "allow"})

        proc_cc = subprocess.run(
            [sys.executable, str(GUARD_SCRIPT)],
            input='{"tool_name": "Edit", broken',
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_cc.returncode, 0)
        self.assertEqual(json.loads(proc_cc.stdout), {})

        with tempfile.TemporaryDirectory(prefix="glr-precommit-") as tmp_dir:
            root = Path(tmp_dir)
            cfg, shard_path = self._seed_rotated_repo(root, max_live_lines=20)
            manifest_path = root / cfg.frozen_manifest
            orig_manifest = manifest_path.read_text(encoding="utf-8")

            # Clean repo passes --pre-commit with exit 0.
            ok_proc = subprocess.run(
                [sys.executable, str(GUARD_SCRIPT), "--pre-commit", "--root", str(root)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ok_proc.returncode, 0, ok_proc.stderr)

            # CLI top-level --plan and --pre-commit aliases work cleanly.
            self.assertEqual(cli_main(["--plan", "--root", str(root), "--json"]), 0)
            self.assertEqual(cli_main(["--pre-commit", "--root", str(root), "--json"]), 0)

            # Removing a previously sealed shard from ledger_frozen.toml vs HEAD blocks pre-commit.
            manifest_path.write_text("schema_version = 1\n", encoding="utf-8")
            tamper_proc = subprocess.run(
                [sys.executable, str(GUARD_SCRIPT), "--pre-commit", "--root", str(root)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(tamper_proc.returncode, 1)
            self.assertIn("manifest_tampered", tamper_proc.stderr)
            manifest_path.write_text(orig_manifest, encoding="utf-8")

            # Exceeding max_live_lines blocks pre-commit (exit 1) with --plan remediation.
            live_path = root / cfg.live_ledger
            live_path.write_text(
                live_path.read_text(encoding="utf-8") + "".join(f"- Overflow {i}\n" for i in range(30)),
                encoding="utf-8",
            )
            cap_proc = subprocess.run(
                [sys.executable, str(GUARD_SCRIPT), "--pre-commit", "--root", str(root)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cap_proc.returncode, 1)
            self.assertIn("line_cap_exceeded", cap_proc.stderr)
            self.assertIn("git-ledger-rotate --plan", cap_proc.stderr)

            # Guard script stdin also denies editing frozen shard end-to-end.
            deny_proc = subprocess.run(
                [sys.executable, str(GUARD_SCRIPT)],
                input=json.dumps(
                    {
                        "hookEventName": "PreToolUse",
                        "cwd": str(root),
                        "toolCall": {
                            "name": "edit_file",
                            "arguments": {"Path": str(shard_path)},
                        },
                    }
                ),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(deny_proc.returncode, 0)
            self.assertEqual(json.loads(deny_proc.stdout)["decision"], "deny")


if __name__ == "__main__":
    unittest.main()

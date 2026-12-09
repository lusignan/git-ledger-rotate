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


def _git(repo: Path, *args: str, check: bool = True) -> None:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    if check and proc.returncode != 0:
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

            # Guard script --verify alias works cleanly.
            live_path.write_text(
                "# Decisions\n<!-- ledger:records -->\n<!-- ledger:sentinel -->\n"
                "### 2026-01-02 - Live Record\n- Body 2.\n\n",
                encoding="utf-8",
            )
            verify_proc = subprocess.run(
                [sys.executable, str(GUARD_SCRIPT), "--verify", "--root", str(root)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(verify_proc.returncode, 0, verify_proc.stderr)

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

    def test_pre_merge_anchor_guard_antigravity_and_claude_code(self) -> None:
        with tempfile.TemporaryDirectory(prefix="glr-premerge-") as tmp_dir:
            root = Path(tmp_dir)
            _git(root, "init", "-b", "main")
            _git(root, "config", "user.name", "Ledger Test")
            _git(root, "config", "user.email", "ledger-test@example.invalid")

            agents_dir = root / ".agents"
            agents_dir.mkdir()
            cfg_file = agents_dir / "ledger-rotate.json"
            cfg_file.write_text(
                json.dumps({"max_live_lines": 200, "enforce_pre_merge_anchor_check": False}),
                encoding="utf-8",
            )

            cfg = LedgerConfig(max_live_lines=200)
            live = root / cfg.live_ledger
            live.parent.mkdir(parents=True)
            live.write_text(
                "# Decisions\n<!-- ledger:records -->\n<!-- ledger:sentinel -->\n"
                "### 2026-01-01 - Day 1\n- Body 1.\n\n"
                "### 2026-01-02 - Day 2\n- Body 2.\n\n",
                encoding="utf-8",
            )
            _git(root, "add", cfg.live_ledger)
            _git(root, "commit", "-m", "Base ledger")

            # Fork an unsafe branch before rotation.
            _git(root, "checkout", "-b", "feat/unsafe-old")
            live.write_text(
                live.read_text(encoding="utf-8") + "### 2026-01-03 - Side Entry\n- Side.\n\n",
                encoding="utf-8",
            )
            _git(root, "add", cfg.live_ledger)
            _git(root, "commit", "-m", "Side commit")

            _git(root, "checkout", "main")
            live.write_text(
                live.read_text(encoding="utf-8") + "### 2026-01-03 - Main Entry\n- Main.\n\n",
                encoding="utf-8",
            )
            _git(root, "add", cfg.live_ledger)
            _git(root, "commit", "-m", "Main commit")

            # Rotate past Day 2 so first retained anchor (Day 3 Main) is absent from feat/unsafe-old base.
            rotate_ledger(root, cfg, through="2026-01-02", today="2026-01-10")
            _git(root, "add", "-A")
            _git(root, "commit", "-m", "Rotate through Day 2")

            # Fork a safe branch AFTER rotation (shares Day 3 Main anchor in merge-base).
            _git(root, "checkout", "-b", "feat/safe-new")
            live.write_text(
                live.read_text(encoding="utf-8") + "### 2026-01-04 - Safe Side\n- Safe.\n\n",
                encoding="utf-8",
            )
            _git(root, "add", cfg.live_ledger)
            _git(root, "commit", "-m", "Safe side commit")
            _git(root, "checkout", "main")
            live.write_text(
                live.read_text(encoding="utf-8") + "### 2026-01-04 - Safe Main\n- Main.\n\n",
                encoding="utf-8",
            )
            _git(root, "add", cfg.live_ledger)
            _git(root, "commit", "-m", "Safe main commit")

            ag_unsafe = {
                "hookEventName": "PreToolUse",
                "cwd": str(root),
                "toolCall": {
                    "name": "run_command",
                    "arguments": {"CommandLine": "git merge feat/unsafe-old"},
                },
            }
            cc_unsafe = {
                "hook_event_name": "PreToolUse",
                "cwd": str(root),
                "tool_name": "Bash",
                "tool_input": {"command": "git merge feat/unsafe-old"},
            }

            # Explicit opt-out enforce_pre_merge_anchor_check=False allows both harnesses.
            self.assertEqual(decide_hook(ag_unsafe), {"decision": "allow"})
            self.assertEqual(decide_hook(cc_unsafe), {})

            # Default config (omitting enforce_pre_merge_anchor_check) enforces pre-merge anchor guard.
            self.assertTrue(LedgerConfig().enforce_pre_merge_anchor_check)
            cfg_file.write_text(json.dumps({"max_live_lines": 200}), encoding="utf-8")

            ag_deny = decide_hook(ag_unsafe)
            self.assertEqual(ag_deny["decision"], "deny")
            self.assertEqual(ag_deny["rule_id"], "ledger.pre_merge_anchor_missing")
            self.assertIn("git merge --no-commit feat/unsafe-old", ag_deny["reason"])
            self.assertIn(f"-- {cfg.live_ledger}", ag_deny["reason"])
            self.assertIn("git diff", ag_deny["reason"])

            cc_deny = decide_hook(cc_unsafe)
            cc_out = cc_deny["hookSpecificOutput"]
            self.assertEqual(cc_out["permissionDecision"], "deny")
            self.assertIn("ledger.pre_merge_anchor_missing", cc_out["permissionDecisionReason"])
            self.assertIn("git checkout", cc_out["permissionDecisionReason"])

            # Safe branch with shared anchor is allowed.
            self.assertEqual(
                decide_hook(
                    {
                        "hookEventName": "PreToolUse",
                        "cwd": str(root),
                        "toolCall": {
                            "name": "run_command",
                            "arguments": {"CommandLine": "git merge feat/safe-new"},
                        },
                    }
                ),
                {"decision": "allow"},
            )

            # Non-merge commands and merge abort flags are allowed.
            for safe_cmd in (
                "git merge --abort",
                'git commit -m "git merge feat/unsafe-old"',
                "git merge-base HEAD feat/unsafe-old",
                f"git merge --no-commit feat/unsafe-old && git checkout HEAD -- {cfg.live_ledger}",
                f"git merge --no-commit feat/unsafe-old && git restore --source HEAD -- {cfg.live_ledger}",
            ):
                res = decide_hook(
                    {
                        "hook_event_name": "PreToolUse",
                        "cwd": str(root),
                        "tool_name": "Bash",
                        "tool_input": {"command": safe_cmd},
                    }
                )
                self.assertEqual(res, {}, f"Expected allow for: {safe_cmd}")

            # Gemini CLI BeforeTool run_shell_command denies unsafe git merge with Gemini wire schema.
            gem_unsafe = {
                "hook_event_name": "BeforeTool",
                "cwd": str(root),
                "tool_name": "run_shell_command",
                "tool_input": {"command": "git merge feat/unsafe-old"},
            }
            self.assertEqual(detect_harness(gem_unsafe), "gemini-cli")
            gem_deny = decide_hook(gem_unsafe)
            self.assertEqual(set(gem_deny.keys()), {"decision", "reason"})
            self.assertEqual(gem_deny["decision"], "deny")
            self.assertIn("ledger.pre_merge_anchor_missing", gem_deny["reason"])

            gem_safe = {
                "hook_event_name": "BeforeTool",
                "cwd": str(root),
                "tool_name": "run_shell_command",
                "tool_input": {"command": "git merge feat/safe-new"},
            }
            self.assertEqual(decide_hook(gem_safe), {})

    def test_dot_segment_path_traversal_and_manifest_immutability_denied(self) -> None:
        with tempfile.TemporaryDirectory(prefix="glr-trav-") as tmp_dir:
            root = Path(tmp_dir)
            cfg, shard_path = self._seed_rotated_repo(root, max_live_lines=20)
            shard_rel = shard_path.relative_to(root).as_posix()
            shard_name = shard_path.name

            # Dot-segment traversal variants targeting frozen shard and frozen manifest.
            traversal_targets = (
                f"docs/../{shard_rel}",
                f"docs/decisions/../decisions/{shard_name}",
                f"docs/nonexistent/../decisions/{shard_name}",
                f"docs\\..\\docs\\decisions\\{shard_name}",
                f"{root}/docs/../{shard_rel}",
                "docs/../docs/decisions/ledger_frozen.toml",
                f"{root}/docs/decisions/../decisions/ledger_frozen.toml",
                cfg.frozen_manifest,
            )
            for target in traversal_targets:
                with self.subTest(harness="antigravity", target=target):
                    ag_res = decide_hook(
                        {
                            "hookEventName": "PreToolUse",
                            "cwd": str(root),
                            "toolCall": {
                                "name": "edit_file",
                                "arguments": {"Path": target, "Target": "a", "Replacement": "b"},
                            },
                        }
                    )
                    self.assertEqual(ag_res["decision"], "deny")
                    self.assertIn(
                        ag_res["rule_id"],
                        {"ledger.frozen_shard_immutable", "ledger.frozen_manifest_immutable"},
                    )

                with self.subTest(harness="claude-code", target=target):
                    cc_res = decide_hook(
                        {
                            "hook_event_name": "PreToolUse",
                            "cwd": str(root),
                            "tool_name": "Edit",
                            "tool_input": {"file_path": target, "old_string": "a", "new_string": "b"},
                        }
                    )
                    cc_out = cc_res["hookSpecificOutput"]
                    self.assertEqual(cc_out["permissionDecision"], "deny")

                with self.subTest(harness="gemini-cli", target=target):
                    gem_res = decide_hook(
                        {
                            "hook_event_name": "BeforeTool",
                            "cwd": str(root),
                            "tool_name": "replace",
                            "tool_input": {"file_path": target, "old_string": "a", "new_string": "b"},
                        }
                    )
                    self.assertEqual(set(gem_res.keys()), {"decision", "reason"})
                    self.assertEqual(gem_res["decision"], "deny")

            # Also verify root-level frozen shard with "docs/../frozen_shard.md" dot-segment traversal.
            root_shard = root / "frozen_shard.md"
            root_shard.write_text("# Frozen\n### 2026-01-01 - Root Shard\n- Body.\n", encoding="utf-8")
            manifest_path = root / cfg.frozen_manifest
            manifest_path.write_text(
                manifest_path.read_text(encoding="utf-8")
                + '\n[[shards]]\npath = "frozen_shard.md"\nfirst_date = "2026-01-01"\n'
                + 'last_date = "2026-01-01"\nrecords = 1\nlines = 3\n'
                + 'sha256 = "'
                + ("a" * 64)
                + '"\nfrozen_at = "2026-01-10T00:00:00Z"\n',
                encoding="utf-8",
            )
            root_trav_res = decide_hook(
                {
                    "hook_event_name": "PreToolUse",
                    "cwd": str(root),
                    "tool_name": "Write",
                    "tool_input": {"file_path": "docs/../frozen_shard.md", "content": "tamper"},
                }
            )
            self.assertEqual(root_trav_res["hookSpecificOutput"]["permissionDecision"], "deny")
            self.assertIn(
                "ledger.frozen_shard_immutable",
                root_trav_res["hookSpecificOutput"]["permissionDecisionReason"],
            )

            # Subdirectory cwd with relative ../ traversal is also denied.
            sub_dir = root / "docs" / "notes"
            sub_dir.mkdir(parents=True, exist_ok=True)
            sub_res = decide_hook(
                {
                    "hook_event_name": "BeforeTool",
                    "cwd": str(sub_dir),
                    "tool_name": "write_file",
                    "tool_input": {"file_path": f"../decisions/{shard_name}", "content": "tamper"},
                }
            )
            self.assertEqual(sub_res["decision"], "deny")
            self.assertIn("ledger.frozen_shard_immutable", sub_res["reason"])

    def test_gemini_cli_before_and_after_tool_and_lean_guard_fast_path(self) -> None:
        with tempfile.TemporaryDirectory(prefix="glr-gemini-") as tmp_dir:
            root = Path(tmp_dir)
            cfg, shard_path = self._seed_rotated_repo(root, max_live_lines=10)
            live_path = root / cfg.live_ledger

            # detect_harness classifies BeforeTool, AfterTool, and BeforeToolSelection as gemini-cli.
            for ev in ("BeforeTool", "AfterTool", "BeforeToolSelection"):
                self.assertEqual(
                    detect_harness({"hook_event_name": ev, "tool_name": "write_file", "tool_input": {}}),
                    "gemini-cli",
                )

            # BeforeTool on benign non-ledger file allows with {}.
            self.assertEqual(
                decide_hook(
                    {
                        "hook_event_name": "BeforeTool",
                        "cwd": str(root),
                        "tool_name": "write_file",
                        "tool_input": {"file_path": str(root / "README.md"), "content": "hello"},
                    }
                ),
                {},
            )

            # BeforeTool on frozen shard denies with {"decision": "deny", "reason": ...}.
            gem_shard_deny = decide_hook(
                {
                    "hook_event_name": "BeforeTool",
                    "cwd": str(root),
                    "tool_name": "write_file",
                    "tool_input": {"file_path": str(shard_path), "content": "tamper"},
                }
            )
            self.assertEqual(set(gem_shard_deny.keys()), {"decision", "reason"})
            self.assertEqual(gem_shard_deny["decision"], "deny")
            self.assertIn("ledger.frozen_shard_immutable", gem_shard_deny["reason"])

            # BeforeTool advisory on oversized live ledger writes stderr warning and returns {}.
            live_path.write_text(
                live_path.read_text(encoding="utf-8") + "".join(f"- Line {i}\n" for i in range(15)),
                encoding="utf-8",
            )
            err_gem = io.StringIO()
            gem_adv = decide_hook(
                {
                    "hook_event_name": "BeforeTool",
                    "cwd": str(root),
                    "tool_name": "write_file",
                    "tool_input": {"file_path": str(live_path), "content": "a\n" * 20},
                },
                stderr=err_gem,
            )
            self.assertEqual(gem_adv, {})
            self.assertIn("ledger.live_line_cap_advisory", err_gem.getvalue())

            # AfterTool and BeforeToolSelection always return {}.
            self.assertEqual(
                decide_hook(
                    {
                        "hook_event_name": "AfterTool",
                        "cwd": str(root),
                        "tool_name": "write_file",
                        "tool_input": {"file_path": str(shard_path)},
                    }
                ),
                {},
            )
            self.assertEqual(
                decide_hook({"hook_event_name": "BeforeToolSelection", "cwd": str(root)}),
                {},
            )

            # Subprocess ledger_guard.py handles Gemini CLI BeforeTool deny, AfterTool allow,
            # malformed JSON fail-open ({}), and benign non-ledger fast-path without importing package.
            gem_proc_deny = subprocess.run(
                [sys.executable, str(GUARD_SCRIPT)],
                input=json.dumps(
                    {
                        "hook_event_name": "BeforeTool",
                        "cwd": str(root),
                        "tool_name": "write_file",
                        "tool_input": {"file_path": str(shard_path), "content": "tamper"},
                    }
                ),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(gem_proc_deny.returncode, 0)
            gem_out = json.loads(gem_proc_deny.stdout)
            self.assertEqual(set(gem_out.keys()), {"decision", "reason"})
            self.assertEqual(gem_out["decision"], "deny")

            gem_proc_bad = subprocess.run(
                [sys.executable, str(GUARD_SCRIPT)],
                input='{"hook_event_name": "BeforeTool", broken',
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(gem_proc_bad.returncode, 0)
            self.assertEqual(json.loads(gem_proc_bad.stdout), {})

            # Verify benign non-ledger calls do not trigger package imports in hooks/ledger_guard.py.
            probe_payloads = [
                {
                    "hookEventName": "PreToolUse",
                    "toolCall": {"name": "read_file", "args": {"Path": "README.md"}},
                },
                {
                    "hook_event_name": "PreToolUse",
                    "tool_name": "Bash",
                    "tool_input": {"command": "pytest -q"},
                },
                {
                    "hook_event_name": "AfterTool",
                    "tool_name": "write_file",
                    "tool_input": {"file_path": "a.md"},
                },
            ]
            probe_code = (
                "import importlib.util, io, json, sys\n"
                f"spec = importlib.util.spec_from_file_location('lg_probe', {str(GUARD_SCRIPT)!r})\n"
                "mod = importlib.util.module_from_spec(spec)\n"
                "spec.loader.exec_module(mod)\n"
                f"for payload in json.loads({json.dumps(probe_payloads)!r}):\n"
                "    sys.stdin = io.StringIO(json.dumps(payload))\n"
                "    buf = io.StringIO()\n"
                "    sys.stdout = buf\n"
                "    rc = mod.main([])\n"
                "    assert rc == 0\n"
                "imported = sorted(k for k in sys.modules if k.startswith('git_ledger_rotate'))\n"
                "sys.__stdout__.write(json.dumps(imported))\n"
            )
            probe_proc = subprocess.run(
                [sys.executable, "-c", probe_code],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(probe_proc.returncode, 0, probe_proc.stderr)
            self.assertEqual(json.loads(probe_proc.stdout), [])

    def test_early_advisory_warn_fraction_triggers_at_ninety_percent(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".agents").mkdir(parents=True)
            (root / "docs/decisions").mkdir(parents=True)
            (root / ".agents/ledger-rotate.json").write_text(
                json.dumps(
                    {
                        "live_ledger": "docs/decisions/DECISIONS.md",
                        "max_live_lines": 100,
                        "advisory_warn_fraction": 0.90,
                    }
                ),
                encoding="utf-8",
            )
            live = root / "docs/decisions/DECISIONS.md"

            # Below 90% (85 lines): silent allow
            live.write_text("line\n" * 85, encoding="utf-8")
            err_low = io.StringIO()
            res_low = decide_hook(
                {
                    "hookEventName": "PreToolUse",
                    "cwd": str(root),
                    "toolCall": {
                        "name": "edit_file",
                        "args": {"Path": str(live), "Target": "line", "Replacement": "line"},
                    },
                },
                stderr=err_low,
            )
            self.assertEqual(res_low.get("decision"), "allow")
            self.assertEqual(err_low.getvalue(), "")

            # At 92% (92/100 lines): early advisory fires before hard cap breach
            live.write_text("line\n" * 92, encoding="utf-8")
            err_hi = io.StringIO()
            res_hi = decide_hook(
                {
                    "hookEventName": "PreToolUse",
                    "cwd": str(root),
                    "toolCall": {
                        "name": "edit_file",
                        "args": {"Path": str(live), "Target": "line", "Replacement": "line"},
                    },
                },
                stderr=err_hi,
            )
            self.assertEqual(res_hi.get("decision"), "allow")
            self.assertIn("ledger.live_line_cap_advisory", err_hi.getvalue())
            self.assertIn("92%", err_hi.getvalue())

    def test_default_on_anchor_guard_git_pull_and_gh_pr_merge_all_variants(self) -> None:
        with tempfile.TemporaryDirectory(prefix="glr-pull-gh-") as tmp_dir:
            base = Path(tmp_dir)
            origin = base / "origin.git"
            repo = base / "repo"
            wt_unsafe = base / "wt-unsafe"
            wt_safe = base / "wt-safe"
            origin.mkdir()
            repo.mkdir()

            _git(origin, "init", "--bare", "-b", "main")
            _git(repo, "init", "-b", "main")
            _git(repo, "config", "user.name", "Ledger Test")
            _git(repo, "config", "user.email", "ledger-test@example.invalid")
            _git(repo, "remote", "add", "origin", str(origin))

            # Omit enforce_pre_merge_anchor_check from config to verify default-on enforcement.
            (repo / ".agents").mkdir()
            (repo / ".agents" / "ledger-rotate.json").write_text(
                json.dumps({"max_live_lines": 200}),
                encoding="utf-8",
            )
            cfg = LedgerConfig(max_live_lines=200)
            live = repo / cfg.live_ledger
            live.parent.mkdir(parents=True)
            live.write_text(
                "# Decisions\n<!-- ledger:records -->\n<!-- ledger:sentinel -->\n"
                "### 2026-01-01 - Day 1\n- Body 1.\n\n"
                "### 2026-01-02 - Day 2\n- Body 2.\n\n",
                encoding="utf-8",
            )
            _git(repo, "add", cfg.live_ledger)
            _git(repo, "commit", "-m", "Base ledger")
            _git(repo, "push", "-u", "origin", "main")

            # Fork unsafe branch before rotation and push it to origin.
            _git(repo, "checkout", "-b", "feat/unsafe-old")
            live.write_text(
                live.read_text(encoding="utf-8") + "### 2026-01-03 - Unsafe Side\n- Side.\n\n",
                encoding="utf-8",
            )
            _git(repo, "add", cfg.live_ledger)
            _git(repo, "commit", "-m", "Unsafe side commit")
            _git(repo, "push", "origin", "feat/unsafe-old")
            unsafe_sha = subprocess.run(
                ["git", "-C", str(repo), "rev-parse", "HEAD"],
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()

            # Advance main and rotate past Day 2.
            _git(repo, "checkout", "main")
            live.write_text(
                live.read_text(encoding="utf-8") + "### 2026-01-03 - Main Entry\n- Main.\n\n",
                encoding="utf-8",
            )
            _git(repo, "add", cfg.live_ledger)
            _git(repo, "commit", "-m", "Main commit")
            rotate_ledger(repo, cfg, through="2026-01-02", today="2026-01-10")
            _git(repo, "add", "-A")
            _git(repo, "commit", "-m", "Rotate through Day 2")
            _git(repo, "push", "origin", "main")

            # Fork safe branch AFTER rotation and push it to origin.
            _git(repo, "checkout", "-b", "feat/safe-new")
            live.write_text(
                live.read_text(encoding="utf-8") + "### 2026-01-04 - Safe Side\n- Safe.\n\n",
                encoding="utf-8",
            )
            _git(repo, "add", cfg.live_ledger)
            _git(repo, "commit", "-m", "Safe side commit")
            _git(repo, "push", "origin", "feat/safe-new")
            safe_sha = subprocess.run(
                ["git", "-C", str(repo), "rev-parse", "HEAD"],
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()

            _git(repo, "checkout", "main")
            live.write_text(
                live.read_text(encoding="utf-8") + "### 2026-01-04 - Safe Main\n- Main.\n\n",
                encoding="utf-8",
            )
            _git(repo, "add", cfg.live_ledger)
            _git(repo, "commit", "-m", "Safe main commit")
            _git(repo, "fetch", "origin")

            # Populate local PR refs mimicking GitHub PR fetches (PR #42 unsafe, PR #99 safe).
            _git(repo, "update-ref", "refs/pull/42/head", unsafe_sha)
            _git(repo, "update-ref", "refs/pull/99/head", safe_sha)

            def run_ag(cmd: str, cwd: Path = repo) -> dict[str, object]:
                return decide_hook(
                    {
                        "hookEventName": "PreToolUse",
                        "cwd": str(cwd),
                        "toolCall": {"name": "run_command", "arguments": {"CommandLine": cmd}},
                    }
                )

            def run_cc(cmd: str, cwd: Path = repo) -> dict[str, object]:
                return decide_hook(
                    {
                        "hook_event_name": "PreToolUse",
                        "cwd": str(cwd),
                        "tool_name": "Bash",
                        "tool_input": {"command": cmd},
                    }
                )

            def run_gem(cmd: str, cwd: Path = repo) -> dict[str, object]:
                return decide_hook(
                    {
                        "hook_event_name": "BeforeTool",
                        "cwd": str(cwd),
                        "tool_name": "run_shell_command",
                        "tool_input": {"command": cmd},
                    }
                )

            # 1. Unsafe git pull flag variants must all be denied by default across all 3 harnesses.
            unsafe_pull_cmds = (
                "git pull origin feat/unsafe-old",
                "git pull --rebase origin feat/unsafe-old",
                "git pull -r --autostash origin feat/unsafe-old",
                "git pull --rebase=merges origin feat/unsafe-old",
                "git pull --no-ff --no-edit origin feat/unsafe-old",
                "git pull --ff-only origin feat/unsafe-old",
                "git pull -s ort -X union --depth 1 --jobs 4 origin feat/unsafe-old",
                "git pull origin refs/heads/feat/unsafe-old:refs/heads/tmp-sync",
                f"git -C {repo} pull origin feat/unsafe-old",
                "git pull . feat/unsafe-old",
            )
            for cmd in unsafe_pull_cmds:
                with self.subTest(kind="unsafe_pull", cmd=cmd):
                    ag_res = run_ag(cmd)
                    self.assertEqual(ag_res.get("decision"), "deny")
                    self.assertEqual(ag_res.get("rule_id"), "ledger.pre_merge_anchor_missing")

                    cc_res = run_cc(cmd)
                    cc_out = cc_res["hookSpecificOutput"]
                    assert isinstance(cc_out, dict)
                    self.assertEqual(cc_out["permissionDecision"], "deny")
                    self.assertIn("ledger.pre_merge_anchor_missing", cc_out["permissionDecisionReason"])

                    gem_res = run_gem(cmd)
                    self.assertEqual(gem_res.get("decision"), "deny")
                    self.assertIn("ledger.pre_merge_anchor_missing", str(gem_res.get("reason", "")))

            # Bare `git pull` and `git pull origin` when upstream tracks an unsafe remote branch.
            _git(repo, "branch", "--set-upstream-to=origin/feat/unsafe-old", "main")
            try:
                for bare_cmd in ("git pull", "git pull --rebase", "git pull --no-edit"):
                    with self.subTest(kind="bare_pull_unsafe", cmd=bare_cmd):
                        self.assertEqual(run_ag(bare_cmd).get("decision"), "deny")
                        self.assertEqual(run_gem(bare_cmd).get("decision"), "deny")
            finally:
                _git(repo, "branch", "--set-upstream-to=origin/main", "main")

            # Safe git pull variants must be allowed.
            safe_pull_cmds = (
                "git pull origin feat/safe-new",
                "git pull --rebase origin feat/safe-new",
                "git pull --help",
                f"git pull --no-commit origin feat/unsafe-old && git checkout HEAD -- {cfg.live_ledger}",
                (
                    "git pull --no-commit origin feat/unsafe-old && "
                    f"git restore --source HEAD -- {cfg.live_ledger}"
                ),
            )
            for cmd in safe_pull_cmds:
                with self.subTest(kind="safe_pull", cmd=cmd):
                    self.assertEqual(run_ag(cmd), {"decision": "allow"})
                    self.assertEqual(run_cc(cmd), {})
                    self.assertEqual(run_gem(cmd), {})

            # 2. Unsafe gh pr merge flag variants must all be denied by default across all 3 harnesses.
            unsafe_gh_cmds = (
                "gh pr merge feat/unsafe-old",
                "gh pr merge --squash --delete-branch feat/unsafe-old",
                "gh pr merge -r -d --admin feat/unsafe-old",
                'gh pr merge -m -t "Merge feature" -b "Body text" -R owner/repo feat/unsafe-old',
                "gh pr merge 42",
                "gh pr merge '#42' --squash --auto",
                "gh pr merge https://github.com/org/repo/pull/42 --rebase",
                "gh pr merge 777 --squash",
            )
            for cmd in unsafe_gh_cmds:
                with self.subTest(kind="unsafe_gh_pr_merge", cmd=cmd):
                    ag_res = run_ag(cmd)
                    self.assertEqual(ag_res.get("decision"), "deny")
                    self.assertEqual(ag_res.get("rule_id"), "ledger.pre_merge_anchor_missing")

                    cc_res = run_cc(cmd)
                    cc_out = cc_res["hookSpecificOutput"]
                    assert isinstance(cc_out, dict)
                    self.assertEqual(cc_out["permissionDecision"], "deny")

                    gem_res = run_gem(cmd)
                    self.assertEqual(gem_res.get("decision"), "deny")

            # Safe gh pr merge and non-merge gh commands must be allowed.
            safe_gh_cmds = (
                "gh pr merge feat/safe-new",
                "gh pr merge 99 --squash",
                "gh pr merge https://github.com/org/repo/pull/99 --merge",
                "gh pr merge --disable-auto 42",
                "gh pr merge --help",
                "gh pr view 42 --json mergeable",
                "gh pr list --state merged",
            )
            for cmd in safe_gh_cmds:
                with self.subTest(kind="safe_gh", cmd=cmd):
                    self.assertEqual(run_ag(cmd), {"decision": "allow"})
                    self.assertEqual(run_cc(cmd), {})
                    self.assertEqual(run_gem(cmd), {})

            # 3. Bare `gh pr merge` run from inside linked worktrees on unsafe vs safe branches.
            _git(repo, "worktree", "add", str(wt_unsafe), "feat/unsafe-old")
            _git(repo, "worktree", "add", str(wt_safe), "feat/safe-new")
            try:
                self.assertEqual(
                    run_ag("gh pr merge --squash --delete-branch", cwd=wt_unsafe).get("decision"),
                    "deny",
                )
                self.assertEqual(run_ag("gh pr merge", cwd=wt_unsafe).get("decision"), "deny")
                self.assertEqual(
                    run_ag("gh pr merge --squash --delete-branch", cwd=wt_safe),
                    {"decision": "allow"},
                )
                self.assertEqual(run_ag("gh pr merge", cwd=wt_safe), {"decision": "allow"})
            finally:
                _git(repo, "worktree", "remove", "--force", str(wt_unsafe), check=False)
                _git(repo, "worktree", "remove", "--force", str(wt_safe), check=False)

            # 4. End-to-end hooks/ledger_guard.py subprocess denies git pull & gh pr merge,
            #    while staying zero-import on benign `gh pr view`.
            for guarded_cmd in (
                "git pull --rebase origin feat/unsafe-old",
                "gh pr merge --squash feat/unsafe-old",
            ):
                proc = subprocess.run(
                    [sys.executable, str(GUARD_SCRIPT)],
                    input=json.dumps(
                        {
                            "hook_event_name": "BeforeTool",
                            "cwd": str(repo),
                            "tool_name": "run_shell_command",
                            "tool_input": {"command": guarded_cmd},
                        }
                    ),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0)
                out = json.loads(proc.stdout)
                self.assertEqual(out["decision"], "deny", f"Expected guard script deny for {guarded_cmd}")

            # Verify benign gh pr view stays zero-import in hooks/ledger_guard.py.
            probe_payload = {
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "gh pr view 42"},
            }
            probe_code = (
                "import importlib.util, io, json, sys\n"
                f"spec = importlib.util.spec_from_file_location('lg_probe2', {str(GUARD_SCRIPT)!r})\n"
                "mod = importlib.util.module_from_spec(spec)\n"
                "spec.loader.exec_module(mod)\n"
                f"sys.stdin = io.StringIO({json.dumps(json.dumps(probe_payload))!r})\n"
                "sys.stdout = io.StringIO()\n"
                "assert mod.main([]) == 0\n"
                "imported = sorted(k for k in sys.modules if k.startswith('git_ledger_rotate'))\n"
                "sys.__stdout__.write(json.dumps(imported))\n"
            )
            probe_proc = subprocess.run(
                [sys.executable, "-c", probe_code],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(probe_proc.returncode, 0, probe_proc.stderr)
            self.assertEqual(json.loads(probe_proc.stdout), [])


if __name__ == "__main__":
    unittest.main()

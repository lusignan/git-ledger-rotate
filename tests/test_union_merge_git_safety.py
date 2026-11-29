from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from git_ledger_rotate.archiver import plan_rotation, rotate_ledger
from git_ledger_rotate.cli import main as cli_main
from git_ledger_rotate.config import LedgerConfig, LedgerError, load_config
from git_ledger_rotate.verify import verify_repository


def _git(repo: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if check and proc.returncode != 0:
        raise AssertionError(
            f"git {' '.join(args)} failed (rc={proc.returncode}):\n"
            f"stdout={proc.stdout}\nstderr={proc.stderr}"
        )
    return proc


def _seed_union_merge_repo(repo: Path, wt_path: Path) -> LedgerConfig:
    """Create a merge=union Git repo with 3 base days and concurrent Day 4 commits on worktree and main."""
    cfg = LedgerConfig(max_live_lines=200)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Ledger Test")
    _git(repo, "config", "user.email", "ledger-test@example.invalid")

    (repo / ".gitattributes").write_text(f"{cfg.live_ledger} merge=union\n", encoding="utf-8")
    live_path = repo / cfg.live_ledger
    live_path.parent.mkdir(parents=True, exist_ok=True)
    base_ledger = (
        "# Decision Ledger\n"
        "\n"
        "<!-- ledger:records -->\n"
        "<!-- ledger:sentinel -->\n"
        "### 2026-01-01 - Day 1 Initial Architecture\n"
        "- Recorded baseline service split.\n"
        "- Confirmed append-only ledger policy.\n"
        "\n"
        "### 2026-01-02 - Day 2 Queue Partitioning\n"
        "- Split ingestion queue by tenant shard.\n"
        "- Verified idempotent consumer offsets.\n"
        "\n"
        "### 2026-01-03 - Day 3 Checkpoint Anchor\n"
        "- Sealed snapshot schema version 1.\n"
        "- Retained checkpoint context lines.\n"
    )
    live_path.write_text(base_ledger, encoding="utf-8")
    _git(repo, "add", ".gitattributes", cfg.live_ledger)
    _git(repo, "commit", "-m", "Initial ledger with days 1..3")

    # Fork an active worktree branch from C0 and append Day 4 feature entry.
    _git(repo, "worktree", "add", "-b", "feat/worker-wt", str(wt_path), "HEAD")
    wt_live = wt_path / cfg.live_ledger
    wt_live.write_text(
        wt_live.read_text(encoding="utf-8")
        + "\n### 2026-01-04 - Day 4 Feature Worktree Entry\n"
        + "- Appended concurrently inside active worktree.\n",
        encoding="utf-8",
    )
    _git(wt_path, "add", cfg.live_ledger)
    _git(wt_path, "commit", "-m", "Append day 4 entry in worktree")

    # Advance main with its own Day 4 entry.
    live_path.write_text(
        live_path.read_text(encoding="utf-8")
        + "\n### 2026-01-04 - Day 4 Main Branch Entry\n"
        + "- Appended concurrently on main.\n",
        encoding="utf-8",
    )
    _git(repo, "add", cfg.live_ledger)
    _git(repo, "commit", "-m", "Append day 4 entry on main")
    return cfg


class UnionMergeGitSafetyTests(unittest.TestCase):
    def test_active_worktree_refusal_and_safe_cutoff_zero_resurrection(self) -> None:
        with tempfile.TemporaryDirectory(prefix="glr-union-safe-") as tmp_dir:
            base = Path(tmp_dir)
            repo = base / "repo"
            wt_path = base / "wt-worker"
            repo.mkdir()
            cfg = _seed_union_merge_repo(repo, wt_path)
            try:
                # Plan should recommend 2026-01-02 because Day 3 is the latest anchor present in C0.
                plan = plan_rotation(repo, cfg, today="2026-01-10")
                self.assertTrue(plan.is_git_repo)
                self.assertEqual(plan.recommended_through, "2026-01-02")

                # Rotating through 2026-01-03 leaves Day 4 (main) absent in C0 -> refuse exit 2.
                with self.assertRaises(LedgerError) as ctx:
                    rotate_ledger(repo, cfg, through="2026-01-03", today="2026-01-10")
                err = ctx.exception
                self.assertEqual(err.exit_code, 2)
                self.assertEqual(err.rule_id, "ledger.worktree_union_hazard")
                self.assertIn("feat/worker-wt", err.message)
                self.assertIn(wt_path.resolve().as_posix(), err.message.replace("\\", "/"))
                self.assertIn("--through 2026-01-02", err.message)

                # Safe rotation through 2026-01-02 keeps Day 3 (present in C0) as anchor -> succeeds exit 0.
                rot_rc = cli_main(
                    [
                        "rotate",
                        "--root",
                        str(repo),
                        "--through",
                        "2026-01-02",
                    ]
                )
                self.assertEqual(rot_rc, 0)

                _git(repo, "add", "-A")
                _git(repo, "commit", "-m", "Rotate ledger through 2026-01-02")

                # Merge the active worktree branch back into main under merge=union.
                _git(repo, "merge", "--no-edit", "feat/worker-wt")

                merged_live = (repo / cfg.live_ledger).read_text(encoding="utf-8")
                # Zero resurrected Day 1 or Day 2 entries!
                self.assertNotIn("Day 1 Initial Architecture", merged_live)
                self.assertNotIn("Day 2 Queue Partitioning", merged_live)
                # Anchor Day 3 + both concurrent Day 4 entries are preserved!
                self.assertIn("Day 3 Checkpoint Anchor", merged_live)
                self.assertIn("Day 4 Main Branch Entry", merged_live)
                self.assertIn("Day 4 Feature Worktree Entry", merged_live)

                # Verify repository passes with exit 0.
                verify_rep = verify_repository(repo, cfg, check_git_head_immutability=True)
                self.assertTrue(verify_rep.ok, verify_rep.format_text())
                self.assertEqual(cli_main(["verify", "--root", str(repo)]), 0)
            finally:
                _git(repo, "worktree", "remove", "--force", str(wt_path), check=False)

    def test_empirical_merge_union_resurrection_when_bypassed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="glr-union-hazard-") as tmp_dir:
            base = Path(tmp_dir)
            repo = base / "repo"
            wt_path = base / "wt-worker"
            repo.mkdir()
            cfg = _seed_union_merge_repo(repo, wt_path)
            try:
                # Explicitly bypass worktree protection with --ignore-worktrees at unsafe cutoff 2026-01-03.
                result = rotate_ledger(
                    repo,
                    cfg,
                    through="2026-01-03",
                    ignore_worktrees=True,
                    today="2026-01-10",
                )
                self.assertEqual(result.moved_records, 3)
                self.assertTrue(any("feat/worker-wt" in w for w in result.warnings))

                _git(repo, "add", "-A")
                _git(repo, "commit", "-m", "Unsafe rotation through 2026-01-03")

                # Merging feat/worker-wt under merge=union empirically resurrects archived entries!
                _git(repo, "merge", "--no-edit", "feat/worker-wt")
                merged_live = (repo / cfg.live_ledger).read_text(encoding="utf-8")
                self.assertIn("Day 1 Initial Architecture", merged_live)
                self.assertIn("Day 2 Queue Partitioning", merged_live)
                self.assertIn("Day 3 Checkpoint Anchor", merged_live)
                self.assertIn("Day 4 Main Branch Entry", merged_live)
                self.assertIn("Day 4 Feature Worktree Entry", merged_live)
            finally:
                _git(repo, "worktree", "remove", "--force", str(wt_path), check=False)

    def test_dormant_branch_warns_and_worktree_inherits_main_config(self) -> None:
        with tempfile.TemporaryDirectory(prefix="glr-dormant-wt-") as tmp_dir:
            base = Path(tmp_dir)
            repo = base / "repo"
            wt_path = base / "wt-config"
            repo.mkdir()

            _git(repo, "init", "-b", "main")
            _git(repo, "config", "user.name", "Ledger Test")
            _git(repo, "config", "user.email", "ledger-test@example.invalid")

            agents_dir = repo / ".agents"
            agents_dir.mkdir()
            custom_cfg = {
                "live_ledger": "logs/STATUS.md",
                "archive_dir": "logs/archive",
                "archive_prefix": "status",
                "frozen_manifest": "logs/archive/ledger_frozen.toml",
                "max_live_lines": 120,
            }
            (agents_dir / "ledger-rotate.json").write_text(
                json.dumps(custom_cfg),
                encoding="utf-8",
            )

            live = repo / "logs" / "STATUS.md"
            live.parent.mkdir(parents=True)
            live.write_text(
                "# Status\n<!-- ledger:records -->\n<!-- ledger:sentinel -->\n"
                "### 2026-01-01 - Entry 1\n- Details 1.\n\n"
                "### 2026-01-02 - Entry 2\n- Details 2.\n\n",
                encoding="utf-8",
            )
            _git(repo, "add", "logs/STATUS.md")
            _git(repo, "commit", "-m", "Base status ledger")

            # Create a dormant (non-worktree) unmerged branch.
            _git(repo, "checkout", "-b", "dormant/old-experiment")
            live.write_text(
                live.read_text(encoding="utf-8") + "### 2026-01-03 - Dormant Entry\n- Side branch.\n\n",
                encoding="utf-8",
            )
            _git(repo, "add", "logs/STATUS.md")
            _git(repo, "commit", "-m", "Dormant branch commit")
            _git(repo, "checkout", "main")

            live.write_text(
                live.read_text(encoding="utf-8") + "### 2026-01-03 - Main Entry\n- Main branch.\n\n",
                encoding="utf-8",
            )
            _git(repo, "add", "logs/STATUS.md")
            _git(repo, "commit", "-m", "Main branch commit")

            # Create linked worktree where .agents/ledger-rotate.json is untracked (exists only in main repo).
            _git(repo, "worktree", "add", "-b", "wt/inherit-cfg", str(wt_path), "HEAD")
            try:
                inherited = load_config(wt_path)
                self.assertEqual(inherited.live_ledger, "logs/STATUS.md")
                self.assertEqual(inherited.max_live_lines, 120)
                self.assertEqual(inherited.config_source, "main-repo:.agents/ledger-rotate.json")

                # Rotating through 2026-01-02 leaves Day 3 (main) absent in dormant/old-experiment,
                # succeeding with a dormant warning while wt/inherit-cfg has Day 3 in its merge-base.
                cfg = load_config(repo)
                rot = rotate_ledger(repo, cfg, through="2026-01-02", today="2026-01-10")
                self.assertEqual(rot.moved_records, 2)
                self.assertTrue(any("dormant/old-experiment" in w for w in rot.warnings))
                self.assertTrue(
                    any("git merge --no-commit dormant/old-experiment" in w for w in rot.warnings)
                )
            finally:
                _git(repo, "worktree", "remove", "--force", str(wt_path), check=False)


if __name__ == "__main__":
    unittest.main()

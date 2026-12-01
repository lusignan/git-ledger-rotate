from __future__ import annotations

import hashlib
import io
import json
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from git_ledger_rotate.archiver import rotate_ledger
from git_ledger_rotate.cli import main as cli_main
from git_ledger_rotate.config import (
    FrozenShardEntry,
    LedgerConfig,
    LedgerError,
    serialize_frozen_manifest,
)
from git_ledger_rotate.parser import parse_shard_records
from git_ledger_rotate.search import search_ledgers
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


class IntegrityAndSearchTests(unittest.TestCase):
    def test_resurrected_sealed_record_via_real_merge_union_and_fence_immunity(self) -> None:
        with tempfile.TemporaryDirectory(prefix="glr-resurrect-") as tmp_dir:
            base = Path(tmp_dir)
            repo = base / "repo"
            wt_path = base / "wt-side"
            repo.mkdir()

            cfg = LedgerConfig(max_live_lines=200)
            _git(repo, "init", "-b", "main")
            _git(repo, "config", "user.name", "Ledger Test")
            _git(repo, "config", "user.email", "ledger-test@example.invalid")

            (repo / ".gitattributes").write_text(f"{cfg.live_ledger} merge=union\n", encoding="utf-8")
            live_path = repo / cfg.live_ledger
            live_path.parent.mkdir(parents=True, exist_ok=True)
            live_path.write_text(
                "# Decision Ledger\n"
                "<!-- ledger:records -->\n"
                "<!-- ledger:sentinel -->\n"
                "### 2026-01-01 - Day 1 Archived Decision\n"
                "- Baseline service boundary.\n\n"
                "### 2026-01-02 - Day 2 Archived Decision\n"
                "- Queue partition policy.\n",
                encoding="utf-8",
            )
            _git(repo, "add", ".gitattributes", cfg.live_ledger)
            _git(repo, "commit", "-m", "Base ledger")

            _git(repo, "worktree", "add", "-b", "feat/side", str(wt_path), "HEAD")
            try:
                wt_live = wt_path / cfg.live_ledger
                wt_live.write_text(
                    wt_live.read_text(encoding="utf-8")
                    + "\n### 2026-01-03 - Day 3 Side Entry\n- Added on side branch.\n",
                    encoding="utf-8",
                )
                _git(wt_path, "add", cfg.live_ledger)
                _git(wt_path, "commit", "-m", "Side branch day 3")

                live_path.write_text(
                    live_path.read_text(encoding="utf-8")
                    + "\n### 2026-01-03 - Day 3 Main Entry\n- Added on main.\n",
                    encoding="utf-8",
                )
                _git(repo, "add", cfg.live_ledger)
                _git(repo, "commit", "-m", "Main branch day 3")

                # Force unsafe rotation past Day 2 so Day 3 Main is not in merge-base.
                rot = rotate_ledger(
                    repo,
                    cfg,
                    through="2026-01-02",
                    ignore_worktrees=True,
                    today="2026-01-10",
                )
                self.assertEqual(rot.moved_records, 2)
                _git(repo, "add", "-A")
                _git(repo, "commit", "-m", "Unsafe rotation")

                # Before merge, quoting a sealed header inside a fenced code block is NOT a resurrection.
                orig_after_rot_bytes = live_path.read_bytes()
                orig_after_rot = orig_after_rot_bytes.decode("utf-8")
                live_path.write_text(
                    orig_after_rot
                    + "### 2026-01-04 - Reference Note\n"
                    + "```markdown\n"
                    + "### 2026-01-01 - Day 1 Archived Decision\n"
                    + "```\n",
                    encoding="utf-8",
                )
                clean_rep = verify_repository(repo, cfg, check_git_head_immutability=True)
                self.assertTrue(clean_rep.ok, clean_rep.format_text())
                live_path.write_bytes(orig_after_rot_bytes)
                _git(repo, "checkout", "--", cfg.live_ledger)

                # Real git merge under merge=union resurrects Day 1 & Day 2; verify + pre-commit block it.
                _git(repo, "merge", "--no-edit", "feat/side")
                res_rep = verify_repository(repo, cfg, check_git_head_immutability=True)
                self.assertFalse(res_rep.ok)
                res_issues = [i for i in res_rep.issues if i.code == "resurrected_sealed_record"]
                self.assertEqual(len(res_issues), 2)
                self.assertIn(rot.shard_path, res_issues[0].message)
                self.assertIn("sha256=", res_issues[0].message)
                self.assertEqual(cli_main(["pre-commit", "--root", str(repo)]), 1)
            finally:
                _git(repo, "worktree", "remove", "--force", str(wt_path), check=False)

    def test_shard_date_mismatch_overlapping_dates_and_rotate_guards(self) -> None:
        with tempfile.TemporaryDirectory(prefix="glr-dates-") as tmp_dir:
            root = Path(tmp_dir)
            cfg = LedgerConfig(max_live_lines=200)
            live_path = root / cfg.live_ledger
            live_path.parent.mkdir(parents=True)

            # 1. rotate_ledger month_boundary_mismatch when an earlier out-of-order date sits behind head.
            live_path.write_text(
                "# Decisions\n<!-- ledger:records -->\n<!-- ledger:sentinel -->\n"
                "### 2026-02-05 - Feb Head\n- Body.\n\n"
                "### 2026-01-31 - Out Of Order Jan\n- Body.\n\n"
                "### 2026-03-01 - Mar Tail\n- Body.\n\n",
                encoding="utf-8",
            )
            with self.assertRaises(LedgerError) as mb_ctx:
                rotate_ledger(root, cfg, month="2026-02", today="2026-04-01")
            self.assertEqual(mb_ctx.exception.exit_code, 2)
            self.assertEqual(mb_ctx.exception.rule_id, "ledger.month_boundary_mismatch")

            # 2. rotate_ledger overlapping_shard_dates against an already-sealed shard.
            live_path.write_text(
                "# Decisions\n<!-- ledger:records -->\n<!-- ledger:sentinel -->\n"
                "### 2026-01-10 - Entry A\n- Body.\n\n"
                "### 2026-01-15 - Entry A2\n- Body.\n\n"
                "### 2026-01-20 - Entry B\n- Body.\n\n",
                encoding="utf-8",
            )
            rotate_ledger(root, cfg, through="2026-01-15", today="2026-02-01")
            # Re-insert an interior overlapping date (2026-01-12 < 2026-01-15) at head.
            live_path.write_text(
                "# Decisions\n<!-- ledger:records -->\n<!-- ledger:sentinel -->\n"
                "### 2026-01-12 - Late Backfill\n- Body.\n\n"
                "### 2026-01-18 - Mid Jan\n- Body.\n\n"
                "### 2026-01-20 - Entry B\n- Body.\n\n",
                encoding="utf-8",
            )
            with self.assertRaises(LedgerError) as ov_ctx:
                rotate_ledger(root, cfg, through="2026-01-18", today="2026-02-01")
            self.assertEqual(ov_ctx.exception.exit_code, 2)
            self.assertEqual(ov_ctx.exception.rule_id, "ledger.overlapping_shard_dates")

            # Non-monotonic earlier shard date (2026-01-01..2026-01-05) after 2026-01-10 shard.
            live_path.write_text(
                "# Decisions\n<!-- ledger:records -->\n<!-- ledger:sentinel -->\n"
                "### 2026-01-01 - Earlier Backfill\n- Body.\n\n"
                "### 2026-01-20 - Entry B\n- Body.\n\n",
                encoding="utf-8",
            )
            with self.assertRaises(LedgerError) as ord_ctx:
                rotate_ledger(root, cfg, through="2026-01-05", today="2026-02-01")
            self.assertEqual(ord_ctx.exception.exit_code, 2)
            self.assertEqual(ord_ctx.exception.rule_id, "ledger.overlapping_shard_dates")

        # 3. verify_repository detects shard_date_mismatch and overlapping_shard_dates.
        with tempfile.TemporaryDirectory(prefix="glr-verify-dates-") as tmp_dir:
            root = Path(tmp_dir)
            cfg = LedgerConfig(max_live_lines=200)
            arch_dir = root / cfg.archive_dir
            arch_dir.mkdir(parents=True)
            (root / cfg.live_ledger).write_text(
                "# Decisions\n<!-- ledger:records -->\n<!-- ledger:sentinel -->\n"
                "### 2026-04-01 - Live\n- Ok.\n",
                encoding="utf-8",
            )

            # Shard 1: filename says 2026-01, manifest says 2026-01-01..2026-01-31, actual has 2026-02-05.
            s1_rel = "docs/decisions/decisions_2026-01.md"
            s1_bytes = (
                "# Frozen Ledger Shard: decisions [2026-01-01 .. 2026-02-05]\n\n"
                "<!-- ledger:records -->\n"
                "### 2026-01-10 - Jan Rec\n- Body.\n"
                "### 2026-02-05 - Leaked Feb Rec\n- Body.\n"
            ).encode("utf-8")
            (root / s1_rel).write_bytes(s1_bytes)

            # Shard 2: interior overlap with Shard 1 (2026-02-01 < 2026-02-05).
            s2_rel = "docs/decisions/decisions_2026-02-01_to_2026-02-15.md"
            s2_bytes = (
                "# Frozen Ledger Shard: decisions [2026-02-01 .. 2026-02-15]\n\n"
                "<!-- ledger:records -->\n"
                "### 2026-02-01 - Feb Rec A\n- Body.\n"
                "### 2026-02-15 - Feb Rec B\n- Body.\n"
            ).encode("utf-8")
            (root / s2_rel).write_bytes(s2_bytes)

            entries = [
                FrozenShardEntry(
                    path=s1_rel,
                    first_date="2026-01-01",
                    last_date="2026-01-31",
                    records=2,
                    lines=7,
                    sha256=hashlib.sha256(s1_bytes).hexdigest(),
                    frozen_at="2026-03-01T00:00:00Z",
                ),
                FrozenShardEntry(
                    path=s2_rel,
                    first_date="2026-02-01",
                    last_date="2026-02-15",
                    records=2,
                    lines=7,
                    sha256=hashlib.sha256(s2_bytes).hexdigest(),
                    frozen_at="2026-03-01T00:00:00Z",
                ),
            ]
            (root / cfg.frozen_manifest).write_text(
                serialize_frozen_manifest(entries),
                encoding="utf-8",
            )
            rep = verify_repository(root, cfg)
            self.assertFalse(rep.ok)
            codes = {i.code for i in rep.issues}
            self.assertIn("shard_date_mismatch", codes)
            self.assertIn("overlapping_shard_dates", codes)

    def test_remainder_of_month_and_boundary_day_handoff(self) -> None:
        # 1. Intra-month range shard followed by remainder-of-month shard sharing boundary day cleanly.
        with tempfile.TemporaryDirectory(prefix="glr-rem-ok-") as tmp_dir:
            root = Path(tmp_dir)
            cfg = LedgerConfig(max_live_lines=200)
            live_path = root / cfg.live_ledger
            live_path.parent.mkdir(parents=True)
            live_path.write_text(
                "# Decisions\n<!-- ledger:records -->\n<!-- ledger:sentinel -->\n"
                "### 2026-11-01 - Early Nov Decision\n- Detail 1.\n\n"
                "### 2026-11-11 - Morning Nov 11 Decision\n- Detail 2.\n\n"
                "### 2026-12-02 - Dec Live Entry\n- Detail 3.\n\n",
                encoding="utf-8",
            )
            rot1 = rotate_ledger(root, cfg, through="2026-11-11", today="2026-12-01")
            self.assertEqual(rot1.shard_path, "docs/decisions/decisions_2026-11-01_to_2026-11-11.md")

            # Simulate late-merged concurrent entry on boundary day 2026-11-11 + later Nov entry.
            live_path.write_text(
                "# Decisions\n"
                f"- Frozen shard: {rot1.shard_path} "
                f"(2026-11-01.. 2026-11-11, sha256={rot1.shard_sha256[:12]}...)\n"
                "<!-- ledger:records -->\n"
                "<!-- ledger:sentinel -->\n"
                "### 2026-11-11 - Late Merged Afternoon Decision\n- Detail 2b.\n\n"
                "### 2026-11-25 - End of Month Decision\n- Detail 2c.\n\n"
                "### 2026-12-02 - Dec Live Entry\n- Detail 3.\n\n",
                encoding="utf-8",
            )
            rot2 = rotate_ledger(root, cfg, month="2026-11", today="2026-12-05")
            self.assertEqual(rot2.shard_path, "docs/decisions/decisions_2026-11.md")
            self.assertEqual(rot2.first_date, "2026-11-11")
            self.assertEqual(rot2.last_date, "2026-11-25")

            rep_ok = verify_repository(root, cfg)
            self.assertTrue(rep_ok.ok, rep_ok.format_text())
            self.assertEqual(rep_ok.checked_shards, 2)
            self.assertEqual(rep_ok.issues, ())

            # Attempting to rotate another shard with a duplicate sealed header is refused.
            live_path.write_text(
                live_path.read_text(encoding="utf-8").replace(
                    "### 2026-12-02 - Dec Live Entry",
                    "### 2026-11-25 - End of Month Decision\n- Duplicate.\n\n"
                    "### 2026-12-02 - Dec Live Entry",
                ),
                encoding="utf-8",
            )
            with self.assertRaises(LedgerError) as dup_rot_ctx:
                rotate_ledger(root, cfg, through="2026-11-25", today="2026-12-05")
            self.assertEqual(dup_rot_ctx.exception.exit_code, 2)
            self.assertEqual(dup_rot_ctx.exception.rule_id, "ledger.overlapping_shard_dates")

        # 2. span_start == prev_end with duplicated record header across the two shards fails closed.
        with tempfile.TemporaryDirectory(prefix="glr-rem-dup-") as tmp_dir:
            root = Path(tmp_dir)
            cfg = LedgerConfig(max_live_lines=200)
            (root / cfg.archive_dir).mkdir(parents=True)
            (root / cfg.live_ledger).write_text(
                "# Decisions\n<!-- ledger:records -->\n<!-- ledger:sentinel -->\n"
                "### 2026-12-02 - Live\n- Ok.\n",
                encoding="utf-8",
            )
            s1_rel = "docs/decisions/decisions_2026-11-01_to_2026-11-11.md"
            s1_bytes = (
                "# Frozen Ledger Shard: decisions [2026-11-01 .. 2026-11-11]\n\n"
                "<!-- ledger:records -->\n"
                "### 2026-11-01 - First Entry\n- Body.\n"
                "### 2026-11-11 - Shared Duplicate Header\n- Body.\n"
            ).encode("utf-8")
            (root / s1_rel).write_bytes(s1_bytes)

            s2_rel = "docs/decisions/decisions_2026-11.md"
            s2_bytes = (
                "# Frozen Ledger Shard: decisions [2026-11-11 .. 2026-11-30]\n\n"
                "<!-- ledger:records -->\n"
                "### 2026-11-11 - Shared Duplicate Header\n- Resealed duplicate.\n"
                "### 2026-11-30 - Month Tail\n- Body.\n"
            ).encode("utf-8")
            (root / s2_rel).write_bytes(s2_bytes)

            entries = [
                FrozenShardEntry(
                    path=s1_rel,
                    first_date="2026-11-01",
                    last_date="2026-11-11",
                    records=2,
                    lines=7,
                    sha256=hashlib.sha256(s1_bytes).hexdigest(),
                    frozen_at="2026-12-01T00:00:00Z",
                ),
                FrozenShardEntry(
                    path=s2_rel,
                    first_date="2026-11-11",
                    last_date="2026-11-30",
                    records=2,
                    lines=7,
                    sha256=hashlib.sha256(s2_bytes).hexdigest(),
                    frozen_at="2026-12-01T00:00:00Z",
                ),
            ]
            (root / cfg.frozen_manifest).write_text(
                serialize_frozen_manifest(entries),
                encoding="utf-8",
            )
            rep_dup = verify_repository(root, cfg)
            self.assertFalse(rep_dup.ok)
            dup_issues = [i for i in rep_dup.issues if i.code == "overlapping_shard_dates"]
            self.assertEqual(len(dup_issues), 1)
            self.assertIn("Shared Duplicate Header", dup_issues[0].message)
            self.assertIn(s1_rel, dup_issues[0].message)

        # 3. Strict interior overlap (2026-11-10 < 2026-11-11) with disjoint headers still fails closed.
        with tempfile.TemporaryDirectory(prefix="glr-rem-int-") as tmp_dir:
            root = Path(tmp_dir)
            cfg = LedgerConfig(max_live_lines=200)
            (root / cfg.archive_dir).mkdir(parents=True)
            (root / cfg.live_ledger).write_text(
                "# Decisions\n<!-- ledger:records -->\n<!-- ledger:sentinel -->\n"
                "### 2026-12-02 - Live\n- Ok.\n",
                encoding="utf-8",
            )
            s1_rel = "docs/decisions/decisions_2026-11-01_to_2026-11-11.md"
            s1_bytes = (
                "# Frozen Ledger Shard: decisions [2026-11-01 .. 2026-11-11]\n\n"
                "<!-- ledger:records -->\n"
                "### 2026-11-01 - First Entry\n- Body.\n"
                "### 2026-11-11 - Mid Month Boundary\n- Body.\n"
            ).encode("utf-8")
            (root / s1_rel).write_bytes(s1_bytes)

            s2_rel = "docs/decisions/decisions_2026-11.md"
            s2_bytes = (
                "# Frozen Ledger Shard: decisions [2026-11-10 .. 2026-11-30]\n\n"
                "<!-- ledger:records -->\n"
                "### 2026-11-10 - Interior Overlap Entry\n- Body.\n"
                "### 2026-11-30 - Month Tail\n- Body.\n"
            ).encode("utf-8")
            (root / s2_rel).write_bytes(s2_bytes)

            entries = [
                FrozenShardEntry(
                    path=s1_rel,
                    first_date="2026-11-01",
                    last_date="2026-11-11",
                    records=2,
                    lines=7,
                    sha256=hashlib.sha256(s1_bytes).hexdigest(),
                    frozen_at="2026-12-01T00:00:00Z",
                ),
                FrozenShardEntry(
                    path=s2_rel,
                    first_date="2026-11-10",
                    last_date="2026-11-30",
                    records=2,
                    lines=7,
                    sha256=hashlib.sha256(s2_bytes).hexdigest(),
                    frozen_at="2026-12-01T00:00:00Z",
                ),
            ]
            (root / cfg.frozen_manifest).write_text(
                serialize_frozen_manifest(entries),
                encoding="utf-8",
            )
            rep_int = verify_repository(root, cfg)
            self.assertFalse(rep_int.ok)
            self.assertTrue(any(i.code == "overlapping_shard_dates" for i in rep_int.issues))

    def test_pointer_sync_opt_in_vs_default_and_no_marker_shard_parsing(self) -> None:
        with tempfile.TemporaryDirectory(prefix="glr-ptrs-") as tmp_dir:
            root = Path(tmp_dir)
            cfg_default = LedgerConfig(max_live_lines=200, enforce_shard_pointers=False)
            cfg_strict = LedgerConfig(max_live_lines=200, enforce_shard_pointers=True)
            live_path = root / cfg_default.live_ledger
            live_path.parent.mkdir(parents=True)
            live_path.write_text(
                "# Decisions\n<!-- ledger:records -->\n<!-- ledger:sentinel -->\n"
                "### 2026-01-01 - Entry 1\n- Body 1.\n\n"
                "### 2026-01-02 - Entry 2\n- Body 2.\n\n",
                encoding="utf-8",
            )
            rot = rotate_ledger(root, cfg_default, through="2026-01-01", today="2026-01-10")

            # After rotation, both default and strict verify pass.
            self.assertTrue(verify_repository(root, cfg_default).ok)
            self.assertTrue(verify_repository(root, cfg_strict).ok)

            # Backticked pointer bullet is accepted under strict mode.
            live_text = live_path.read_text(encoding="utf-8")
            live_path.write_text(
                live_text.replace(
                    f"- Frozen shard: {rot.shard_path}",
                    f"- Frozen shard: `{rot.shard_path}`",
                ),
                encoding="utf-8",
            )
            self.assertTrue(verify_repository(root, cfg_strict).ok)

            # Remove sealed shard pointer and add an orphan pointer.
            live_path.write_text(
                "# Decisions\n"
                "- Frozen shard: docs/decisions/decisions_2025-12.md\n"
                "<!-- ledger:records -->\n"
                "<!-- ledger:sentinel -->\n"
                "### 2026-01-02 - Entry 2\n- Body 2.\n\n",
                encoding="utf-8",
            )
            rep_default = verify_repository(root, cfg_default)
            default_codes = {i.code for i in rep_default.issues}
            self.assertIn("unlisted_shard", default_codes)
            self.assertNotIn("missing_shard_pointer", default_codes)
            self.assertNotIn("orphan_shard_pointer", default_codes)

            rep_strict = verify_repository(root, cfg_strict)
            strict_codes = {i.code for i in rep_strict.issues}
            self.assertIn("missing_shard_pointer", strict_codes)
            self.assertIn("orphan_shard_pointer", strict_codes)

        # Verify parse_shard_records skips 5-line header and preserves exact line numbers without marker.
        cfg_nomarker = LedgerConfig(
            records_start_marker="",
            record_date_patterns=(r".*\b(20\d{2}-\d{2}-\d{2})\b",),
        )
        shard_sample = (
            "# Frozen Ledger Shard: decisions [2026-01-01 .. 2026-01-01]\n"
            "\n"
            "Archived unchanged from `docs/decisions/DECISIONS.md` (`frozen_at = 2026-02-01T00:00:00Z`).\n"
            "Immutable once sealed in `docs/decisions/ledger_frozen.toml`; append corrections.\n"
            "\n"
            "### 2026-01-01 - First Record\n"
            "- Detail line.\n"
        )
        recs = parse_shard_records(shard_sample, cfg_nomarker)
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0].iso_date, "2026-01-01")
        self.assertEqual(recs[0].start_line, 6)
        self.assertEqual(recs[0].end_line, 7)

    def test_search_chronological_filters_json_and_loud_failures(self) -> None:
        with tempfile.TemporaryDirectory(prefix="glr-search-") as tmp_dir:
            root = Path(tmp_dir)
            cfg = LedgerConfig(max_live_lines=200)
            live_path = root / cfg.live_ledger
            live_path.parent.mkdir(parents=True)
            live_path.write_text(
                "# Decisions\n<!-- ledger:records -->\n<!-- ledger:sentinel -->\n"
                "### 2026-01-05 - Memory Policy\n"
                "- Enabled Redis cache for tenant lookup.\n\n"
                "### 2026-02-10 - Queue Backpressure\n"
                "- Added retry backoff for CACHE invalidation.\n\n"
                "### 2026-03-15 - Storage Compaction\n"
                "- Tuned cache eviction threshold to 80 percent.\n\n",
                encoding="utf-8",
            )
            rot1 = rotate_ledger(root, cfg, month="2026-01", today="2026-04-01")
            rot2 = rotate_ledger(root, cfg, month="2026-02", today="2026-04-01")

            # Case-sensitive plain search spans shard 1 + live in chronological order.
            rep_plain = search_ledgers(root, cfg, pattern="cache")
            self.assertEqual(
                rep_plain.searched_files,
                (rot1.shard_path, rot2.shard_path, cfg.live_ledger),
            )
            self.assertEqual([m.file for m in rep_plain.matches], [rot1.shard_path, cfg.live_ledger])
            self.assertEqual([m.record_date for m in rep_plain.matches], ["2026-01-05", "2026-03-15"])

            # Case-insensitive search hits all 3 records chronologically.
            rep_icase = search_ledgers(root, cfg, pattern="cache", ignore_case=True)
            self.assertEqual(
                [m.record_date for m in rep_icase.matches],
                ["2026-01-05", "2026-02-10", "2026-03-15"],
            )

            # Regex + --since / --until date windowing.
            rep_re = search_ledgers(
                root,
                cfg,
                pattern=r"backoff|eviction",
                regex=True,
                since="2026-02-01",
                until="2026-02-28",
            )
            self.assertEqual(len(rep_re.matches), 1)
            self.assertEqual(rep_re.matches[0].file, rot2.shard_path)
            self.assertEqual(rep_re.matches[0].record_date, "2026-02-10")

            # CLI search with --json and plain text.
            buf_json = io.StringIO()
            with redirect_stdout(buf_json):
                rc = cli_main(
                    [
                        "search",
                        "cache",
                        "-i",
                        "--since",
                        "2026-02-01",
                        "--root",
                        str(root),
                        "--json",
                    ]
                )
            self.assertEqual(rc, 0)
            payload = json.loads(buf_json.getvalue())
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["match_count"], 2)

            buf_text = io.StringIO()
            with redirect_stdout(buf_text):
                rc_txt = cli_main(["search", "Redis", "--root", str(root)])
            self.assertEqual(rc_txt, 0)
            self.assertIn(f"{rot1.shard_path}:", buf_text.getvalue())
            self.assertIn("[2026-01-05]", buf_text.getvalue())

            # Loud failure: invalid regex (exit 2).
            with self.assertRaises(LedgerError) as re_ctx:
                search_ledgers(root, cfg, pattern="[unclosed", regex=True)
            self.assertEqual(re_ctx.exception.exit_code, 2)
            self.assertEqual(re_ctx.exception.rule_id, "ledger.invalid_search_pattern")

            # Loud failure: empty pattern (exit 2).
            with self.assertRaises(LedgerError) as emp_ctx:
                search_ledgers(root, cfg, pattern="")
            self.assertEqual(emp_ctx.exception.exit_code, 2)
            self.assertEqual(emp_ctx.exception.rule_id, "ledger.invalid_search_pattern")

            # Loud failure: since > until (exit 2).
            with self.assertRaises(LedgerError) as rng_ctx:
                search_ledgers(root, cfg, pattern="cache", since="2026-03-01", until="2026-02-01")
            self.assertEqual(rng_ctx.exception.exit_code, 2)
            self.assertEqual(rng_ctx.exception.rule_id, "ledger.invalid_date_range")

            # Loud failure: missing sealed shard on disk (exit 2) even when pattern matches live ledger.
            shard1_file = root / rot1.shard_path
            shard1_bytes = shard1_file.read_bytes()
            shard1_file.unlink()
            with self.assertRaises(LedgerError) as miss_ctx:
                search_ledgers(root, cfg, pattern="eviction")
            self.assertEqual(miss_ctx.exception.exit_code, 2)
            self.assertEqual(miss_ctx.exception.rule_id, "ledger.missing_shard")
            shard1_file.write_bytes(shard1_bytes)

            # Loud failure: corrupted manifest (exit 2).
            manifest_file = root / cfg.frozen_manifest
            manifest_file.write_text("schema_version = 99\n", encoding="utf-8")
            with self.assertRaises(LedgerError) as bad_m_ctx:
                search_ledgers(root, cfg, pattern="cache")
            self.assertEqual(bad_m_ctx.exception.exit_code, 2)
            self.assertEqual(bad_m_ctx.exception.rule_id, "ledger.invalid_manifest")


if __name__ == "__main__":
    unittest.main()

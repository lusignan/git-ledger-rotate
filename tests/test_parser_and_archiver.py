from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

from git_ledger_rotate.archiver import plan_rotation, rotate_ledger
from git_ledger_rotate.cli import main as cli_main
from git_ledger_rotate.config import (
    ENV_CONFIG_VAR,
    FrozenShardEntry,
    LedgerConfig,
    LedgerError,
    load_config,
    parse_frozen_manifest,
    parse_toml,
    serialize_frozen_manifest,
)
from git_ledger_rotate.parser import parse_ledger, split_for_rotation
from git_ledger_rotate.verify import verify_repository


class ParserAndArchiverTests(unittest.TestCase):
    def test_code_fence_immunity_date_patterns_and_byte_conservation(self) -> None:
        cfg = LedgerConfig(
            preserved_sentinels=("<!-- ledger:sentinel -->", "<!-- ledger:keep -->"),
        )
        ledger = (
            "# Architecture Ledger\r\n"
            "\r\n"
            "```markdown\r\n"
            "<!-- ledger:records -->\r\n"
            "<!-- ledger:sentinel -->\r\n"
            "### 2025-12-01 - Fake Fenced Heading\r\n"
            "```\r\n"
            "\r\n"
            "<!-- ledger:records -->\r\n"
            "<!-- ledger:sentinel -->\r\n"
            "### 2026-01-01 - First Heading Record\r\n"
            "Line with unicode: cafe\u0301 and exact CRLF.\r\n"
            "````text\r\n"
            "```\r\n"
            "### 2026-01-02 - Still Inside 4-Backtick Fence\r\n"
            "<!-- ledger:keep -->\r\n"
            "````\r\n"
            "### 2026-02-30 - Impossible Calendar Date Must Stay In Record 1\r\n"
            "<!-- ledger:keep -->\r\n"
            "\r\n"
            "2026-01-02 09:45 Timestamped record style\r\n"
            "- Body line two.\r\n"
            "\r\n"
            "Service Failover Audit (2026-01-03)\r\n"
            "- Third default pattern style.\r\n"
        )
        parsed = parse_ledger(ledger, cfg)
        self.assertTrue(parsed.has_marker)
        self.assertEqual(len(parsed.records), 3)
        self.assertEqual([r.iso_date for r in parsed.records], ["2026-01-01", "2026-01-02", "2026-01-03"])
        self.assertEqual(
            parsed.preserved_sentinels_found,
            ("<!-- ledger:sentinel -->", "<!-- ledger:keep -->"),
        )

        # Reconstructing the full ledger from ParsedLedger parts is byte-for-byte identical.
        reconstructed_all = (
            "".join(parsed.preamble_lines)
            + "".join(parsed.pre_record_lines)
            + "".join(line for rec in parsed.records for line in rec.raw_lines)
        )
        self.assertEqual(reconstructed_all, ledger)

        # Split after record 2: non-fenced <!-- ledger:keep --> extracted from moved record 1,
        # while the fenced <!-- ledger:keep --> inside the 4-backtick block stays verbatim in shard!
        split_res = split_for_rotation(parsed, 2, cfg)
        self.assertEqual(len(split_res.moved_records), 2)
        self.assertEqual(len(split_res.retained_records), 1)
        self.assertEqual(
            [s.strip() for s in split_res.extracted_sentinels],
            ["<!-- ledger:sentinel -->", "<!-- ledger:keep -->"],
        )
        shard_body = "".join(split_res.shard_record_lines)
        # Fenced sentinel inside 4-backtick block preserved in shard, non-fenced sentinel extracted out.
        self.assertEqual(shard_body.count("<!-- ledger:keep -->"), 1)
        self.assertIn("2026-02-30", shard_body)
        self.assertIn("cafe\u0301", shard_body)

    def test_repeated_rotations_preserve_sentinels_once_and_month_mode(self) -> None:
        with tempfile.TemporaryDirectory(prefix="glr-repeat-") as tmp_dir:
            root = Path(tmp_dir)
            cfg = LedgerConfig(max_live_lines=100)
            live_path = root / cfg.live_ledger
            live_path.parent.mkdir(parents=True)
            live_path.write_text(
                "# Decisions\n"
                "<!-- ledger:records -->\n"
                "### 2026-01-10 - Jan Entry A\n"
                "<!-- ledger:sentinel -->\n"
                "- Detail A.\n\n"
                "### 2026-01-20 - Jan Entry B\n"
                "- Detail B.\n\n"
                "### 2026-02-05 - Feb Entry C\n"
                "- Detail C.\n\n"
                "### 2026-03-01 - Mar Entry D\n"
                "- Detail D.\n\n",
                encoding="utf-8",
            )

            # Skipping ahead to 2026-02 while 2026-01 is still at head must refuse exit 2.
            with self.assertRaises(LedgerError) as skip_ctx:
                rotate_ledger(root, cfg, month="2026-02", today="2026-03-15")
            self.assertEqual(skip_ctx.exception.exit_code, 2)
            self.assertEqual(skip_ctx.exception.rule_id, "ledger.month_order_violation")

            # Rotate January via --month.
            res1 = rotate_ledger(
                root,
                cfg,
                month="2026-01",
                today="2026-03-15",
                now_utc="2026-03-15T12:00:00Z",
            )
            self.assertEqual(res1.shard_path, "docs/decisions/decisions_2026-01.md")
            self.assertEqual(res1.moved_records, 2)
            self.assertEqual(res1.preserved_sentinels, ("<!-- ledger:sentinel -->",))

            # Re-rotating the same month refuses overwrite.
            with self.assertRaises(LedgerError) as dup_ctx:
                rotate_ledger(root, cfg, month="2026-01", today="2026-03-15")
            self.assertEqual(dup_ctx.exception.exit_code, 2)

            # Rotate February via --through.
            res2 = rotate_ledger(
                root,
                cfg,
                through="2026-02-28",
                today="2026-03-15",
                now_utc="2026-03-15T12:05:00Z",
            )
            self.assertEqual(res2.shard_path, "docs/decisions/decisions_2026-02-05_to_2026-02-05.md")
            self.assertEqual(res2.moved_records, 1)

            # Sentinel appears exactly once in live ledger (not duplicated across rotations).
            live_after = live_path.read_text(encoding="utf-8")
            self.assertEqual(live_after.count("<!-- ledger:sentinel -->"), 1)
            self.assertEqual(live_after.count("- Frozen shard:"), 2)

            report = verify_repository(root, cfg)
            self.assertTrue(report.ok, report.format_text())
            self.assertEqual(report.checked_shards, 2)

    def test_unfinished_day_and_month_guard(self) -> None:
        with tempfile.TemporaryDirectory(prefix="glr-unfinished-") as tmp_dir:
            root = Path(tmp_dir)
            cfg = LedgerConfig()
            live_path = root / cfg.live_ledger
            live_path.parent.mkdir(parents=True)
            live_path.write_text(
                "# Decisions\n<!-- ledger:records -->\n<!-- ledger:sentinel -->\n"
                "### 2026-03-15 - Today Entry\n- Body.\n",
                encoding="utf-8",
            )

            with self.assertRaises(LedgerError) as ctx_day:
                rotate_ledger(root, cfg, through="2026-03-15", today="2026-03-15")
            self.assertEqual(ctx_day.exception.exit_code, 2)
            self.assertEqual(ctx_day.exception.rule_id, "ledger.unfinished_period")

            with self.assertRaises(LedgerError) as ctx_month:
                rotate_ledger(root, cfg, month="2026-03", today="2026-03-15")
            self.assertEqual(ctx_month.exception.exit_code, 2)
            self.assertEqual(ctx_month.exception.rule_id, "ledger.unfinished_period")

            # Plan excludes unfinished day unless allow_today=True.
            plan_default = plan_rotation(root, cfg, today="2026-03-15")
            self.assertEqual(plan_default.candidates, ())
            plan_allowed = plan_rotation(root, cfg, today="2026-03-15", allow_today=True)
            self.assertEqual(len(plan_allowed.candidates), 1)

            # allow_today=True permits rotation.
            res = rotate_ledger(root, cfg, through="2026-03-15", today="2026-03-15", allow_today=True)
            self.assertEqual(res.moved_records, 1)

    def test_atomic_rollback_on_mid_swap_failure(self) -> None:
        with tempfile.TemporaryDirectory(prefix="glr-rollback-") as tmp_dir:
            root = Path(tmp_dir)
            cfg = LedgerConfig()
            live_path = root / cfg.live_ledger
            live_path.parent.mkdir(parents=True)
            orig_live = (
                "# Decisions\n<!-- ledger:records -->\n<!-- ledger:sentinel -->\n"
                "### 2026-01-01 - Old Record\n- Body 1.\n\n"
                "### 2026-01-02 - Kept Record\n- Body 2.\n\n"
            )
            live_path.write_text(orig_live, encoding="utf-8")

            # Fail on swap #3 (live_path) after shard and manifest were swapped in.
            calls: list[Path] = []

            def failing_replace(src: Path, dst: Path) -> None:
                calls.append(dst)
                if len(calls) == 3:
                    raise OSError("Simulated I/O failure on final replace")
                os.replace(src, dst)

            with self.assertRaises(OSError):
                rotate_ledger(
                    root,
                    cfg,
                    through="2026-01-01",
                    today="2026-01-10",
                    _replace_fn=failing_replace,
                )

            # Live file untouched, newly created shard and manifest rolled back, zero .tmp files left.
            self.assertEqual(live_path.read_text(encoding="utf-8"), orig_live)
            self.assertFalse((root / cfg.frozen_manifest).exists())
            self.assertFalse((root / "docs/decisions/decisions_2026-01-01_to_2026-01-01.md").exists())
            leftover_tmps = list(root.rglob("*.tmp"))
            self.assertEqual(leftover_tmps, [])

    def test_verify_detects_all_failure_modes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="glr-verify-") as tmp_dir:
            root = Path(tmp_dir)
            cfg = LedgerConfig(max_live_lines=12)
            live_path = root / cfg.live_ledger
            live_path.parent.mkdir(parents=True)
            live_path.write_text(
                "# Decisions\n<!-- ledger:records -->\n<!-- ledger:sentinel -->\n"
                "### 2026-01-01 - Entry 1\n- Body 1.\n\n"
                "### 2026-01-02 - Entry 2\n- Body 2.\n\n",
                encoding="utf-8",
            )
            rot = rotate_ledger(root, cfg, through="2026-01-01", today="2026-01-10")
            shard_path = root / rot.shard_path
            orig_shard_bytes = shard_path.read_bytes()
            self.assertTrue(verify_repository(root, cfg).ok)

            # 1. 1-byte shard edit -> sha256_mismatch (CLI exit 1)
            shard_path.write_bytes(orig_shard_bytes + b" ")
            rep_tamper = verify_repository(root, cfg)
            self.assertFalse(rep_tamper.ok)
            self.assertTrue(any(i.code == "sha256_mismatch" for i in rep_tamper.issues))
            self.assertEqual(cli_main(["verify", "--root", str(root)]), 1)
            shard_path.write_bytes(orig_shard_bytes)

            # 2. Missing shard -> missing_shard
            shard_path.unlink()
            rep_missing = verify_repository(root, cfg)
            self.assertTrue(any(i.code == "missing_shard" for i in rep_missing.issues))
            shard_path.write_bytes(orig_shard_bytes)

            # 3. Unlisted shard file on disk -> unlisted_shard
            rogue_shard = root / "docs/decisions/decisions_2025-12.md"
            rogue_shard.write_text("# Rogue shard\n", encoding="utf-8")
            rep_unlisted = verify_repository(root, cfg)
            self.assertTrue(any(i.code == "unlisted_shard" for i in rep_unlisted.issues))
            rogue_shard.unlink()

            # 4. Unlisted shard referenced in live_ledger + missing sentinel + line_cap_exceeded
            live_path.write_text(
                "# Decisions\n"
                "- Frozen shard: docs/decisions/decisions_2025-11.md "
                "(2025-11-01.. 2025-11-30, sha256=000000000000...)\n"
                "<!-- ledger:records -->\n"
                "```markdown\n"
                "<!-- ledger:sentinel -->\n"
                "```\n"
                + "".join(f"### 2026-01-03 - Filler {i}\n- Extra line.\n" for i in range(10)),
                encoding="utf-8",
            )
            rep_multi = verify_repository(root, cfg)
            codes = {i.code for i in rep_multi.issues}
            self.assertIn("unlisted_shard", codes)
            self.assertIn("missing_sentinel", codes)
            self.assertIn("line_cap_exceeded", codes)
            cap_issue = [i for i in rep_multi.issues if i.code == "line_cap_exceeded"][0]
            self.assertIn("git-ledger-rotate --plan", cap_issue.message)

    def test_pure_stdlib_toml_codec_and_config_validation(self) -> None:
        sample_toml = (
            "# Header comment\n"
            "schema_version = 1\n"
            'title = "escaped \\"quote\\" \\n line \\t tab \\u0041"\n'
            "literal = 'raw\\path'\n"
            "enabled = true\n"
            "disabled = false\n"
            "items = [\n"
            '  "one", # inline comment\n'
            '  "two",\n'
            "]\n"
            "\n"
            "[tool.git-ledger-rotate]\n"
            "max_live_lines = 2500\n"
            'live_ledger = "docs/STATUS.md"\n'
            "\n"
            "[[shards]]\n"
            'path = "docs/decisions/decisions_2026-01.md"\n'
            "records = 12\n"
        )
        parsed = parse_toml(sample_toml)
        self.assertEqual(parsed["schema_version"], 1)
        self.assertEqual(parsed["title"], 'escaped "quote" \n line \t tab A')
        self.assertEqual(parsed["literal"], "raw\\path")
        self.assertTrue(parsed["enabled"])
        self.assertFalse(parsed["disabled"])
        self.assertEqual(parsed["items"], ["one", "two"])
        self.assertEqual(parsed["tool"]["git-ledger-rotate"]["max_live_lines"], 2500)
        self.assertEqual(parsed["shards"][0]["records"], 12)

        # Round-trip frozen manifest and cross-validate against stdlib tomllib on Python 3.11+.
        entry = FrozenShardEntry(
            path="docs/decisions/decisions_2026-01.md",
            first_date="2026-01-01",
            last_date="2026-01-31",
            records=42,
            lines=512,
            sha256="a" * 64,
            frozen_at="2026-02-01T00:00:00Z",
        )
        serialized = serialize_frozen_manifest([entry])
        self.assertEqual(parse_frozen_manifest(serialized), (entry,))

        if sys.version_info >= (3, 11):
            import tomllib

            self.assertEqual(parse_toml(sample_toml), tomllib.loads(sample_toml))
            self.assertEqual(parse_toml(serialized), tomllib.loads(serialized))
            repo_pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
            py_text = repo_pyproject.read_text(encoding="utf-8")
            self.assertEqual(parse_toml(py_text), tomllib.loads(py_text))

        # Validation guards.
        with self.assertRaises(LedgerError):
            LedgerConfig(live_ledger="../escape.md")
        with self.assertRaises(LedgerError):
            LedgerConfig(max_live_lines=0)
        with self.assertRaises(LedgerError):
            LedgerConfig(record_date_patterns=("[unclosed",))
        with self.assertRaises(LedgerError):
            LedgerConfig(archive_prefix="bad/prefix")

        # Config discovery via pyproject.toml and env var.
        with tempfile.TemporaryDirectory(prefix="glr-cfg-") as tmp_dir:
            root = Path(tmp_dir)
            (root / "pyproject.toml").write_text(
                '[project]\nname = "demo"\n\n[tool.git-ledger-rotate]\nmax_live_lines = 777\n',
                encoding="utf-8",
            )
            cfg_py = load_config(root)
            self.assertEqual(cfg_py.max_live_lines, 777)
            self.assertEqual(cfg_py.config_source, "pyproject.toml")

            custom_toml = root / "custom.toml"
            custom_toml.write_text("max_live_lines = 888\n", encoding="utf-8")
            prev = os.environ.get(ENV_CONFIG_VAR)
            os.environ[ENV_CONFIG_VAR] = str(custom_toml)
            try:
                cfg_env = load_config(root)
                self.assertEqual(cfg_env.max_live_lines, 888)
            finally:
                if prev is None:
                    os.environ.pop(ENV_CONFIG_VAR, None)
                else:
                    os.environ[ENV_CONFIG_VAR] = prev


if __name__ == "__main__":
    unittest.main()

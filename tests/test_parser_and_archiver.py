from __future__ import annotations

import csv
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from git_ledger_rotate import archiver as archiver_mod
from git_ledger_rotate.archiver import _resolve_lock_path, plan_rotation, rotate_ledger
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
from git_ledger_rotate.git_safety import check_branch_safety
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

    def test_cas_abort_on_concurrent_modification_during_scan_and_before_swap(self) -> None:
        # 1. Concurrent modification during git branch safety scan aborts before touching shard/manifest.
        with tempfile.TemporaryDirectory(prefix="glr-cas-scan-") as tmp_dir:
            root = Path(tmp_dir)
            cfg = LedgerConfig(max_live_lines=200)
            live_path = root / cfg.live_ledger
            live_path.parent.mkdir(parents=True)
            orig_live = (
                "# Decisions\n<!-- ledger:records -->\n<!-- ledger:sentinel -->\n"
                "### 2026-01-01 - Old Record\n- Body 1.\n\n"
                "### 2026-01-02 - Kept Record\n- Body 2.\n\n"
            )
            live_path.write_text(orig_live, encoding="utf-8")
            concurrent_append = "### 2026-01-03 - Concurrent Append\n- Must not be lost.\n\n"

            real_check = check_branch_safety

            def mutating_branch_check(*args: object, **kwargs: object) -> object:
                live_path.write_text(orig_live + concurrent_append, encoding="utf-8")
                return real_check(*args, **kwargs)  # type: ignore[arg-type]

            with mock.patch.object(archiver_mod, "check_branch_safety", side_effect=mutating_branch_check):
                with self.assertRaises(LedgerError) as cas_ctx:
                    rotate_ledger(root, cfg, through="2026-01-01", today="2026-01-10")

            self.assertEqual(cas_ctx.exception.exit_code, 2)
            self.assertEqual(cas_ctx.exception.rule_id, "ledger.concurrent_modification_detected")
            self.assertEqual(live_path.read_text(encoding="utf-8"), orig_live + concurrent_append)
            self.assertFalse((root / cfg.frozen_manifest).exists())
            self.assertFalse((root / "docs/decisions/decisions_2026-01-01_to_2026-01-01.md").exists())
            self.assertEqual(list(root.rglob("*.tmp")), [])

        # 2. Concurrent edit before final live_path replace aborts and rolls back shard/manifest.
        with tempfile.TemporaryDirectory(prefix="glr-cas-swap-") as tmp_dir:
            root = Path(tmp_dir)
            cfg = LedgerConfig(max_live_lines=200)
            live_path = root / cfg.live_ledger
            live_path.parent.mkdir(parents=True)
            orig_live = (
                "# Decisions\n<!-- ledger:records -->\n<!-- ledger:sentinel -->\n"
                "### 2026-01-01 - Old Record\n- Body 1.\n\n"
                "### 2026-01-02 - Kept Record\n- Body 2.\n\n"
            )
            live_path.write_text(orig_live, encoding="utf-8")
            late_append = "### 2026-01-04 - Last Microsecond Append\n- Preserved intact.\n\n"
            swap_count = 0

            def racing_replace(src: Path, dst: Path) -> None:
                nonlocal swap_count
                swap_count += 1
                os.replace(src, dst)
                if swap_count == 2:
                    # Mutate live_path right after manifest swap, immediately before live swap.
                    live_path.write_text(orig_live + late_append, encoding="utf-8")

            with self.assertRaises(LedgerError) as swap_ctx:
                rotate_ledger(
                    root,
                    cfg,
                    through="2026-01-01",
                    today="2026-01-10",
                    _replace_fn=racing_replace,
                )

            self.assertEqual(swap_ctx.exception.exit_code, 2)
            self.assertEqual(swap_ctx.exception.rule_id, "ledger.concurrent_modification_detected")
            self.assertEqual(live_path.read_text(encoding="utf-8"), orig_live + late_append)
            self.assertFalse((root / cfg.frozen_manifest).exists())
            self.assertFalse((root / "docs/decisions/decisions_2026-01-01_to_2026-01-01.md").exists())
            self.assertEqual(list(root.rglob("*.tmp")), [])

    def test_advisory_lock_serializes_concurrent_rotations(self) -> None:
        with tempfile.TemporaryDirectory(prefix="glr-flock-") as tmp_dir:
            root = Path(tmp_dir)
            cfg = LedgerConfig(max_live_lines=200)
            live_path = root / cfg.live_ledger
            live_path.parent.mkdir(parents=True)
            live_path.write_text(
                "# Decisions\n<!-- ledger:records -->\n<!-- ledger:sentinel -->\n"
                "### 2026-01-01 - Entry 1\n- Body 1.\n\n"
                "### 2026-01-02 - Entry 2\n- Body 2.\n\n"
                "### 2026-01-03 - Entry 3\n- Body 3.\n\n",
                encoding="utf-8",
            )

            # 1. Cross-process flock blocking verification on Unix platforms.
            if sys.platform != "win32":
                lock_path = _resolve_lock_path(root, live_path)
                ready_file = root / "lock_ready.flag"
                hold_sec = 0.25
                holder_code = (
                    "import fcntl, os, pathlib, time\n"
                    f"lp = pathlib.Path({str(lock_path)!r})\n"
                    "lp.parent.mkdir(parents=True, exist_ok=True)\n"
                    "fd = os.open(str(lp), os.O_CREAT | os.O_RDWR, 0o666)\n"
                    "fcntl.flock(fd, fcntl.LOCK_EX)\n"
                    f"pathlib.Path({str(ready_file)!r}).write_text('ready', encoding='utf-8')\n"
                    f"time.sleep({hold_sec})\n"
                    "fcntl.flock(fd, fcntl.LOCK_UN)\n"
                    "os.close(fd)\n"
                )
                holder = subprocess.Popen([sys.executable, "-c", holder_code])
                try:
                    deadline = time.monotonic() + 5.0
                    while not ready_file.is_file() and time.monotonic() < deadline:
                        time.sleep(0.01)
                    self.assertTrue(ready_file.is_file())
                    t0 = time.monotonic()
                    rot = rotate_ledger(root, cfg, through="2026-01-01", today="2026-01-10")
                    elapsed = time.monotonic() - t0
                    self.assertGreaterEqual(elapsed, hold_sec * 0.6)
                    self.assertEqual(rot.moved_records, 1)
                finally:
                    holder.wait(timeout=5)

            # 2. Concurrent threads competing for rotation serialize cleanly without corruption.
            outcomes: list[object] = []
            barrier = threading.Barrier(2)

            def worker() -> None:
                barrier.wait(timeout=5)
                try:
                    res = rotate_ledger(root, cfg, through="2026-01-02", today="2026-01-10")
                    outcomes.append(res)
                except LedgerError as exc:
                    outcomes.append(exc)

            t1 = threading.Thread(target=worker)
            t2 = threading.Thread(target=worker)
            t1.start()
            t2.start()
            t1.join(timeout=10)
            t2.join(timeout=10)

            self.assertEqual(len(outcomes), 2)
            successes = [o for o in outcomes if not isinstance(o, LedgerError)]
            errors = [o for o in outcomes if isinstance(o, LedgerError)]
            self.assertEqual(len(successes), 1)
            self.assertEqual(len(errors), 1)
            self.assertEqual(errors[0].rule_id, "ledger.no_matching_records")
            self.assertTrue(verify_repository(root, cfg).ok)

    def test_format_preserving_shards_jsonl_ndjson_csv_tsv_txt(self) -> None:
        # 1. JSONL: pure valid JSON lines, zero Markdown headers/pointers, .jsonl extension preserved.
        with tempfile.TemporaryDirectory(prefix="glr-jsonl-") as tmp_dir:
            root = Path(tmp_dir)
            cfg = LedgerConfig(
                live_ledger="logs/events.jsonl",
                archive_dir="logs",
                archive_prefix="events",
                frozen_manifest="logs/ledger_frozen.toml",
                max_live_lines=100,
            )
            live_path = root / cfg.live_ledger
            live_path.parent.mkdir(parents=True)
            rows = [
                {"date": "2026-01-05", "id": "e1", "msg": "boot"},
                {"timestamp": "2026-01-19T14:30:00Z", "id": "e2", "msg": "deploy"},
                {"date": "2026-02-02", "id": "e3", "msg": "steady"},
            ]
            live_path.write_text(
                "".join(json.dumps(r) + "\n" for r in rows),
                encoding="utf-8",
            )

            plan = plan_rotation(root, cfg, today="2026-02-10")
            self.assertEqual(plan.total_records, 3)
            self.assertEqual(plan.recommended_through, "2026-02-02")

            rot = rotate_ledger(root, cfg, month="2026-01", today="2026-02-10")
            self.assertEqual(rot.shard_path, "logs/events_2026-01.jsonl")
            self.assertEqual(rot.moved_records, 2)
            self.assertEqual(rot.retained_records, 1)

            shard_text = (root / rot.shard_path).read_text(encoding="utf-8")
            live_after = live_path.read_text(encoding="utf-8")
            self.assertNotIn("# Frozen Ledger Shard:", shard_text)
            self.assertNotIn("<!-- ledger:", shard_text)
            self.assertNotIn("- Frozen shard:", live_after)

            shard_parsed = [json.loads(ln) for ln in shard_text.splitlines()]
            live_parsed = [json.loads(ln) for ln in live_after.splitlines()]
            self.assertEqual(shard_parsed, rows[:2])
            self.assertEqual(live_parsed, rows[2:])
            rep = verify_repository(root, cfg)
            self.assertTrue(rep.ok, rep.format_text())

        # 2. NDJSON: preserves .ndjson extension and pure JSON lines.
        with tempfile.TemporaryDirectory(prefix="glr-ndjson-") as tmp_dir:
            root = Path(tmp_dir)
            cfg = LedgerConfig(
                live_ledger="logs/stream.ndjson",
                archive_dir="logs",
                archive_prefix="stream",
                frozen_manifest="logs/ledger_frozen.toml",
                max_live_lines=100,
            )
            live_path = root / cfg.live_ledger
            live_path.parent.mkdir(parents=True)
            live_path.write_text(
                '{"created_at": "2026-01-01T00:00:00Z", "k": 1}\n'
                '{"created_at": "2026-01-02T00:00:00Z", "k": 2}\n',
                encoding="utf-8",
            )
            rot = rotate_ledger(root, cfg, through="2026-01-01", today="2026-01-10")
            self.assertEqual(rot.shard_path, "logs/stream_2026-01-01_to_2026-01-01.ndjson")
            shard_lines = (root / rot.shard_path).read_text(encoding="utf-8").splitlines()
            self.assertEqual(
                [json.loads(ln) for ln in shard_lines],
                [{"created_at": "2026-01-01T00:00:00Z", "k": 1}],
            )
            self.assertTrue(verify_repository(root, cfg).ok)

        # 3. CSV: preserves exact header row in both frozen shard and retained live ledger, including
        #    RFC 4180 multi-line quoted cells.
        with tempfile.TemporaryDirectory(prefix="glr-csv-") as tmp_dir:
            root = Path(tmp_dir)
            cfg = LedgerConfig(
                live_ledger="metrics/runs.csv",
                archive_dir="metrics",
                archive_prefix="runs",
                frozen_manifest="metrics/ledger_frozen.toml",
                max_live_lines=100,
            )
            live_path = root / cfg.live_ledger
            live_path.parent.mkdir(parents=True)
            live_path.write_text(
                "date,service,notes\n"
                '2026-01-01,auth,"enabled pkce,\nwith rollover"\n'
                "2026-01-02,cache,tuned ttl\n"
                "2026-01-03,queue,added dlq\n",
                encoding="utf-8",
            )
            rot = rotate_ledger(root, cfg, through="2026-01-02", today="2026-01-10")
            self.assertEqual(rot.shard_path, "metrics/runs_2026-01-01_to_2026-01-02.csv")
            self.assertEqual(rot.moved_records, 2)
            self.assertEqual(rot.retained_records, 1)

            shard_text = (root / rot.shard_path).read_text(encoding="utf-8")
            live_after = live_path.read_text(encoding="utf-8")
            self.assertNotIn("# Frozen Ledger Shard:", shard_text)
            self.assertNotIn("- Frozen shard:", live_after)

            shard_rows = list(csv.reader(io.StringIO(shard_text)))
            live_rows = list(csv.reader(io.StringIO(live_after)))
            self.assertEqual(
                shard_rows,
                [
                    ["date", "service", "notes"],
                    ["2026-01-01", "auth", "enabled pkce,\nwith rollover"],
                    ["2026-01-02", "cache", "tuned ttl"],
                ],
            )
            self.assertEqual(
                live_rows,
                [
                    ["date", "service", "notes"],
                    ["2026-01-03", "queue", "added dlq"],
                ],
            )
            rep = verify_repository(root, cfg)
            self.assertTrue(rep.ok, rep.format_text())

        # 4. TSV: preserves .tsv extension and exact tab-delimited header row in shard and live file.
        with tempfile.TemporaryDirectory(prefix="glr-tsv-") as tmp_dir:
            root = Path(tmp_dir)
            cfg = LedgerConfig(
                live_ledger="metrics/audit.tsv",
                archive_dir="metrics",
                archive_prefix="audit",
                frozen_manifest="metrics/ledger_frozen.toml",
                max_live_lines=100,
            )
            live_path = root / cfg.live_ledger
            live_path.parent.mkdir(parents=True)
            live_path.write_text(
                "date\tactor\taction\n"
                "2026-01-01\talice\tinit\n"
                "2026-01-02\tbob\trotate\n",
                encoding="utf-8",
            )
            rot = rotate_ledger(root, cfg, through="2026-01-01", today="2026-01-10")
            self.assertEqual(rot.shard_path, "metrics/audit_2026-01-01_to_2026-01-01.tsv")
            shard_tsv_text = (root / rot.shard_path).read_text(encoding="utf-8")
            shard_rows = list(csv.reader(io.StringIO(shard_tsv_text), delimiter="\t"))
            live_rows = list(csv.reader(io.StringIO(live_path.read_text(encoding="utf-8")), delimiter="\t"))
            self.assertEqual(shard_rows, [["date", "actor", "action"], ["2026-01-01", "alice", "init"]])
            self.assertEqual(live_rows, [["date", "actor", "action"], ["2026-01-02", "bob", "rotate"]])
            self.assertTrue(verify_repository(root, cfg).ok)

        # 5. Plain text (.txt): preserves .txt extension and emits text/Markdown archive header.
        with tempfile.TemporaryDirectory(prefix="glr-txt-") as tmp_dir:
            root = Path(tmp_dir)
            cfg = LedgerConfig(
                live_ledger="logs/journal.txt",
                archive_dir="logs",
                archive_prefix="journal",
                frozen_manifest="logs/ledger_frozen.toml",
                max_live_lines=100,
            )
            live_path = root / cfg.live_ledger
            live_path.parent.mkdir(parents=True)
            live_path.write_text(
                "Journal\n<!-- ledger:records -->\n<!-- ledger:sentinel -->\n"
                "2026-01-01 09:00 Boot sequence\n"
                "2026-01-02 10:00 Warm check\n",
                encoding="utf-8",
            )
            rot = rotate_ledger(root, cfg, through="2026-01-01", today="2026-01-10")
            self.assertEqual(rot.shard_path, "logs/journal_2026-01-01_to_2026-01-01.txt")
            txt_shard_body = (root / rot.shard_path).read_text(encoding="utf-8")
            self.assertTrue(txt_shard_body.startswith("# Frozen Ledger Shard:"))
            self.assertTrue(verify_repository(root, cfg).ok)


if __name__ == "__main__":
    unittest.main()

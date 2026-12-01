from __future__ import annotations

import argparse
import datetime
import hashlib
import math
import statistics
import sys
import tempfile
import time
from collections.abc import Callable, Sequence
from pathlib import Path

_SRC_DIR = str(Path(__file__).resolve().parents[1] / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from git_ledger_rotate.adapters import decide_hook  # noqa: E402
from git_ledger_rotate.archiver import plan_rotation  # noqa: E402
from git_ledger_rotate.config import (  # noqa: E402
    FrozenShardEntry,
    LedgerConfig,
    serialize_frozen_manifest,
)
from git_ledger_rotate.parser import parse_ledger  # noqa: E402
from git_ledger_rotate.search import search_ledgers  # noqa: E402
from git_ledger_rotate.verify import verify_repository  # noqa: E402


def _percentile(sorted_samples: Sequence[float], pct: float) -> float:
    if not sorted_samples:
        return 0.0
    if len(sorted_samples) == 1:
        return sorted_samples[0]
    rank = (pct / 100.0) * (len(sorted_samples) - 1)
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return sorted_samples[low]
    frac = rank - low
    return sorted_samples[low] + (sorted_samples[high] - sorted_samples[low]) * frac


def _build_synthetic_ledger(target_lines: int) -> str:
    lines: list[str] = [
        "# Architecture Decision Ledger\n",
        "\n",
        "Append-only log of architecture and incident records.\n",
        "\n",
        "<!-- ledger:records -->\n",
        "<!-- ledger:sentinel -->\n",
    ]
    start_date = datetime.date(2025, 1, 1)
    rec_idx = 0
    while len(lines) < target_lines:
        rec_date = (start_date + datetime.timedelta(days=rec_idx // 3)).isoformat()
        lines.append(f"### {rec_date} - ADR-{rec_idx:04d}: Service boundary update\n")
        for item_i in range(18):
            lines.append(
                f"- Detail {item_i:02d}: deterministic append-only verification passed for batch {rec_idx}.\n"
            )
        if rec_idx % 10 == 0:
            lines.append("```markdown\n")
            lines.append("### 2025-01-01 - Fenced example heading ignored by parser\n")
            lines.append("<!-- ledger:sentinel -->\n")
            lines.append("```\n")
        lines.append("\n")
        rec_idx += 1
    return "".join(lines[:target_lines])


def _seed_benchmark_repo(root: Path, *, num_lines: int, num_shards: int) -> tuple[LedgerConfig, str, str]:
    cfg = LedgerConfig(max_live_lines=max(num_lines + 500, 12000))
    decisions_dir = root / cfg.archive_dir
    decisions_dir.mkdir(parents=True, exist_ok=True)

    entries: list[FrozenShardEntry] = []
    first_shard_rel = ""
    base_year = 2023
    for idx in range(num_shards):
        year = base_year + (idx // 12)
        month = (idx % 12) + 1
        month_tag = f"{year:04d}-{month:02d}"
        first_day = f"{month_tag}-01"
        last_day = f"{month_tag}-28"
        shard_rel = f"{cfg.archive_dir}/{cfg.archive_prefix}_{month_tag}.md"
        if idx == 0:
            first_shard_rel = shard_rel

        shard_lines_list: list[str] = [
            f"# Frozen Ledger Shard: {cfg.archive_prefix} [{first_day} .. {last_day}]\n",
            "\n",
            f"Archived unchanged from `{cfg.live_ledger}` (`frozen_at = 2026-01-01T00:00:00Z`).\n",
            f"Immutable once sealed in `{cfg.frozen_manifest}`; append corrections to `{cfg.live_ledger}`.\n",
            "\n",
            f"{cfg.records_start_marker}\n",
        ]
        for entry_i in range(40):
            day = min(28, (entry_i % 28) + 1)
            shard_lines_list.append(
                f"### {month_tag}-{day:02d} - Historical record {idx:02d}-{entry_i:02d}\n"
            )
            shard_lines_list.append(
                "- Summary: immutable historical snapshot sealed with SHA-256 verification.\n\n"
            )
        shard_text = "".join(shard_lines_list)
        shard_bytes = shard_text.encode("utf-8")
        (root / shard_rel).write_bytes(shard_bytes)
        entries.append(
            FrozenShardEntry(
                path=shard_rel,
                first_date=first_day,
                last_date=last_day,
                records=40,
                lines=len(shard_text.splitlines()),
                sha256=hashlib.sha256(shard_bytes).hexdigest(),
                frozen_at="2026-01-01T00:00:00Z",
            )
        )

    manifest_path = root / cfg.frozen_manifest
    manifest_path.write_text(serialize_frozen_manifest(entries), encoding="utf-8")

    pointer_block = "".join(
        f"- Frozen shard: {entry.path} ({entry.first_date}.. {entry.last_date}, "
        f"sha256={entry.sha256[:12]}...)\n"
        for entry in entries
    )
    base_live = _build_synthetic_ledger(num_lines)
    marker_token = f"{cfg.records_start_marker}\n"
    if marker_token in base_live:
        live_text = base_live.replace(marker_token, pointer_block + marker_token, 1)
    else:
        live_text = pointer_block + base_live
    (root / cfg.live_ledger).write_text(live_text, encoding="utf-8")
    return cfg, live_text, first_shard_rel


def _measure(fn: Callable[[], object], *, warmup: int, iterations: int) -> list[float]:
    for _ in range(warmup):
        fn()
    samples_ms: list[float] = []
    for _ in range(iterations):
        t0 = time.perf_counter()
        fn()
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        samples_ms.append(elapsed_ms)
    return sorted(samples_ms)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Benchmark git-ledger-rotate latency on a 10,000-line x 24-shard synthetic ledger."
    )
    parser.add_argument("--lines", type=int, default=10000, help="Lines in synthetic live ledger.")
    parser.add_argument("--shards", type=int, default=24, help="Number of sealed frozen shards.")
    parser.add_argument("--warmup", type=int, default=2, help="Warmup iterations per operation.")
    parser.add_argument("--iterations", type=int, default=25, help="Measured iterations per operation.")
    parser.add_argument(
        "--assert-p50-ms",
        type=float,
        default=None,
        help="Fail with exit 1 if any operation exceeds this p50 latency in ms.",
    )
    parser.add_argument(
        "--assert-p99-ms",
        type=float,
        default=None,
        help="Fail with exit 1 if any operation exceeds this p99 latency in ms.",
    )
    ns = parser.parse_args(list(argv) if argv is not None else None)

    with tempfile.TemporaryDirectory(prefix="git-ledger-rotate-bench-") as tmp_dir:
        root = Path(tmp_dir)
        cfg, live_text, first_shard_rel = _seed_benchmark_repo(
            root,
            num_lines=ns.lines,
            num_shards=ns.shards,
        )
        hook_payload = {
            "hookEventName": "PreToolUse",
            "cwd": str(root),
            "toolCall": {
                "name": "edit_file",
                "arguments": {
                    "Path": str(root / first_shard_rel),
                    "Target": "immutable",
                    "Replacement": "changed",
                },
            },
        }

        operations: list[tuple[str, Callable[[], object]]] = [
            ("parse_ledger (10k lines)", lambda: parse_ledger(live_text, cfg)),
            ("plan_rotation (10k lines)", lambda: plan_rotation(root, cfg, today="2026-06-01")),
            ("verify_repository (10k lines + 24 shards)", lambda: verify_repository(root, cfg)),
            (
                "search_ledgers (10k lines + 24 shards)",
                lambda: search_ledgers(root, cfg, pattern="ADR-0100"),
            ),
            ("decide_hook (PreToolUse shard deny)", lambda: decide_hook(hook_payload)),
        ]

        rows: list[tuple[str, int, float, float, float, float]] = []
        worst_p50 = 0.0
        worst_p99 = 0.0

        for name, fn in operations:
            samples = _measure(fn, warmup=ns.warmup, iterations=ns.iterations)
            p50 = statistics.median(samples)
            p95 = _percentile(samples, 95.0)
            p99 = _percentile(samples, 99.0)
            max_ms = samples[-1]
            worst_p50 = max(worst_p50, p50)
            worst_p99 = max(worst_p99, p99)
            rows.append((name, len(samples), p50, p95, p99, max_ms))

    sys.stdout.write(
        f"### Benchmark Results ({ns.lines} live lines x {ns.shards} frozen shards, "
        f"{ns.iterations} warm samples)\n\n"
    )
    sys.stdout.write("| Operation | Samples | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) |\n")
    sys.stdout.write("|---|---:|---:|---:|---:|---:|\n")
    for name, count, p50, p95, p99, max_ms in rows:
        sys.stdout.write(
            f"| {name} | {count} | {p50:.3f} | {p95:.3f} | {p99:.3f} | {max_ms:.3f} |\n"
        )
    sys.stdout.write("\n")

    failed = False
    if ns.assert_p50_ms is not None:
        if worst_p50 <= ns.assert_p50_ms:
            sys.stdout.write(
                f"Gate p50 <= {ns.assert_p50_ms:.2f} ms: PASS (worst p50 = {worst_p50:.3f} ms)\n"
            )
        else:
            sys.stdout.write(
                f"Gate p50 <= {ns.assert_p50_ms:.2f} ms: FAIL (worst p50 = {worst_p50:.3f} ms)\n"
            )
            failed = True

    if ns.assert_p99_ms is not None:
        if worst_p99 <= ns.assert_p99_ms:
            sys.stdout.write(
                f"Gate p99 <= {ns.assert_p99_ms:.2f} ms: PASS (worst p99 = {worst_p99:.3f} ms)\n"
            )
        else:
            sys.stdout.write(
                f"Gate p99 <= {ns.assert_p99_ms:.2f} ms: FAIL (worst p99 = {worst_p99:.3f} ms)\n"
            )
            failed = True

    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())

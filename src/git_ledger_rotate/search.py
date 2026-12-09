from __future__ import annotations

import bisect
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from git_ledger_rotate.config import (
    FrozenShardEntry,
    LedgerConfig,
    LedgerError,
    load_config,
    parse_frozen_manifest,
)
from git_ledger_rotate.parser import (
    DatedRecord,
    _is_lf_or_crlf_only,
    ledger_format,
    parse_ledger,
    parse_shard_records,
    scan_shard_headers,
    validate_iso_date,
)


@dataclass(frozen=True)
class SearchMatch:
    """A single matching line within a dated ledger record."""

    file: str
    line_number: int
    record_date: str
    match_line: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "file": self.file,
            "line_number": self.line_number,
            "record_date": self.record_date,
            "match_line": self.match_line,
        }


@dataclass(frozen=True)
class SearchReport:
    """Chronological search results across frozen shards and the live ledger."""

    pattern: str
    regex: bool
    ignore_case: bool
    since: str | None
    until: str | None
    searched_files: tuple[str, ...]
    matches: tuple[SearchMatch, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": True,
            "pattern": self.pattern,
            "regex": self.regex,
            "ignore_case": self.ignore_case,
            "since": self.since,
            "until": self.until,
            "searched_files": list(self.searched_files),
            "match_count": len(self.matches),
            "matches": [m.to_dict() for m in self.matches],
        }

    def format_text(self) -> str:
        if not self.matches:
            return ""
        return "\n".join(
            f"{m.file}:{m.line_number}:[{m.record_date}] {m.match_line}" for m in self.matches
        )


def _scan_records(
    file_rel: str,
    records: Sequence[DatedRecord],
    *,
    pattern: str,
    compiled_re: re.Pattern[str] | None,
    needle_lower: str | None,
    since: str | None,
    until: str | None,
    out_matches: list[SearchMatch],
) -> None:
    if compiled_re is not None:
        search_fn = compiled_re.search
        for rec in records:
            if since is not None and rec.iso_date < since:
                continue
            if until is not None and rec.iso_date > until:
                continue
            for offset, raw_line in enumerate(rec.raw_lines):
                line_body = raw_line.rstrip("\r\n")
                if search_fn(line_body) is not None:
                    out_matches.append(
                        SearchMatch(
                            file=file_rel,
                            line_number=rec.start_line + offset,
                            record_date=rec.iso_date,
                            match_line=line_body,
                        )
                    )
        return

    newline_safe = "\r" not in pattern and "\n" not in pattern
    if needle_lower is not None:
        if newline_safe:
            for rec in records:
                if since is not None and rec.iso_date < since:
                    continue
                if until is not None and rec.iso_date > until:
                    continue
                for offset, raw_line in enumerate(rec.raw_lines):
                    if needle_lower in raw_line.lower():
                        out_matches.append(
                            SearchMatch(
                                file=file_rel,
                                line_number=rec.start_line + offset,
                                record_date=rec.iso_date,
                                match_line=raw_line.rstrip("\r\n"),
                            )
                        )
            return
        for rec in records:
            if since is not None and rec.iso_date < since:
                continue
            if until is not None and rec.iso_date > until:
                continue
            for offset, raw_line in enumerate(rec.raw_lines):
                line_body = raw_line.rstrip("\r\n")
                if needle_lower in line_body.lower():
                    out_matches.append(
                        SearchMatch(
                            file=file_rel,
                            line_number=rec.start_line + offset,
                            record_date=rec.iso_date,
                            match_line=line_body,
                        )
                    )
        return

    if newline_safe:
        for rec in records:
            if since is not None and rec.iso_date < since:
                continue
            if until is not None and rec.iso_date > until:
                continue
            for offset, raw_line in enumerate(rec.raw_lines):
                if pattern in raw_line:
                    out_matches.append(
                        SearchMatch(
                            file=file_rel,
                            line_number=rec.start_line + offset,
                            record_date=rec.iso_date,
                            match_line=raw_line.rstrip("\r\n"),
                        )
                    )
        return

    for rec in records:
        if since is not None and rec.iso_date < since:
            continue
        if until is not None and rec.iso_date > until:
            continue
        for offset, raw_line in enumerate(rec.raw_lines):
            line_body = raw_line.rstrip("\r\n")
            if pattern in line_body:
                out_matches.append(
                    SearchMatch(
                        file=file_rel,
                        line_number=rec.start_line + offset,
                        record_date=rec.iso_date,
                        match_line=line_body,
                    )
                )


def _scan_literal_fast(
    file_rel: str,
    text: str,
    cfg: LedgerConfig,
    *,
    is_shard: bool,
    pattern: str,
    needle_lower: str | None,
    since: str | None,
    until: str | None,
    valid_date_cache: dict[str, bool],
    out_matches: list[SearchMatch],
) -> bool:
    """Fast-path literal search using C-speed str.find + header-only prefix scan.

    Returns True if handled, False to fall back to full record parsing.
    """
    if "\r" in pattern or "\n" in pattern:
        return False
    if ledger_format(cfg.live_ledger) in ("csv", "tsv"):
        return False
    if is_shard and not cfg.records_start_marker and text.startswith("# Frozen Ledger Shard: "):
        return False
    if not _is_lf_or_crlf_only(text):
        return False

    if needle_lower is not None:
        if not text.isascii():
            return False
        haystack = text.lower()
        needle = needle_lower
    else:
        haystack = text
        needle = pattern

    pos = haystack.find(needle, 0)
    if pos == -1:
        return True

    text_len = len(text)
    find_fn = haystack.find
    rfind_nl = text.rfind
    find_nl = text.find
    count_nl = text.count
    has_cr = "\r" in text
    hit_lines: list[tuple[int, str]] = []
    prev_pos = 0
    cur_line = 0
    last_line_end = 0

    while pos != -1:
        line_start = rfind_nl("\n", 0, pos) + 1
        line_end = find_nl("\n", pos)
        if line_end == -1:
            line_end = text_len
        cur_line += count_nl("\n", prev_pos, line_start)
        prev_pos = line_start
        line_body = text[line_start:line_end]
        if has_cr and line_body.endswith("\r"):
            line_body = line_body[:-1]
        hit_lines.append((cur_line + 1, line_body))
        last_line_end = line_end
        if line_end >= text_len:
            break
        pos = find_fn(needle, line_end + 1)

    headers = scan_shard_headers(text[:last_line_end], cfg, valid_date_cache)
    if not headers:
        return True

    header_lines = [ln for ln, _iso_date, _hdr in headers]
    bisect_right = bisect.bisect_right
    for line_no, line_body in hit_lines:
        rec_idx = bisect_right(header_lines, line_no) - 1
        if rec_idx < 0:
            continue
        rec_date = headers[rec_idx][1]
        if since is not None and rec_date < since:
            continue
        if until is not None and rec_date > until:
            continue
        out_matches.append(
            SearchMatch(
                file=file_rel,
                line_number=line_no,
                record_date=rec_date,
                match_line=line_body,
            )
        )
    return True


def search_ledgers(
    root: Path,
    cfg: LedgerConfig | None = None,
    *,
    pattern: str,
    regex: bool = False,
    ignore_case: bool = False,
    since: str | None = None,
    until: str | None = None,
) -> SearchReport:
    """Search dated records chronologically across sealed shards and the live ledger."""
    if not isinstance(pattern, str) or not pattern:
        raise LedgerError(
            "Search pattern must be a non-empty string.",
            exit_code=2,
            rule_id="ledger.invalid_search_pattern",
        )

    valid_since = validate_iso_date(since, flag_name="--since") if since is not None else None
    valid_until = validate_iso_date(until, flag_name="--until") if until is not None else None
    if valid_since is not None and valid_until is not None and valid_since > valid_until:
        raise LedgerError(
            f"Invalid date range: --since {valid_since} is after --until {valid_until}.",
            exit_code=2,
            rule_id="ledger.invalid_date_range",
        )

    compiled_re: re.Pattern[str] | None = None
    if regex:
        flags = re.IGNORECASE if ignore_case else 0
        try:
            compiled_re = re.compile(pattern, flags)
        except re.error as exc:
            raise LedgerError(
                f"Invalid regular expression {pattern!r}: {exc}",
                exit_code=2,
                rule_id="ledger.invalid_search_pattern",
            ) from exc

    effective_cfg = cfg if cfg is not None else load_config(root)

    manifest_path = root / effective_cfg.frozen_manifest
    manifest_entries: tuple[FrozenShardEntry, ...] = ()
    if manifest_path.is_file():
        try:
            manifest_text = manifest_path.read_text(encoding="utf-8")
            manifest_entries = parse_frozen_manifest(manifest_text)
        except LedgerError:
            raise
        except (OSError, UnicodeDecodeError) as exc:
            raise LedgerError(
                f"Failed to read frozen manifest '{effective_cfg.frozen_manifest}': {exc}",
                exit_code=2,
                rule_id="ledger.invalid_manifest",
            ) from exc

    seen_paths: set[str] = set()
    for entry in manifest_entries:
        if entry.path in seen_paths:
            raise LedgerError(
                f"Duplicate shard entry in '{effective_cfg.frozen_manifest}': {entry.path}",
                exit_code=2,
                rule_id="ledger.invalid_manifest",
            )
        seen_paths.add(entry.path)

    ordered_shards = sorted(
        enumerate(manifest_entries),
        key=lambda pair: (pair[1].first_date, pair[1].last_date, pair[0]),
    )

    shard_payloads: list[tuple[FrozenShardEntry, str]] = []
    for _idx, entry in ordered_shards:
        shard_file = root / entry.path
        if not shard_file.is_file():
            raise LedgerError(
                f"Sealed shard listed in '{effective_cfg.frozen_manifest}' is missing on disk: "
                f"{entry.path}",
                exit_code=2,
                rule_id="ledger.missing_shard",
            )
        try:
            shard_text = shard_file.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise LedgerError(
                f"Failed to read sealed shard '{entry.path}': {exc}",
                exit_code=2,
                rule_id="ledger.missing_shard",
            ) from exc
        shard_payloads.append((entry, shard_text))

    live_path = root / effective_cfg.live_ledger
    if not live_path.is_file():
        raise LedgerError(
            f"Live ledger file does not exist: {effective_cfg.live_ledger}",
            exit_code=2,
            rule_id="ledger.missing_live_ledger",
        )
    try:
        live_text = live_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise LedgerError(
            f"Failed to read live ledger '{effective_cfg.live_ledger}': {exc}",
            exit_code=2,
            rule_id="ledger.missing_live_ledger",
        ) from exc

    needle_lower = pattern.lower() if (not regex and ignore_case) else None
    searched_files: list[str] = [entry.path for entry, _text in shard_payloads]
    searched_files.append(effective_cfg.live_ledger)
    matches: list[SearchMatch] = []
    valid_date_cache: dict[str, bool] = {}

    for entry, shard_text in shard_payloads:
        if not regex:
            if _scan_literal_fast(
                entry.path,
                shard_text,
                effective_cfg,
                is_shard=True,
                pattern=pattern,
                needle_lower=needle_lower,
                since=valid_since,
                until=valid_until,
                valid_date_cache=valid_date_cache,
                out_matches=matches,
            ):
                continue
            if needle_lower is not None:
                if needle_lower not in shard_text.lower():
                    continue
            elif pattern not in shard_text:
                continue
        shard_records = parse_shard_records(shard_text, effective_cfg)
        _scan_records(
            entry.path,
            shard_records,
            pattern=pattern,
            compiled_re=compiled_re,
            needle_lower=needle_lower,
            since=valid_since,
            until=valid_until,
            out_matches=matches,
        )

    handled_live = False
    if not regex:
        handled_live = _scan_literal_fast(
            effective_cfg.live_ledger,
            live_text,
            effective_cfg,
            is_shard=False,
            pattern=pattern,
            needle_lower=needle_lower,
            since=valid_since,
            until=valid_until,
            valid_date_cache=valid_date_cache,
            out_matches=matches,
        )
    if not handled_live:
        should_scan_live = True
        if not regex:
            if needle_lower is not None:
                should_scan_live = needle_lower in live_text.lower()
            else:
                should_scan_live = pattern in live_text
        if should_scan_live:
            live_records = parse_ledger(live_text, effective_cfg).records
            _scan_records(
                effective_cfg.live_ledger,
                live_records,
                pattern=pattern,
                compiled_re=compiled_re,
                needle_lower=needle_lower,
                since=valid_since,
                until=valid_until,
                out_matches=matches,
            )

    return SearchReport(
        pattern=pattern,
        regex=regex,
        ignore_case=ignore_case,
        since=valid_since,
        until=valid_until,
        searched_files=tuple(searched_files),
        matches=tuple(matches),
    )

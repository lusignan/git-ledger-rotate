from __future__ import annotations

import csv
import datetime
import functools
import hashlib
import io
import json
import re
import sys
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import NamedTuple

from git_ledger_rotate.config import (
    DEFAULT_RECORD_DATE_PATTERNS,
    LedgerConfig,
    LedgerError,
    is_valid_iso_date,
)

_ISO_DATE_EXACT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_ISO_DATE_LEADING_RE = re.compile(r"^\s*(\d{4}-\d{2}-\d{2})(?:$|[\sT])")
_ISO_DATE_SEARCH_RE = re.compile(r"\b(\d{4}-\d{2}-\d{2})\b")
_ISO_MONTH_EXACT_RE = re.compile(r"^\d{4}-\d{2}$")
_UID_MARKER_RE = re.compile(
    r"<!--\s*ledger-uid(?:-(start|end))?\s*:\s*([A-Za-z0-9._-]+)\s*-->"
)
_UID_VALUE_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_CONFLICT_MARKER_RE = re.compile(r"^(?:<{7}(?: |$)|={7}$|>{7}(?: |$))", re.MULTILINE)
_POINTER_BULLET_LINE_RE = re.compile(r"^\s*-\s+Frozen shard:\s+")

_STRUCTURED_JSONL_EXTS = frozenset({".jsonl", ".ndjson"})
_STRUCTURED_CSV_EXTS = frozenset({".csv"})
_STRUCTURED_TSV_EXTS = frozenset({".tsv"})
_JSONL_DATE_KEYS: tuple[str, ...] = (
    "date",
    "timestamp",
    "ts",
    "created_at",
    "time",
    "datetime",
    "day",
    "at",
    "recorded_at",
    "occurred_at",
)
_SINGLETON_FIELD_KEYS = frozenset(
    {
        "id",
        "uid",
        "date",
        "timestamp",
        "author",
        "owner",
        "status",
        "decision",
        "summary",
        "title",
        "context",
        "rationale",
        "outcome",
        "verdict",
        "result",
        "impact",
        "scope",
        "branch",
        "commit",
        "pr",
        "ticket",
        "issue",
        "component",
        "service",
        "severity",
        "priority",
        "category",
        "type",
        "reason",
    }
)
_SUBHEADING_RE = re.compile(r"^(#{4,6})[^\S\r\n]+([^\r\n]+)", re.MULTILINE)
_SUBHEADING_PREFILTER_RE = re.compile(r"####")
_UID_PREFILTER_RE = re.compile(r"<!--\s*ledger-uid")
_BOLD_FIELD_RE = re.compile(
    r"^(?:[-*][^\S\r\n]+)?\*\*(?:(?P<boldkey1>[A-Za-z][A-Za-z0-9 _/-]{0,40}?):\*\*|"
    r"(?P<boldkey2>[A-Za-z][A-Za-z0-9 _/-]{0,40}?)\*\*[^\S\r\n]*:)(?:[^\S\r\n]|$)",
    re.MULTILINE,
)
_PLAIN_LINE_RE = re.compile(r"^(?:[-*][ \t]+)?([A-Za-z][A-Za-z0-9_-]{1,30}):[ \t]+\S")
if sys.version_info >= (3, 11):
    _PLAIN_LINE_NL_RE = re.compile(
        r"\n(?>(?:[-*][ \t]++)?([A-Za-z][A-Za-z0-9_-]{1,30}+)):[ \t]++\S"
    )
    _PLAIN_LINE_NL_FAST_RE = re.compile(
        r"\n(?>(?:[-*][ \t]++)?[A-Za-z][A-Za-z0-9_-]{1,30}+):[ \t]++\S"
    )
else:
    _PLAIN_LINE_NL_RE = re.compile(
        r"\n(?:[-*][ \t]+)?([A-Za-z][A-Za-z0-9_-]{1,30}):[ \t]+\S"
    )
    _PLAIN_LINE_NL_FAST_RE = _PLAIN_LINE_NL_RE
_TRIPLE_BACKTICK_RE = re.compile(r"```")
_BOUNDED_ISO_DATE_CACHE: dict[str, bool] = {}
_BOUNDED_ISO_DATE_CACHE_LIMIT = 4096


def ledger_extension(path: str) -> str:
    """Return normalized lowercase file extension for a ledger path (defaulting to .md)."""
    suffix = PurePosixPath(path.replace("\\", "/")).suffix.lower()
    return suffix if suffix else ".md"


def ledger_format(path: str) -> str:
    """Classify a ledger path into 'jsonl', 'csv', 'tsv', 'text', or 'markdown'."""
    ext = ledger_extension(path)
    if ext in _STRUCTURED_JSONL_EXTS:
        return "jsonl"
    if ext in _STRUCTURED_CSV_EXTS:
        return "csv"
    if ext in _STRUCTURED_TSV_EXTS:
        return "tsv"
    if ext == ".txt":
        return "text"
    return "markdown"


def format_uid_marker(uid: str, *, role: str | None = None) -> str:
    """Format an HTML comment UID marker for a Markdown ledger record."""
    clean = uid.strip()
    if not clean or not _UID_VALUE_RE.match(clean):
        raise LedgerError(
            f"Invalid ledger record UID {uid!r}; expected [A-Za-z0-9._-]+.",
            exit_code=2,
            rule_id="ledger.invalid_uid",
        )
    if role is None:
        return f"<!-- ledger-uid: {clean} -->"
    if role in ("start", "end"):
        return f"<!-- ledger-uid-{role}: {clean} -->"
    raise LedgerError(
        f"Invalid UID marker role {role!r}; expected None, 'start', or 'end'.",
        exit_code=2,
        rule_id="ledger.invalid_uid",
    )


def extract_record_uids(lines: Sequence[str]) -> tuple[str, ...]:
    """Extract unique non-fenced ledger UIDs in order of first appearance from record lines."""
    found: list[str] = []
    seen: set[str] = set()
    fence_len = 0
    for line in lines:
        fence_len, is_fenced = update_fence_state(line, fence_len)
        if is_fenced or "ledger-uid" not in line:
            continue
        for match in _UID_MARKER_RE.finditer(line):
            uid = match.group(2)
            if uid not in seen:
                seen.add(uid)
                found.append(uid)
    return tuple(found)


def stamp_record_uid(record_text: str, uid: str | None = None) -> str:
    """Append a closing ledger-uid trailer to a Markdown record if none is already present."""
    raw_lines = record_text.splitlines(keepends=True)
    if not raw_lines:
        return record_text
    if extract_record_uids(raw_lines):
        return record_text

    effective_uid = uid if uid is not None else f"rec-{uuid.uuid4().hex[:12]}"
    marker_str = format_uid_marker(effective_uid)
    eol = "\r\n" if "\r\n" in record_text else "\n"

    trailing_blank_start = len(raw_lines)
    while trailing_blank_start > 0 and not raw_lines[trailing_blank_start - 1].strip():
        trailing_blank_start -= 1

    body = list(raw_lines[:trailing_blank_start])
    trailing = list(raw_lines[trailing_blank_start:])
    if body and not (body[-1].endswith("\n") or body[-1].endswith("\r")):
        body[-1] = f"{body[-1]}{eol}"
    body.append(f"{marker_str}{eol}")
    return "".join(body) + "".join(trailing)


def stamp_ledger_uids(
    text: str,
    cfg: LedgerConfig,
    *,
    uid_fn: Callable[[DatedRecord, int], str] | None = None,
) -> str:
    """Idempotently stamp unstamped Markdown records in a ledger with unique ledger-uid trailers."""
    if ledger_format(cfg.live_ledger) in ("jsonl", "csv", "tsv"):
        return text
    parsed = parse_ledger(text, cfg)
    if not parsed.records:
        return text

    used_uids: set[str] = set()
    for rec in parsed.records:
        used_uids.update(extract_record_uids(rec.raw_lines))

    out_parts: list[str] = [*parsed.preamble_lines, *parsed.pre_record_lines]
    for idx, rec in enumerate(parsed.records):
        rec_text = "".join(rec.raw_lines)
        if extract_record_uids(rec.raw_lines):
            out_parts.append(rec_text)
            continue
        if uid_fn is not None:
            candidate = uid_fn(rec, idx)
        else:
            digest = hashlib.sha256(f"{idx}:{rec_text}".encode("utf-8")).hexdigest()[:12]
            candidate = f"rec-{digest}"
        final_uid = candidate
        suffix = 1
        while final_uid in used_uids:
            final_uid = f"{candidate}-{suffix}"
            suffix += 1
        used_uids.add(final_uid)
        out_parts.append(stamp_record_uid(rec_text, uid=final_uid))
    return "".join(out_parts)


class DatedRecord(NamedTuple):
    """A contiguous block of lines belonging to a single dated ledger record."""

    start_line: int
    end_line: int
    iso_date: str
    raw_lines: tuple[str, ...]


@dataclass(frozen=True)
class ParsedLedger:
    """Lossless partition of a Markdown ledger into preamble, pre-record lines, and dated records."""

    preamble_lines: tuple[str, ...]
    pre_record_lines: tuple[str, ...]
    records: tuple[DatedRecord, ...]
    has_marker: bool
    preserved_sentinels_found: tuple[str, ...]


@dataclass(frozen=True)
class SplitResult:
    """Validated split of a ParsedLedger into archived shard lines and live retained lines."""

    moved_records: tuple[DatedRecord, ...]
    retained_records: tuple[DatedRecord, ...]
    shard_record_lines: tuple[str, ...]
    extracted_sentinels: tuple[str, ...]
    live_pre_record_lines: tuple[str, ...]
    live_retained_lines: tuple[str, ...]
    first_retained_header_line: str | None


def update_fence_state(line: str, fence_len: int) -> tuple[int, bool]:
    """Update CommonMark backtick fence state for one line.

    Returns (new_fence_len, is_fenced_line) where is_fenced_line is True if the
    line itself is a fence delimiter or falls inside an open fenced code block.
    """
    if "`" in line:
        stripped_leading = line.lstrip(" ")
        leading_spaces = len(line) - len(stripped_leading)
        if leading_spaces <= 3 and stripped_leading.startswith("```"):
            tick_count = len(stripped_leading) - len(stripped_leading.lstrip("`"))
            if fence_len == 0:
                return tick_count, True
            if tick_count >= fence_len:
                remainder = stripped_leading[tick_count:].strip()
                if not remainder:
                    return 0, True
    return fence_len, fence_len > 0


def validate_iso_date(value: str, *, flag_name: str = "--through") -> str:
    """Validate a strict YYYY-MM-DD calendar date string."""
    if not _ISO_DATE_EXACT_RE.match(value):
        raise LedgerError(
            f"Invalid {flag_name} date {value!r}; expected YYYY-MM-DD.",
            exit_code=2,
            rule_id="ledger.invalid_date",
        )
    try:
        datetime.date.fromisoformat(value)
    except ValueError as exc:
        raise LedgerError(
            f"Invalid calendar date for {flag_name}: {value!r}.",
            exit_code=2,
            rule_id="ledger.invalid_date",
        ) from exc
    return value


def validate_iso_month(value: str, *, flag_name: str = "--month") -> str:
    """Validate a strict YYYY-MM calendar month string."""
    if not _ISO_MONTH_EXACT_RE.match(value):
        raise LedgerError(
            f"Invalid {flag_name} month {value!r}; expected YYYY-MM.",
            exit_code=2,
            rule_id="ledger.invalid_month",
        )
    month_num = int(value[5:7])
    if month_num < 1 or month_num > 12:
        raise LedgerError(
            f"Invalid calendar month for {flag_name}: {value!r}.",
            exit_code=2,
            rule_id="ledger.invalid_month",
        )
    return value


def get_today_local(today: str | None = None) -> str:
    """Return today's local YYYY-MM-DD date string (or validate an override)."""
    if today is not None:
        return validate_iso_date(today, flag_name="today")
    return datetime.date.today().isoformat()


def check_unfinished_period(
    *,
    through: str | None,
    month: str | None,
    moved_records: Sequence[DatedRecord],
    today_local: str,
    allow_today: bool,
) -> None:
    """Refuse rotating today or any unfinished calendar period unless allow_today is True."""
    if allow_today:
        return
    if through is not None and through >= today_local:
        raise LedgerError(
            f"Refusing to rotate unfinished day --through {through} (today is {today_local}). "
            "Pass --allow-today only if you are certain no further entries will be appended today.",
            exit_code=2,
            rule_id="ledger.unfinished_period",
        )
    if month is not None and month >= today_local[:7]:
        raise LedgerError(
            f"Refusing to rotate unfinished month --month {month} (current month is {today_local[:7]}). "
            "Use --through YYYY-MM-DD for finished days or pass --allow-today.",
            exit_code=2,
            rule_id="ledger.unfinished_period",
        )
    for rec in moved_records:
        if rec.iso_date >= today_local:
            raise LedgerError(
                f"Refusing to archive record dated {rec.iso_date} (line {rec.start_line}) because "
                f"today is {today_local}. Pass --allow-today to override.",
                exit_code=2,
                rule_id="ledger.unfinished_period",
            )


def _match_record_date(
    line_body: str,
    compiled_patterns: tuple[re.Pattern[str], ...],
    valid_date_cache: dict[str, bool],
) -> str | None:
    for pattern in compiled_patterns:
        match = pattern.search(line_body)
        if match is None:
            continue
        candidate: str | None = None
        for grp in match.groups():
            if grp is not None and _ISO_DATE_EXACT_RE.match(grp):
                candidate = grp
                break
        if candidate is None:
            fallback = _ISO_DATE_SEARCH_RE.search(match.group(0))
            if fallback is not None:
                candidate = fallback.group(1)
        if candidate is None:
            continue
        is_valid = valid_date_cache.get(candidate)
        if is_valid is None:
            try:
                datetime.date.fromisoformat(candidate)
                is_valid = True
            except ValueError:
                is_valid = False
            valid_date_cache[candidate] = is_valid
        if is_valid:
            return candidate
    return None


def _sparse_candidate_lines(
    text: str,
    needles: tuple[str, ...],
    *,
    include_iso_20_dates: bool,
) -> list[int]:
    """Collect sorted unique 0-based line indices that match any needle or 20XX-XX-XX date pattern."""
    find = text.find
    text_len = len(text)
    positions: list[int] = []
    for needle in needles:
        step = len(needle)
        pos = find(needle, 0)
        while pos != -1:
            positions.append(pos)
            pos = find(needle, pos + step)

    if include_iso_20_dates:
        pos = find("20", 0)
        while pos != -1:
            if pos + 9 < text_len and text[pos + 4] == "-" and text[pos + 7] == "-":
                positions.append(pos)
            pos = find("20", pos + 2)

    if not positions:
        return []
    positions.sort()
    count_nl = text.count
    prev = 0
    cur_line = 0
    last_line = -1
    indices: list[int] = []
    for pos in positions:
        cur_line += count_nl("\n", prev, pos)
        prev = pos
        if cur_line != last_line:
            last_line = cur_line
            indices.append(cur_line)
    return indices


def _validate_cached_iso_date(candidate: str, valid_date_cache: dict[str, bool]) -> str | None:
    is_valid = valid_date_cache.get(candidate)
    if is_valid is None:
        try:
            datetime.date.fromisoformat(candidate)
            is_valid = True
        except ValueError:
            is_valid = False
        valid_date_cache[candidate] = is_valid
    return candidate if is_valid else None


def _extract_iso_date_from_value(
    value: str,
    valid_date_cache: dict[str, bool],
    *,
    leading_only: bool = False,
) -> str | None:
    lead = _ISO_DATE_LEADING_RE.match(value)
    if lead is not None:
        validated = _validate_cached_iso_date(lead.group(1), valid_date_cache)
        if validated is not None:
            return validated
    if leading_only:
        return None
    for match in _ISO_DATE_SEARCH_RE.finditer(value):
        validated = _validate_cached_iso_date(match.group(1), valid_date_cache)
        if validated is not None:
            return validated
    return None


def _extract_jsonl_record_date(
    line_body: str,
    cfg: LedgerConfig,
    valid_date_cache: dict[str, bool],
    *,
    use_custom_patterns: bool,
) -> str | None:
    if use_custom_patterns:
        matched = _match_record_date(line_body, cfg.compiled_patterns, valid_date_cache)
        if matched is not None:
            return matched
    try:
        parsed_obj = json.loads(line_body)
    except ValueError:
        if not use_custom_patterns:
            return _match_record_date(line_body, cfg.compiled_patterns, valid_date_cache)
        return None

    if isinstance(parsed_obj, dict):
        for key in _JSONL_DATE_KEYS:
            val = parsed_obj.get(key)
            if isinstance(val, str):
                found = _extract_iso_date_from_value(val, valid_date_cache)
                if found is not None:
                    return found
        for val in parsed_obj.values():
            if isinstance(val, str):
                found = _extract_iso_date_from_value(val, valid_date_cache, leading_only=True)
                if found is not None:
                    return found
        for val in parsed_obj.values():
            if isinstance(val, str):
                found = _extract_iso_date_from_value(val, valid_date_cache)
                if found is not None:
                    return found
    elif isinstance(parsed_obj, list):
        for elem in parsed_obj:
            if isinstance(elem, str):
                found = _extract_iso_date_from_value(elem, valid_date_cache, leading_only=True)
                if found is not None:
                    return found
        for elem in parsed_obj:
            if isinstance(elem, str):
                found = _extract_iso_date_from_value(elem, valid_date_cache)
                if found is not None:
                    return found
    return None


def _parse_jsonl_ledger(text: str, cfg: LedgerConfig) -> ParsedLedger:
    raw_lines = text.splitlines(keepends=True)
    if not raw_lines:
        return ParsedLedger((), (), (), False, ())

    use_custom_patterns = cfg.record_date_patterns != DEFAULT_RECORD_DATE_PATTERNS
    valid_date_cache: dict[str, bool] = {}
    record_starts: list[tuple[int, str]] = []
    for idx, line in enumerate(raw_lines):
        stripped = line.strip()
        if not stripped:
            continue
        iso_date = _extract_jsonl_record_date(
            line.rstrip("\r\n"),
            cfg,
            valid_date_cache,
            use_custom_patterns=use_custom_patterns,
        )
        if iso_date is not None:
            record_starts.append((idx, iso_date))

    total_lines = len(raw_lines)
    n_starts = len(record_starts)
    records = tuple(
        DatedRecord(
            start_idx + 1,
            record_starts[rec_i + 1][0] if rec_i + 1 < n_starts else total_lines,
            iso_date,
            tuple(
                raw_lines[
                    start_idx : (
                        record_starts[rec_i + 1][0] if rec_i + 1 < n_starts else total_lines
                    )
                ]
            ),
        )
        for rec_i, (start_idx, iso_date) in enumerate(record_starts)
    )
    if record_starts:
        first_rec_idx = record_starts[0][0]
        return ParsedLedger(
            preamble_lines=tuple(raw_lines[:first_rec_idx]),
            pre_record_lines=(),
            records=records,
            has_marker=False,
            preserved_sentinels_found=(),
        )
    return ParsedLedger(tuple(raw_lines), (), (), False, ())


def _parse_delimited_ledger(text: str, cfg: LedgerConfig, *, delimiter: str) -> ParsedLedger:
    raw_lines = text.splitlines(keepends=True)
    if not raw_lines:
        return ParsedLedger((), (), (), False, ())

    logical_rows: list[tuple[int, int, list[str]]] = []
    reader = csv.reader(iter(raw_lines), delimiter=delimiter)
    prev_line = 0
    try:
        for cells in reader:
            cur_line = reader.line_num
            if cur_line > prev_line:
                logical_rows.append((prev_line, cur_line, cells))
                prev_line = cur_line
    except csv.Error:
        logical_rows = [
            (idx, idx + 1, raw_lines[idx].rstrip("\r\n").split(delimiter))
            for idx in range(len(raw_lines))
        ]
        prev_line = len(raw_lines)
    if prev_line < len(raw_lines):
        logical_rows.append((prev_line, len(raw_lines), []))

    use_custom_patterns = cfg.record_date_patterns != DEFAULT_RECORD_DATE_PATTERNS
    valid_date_cache: dict[str, bool] = {}
    record_starts: list[tuple[int, str]] = []
    for row_start, _row_end, cells in logical_rows:
        if not any(cell.strip() for cell in cells):
            continue
        iso_date: str | None = None
        if use_custom_patterns:
            iso_date = _match_record_date(
                raw_lines[row_start].rstrip("\r\n"),
                cfg.compiled_patterns,
                valid_date_cache,
            )
        if iso_date is None:
            for cell in cells:
                iso_date = _extract_iso_date_from_value(cell, valid_date_cache, leading_only=True)
                if iso_date is not None:
                    break
        if iso_date is None:
            for cell in cells:
                iso_date = _extract_iso_date_from_value(cell, valid_date_cache)
                if iso_date is not None:
                    break
        if iso_date is not None:
            record_starts.append((row_start, iso_date))

    total_lines = len(raw_lines)
    n_starts = len(record_starts)
    records = tuple(
        DatedRecord(
            start_idx + 1,
            record_starts[rec_i + 1][0] if rec_i + 1 < n_starts else total_lines,
            iso_date,
            tuple(
                raw_lines[
                    start_idx : (
                        record_starts[rec_i + 1][0] if rec_i + 1 < n_starts else total_lines
                    )
                ]
            ),
        )
        for rec_i, (start_idx, iso_date) in enumerate(record_starts)
    )
    if record_starts:
        first_rec_idx = record_starts[0][0]
        return ParsedLedger(
            preamble_lines=tuple(raw_lines[:first_rec_idx]),
            pre_record_lines=(),
            records=records,
            has_marker=False,
            preserved_sentinels_found=(),
        )
    return ParsedLedger(tuple(raw_lines), (), (), False, ())


def parse_ledger(text: str, cfg: LedgerConfig) -> ParsedLedger:
    """Parse ledger text losslessly into preamble, pre-record lines, and dated records."""
    fmt = ledger_format(cfg.live_ledger)
    if fmt == "jsonl":
        return _parse_jsonl_ledger(text, cfg)
    if fmt == "csv":
        return _parse_delimited_ledger(text, cfg, delimiter=",")
    if fmt == "tsv":
        return _parse_delimited_ledger(text, cfg, delimiter="\t")

    raw_lines = text.splitlines(keepends=True)
    marker = cfg.records_start_marker
    sentinel_set = frozenset(cfg.preserved_sentinels)
    compiled_patterns = cfg.compiled_patterns
    all_anchored = all(pat.startswith("^") for pat in cfg.record_date_patterns)
    need_rstrip = any("$" in pat for pat in cfg.record_date_patterns)
    combined_fn = cfg.combined_pattern.match if all_anchored else cfg.combined_pattern.search
    fastpath_20 = all("20\\d{2}-\\d{2}-\\d{2}" in pat for pat in cfg.record_date_patterns)
    has_fences = "```" in text
    special_first_chars = frozenset(
        tok[0] for tok in ((marker,) if marker else ()) + tuple(sentinel_set) if tok
    )

    # Sparse C-speed str.find scan when line breaks are strictly LF or CRLF (no exotic Unicode breaks).
    nl_count = text.count("\n")
    expected_lf_lines = (nl_count if text.endswith("\n") else nl_count + 1) if text else 0
    use_sparse = (
        fastpath_20
        and len(raw_lines) == expected_lf_lines
        and ("\r" not in text or text.count("\r") == text.count("\r\n"))
    )
    if use_sparse:
        sparse_needles: list[str] = []
        if has_fences:
            sparse_needles.append("```")
        if marker:
            sparse_needles.append(marker)
        sparse_needles.extend(sentinel_set)
        scan_indices: Sequence[int] = _sparse_candidate_lines(
            text,
            tuple(sparse_needles),
            include_iso_20_dates=True,
        )
    else:
        scan_indices = range(len(raw_lines))

    fence_len = 0
    marker_idx: int | None = None
    sentinels_found: list[str] = []
    record_starts: list[tuple[int, str]] = []
    valid_date_cache = _BOUNDED_ISO_DATE_CACHE
    if len(valid_date_cache) >= _BOUNDED_ISO_DATE_CACHE_LIMIT:
        valid_date_cache.clear()

    for idx in scan_indices:
        line = raw_lines[idx]
        if has_fences and "```" in line:
            stripped_leading = line.lstrip(" ")
            if len(line) - len(stripped_leading) <= 3 and stripped_leading.startswith("```"):
                tick_count = len(stripped_leading) - len(stripped_leading.lstrip("`"))
                if fence_len == 0:
                    fence_len = tick_count
                    continue
                if tick_count >= fence_len and not stripped_leading[tick_count:].strip():
                    fence_len = 0
                    continue
        if fence_len > 0:
            continue

        if special_first_chars and line:
            first_ch = line[0]
            if first_ch in special_first_chars or first_ch in (" ", "\t"):
                stripped = line.strip()
                if sentinel_set and stripped in sentinel_set:
                    sentinels_found.append(stripped)
                if marker and marker_idx is None and stripped == marker:
                    marker_idx = idx
                    record_starts.clear()
                    continue

        if fastpath_20 and "20" not in line:
            continue

        target_line = line.rstrip("\r\n") if need_rstrip else line
        match = combined_fn(target_line)
        if match is None:
            continue

        candidate: str | None = None
        last_idx = match.lastindex
        if last_idx is not None:
            grp_val = match.group(last_idx)
            if (
                grp_val is not None
                and len(grp_val) == 10
                and grp_val[4] == "-"
                and grp_val[7] == "-"
            ):
                candidate = grp_val
        if candidate is None:
            for grp in match.groups():
                if grp is not None and _ISO_DATE_EXACT_RE.match(grp):
                    candidate = grp
                    break
        if candidate is None:
            fallback = _ISO_DATE_SEARCH_RE.search(match.group(0))
            if fallback is not None:
                candidate = fallback.group(1)

        iso_date: str | None = None
        if candidate is not None:
            is_valid = valid_date_cache.get(candidate)
            if is_valid is None:
                is_valid = is_valid_iso_date(candidate)
                if len(valid_date_cache) < _BOUNDED_ISO_DATE_CACHE_LIMIT:
                    valid_date_cache[candidate] = is_valid
            if is_valid:
                iso_date = candidate
        if iso_date is None:
            iso_date = _match_record_date(line.rstrip("\r\n"), compiled_patterns, valid_date_cache)
        if iso_date is not None:
            record_starts.append((idx, iso_date))

    total_lines = len(raw_lines)
    n_starts = len(record_starts)
    mk_record = tuple.__new__
    records = tuple(
        mk_record(
            DatedRecord,
            (
                start_idx + 1,
                record_starts[rec_i + 1][0] if rec_i + 1 < n_starts else total_lines,
                iso_date,
                tuple(
                    raw_lines[
                        start_idx : (
                            record_starts[rec_i + 1][0] if rec_i + 1 < n_starts else total_lines
                        )
                    ]
                ),
            ),
        )
        for rec_i, (start_idx, iso_date) in enumerate(record_starts)
    )

    if marker_idx is not None:
        preamble = tuple(raw_lines[: marker_idx + 1])
        if record_starts:
            first_rec_idx = record_starts[0][0]
            pre_record = tuple(raw_lines[marker_idx + 1 : first_rec_idx])
        else:
            pre_record = tuple(raw_lines[marker_idx + 1 :])
        return ParsedLedger(
            preamble_lines=preamble,
            pre_record_lines=pre_record,
            records=records,
            has_marker=True,
            preserved_sentinels_found=tuple(sentinels_found),
        )

    if record_starts:
        first_rec_idx = record_starts[0][0]
        return ParsedLedger(
            preamble_lines=tuple(raw_lines[:first_rec_idx]),
            pre_record_lines=(),
            records=records,
            has_marker=False,
            preserved_sentinels_found=tuple(sentinels_found),
        )

    return ParsedLedger(
        preamble_lines=tuple(raw_lines),
        pre_record_lines=(),
        records=(),
        has_marker=False,
        preserved_sentinels_found=tuple(sentinels_found),
    )


def parse_shard_records(shard_text: str, cfg: LedgerConfig) -> tuple[DatedRecord, ...]:
    """Parse dated records from a frozen shard, skipping headers for Markdown or delimited shards."""
    fmt = ledger_format(cfg.live_ledger)
    if fmt in ("jsonl", "csv", "tsv"):
        return parse_ledger(shard_text, cfg).records
    if cfg.records_start_marker:
        return parse_ledger(shard_text, cfg).records
    if shard_text.startswith("# Frozen Ledger Shard: "):
        raw_lines = shard_text.splitlines(keepends=True)
        if (
            len(raw_lines) >= 5
            and raw_lines[2].startswith("Archived unchanged from ")
            and raw_lines[3].startswith("Immutable once sealed in ")
            and not raw_lines[4].strip()
        ):
            body_records = parse_ledger("".join(raw_lines[5:]), cfg).records
            return tuple(
                DatedRecord(
                    rec.start_line + 5,
                    rec.end_line + 5,
                    rec.iso_date,
                    rec.raw_lines,
                )
                for rec in body_records
            )
    return parse_ledger(shard_text, cfg).records


def _is_lf_or_crlf_only(text: str) -> bool:
    """Return True iff text uses strictly LF or CRLF line breaks (no bare CR or exotic Unicode breaks)."""
    if not text:
        return True
    if "\r" in text and text.count("\r") != text.count("\r\n"):
        return False
    if text.isascii():
        return (
            "\x0b" not in text
            and "\x0c" not in text
            and "\x1c" not in text
            and "\x1d" not in text
            and "\x1e" not in text
        )
    nl_count = text.count("\n")
    expected = nl_count if text.endswith("\n") else nl_count + 1
    return len(text.splitlines()) == expected


def _rewrite_single_line_ws(pattern: str) -> str | None:
    """Replace top-level \\s with [^\\S\\r\\n] if safe for re.MULTILINE, else return None."""
    if not pattern.startswith("^"):
        return None
    if "(?" in pattern or "\\n" in pattern or "\\r" in pattern or "\n" in pattern or "\r" in pattern:
        return None
    out: list[str] = []
    in_class = False
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\" and i + 1 < n:
            nxt = pattern[i + 1]
            if nxt == "s":
                if in_class:
                    return None
                out.append(r"[^\S\r\n]")
            else:
                out.append(pattern[i : i + 2])
            i += 2
            continue
        if ch == "[" and not in_class:
            in_class = True
        elif ch == "]" and in_class:
            in_class = False
        out.append(ch)
        i += 1
    return "".join(out)


@functools.lru_cache(maxsize=32)
def _compile_multiline_record_pattern(patterns: tuple[str, ...]) -> re.Pattern[str] | None:
    rewritten: list[str] = []
    for pat in patterns:
        safe = _rewrite_single_line_ws(pat)
        if safe is None:
            return None
        rewritten.append(f"(?:{safe})")
    if not rewritten:
        return None
    try:
        return re.compile("|".join(rewritten), re.MULTILINE)
    except re.error:
        return None


@functools.lru_cache(maxsize=32)
def _compile_newline_record_pattern(
    patterns: tuple[str, ...],
) -> tuple[re.Pattern[str], re.Pattern[str]] | None:
    rewritten: list[str] = []
    for pat in patterns:
        safe = None if "$" in pat else _rewrite_single_line_ws(pat)
        if safe is None or not safe.startswith("^"):
            return None
        rewritten.append(f"(?:{safe[1:]})")
    if not rewritten:
        return None
    alt = "|".join(rewritten)
    try:
        return re.compile(f"(?:{alt})[^\\r\\n]*"), re.compile(f"\\n(?:{alt})[^\\r\\n]*")
    except re.error:
        return None


class _ShardScanMeta(NamedTuple):
    header_offsets: list[int]
    fenced_status: tuple[list[tuple[int, int]], int | None]
    is_lf_crlf: bool
    marker_after: int


def _compute_fenced_ranges_with_status(text: str) -> tuple[list[tuple[int, int]], int | None]:
    """Return (sorted non-overlapping fenced byte ranges, offset of unclosed opening fence or None)."""
    ranges: list[tuple[int, int]] = []
    fence_len = 0
    open_start = 0
    find = text.find
    rfind = text.rfind
    text_len = len(text)
    last_line_end = -1
    pos = find("`", 0)
    non_fence_hits = 0
    while pos != -1:
        if pos <= last_line_end:
            pos = find("`", last_line_end + 1) if last_line_end + 1 < text_len else -1
            continue
        if pos + 2 < text_len and text[pos + 1] == "`" and text[pos + 2] == "`":
            line_start = rfind("\n", 0, pos) + 1
            line_end = find("\n", pos)
            if line_end == -1:
                line_end = text_len
            last_line_end = line_end
            lead_len = pos - line_start
            if lead_len <= 3 and (lead_len == 0 or text[line_start:pos] == " " * lead_len):
                tick_end = pos + 3
                while tick_end < line_end and text[tick_end] == "`":
                    tick_end += 1
                tick_count = tick_end - pos
                if fence_len == 0:
                    fence_len = tick_count
                    open_start = line_start
                elif tick_count >= fence_len and not text[tick_end:line_end].strip():
                    end_off = (
                        line_end - 1
                        if line_end > line_start and text[line_end - 1] == "\r"
                        else line_end
                    )
                    ranges.append((open_start, end_off))
                    fence_len = 0
            pos = find("`", line_end + 1) if line_end < text_len else -1
        else:
            non_fence_hits += 1
            if non_fence_hits > 512:
                for match in _TRIPLE_BACKTICK_RE.finditer(text, pos + 1):
                    m_pos = match.start()
                    if m_pos <= last_line_end:
                        continue
                    line_start = rfind("\n", 0, m_pos) + 1
                    line_end = find("\n", m_pos)
                    if line_end == -1:
                        line_end = text_len
                    last_line_end = line_end
                    lead_len = m_pos - line_start
                    if lead_len <= 3 and (lead_len == 0 or text[line_start:m_pos] == " " * lead_len):
                        tick_end = m_pos + 3
                        while tick_end < line_end and text[tick_end] == "`":
                            tick_end += 1
                        tick_count = tick_end - m_pos
                        if fence_len == 0:
                            fence_len = tick_count
                            open_start = line_start
                        elif tick_count >= fence_len and not text[tick_end:line_end].strip():
                            end_off = (
                                line_end - 1
                                if line_end > line_start and text[line_end - 1] == "\r"
                                else line_end
                            )
                            ranges.append((open_start, end_off))
                            fence_len = 0
                break
            pos = find("`", pos + 1)
    unclosed_offset: int | None = None
    if fence_len > 0:
        unclosed_offset = open_start
        ranges.append((open_start, text_len))
    return ranges, unclosed_offset


def _has_conflict_or_uid_markers(text: str) -> tuple[bool, bool]:
    """Single-char memchr prefilter returning (has_conflict_marker, has_uid_marker)."""
    find = text.find
    pos = find("<", 0)
    hits = 0
    has_conflict = False
    has_uid = False
    while pos != -1:
        hits += 1
        if hits > 256:
            has_conflict = has_conflict or ("<<<<<<<" in text) or (">>>>>>>" in text)
            has_uid = has_uid or (_UID_PREFILTER_RE.search(text, pos) is not None)
            return has_conflict, has_uid
        if not has_conflict and text.startswith("<<<<<<<", pos):
            has_conflict = True
        elif not has_uid and text.startswith("<!--", pos):
            end = find("-->", pos + 4)
            if end != -1 and "ledger-uid" in text[pos:end]:
                has_uid = True
        if has_conflict and has_uid:
            return True, True
        pos = find("<", pos + 1)
    if not has_conflict:
        pos = find(">", 0)
        hits = 0
        while pos != -1:
            hits += 1
            if hits > 256:
                has_conflict = ">>>>>>>" in text
                break
            if text.startswith(">>>>>>>", pos):
                has_conflict = True
                break
            pos = find(">", pos + 1)
    return has_conflict, has_uid


def _has_quad_hash(text: str, start: int) -> bool:
    """Single-char memchr prefilter for '####' at or after start."""
    find = text.find
    text_len = len(text)
    pos = find("#", start)
    hits = 0
    while pos != -1:
        hits += 1
        if hits > 1024:
            return _SUBHEADING_PREFILTER_RE.search(text, pos) is not None
        if text.startswith("####", pos):
            return True
        if pos + 1 >= text_len or text[pos + 1] != "#":
            nxt = pos + 2
        elif pos + 2 >= text_len or text[pos + 2] != "#":
            nxt = pos + 3
        else:
            nxt = pos + 4
        pos = find("#", nxt)
    return False


def _compute_fenced_ranges(text: str) -> list[tuple[int, int]]:
    """Return sorted non-overlapping (start_offset, end_offset) byte ranges of fenced blocks."""
    ranges, _unclosed = _compute_fenced_ranges_with_status(text)
    return ranges


def _find_first_marker_after_offset(
    text: str,
    marker: str,
    fenced_ranges: list[tuple[int, int]],
) -> int:
    """Return byte offset immediately after the first non-fenced marker line, or 0 if absent."""
    pos = text.find(marker, 0)
    f_idx = 0
    n_fences = len(fenced_ranges)
    text_len = len(text)
    while pos != -1:
        line_start = text.rfind("\n", 0, pos) + 1
        line_end = text.find("\n", pos)
        if line_end == -1:
            line_end = text_len
        while f_idx < n_fences and fenced_ranges[f_idx][1] < line_start:
            f_idx += 1
        in_fence = f_idx < n_fences and fenced_ranges[f_idx][0] <= line_start
        if not in_fence and text[line_start:line_end].strip() == marker:
            return line_end + 1 if line_end < text_len else text_len
        pos = text.find(marker, line_end + 1) if line_end < text_len else -1
    return 0


def scan_shard_headers(
    shard_text: str,
    cfg: LedgerConfig,
    valid_date_cache: dict[str, bool] | None = None,
    *,
    fmt: str | None = None,
    meta_out: list[_ShardScanMeta] | None = None,
) -> list[tuple[int, str, str]]:
    """Fast-path scan returning (start_line_1based, iso_date, header_stripped) for a frozen shard."""
    if (fmt if fmt is not None else ledger_format(cfg.live_ledger)) in ("jsonl", "csv", "tsv"):
        return [
            (rec.start_line, rec.iso_date, rec.raw_lines[0].rstrip("\r\n"))
            for rec in parse_shard_records(shard_text, cfg)
        ]
    if not cfg.records_start_marker and shard_text.startswith("# Frozen Ledger Shard: "):
        return [
            (rec.start_line, rec.iso_date, rec.raw_lines[0].rstrip("\r\n"))
            for rec in parse_shard_records(shard_text, cfg)
        ]
    if any(
        "\\r" in pat or "\\n" in pat or "\r" in pat or "\n" in pat
        for pat in cfg.record_date_patterns
    ):
        return [
            (rec.start_line, rec.iso_date, rec.raw_lines[0].rstrip("\r\n"))
            for rec in parse_shard_records(shard_text, cfg)
        ]

    if not _is_lf_or_crlf_only(shard_text):
        return [
            (rec.start_line, rec.iso_date, rec.raw_lines[0].rstrip("\r\n"))
            for rec in parse_shard_records(shard_text, cfg)
        ]

    marker = cfg.records_start_marker
    compiled_patterns = cfg.compiled_patterns
    has_fences = "`" in shard_text and "```" in shard_text
    has_cr = "\r" in shard_text
    if valid_date_cache is not None:
        cache = valid_date_cache
    else:
        cache = _BOUNDED_ISO_DATE_CACHE
        if len(cache) >= _BOUNDED_ISO_DATE_CACHE_LIMIT:
            cache.clear()
    nl_patterns = _compile_newline_record_pattern(cfg.record_date_patterns)
    if nl_patterns is not None:
        first_re, nl_re = nl_patterns
        fenced_status: tuple[list[tuple[int, int]], int | None] = (
            _compute_fenced_ranges_with_status(shard_text) if has_fences else ([], None)
        )
        fenced_ranges = fenced_status[0]
        start_pos = (
            _find_first_marker_after_offset(shard_text, marker, fenced_ranges)
            if marker and marker in shard_text
            else 0
        )
        nl_headers: list[tuple[int, str, str]] = []
        header_offsets: list[int] = []
        count_nl, text_len, prev_pos, cur_line = shard_text.count, len(shard_text), 0, 0
        f_idx, n_fences = 0, len(fenced_ranges)
        cache_get = cache.get
        check_iso = is_valid_iso_date
        hdr_append = nl_headers.append
        off_append = header_offsets.append
        if start_pos < text_len:
            if start_pos == 0 or shard_text[start_pos - 1] != "\n":
                m0 = first_re.match(shard_text, start_pos)
                if m0 is not None:
                    in_f, f_idx = _offset_in_fences(start_pos, fenced_ranges, f_idx)
                    if not in_f:
                        raw0 = m0.group(0)
                        line0 = raw0[:-1] if has_cr and raw0.endswith("\r") else raw0
                        iso0 = _match_record_date(line0, compiled_patterns, cache)
                        if iso0 is not None:
                            cur_line += count_nl("\n", prev_pos, start_pos)
                            prev_pos = start_pos
                            hdr_append((cur_line + 1, iso0, line0))
                            off_append(start_pos)
                iter_pos = start_pos
            else:
                iter_pos = start_pos - 1
            for match in nl_re.finditer(shard_text, iter_pos):
                m_start = match.start() + 1
                if n_fences:
                    while f_idx < n_fences and fenced_ranges[f_idx][1] < m_start:
                        f_idx += 1
                    if f_idx < n_fences and fenced_ranges[f_idx][0] <= m_start:
                        continue
                raw_ln = shard_text[m_start : match.end()]
                line = raw_ln[:-1] if has_cr and raw_ln.endswith("\r") else raw_ln
                nl_iso: str | None = None
                last_idx = match.lastindex
                if last_idx is not None:
                    gv = match.group(last_idx)
                    if gv is not None:
                        is_valid = cache_get(gv)
                        if is_valid is True:
                            nl_iso = gv
                        elif is_valid is None and len(gv) == 10 and gv[4] == "-" and gv[7] == "-":
                            is_valid = check_iso(gv)
                            if len(cache) < _BOUNDED_ISO_DATE_CACHE_LIMIT:
                                cache[gv] = is_valid
                            if is_valid:
                                nl_iso = gv
                if nl_iso is None:
                    for grp in match.groups():
                        if grp is not None and _ISO_DATE_EXACT_RE.match(grp):
                            is_valid = cache_get(grp)
                            if is_valid is None:
                                is_valid = check_iso(grp)
                                if len(cache) < _BOUNDED_ISO_DATE_CACHE_LIMIT:
                                    cache[grp] = is_valid
                            if is_valid:
                                nl_iso = grp
                            break
                if nl_iso is None:
                    nl_iso = _match_record_date(line, compiled_patterns, cache)
                if nl_iso is not None:
                    cur_line += count_nl("\n", prev_pos, m_start)
                    prev_pos = m_start
                    hdr_append((cur_line + 1, nl_iso, line))
                    off_append(m_start)
        if meta_out is not None:
            meta_out.append(_ShardScanMeta(header_offsets, fenced_status, True, start_pos))
        return nl_headers
    need_rstrip = any("$" in pat for pat in cfg.record_date_patterns)
    ml_pattern = (
        None
        if (has_cr and need_rstrip)
        else _compile_multiline_record_pattern(cfg.record_date_patterns)
    )

    if ml_pattern is not None:
        fenced_ranges = _compute_fenced_ranges(shard_text) if has_fences else []
        start_pos = (
            _find_first_marker_after_offset(shard_text, marker, fenced_ranges) if marker else 0
        )
        headers: list[tuple[int, str, str]] = []
        count_nl = shard_text.count
        find_nl = shard_text.find
        text_len = len(shard_text)
        prev_pos = 0
        cur_line = 0
        f_idx = 0
        n_fences = len(fenced_ranges)

        for match in ml_pattern.finditer(shard_text, start_pos):
            m_start = match.start()
            while f_idx < n_fences and fenced_ranges[f_idx][1] < m_start:
                f_idx += 1
            if f_idx < n_fences and fenced_ranges[f_idx][0] <= m_start:
                continue

            candidate: str | None = None
            last_idx = match.lastindex
            if last_idx is not None:
                grp_val = match.group(last_idx)
                if (
                    grp_val is not None
                    and len(grp_val) == 10
                    and grp_val[4] == "-"
                    and grp_val[7] == "-"
                ):
                    candidate = grp_val
            if candidate is None:
                for grp in match.groups():
                    if grp is not None and _ISO_DATE_EXACT_RE.match(grp):
                        candidate = grp
                        break
            if candidate is None:
                fallback = _ISO_DATE_SEARCH_RE.search(match.group(0))
                if fallback is not None:
                    candidate = fallback.group(1)

            line_end = find_nl("\n", match.end())
            if line_end == -1:
                line_end = text_len
            line = shard_text[m_start:line_end]
            if has_cr and line.endswith("\r"):
                line = line[:-1]

            iso_date: str | None = None
            if candidate is not None:
                is_valid = cache.get(candidate)
                if is_valid is None:
                    is_valid = is_valid_iso_date(candidate)
                    if len(cache) < _BOUNDED_ISO_DATE_CACHE_LIMIT:
                        cache[candidate] = is_valid
                if is_valid:
                    iso_date = candidate
            if iso_date is None:
                iso_date = _match_record_date(line, compiled_patterns, cache)
            if iso_date is not None:
                cur_line += count_nl("\n", prev_pos, m_start)
                prev_pos = m_start
                headers.append((cur_line + 1, iso_date, line))

        return headers

    raw_lines = shard_text.splitlines()
    all_anchored = all(pat.startswith("^") for pat in cfg.record_date_patterns)
    combined_fn = cfg.combined_pattern.match if all_anchored else cfg.combined_pattern.search
    fastpath_20 = all("20\\d{2}-\\d{2}-\\d{2}" in pat for pat in cfg.record_date_patterns)

    if fastpath_20:
        needles: list[str] = []
        if has_fences:
            needles.append("```")
        if marker:
            needles.append(marker)
        scan_indices: Sequence[int] = _sparse_candidate_lines(
            shard_text,
            tuple(needles),
            include_iso_20_dates=True,
        )
    else:
        scan_indices = range(len(raw_lines))

    fence_len = 0
    marker_seen = False
    headers = []

    for idx in scan_indices:
        line = raw_lines[idx]
        if has_fences and "```" in line:
            stripped_leading = line.lstrip(" ")
            if len(line) - len(stripped_leading) <= 3 and stripped_leading.startswith("```"):
                tick_count = len(stripped_leading) - len(stripped_leading.lstrip("`"))
                if fence_len == 0:
                    fence_len = tick_count
                    continue
                if tick_count >= fence_len and not stripped_leading[tick_count:].strip():
                    fence_len = 0
                    continue
        if fence_len > 0:
            continue

        if marker and not marker_seen and line and line.strip() == marker:
            marker_seen = True
            headers.clear()
            continue

        if fastpath_20 and "20" not in line:
            continue

        line_match: re.Match[str] | None = combined_fn(line)
        if line_match is None:
            continue

        candidate = None
        last_idx = line_match.lastindex
        if last_idx is not None:
            grp_val = line_match.group(last_idx)
            if (
                grp_val is not None
                and len(grp_val) == 10
                and grp_val[4] == "-"
                and grp_val[7] == "-"
            ):
                candidate = grp_val
        if candidate is None:
            for grp in line_match.groups():
                if grp is not None and _ISO_DATE_EXACT_RE.match(grp):
                    candidate = grp
                    break
        if candidate is None:
            fallback = _ISO_DATE_SEARCH_RE.search(line_match.group(0))
            if fallback is not None:
                candidate = fallback.group(1)

        iso_date = None
        if candidate is not None:
            is_valid = cache.get(candidate)
            if is_valid is None:
                is_valid = is_valid_iso_date(candidate)
                if len(cache) < _BOUNDED_ISO_DATE_CACHE_LIMIT:
                    cache[candidate] = is_valid
            if is_valid:
                iso_date = candidate
        if iso_date is None:
            iso_date = _match_record_date(line, compiled_patterns, cache)
        if iso_date is not None:
            headers.append((idx + 1, iso_date, line))

    return headers


def _normalize_sentinel_line(raw_line: str) -> str:
    if raw_line.endswith("\n") or raw_line.endswith("\r"):
        return raw_line
    return f"{raw_line}\n"


def split_for_rotation(
    parsed: ParsedLedger,
    split_record_index: int,
    cfg: LedgerConfig,
) -> SplitResult:
    """Split a ParsedLedger at split_record_index with sentinel extraction and lossless assertion."""
    if split_record_index <= 0 or split_record_index > len(parsed.records):
        raise LedgerError(
            f"Invalid split_record_index={split_record_index} for {len(parsed.records)} records.",
            exit_code=2,
            rule_id="ledger.invalid_split",
        )

    moved_records = parsed.records[:split_record_index]
    retained_records = parsed.records[split_record_index:]
    sentinel_set = frozenset(cfg.preserved_sentinels)

    fence_len = 0
    for line in parsed.preamble_lines:
        fence_len, _ = update_fence_state(line, fence_len)

    extracted_sentinels: list[str] = []
    seen_sentinels: set[str] = set()
    live_pre_record_lines: list[str] = []

    for line in parsed.pre_record_lines:
        fence_len, is_fenced = update_fence_state(line, fence_len)
        stripped = line.strip()
        if not is_fenced and sentinel_set and stripped in sentinel_set:
            if stripped not in seen_sentinels:
                seen_sentinels.add(stripped)
                extracted_sentinels.append(_normalize_sentinel_line(line))
        else:
            live_pre_record_lines.append(line)

    record_start_fence_len = fence_len
    shard_record_lines: list[str] = []
    for rec in moved_records:
        for line in rec.raw_lines:
            fence_len, is_fenced = update_fence_state(line, fence_len)
            stripped = line.strip()
            if not is_fenced and sentinel_set and stripped in sentinel_set:
                if stripped not in seen_sentinels:
                    seen_sentinels.add(stripped)
                    extracted_sentinels.append(_normalize_sentinel_line(line))
            else:
                shard_record_lines.append(line)

    live_retained_lines: list[str] = []
    non_sentinel_retained_lines: list[str] = []
    for rec in retained_records:
        for line in rec.raw_lines:
            fence_len, is_fenced = update_fence_state(line, fence_len)
            stripped = line.strip()
            live_retained_lines.append(line)
            if not (not is_fenced and sentinel_set and stripped in sentinel_set):
                non_sentinel_retained_lines.append(line)

    # Independent verification against full original records stream.
    verify_fence = record_start_fence_len
    original_non_sentinel_record_lines: list[str] = []
    for rec in parsed.records:
        for line in rec.raw_lines:
            verify_fence, is_fenced = update_fence_state(line, verify_fence)
            stripped = line.strip()
            if not (not is_fenced and sentinel_set and stripped in sentinel_set):
                original_non_sentinel_record_lines.append(line)

    reconstructed = "".join(shard_record_lines) + "".join(non_sentinel_retained_lines)
    expected = "".join(original_non_sentinel_record_lines)
    if reconstructed != expected:
        raise LedgerError(
            "Lossless split invariant failed: archived + retained non-sentinel record bytes "
            "do not match original live ledger record bytes.",
            exit_code=2,
            rule_id="ledger.lossless_invariant_failed",
        )

    first_retained_header = retained_records[0].raw_lines[0] if retained_records else None

    return SplitResult(
        moved_records=moved_records,
        retained_records=retained_records,
        shard_record_lines=tuple(shard_record_lines),
        extracted_sentinels=tuple(extracted_sentinels),
        live_pre_record_lines=tuple(live_pre_record_lines),
        live_retained_lines=tuple(live_retained_lines),
        first_retained_header_line=first_retained_header,
    )


def _has_unclosed_csv_quote(text: str, delimiter: str) -> bool:
    in_quotes = False
    at_field_start = True
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_quotes:
            if ch == '"':
                if i + 1 < n and text[i + 1] == '"':
                    i += 2
                    continue
                in_quotes = False
            i += 1
        else:
            if at_field_start and ch == '"':
                in_quotes = True
                at_field_start = False
            elif ch == delimiter or ch in ("\r", "\n"):
                at_field_start = True
            else:
                at_field_start = False
            i += 1
    return in_quotes


def check_structured_format(text: str, fmt: str) -> list[tuple[str, str]]:
    """Validate structural integrity of JSONL/NDJSON or CSV/TSV ledger/shard text."""
    issues: list[tuple[str, str]] = []
    if fmt == "jsonl":
        for ln, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if (
                line.startswith("# Frozen Ledger Shard:")
                or line.startswith("- Frozen shard:")
                or stripped.startswith("<!-- ledger:")
            ):
                issues.append(
                    (
                        "invalid_shard_format",
                        f"Line {ln}: Markdown header or marker is not valid inside JSONL/NDJSON ledger.",
                    )
                )
                continue
            if not stripped:
                issues.append(
                    (
                        "invalid_shard_format",
                        f"Line {ln}: blank line is not valid inside JSONL/NDJSON ledger.",
                    )
                )
                continue
            try:
                json.loads(stripped)
            except ValueError as exc:
                issues.append(
                    (
                        "invalid_shard_format",
                        f"Line {ln}: invalid JSON ({exc}).",
                    )
                )
        return issues

    if fmt in ("csv", "tsv"):
        delim = "\t" if fmt == "tsv" else ","
        label = fmt.upper()
        if _has_unclosed_csv_quote(text, delim):
            issues.append(
                (
                    "invalid_shard_format",
                    f"Unclosed quoted field detected in {label} ledger.",
                )
            )
            return issues
        reader = csv.reader(io.StringIO(text), delimiter=delim)
        expected_cols: int | None = None
        row_idx = 0
        try:
            for row in reader:
                if not row or not any(cell.strip() for cell in row):
                    continue
                row_idx += 1
                first_cell = row[0]
                if (
                    first_cell.startswith("# Frozen Ledger Shard:")
                    or first_cell.startswith("- Frozen shard:")
                    or first_cell.strip().startswith("<!-- ledger:")
                ):
                    issues.append(
                        (
                            "invalid_shard_format",
                            f"Line {reader.line_num}: Markdown header or marker is not valid inside "
                            f"{label} ledger.",
                        )
                    )
                    continue
                if expected_cols is None:
                    expected_cols = len(row)
                elif len(row) != expected_cols:
                    issues.append(
                        (
                            "invalid_shard_format",
                            f"Row {row_idx} (line {reader.line_num}): expected {expected_cols} "
                            f"{label} columns, got {len(row)}.",
                        )
                    )
        except csv.Error as exc:
            issues.append(
                (
                    "invalid_shard_format",
                    f"Invalid {label} syntax: {exc}.",
                )
            )
        return issues

    return issues


def _line_start_offset(text: str, target_line_1based: int) -> int:
    if target_line_1based <= 1:
        return 0
    pos = 0
    remaining = target_line_1based - 1
    find_nl = text.find
    while remaining > 0:
        nl = find_nl("\n", pos)
        if nl == -1:
            return len(text)
        pos = nl + 1
        remaining -= 1
    return pos


def _offset_in_fences(
    offset: int,
    fenced_ranges: Sequence[tuple[int, int]],
    start_idx: int,
) -> tuple[bool, int]:
    idx = start_idx
    n_fences = len(fenced_ranges)
    while idx < n_fences and fenced_ranges[idx][1] < offset:
        idx += 1
    in_fence = idx < n_fences and fenced_ranges[idx][0] <= offset
    return in_fence, idx


def _scan_pre_record_orphans(
    text: str,
    cfg: LedgerConfig,
    marker_after: int,
    fenced_ranges: Sequence[tuple[int, int]],
    sentinel_set: frozenset[str],
    orphaned_uid_lines: set[int],
    issues: list[tuple[str, str]],
) -> int:
    """Scan lines after records_start_marker until first dated record, flagging orphaned lines.

    Returns the byte offset of the first dated record header (or len(text) if none).
    """
    text_len = len(text)
    if marker_after >= text_len:
        return text_len
    valid_date_cache: dict[str, bool] = {}
    compiled = cfg.compiled_patterns
    pos = marker_after
    cur_line = text.count("\n", 0, marker_after) + 1
    f_idx = 0
    find_nl = text.find
    while pos < text_len:
        nl = find_nl("\n", pos)
        line_end = nl if nl != -1 else text_len
        raw_line = text[pos:line_end].rstrip("\r")
        in_fence, f_idx = _offset_in_fences(pos, fenced_ranges, f_idx)
        if not in_fence:
            stripped = raw_line.strip()
            if stripped:
                if _match_record_date(raw_line, compiled, valid_date_cache) is not None:
                    return pos
                uid_m = _UID_MARKER_RE.search(stripped)
                if uid_m is not None:
                    orphaned_uid_lines.add(cur_line)
                    issues.append(
                        (
                            "orphaned_record_line",
                            f"Line {cur_line}: orphaned ledger UID marker '{uid_m.group(2)}' "
                            "outside any dated record.",
                        )
                    )
                elif (
                    stripped not in sentinel_set
                    and not _POINTER_BULLET_LINE_RE.match(raw_line)
                    and not (stripped.startswith("<!--") and stripped.endswith("-->"))
                ):
                    issues.append(
                        (
                            "orphaned_record_line",
                            f"Line {cur_line}: orphaned content line between records_start_marker "
                            f"and first dated record: {stripped[:80]!r}.",
                        )
                    )
        if nl == -1:
            return text_len
        pos = nl + 1
        cur_line += 1
    return text_len


def _compute_fenced_line_ranges(
    text: str,
    fenced_ranges: Sequence[tuple[int, int]],
) -> list[tuple[int, int]]:
    """Convert byte-offset fenced ranges to 1-based inclusive (start_line, end_line) tuples."""
    if not fenced_ranges:
        return []
    out: list[tuple[int, int]] = []
    count_nl = text.count
    prev_pos = 0
    cur_line = 1
    for start_off, end_off in fenced_ranges:
        cur_line += count_nl("\n", prev_pos, start_off)
        start_ln = cur_line
        cur_line += count_nl("\n", start_off, end_off)
        end_ln = cur_line
        prev_pos = end_off
        out.append((start_ln, end_ln))
    return out


def check_markdown_contiguity(
    text: str,
    cfg: LedgerConfig,
    *,
    is_shard: bool = False,
    precomputed_headers: Sequence[tuple[int, str, str]] | None = None,
    precomputed_lines: Sequence[str] | None = None,
    precomputed_fences: tuple[list[tuple[int, int]], int | None] | None = None,
    precomputed_is_lf_crlf: bool | None = None,
    precomputed_header_offsets: Sequence[int] | None = None,
    precomputed_marker_after: int | None = None,
    precomputed_has_subheading: bool | None = None,
) -> tuple[list[tuple[str, str]], dict[str, int]]:
    """Verify Markdown record contiguity, UID integrity, and structural non-interleaving.

    Returns (issues, seen_uids) where issues is a list of (code, message) pairs and
    seen_uids maps each record UID to its first 1-based line number in text.
    """
    issues: list[tuple[str, str]] = []
    seen_uids: dict[str, int] = {}

    fenced_status_cur: tuple[list[tuple[int, int]], int | None] = (
        precomputed_fences
        if precomputed_fences is not None
        else (_compute_fenced_ranges_with_status(text) if ("`" in text and "```" in text) else ([], None))
    )
    fenced_ranges, unclosed_offset = fenced_status_cur
    if unclosed_offset is not None:
        unclosed_line = text.count("\n", 0, unclosed_offset) + 1
        msg = f"Line {unclosed_line}: unclosed fenced code block breaks record boundaries."
        issues.append(("broken_record_block", msg))

    has_conflict, has_uid = _has_conflict_or_uid_markers(text)
    if has_conflict:
        f_idx = 0
        for match in _CONFLICT_MARKER_RE.finditer(text):
            m_start = match.start()
            in_fence, f_idx = _offset_in_fences(m_start, fenced_ranges, f_idx)
            if in_fence:
                continue
            conflict_line = text.count("\n", 0, m_start) + 1
            issues.append(
                (
                    "broken_record_block",
                    f"Line {conflict_line}: unresolved Git merge conflict marker detected.",
                )
            )

    sentinel_set = frozenset(cfg.preserved_sentinels)
    orphaned_uid_lines: set[int] = set()
    marker = cfg.records_start_marker
    if precomputed_marker_after is not None:
        marker_after = precomputed_marker_after
    else:
        marker_after = (
            _find_first_marker_after_offset(text, marker, fenced_ranges)
            if (marker and marker in text)
            else 0
        )

    first_rec_offset: int | None = None
    first_rec_line_hint = 1
    if marker_after > 0:
        if precomputed_headers:
            first_hdr_ln = precomputed_headers[0][0]
            if (
                precomputed_header_offsets
                and precomputed_header_offsets[0] == marker_after
            ):
                first_rec_offset = marker_after
                first_rec_line_hint = first_hdr_ln
            else:
                marker_end_ln = text.count("\n", 0, marker_after) + 1
                if marker_end_ln == first_hdr_ln:
                    first_rec_offset = marker_after
                    first_rec_line_hint = first_hdr_ln
                else:
                    first_rec_offset = _scan_pre_record_orphans(
                        text,
                        cfg,
                        marker_after,
                        fenced_ranges,
                        sentinel_set,
                        orphaned_uid_lines,
                        issues,
                    )
                    first_rec_line_hint = text.count("\n", 0, first_rec_offset) + 1
        else:
            first_rec_offset = _scan_pre_record_orphans(
                text,
                cfg,
                marker_after,
                fenced_ranges,
                sentinel_set,
                orphaned_uid_lines,
                issues,
            )
            first_rec_line_hint = text.count("\n", 0, first_rec_offset) + 1

    # Collect structural tokens using C-speed pre-filters before doing full header scans.
    scan_start = first_rec_offset if first_rec_offset is not None else 0
    tokens: list[tuple[int, str, str, str]] = []  # (line_1based, kind, primary, secondary)

    if (
        precomputed_has_subheading
        if precomputed_has_subheading is not None
        else _has_quad_hash(text, scan_start)
    ):
        f_idx = 0
        prev_pos = scan_start
        cur_ln = first_rec_line_hint
        count_nl = text.count
        for m in _SUBHEADING_RE.finditer(text, scan_start):
            m_start = m.start()
            in_fence, f_idx = _offset_in_fences(m_start, fenced_ranges, f_idx)
            if not in_fence:
                cur_ln += count_nl("\n", prev_pos, m_start)
                prev_pos = m_start
                tokens.append((cur_ln, "sub", m.group(1), m.group(2)))

    if "*" in text and "**" in text:
        f_idx = 0
        prev_pos = scan_start
        cur_ln = first_rec_line_hint
        count_nl = text.count
        for m in _BOLD_FIELD_RE.finditer(text, scan_start):
            m_start = m.start()
            in_fence, f_idx = _offset_in_fences(m_start, fenced_ranges, f_idx)
            if not in_fence:
                cur_ln += count_nl("\n", prev_pos, m_start)
                prev_pos = m_start
                bk = m.group("boldkey1") or m.group("boldkey2") or ""
                tokens.append((cur_ln, "bold", bk, ""))

    if ":" in text and (
        precomputed_is_lf_crlf if precomputed_is_lf_crlf is not None else _is_lf_or_crlf_only(text)
    ):
        had_prior_tokens = bool(tokens)
        n_fences, f_idx = len(fenced_ranges), 0
        text_len = len(text)
        if scan_start < text_len:
            first_line_tok: tuple[int, str] | None = None
            if scan_start == 0 or text[scan_start - 1] != "\n":
                le0 = text.find("\n", scan_start) if scan_start else 0
                src0 = text if not scan_start else text[scan_start : (text_len if le0 == -1 else le0)]
                pm0 = _PLAIN_LINE_RE.match(src0)
                if pm0 is not None:
                    in_f, f_idx = _offset_in_fences(scan_start, fenced_ranges, f_idx)
                    if not in_f:
                        first_line_tok = (scan_start, pm0.group(1))
                iter_pos = scan_start
            else:
                iter_pos = scan_start - 1

            need_materialize = True
            if not had_prior_tokens and precomputed_header_offsets:
                hdr_offs = precomputed_header_offsets
                first_off, n_hdrs, r_idx, cur_rec_count = hdr_offs[0], len(hdr_offs), 0, 0
                need_materialize = False
                if first_line_tok is not None and scan_start >= first_off:
                    while r_idx + 1 < n_hdrs and hdr_offs[r_idx + 1] <= scan_start:
                        r_idx += 1
                    if scan_start != hdr_offs[r_idx]:
                        cur_rec_count = 1
                f_idx_fast = f_idx
                for pm_fast in _PLAIN_LINE_NL_FAST_RE.finditer(text, iter_pos):
                    tok_off = pm_fast.start() + 1
                    if n_fences:
                        while f_idx_fast < n_fences and fenced_ranges[f_idx_fast][1] < tok_off:
                            f_idx_fast += 1
                        if f_idx_fast < n_fences and fenced_ranges[f_idx_fast][0] <= tok_off:
                            continue
                    if tok_off < first_off:
                        continue
                    while r_idx + 1 < n_hdrs and hdr_offs[r_idx + 1] <= tok_off:
                        r_idx += 1
                        cur_rec_count = 0
                    if tok_off == hdr_offs[r_idx]:
                        continue
                    cur_rec_count += 1
                    if cur_rec_count >= 2:
                        need_materialize = True
                        break

            if need_materialize:
                prev_pos, cur_ln, count_nl = scan_start, first_rec_line_hint, text.count
                if first_line_tok is not None:
                    tokens.append((cur_ln, "plain", first_line_tok[1], ""))
                first_nl_match = _PLAIN_LINE_NL_FAST_RE.search(text, iter_pos)
                if first_nl_match is not None:
                    for pm_nl in _PLAIN_LINE_NL_RE.finditer(text, first_nl_match.start()):
                        tok_off = pm_nl.start() + 1
                        if n_fences:
                            while f_idx < n_fences and fenced_ranges[f_idx][1] < tok_off:
                                f_idx += 1
                            if f_idx < n_fences and fenced_ranges[f_idx][0] <= tok_off:
                                continue
                        cur_ln += count_nl("\n", prev_pos, tok_off)
                        prev_pos = tok_off
                        tokens.append((cur_ln, "plain", pm_nl.group(1), ""))
        if had_prior_tokens and len(tokens) > 1:
            tokens.sort(key=lambda item: item[0])
    elif ":" in text:
        lines_seq = precomputed_lines if precomputed_lines is not None else text.splitlines()
        start_idx = max(0, first_rec_line_hint - 1)
        had_prior_tokens = bool(tokens)
        slice_lines = lines_seq[start_idx:] if start_idx else lines_seq
        cand_pairs = [
            (idx, ln, colon_pos)
            for idx, ln in enumerate(slice_lines, start=start_idx)
            if (
                (colon_pos := ln.find(":", 1, 36)) != -1
                and (ln.find(" ", 2, colon_pos) == -1 or ln[2] in (" ", "\t"))
            )
        ]
        if cand_pairs:
            fenced_lines = _compute_fenced_line_ranges(text, fenced_ranges) if fenced_ranges else []
            n_fl = len(fenced_lines)
            f_idx = 0
            plain_match = _PLAIN_LINE_RE.match
            for idx, ln, colon_pos in cand_pairs:
                ln_1 = idx + 1
                if n_fl:
                    while f_idx < n_fl and fenced_lines[f_idx][1] < ln_1:
                        f_idx += 1
                    if f_idx < n_fl and fenced_lines[f_idx][0] <= ln_1:
                        continue
                if (
                    colon_pos + 2 < len(ln)
                    and ln[colon_pos + 1] == " "
                    and ln[colon_pos + 2] not in (" ", "\t")
                    and (ln[0] == "-" or ln[0] == "*")
                    and ln[1] == " "
                    and ln[2].isalpha()
                ):
                    key_cand = ln[2:colon_pos]
                    if 2 <= len(key_cand) <= 31 and key_cand.replace("_", "").replace("-", "").isalnum():
                        tokens.append((ln_1, "plain", key_cand, ""))
                        continue
                pm = plain_match(ln)
                if pm is not None:
                    tokens.append((ln_1, "plain", pm.group(1), ""))
            if had_prior_tokens and len(tokens) > 1:
                tokens.sort(key=lambda item: item[0])

    if not tokens and not has_uid:
        return issues, seen_uids

    headers: list[tuple[int, str, str]] = (
        list(precomputed_headers) if precomputed_headers is not None else scan_shard_headers(text, cfg)
    )
    resolved_first_rec_offset = _line_start_offset(text, headers[0][0]) if headers else len(text)

    if tokens and headers:
        header_lines = [ln for ln, _iso, _hdr in headers]
        first_hdr_line = header_lines[0]
        n_headers = len(header_lines)
        n_tokens = len(tokens)
        rec_idx = 0

        bold_keys: dict[str, int] = {}
        singleton_keys: dict[str, int] = {}
        plain_keys: dict[str, list[int]] = {}
        subheadings: dict[tuple[str, str], int] = {}
        reported_bold: set[str] = set()
        reported_singleton: set[str] = set()
        reported_subheadings: set[tuple[str, str]] = set()
        record_dirty = False

        def _flush_record(record_start_line: int) -> None:
            nonlocal record_dirty
            if not record_dirty:
                return
            if plain_keys:
                dup_plain = [
                    key
                    for key, lines_list in plain_keys.items()
                    if len(lines_list) >= 2 and key not in reported_singleton
                ]
                if len(dup_plain) >= 2:
                    issues.append(
                        (
                            "interleaved_record",
                            f"Record starting at line {record_start_line} contains multiple "
                            f"interleaved duplicate fields ({', '.join(dup_plain[:4])}).",
                        )
                    )
                plain_keys.clear()
            if bold_keys:
                bold_keys.clear()
            if singleton_keys:
                singleton_keys.clear()
            if subheadings:
                subheadings.clear()
            if reported_bold:
                reported_bold.clear()
            if reported_singleton:
                reported_singleton.clear()
            if reported_subheadings:
                reported_subheadings.clear()
            record_dirty = False

        for tok_i, (cur_line, kind, primary, secondary) in enumerate(tokens):
            if cur_line < first_hdr_line:
                continue
            if rec_idx + 1 < n_headers and header_lines[rec_idx + 1] <= cur_line:
                if record_dirty:
                    _flush_record(header_lines[rec_idx])
                while rec_idx + 1 < n_headers and header_lines[rec_idx + 1] <= cur_line:
                    rec_idx += 1

            rec_start_line = header_lines[rec_idx]
            if cur_line == rec_start_line:
                continue

            # If this is the sole token in the current record, it cannot duplicate any field.
            if not record_dirty and (
                tok_i + 1 >= n_tokens
                or (rec_idx + 1 < n_headers and tokens[tok_i + 1][0] >= header_lines[rec_idx + 1])
            ):
                continue

            record_dirty = True
            if kind == "sub":
                sub_text = " ".join(secondary.strip().lower().split())
                sub_key = (primary, sub_text)
                if sub_key in subheadings:
                    if sub_key not in reported_subheadings:
                        reported_subheadings.add(sub_key)
                        issues.append(
                            (
                                "interleaved_record",
                                f"Line {cur_line}: duplicate subheading '{primary} "
                                f"{secondary.strip()}' inside record starting at "
                                f"line {rec_start_line} (first seen at line {subheadings[sub_key]}).",
                            )
                        )
                else:
                    subheadings[sub_key] = cur_line
                continue

            if kind == "bold":
                b_key = " ".join(primary.strip().lower().split())
                if b_key in bold_keys or (b_key in _SINGLETON_FIELD_KEYS and b_key in singleton_keys):
                    if b_key not in reported_bold and b_key not in reported_singleton:
                        reported_bold.add(b_key)
                        first_seen = bold_keys.get(b_key, singleton_keys.get(b_key, rec_start_line))
                        issues.append(
                            (
                                "interleaved_record",
                                f"Line {cur_line}: duplicate structured field '{primary.strip()}' "
                                f"inside record starting at line {rec_start_line} "
                                f"(first seen at line {first_seen}).",
                            )
                        )
                else:
                    bold_keys[b_key] = cur_line
                    if b_key in _SINGLETON_FIELD_KEYS:
                        singleton_keys[b_key] = cur_line
                continue

            p_key = primary.strip().lower()
            if p_key in _SINGLETON_FIELD_KEYS:
                if p_key in singleton_keys:
                    if p_key not in reported_singleton and p_key not in reported_bold:
                        reported_singleton.add(p_key)
                        issues.append(
                            (
                                "interleaved_record",
                                f"Line {cur_line}: duplicate field '{primary.strip()}' "
                                f"inside record starting at line {rec_start_line} "
                                f"(first seen at line {singleton_keys[p_key]}).",
                            )
                        )
                else:
                    singleton_keys[p_key] = cur_line
            else:
                plain_keys.setdefault(p_key, []).append(cur_line)

        _flush_record(header_lines[rec_idx])

    # Strict UID contiguity checks whenever any ledger-uid marker appears outside code fences.
    if has_uid:
        f_idx = 0
        for uid_match in _UID_MARKER_RE.finditer(text, 0, resolved_first_rec_offset):
            m_start = uid_match.start()
            in_fence, f_idx = _offset_in_fences(m_start, fenced_ranges, f_idx)
            if in_fence:
                continue
            uid_line = text.count("\n", 0, m_start) + 1
            if uid_line not in orphaned_uid_lines:
                orphaned_uid_lines.add(uid_line)
                issues.append(
                    (
                        "orphaned_record_line",
                        f"Line {uid_line}: orphaned ledger UID marker '{uid_match.group(2)}' "
                        "outside any dated record.",
                    )
                )

        if headers:
            records = parse_shard_records(text, cfg) if is_shard else parse_ledger(text, cfg).records
            for rec in records:
                rec_fence = 0
                occurrences: list[tuple[int, int, str | None, str, bool]] = []
                content_rel_indices: list[int] = []
                inline_uid_body_rel: set[int] = set()

                for rel_idx, raw_line in enumerate(rec.raw_lines):
                    rec_fence, is_fenced = update_fence_state(raw_line, rec_fence)
                    if is_fenced:
                        continue
                    abs_ln = rec.start_line + rel_idx
                    line_stripped = raw_line.strip()
                    if not line_stripped:
                        continue

                    matches_on_line = (
                        list(_UID_MARKER_RE.finditer(raw_line)) if "ledger-uid" in raw_line else []
                    )
                    if len(matches_on_line) > 1:
                        found_ids = ", ".join(m.group(2) for m in matches_on_line)
                        issues.append(
                            (
                                "interleaved_record",
                                f"Line {abs_ln}: multiple ledger UID markers on one line ({found_ids}) "
                                f"in record starting at line {rec.start_line}.",
                            )
                        )

                    remainder = _UID_MARKER_RE.sub("", raw_line).strip() if matches_on_line else line_stripped
                    is_standalone = bool(matches_on_line) and not remainder
                    for m in matches_on_line:
                        occurrences.append((rel_idx, abs_ln, m.group(1), m.group(2), is_standalone))
                        if rel_idx > 0 and not is_standalone:
                            inline_uid_body_rel.add(rel_idx)

                    if rel_idx > 0 and remainder and remainder not in sentinel_set:
                        content_rel_indices.append(rel_idx)

                if not occurrences:
                    continue

                distinct_uids = list(dict.fromkeys(occ[3] for occ in occurrences))
                if len(distinct_uids) > 1:
                    issues.append(
                        (
                            "interleaved_record",
                            f"Record starting at line {rec.start_line} mixes multiple interleaved "
                            f"ledger UIDs ({', '.join(distinct_uids)}).",
                        )
                    )

                for uid in distinct_uids:
                    first_ln = next(occ[1] for occ in occurrences if occ[3] == uid)
                    if uid in seen_uids:
                        issues.append(
                            (
                                "interleaved_record",
                                f"Record starting at line {rec.start_line} splits or duplicates "
                                f"ledger UID '{uid}' already seen at line {seen_uids[uid]}.",
                            )
                        )
                    else:
                        seen_uids[uid] = first_ln

                starts = [occ for occ in occurrences if occ[2] == "start"]
                ends = [occ for occ in occurrences if occ[2] == "end"]
                if starts or ends:
                    if len(starts) != 1 or len(ends) != 1:
                        issues.append(
                            (
                                "interleaved_record",
                                f"Record starting at line {rec.start_line} has unmatched "
                                f"ledger-uid-start ({len(starts)}) / ledger-uid-end ({len(ends)}) markers.",
                            )
                        )
                    else:
                        st_occ = starts[0]
                        en_occ = ends[0]
                        if st_occ[3] != en_occ[3] or st_occ[0] > en_occ[0]:
                            issues.append(
                                (
                                    "interleaved_record",
                                    f"Record starting at line {rec.start_line} has mismatched or "
                                    f"inverted ledger-uid-start '{st_occ[3]}' and "
                                    f"ledger-uid-end '{en_occ[3]}'.",
                                )
                            )
                        trailing_after_end = [c for c in content_rel_indices if c > en_occ[0]]
                        if trailing_after_end:
                            issues.append(
                                (
                                    "interleaved_record",
                                    f"Line {rec.start_line + trailing_after_end[0]}: content appears "
                                    f"after closing ledger-uid-end '{en_occ[3]}' (line {en_occ[1]}) "
                                    f"in record starting at line {rec.start_line}.",
                                )
                            )

                plain_standalones = [occ for occ in occurrences if occ[2] is None and occ[4]]
                if plain_standalones:
                    trailers_after_body = [
                        occ
                        for occ in plain_standalones
                        if any(c < occ[0] for c in content_rel_indices)
                    ]
                    if len(trailers_after_body) > 1 or len(plain_standalones) > 2:
                        issues.append(
                            (
                                "interleaved_record",
                                f"Record starting at line {rec.start_line} contains duplicate "
                                f"standalone ledger-uid trailers ({len(plain_standalones)} found).",
                            )
                        )
                    for tr_occ in trailers_after_body:
                        after_trailer = [c for c in content_rel_indices if c > tr_occ[0]]
                        if after_trailer:
                            issues.append(
                                (
                                    "interleaved_record",
                                    f"Line {rec.start_line + after_trailer[0]}: content appears after "
                                    f"closing UID trailer '{tr_occ[3]}' (line {tr_occ[1]}) in record "
                                    f"starting at line {rec.start_line} (split UID trailer).",
                                )
                            )
                            break

                if len(inline_uid_body_rel) >= 2:
                    untagged_body = [c for c in content_rel_indices if c not in inline_uid_body_rel]
                    if untagged_body:
                        issues.append(
                            (
                                "interleaved_record",
                                f"Line {rec.start_line + untagged_body[0]}: untagged line interleaved "
                                f"inside per-line UID-stamped record starting at line {rec.start_line}.",
                            )
                        )

    return issues, seen_uids

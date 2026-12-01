from __future__ import annotations

import datetime
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import NamedTuple

from git_ledger_rotate.config import LedgerConfig, LedgerError

_ISO_DATE_EXACT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_ISO_DATE_SEARCH_RE = re.compile(r"\b(\d{4}-\d{2}-\d{2})\b")
_ISO_MONTH_EXACT_RE = re.compile(r"^\d{4}-\d{2}$")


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


def parse_ledger(text: str, cfg: LedgerConfig) -> ParsedLedger:
    """Parse Markdown ledger text losslessly into preamble, pre-record lines, and dated records."""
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
    valid_date_cache: dict[str, bool] = {}
    fromisoformat = datetime.date.fromisoformat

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
                try:
                    fromisoformat(candidate)
                    is_valid = True
                except ValueError:
                    is_valid = False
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
    """Parse dated records from a frozen shard, skipping the 5-line header when marker is unset."""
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

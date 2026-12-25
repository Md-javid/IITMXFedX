"""Tolerant timestamp parsing.

Incident evidence mixes ISO-8601, epoch seconds or milliseconds, logger formats and RFC 2822 dates.
Everything is converted to aware UTC datetimes so ordering is chronological, not alphabetical.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from typing import Any

_FRACTION_RE = re.compile(r"(\.\d{6})\d+")
_FORMATS = ("%b %d %Y %H:%M:%S", "%d-%m-%Y %H:%M:%S", "%Y%m%dT%H%M%SZ", "%Y%m%dT%H%M%S", "%Y%m%dT%H%MZ")
_MONTHS = {name: number for number, name in enumerate("jan feb mar apr may jun jul aug sep oct nov dec".split(), start=1)}
# Zone names are ambiguous in general. IST is read as India Standard Time, the others in their most common sense.
_ZONES = {
    "IST": "+05:30", "EST": "-05:00", "EDT": "-04:00", "CST": "-06:00", "CDT": "-05:00", "MST": "-07:00", "MDT": "-06:00", "PST": "-08:00", "PDT": "-07:00",
    "CET": "+01:00", "CEST": "+02:00", "BST": "+01:00", "SGT": "+08:00", "JST": "+09:00", "UTC": "+00:00", "GMT": "+00:00", "Z": "+00:00",
}
_ZONE_NAMES = "|".join(sorted(_ZONES, key=len, reverse=True))
_MONTH = "(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
_CLOCK = r"(?P<clock>\d{2}:\d{2}(?::\d{2}(?:[.,]\d{1,9})?)?)"
_ZONE = rf"(?:\s?(?P<zone>(?:{_ZONE_NAMES})\b|[+-]\d{{2}}:?\d{{2}}\b))?"
_DAY_FIRST_RE = re.compile(rf"(?:\w{{3}},\s)?(?P<day>\d{{1,2}})[-/\s](?P<month>{_MONTH})[-/\s](?P<year>\d{{4}})[:\s]{_CLOCK}{_ZONE}")
_MONTH_FIRST_RE = re.compile(rf"(?:(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),?\s+)?(?P<month>{_MONTH})\s+(?P<day>\d{{1,2}})\s+{_CLOCK}(?:\s(?:UTC|GMT))?(?:\s(?P<year>\d{{4}})\b)?{_ZONE}")
_KLOG_RE = re.compile(r"[IWEF](?P<month>\d{2})(?P<day>\d{2})\s(?P<clock>\d{2}:\d{2}:\d{2}\.\d+)")
_ISO_RE = re.compile(rf"\d{{4}}[-/]\d{{2}}[-/]\d{{2}}(?:T|,?\s)\d{{2}}:\d{{2}}(?::\d{{2}}(?:[.,]\d{{1,9}})?)?(?:\s?(?:(?:{_ZONE_NAMES})\b|[+-]\d{{2}}:?\d{{2}}\b))?")
_COMPACT_RE = re.compile(r"\b\d{8}T\d{4}(?:\d{2})?Z?\b")
_EPOCH_RE = re.compile(r"(?<![\d.])1\d{9}(?:\d{3}|\.\d+)?(?![\d.])")
_IN_TEXT = (_ISO_RE, _COMPACT_RE, _DAY_FIRST_RE, _MONTH_FIRST_RE, _KLOG_RE)


def parse_timestamp(value: Any, *, year: int | None = None) -> datetime | None:
    """Return an aware UTC datetime, or None when the value is not a usable timestamp.

    `year` completes formats that leave it out, such as syslog. Without it those values are rejected.
    """
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, datetime):
        return _as_utc(value)
    if isinstance(value, (int, float)):
        return _from_epoch(float(value))
    text = str(value).strip().strip("[]")
    if not text:
        return None
    if re.fullmatch(r"\d{9,19}(?:\.\d+)?", text):
        return _from_epoch(float(text))

    candidate = re.sub(r"^(\d{4})[-/](\d{2})[-/](\d{2}),?(?=[T\s])", r"\1-\2-\3", text)
    candidate = re.sub(r"(:\d{2}),(\d+)", r"\1.\2", candidate)
    candidate = _FRACTION_RE.sub(r"\1", candidate)
    candidate = re.sub(rf"(?<=\d)\s*({_ZONE_NAMES})$", lambda m: _ZONES[m.group(1)], candidate)
    candidate = re.sub(r"\s+([+-]\d{2}:?\d{2})$", r"\1", candidate)
    try:
        return _as_utc(datetime.fromisoformat(candidate))
    except ValueError:
        pass
    for fmt in _FORMATS:
        try:
            return _as_utc(datetime.strptime(text, fmt))
        except ValueError:
            continue
    for pattern in (_DAY_FIRST_RE, _MONTH_FIRST_RE, _KLOG_RE):
        match = pattern.fullmatch(text)
        if match:
            return _from_parts(match.groupdict(), year)
    try:
        return _as_utc(parsedate_to_datetime(text))
    except (TypeError, ValueError, IndexError):
        return None


def find_timestamp(text: str, *, within: int = 60, year: int | None = None) -> tuple[datetime, int, int] | None:
    """Locate the first timestamp near the start of a line. Returns the time and where it begins and ends."""
    best: tuple[int, int, str] | None = None
    for pattern in _IN_TEXT:
        match = pattern.search(text)
        if match and match.start() <= within and (best is None or match.start() < best[0]):
            best = (match.start(), match.end(), match.group(0))
    if best is None:
        match = _EPOCH_RE.search(text)
        if match and match.start() <= 2:
            best = (match.start(), match.end(), match.group(0))
    if best is None:
        return None
    when = parse_timestamp(best[2], year=year)
    return (when, best[0], best[1]) if when else None


def _from_parts(parts: dict[str, str | None], default_year: int | None) -> datetime | None:
    year = parts.get("year") or default_year
    if not year:
        return None
    month = str(parts["month"])
    number = int(month) if month.isdigit() else _MONTHS[month.lower()]
    zone = parts.get("zone") or "+00:00"
    zone = _ZONES.get(zone, zone)
    clock = _FRACTION_RE.sub(r"\1", str(parts["clock"]).replace(",", "."))
    try:
        return _as_utc(datetime.fromisoformat(f"{int(year):04d}-{number:02d}-{int(str(parts['day'])):02d}T{clock}{zone}"))
    except ValueError:
        return None


def _from_epoch(number: float) -> datetime | None:
    for divisor in (1.0, 1e3, 1e6, 1e9):
        seconds = number / divisor
        if 946_684_800 <= seconds <= 4_102_444_800:  # years 2000 to 2100
            return datetime.fromtimestamp(seconds, tz=timezone.utc)
    return None


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def iso(value: datetime | None) -> str | None:
    return value.strftime("%Y-%m-%dT%H:%M:%SZ") if value else None


def humanize(delta: timedelta) -> str:
    """Render a duration the way an engineer would say it."""
    seconds = abs(int(delta.total_seconds()))
    if seconds < 90:
        return f"{seconds} s"
    minutes = round(seconds / 60)
    if minutes < 90:
        return f"{minutes} min"
    hours = seconds / 3600
    if hours < 48:
        return f"{hours:.1f} h"
    return f"{hours / 24:.1f} days"

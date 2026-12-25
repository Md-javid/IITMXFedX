"""Loads the mechanism catalogue and matches text against it."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import yaml

from src.schemas.enums import FailureDomain

_CATALOG_PATH = Path(__file__).with_name("mechanisms.yaml")


@dataclass(frozen=True)
class Mechanism:
    """One kind of failure and the kinds of change that can produce it."""

    id: str
    title: str
    domain: str
    canonical_class: str
    intrinsic: float
    patterns: tuple[re.Pattern[str], ...]
    explained_by: dict[str, float]
    needs: str

    def hits(self, text: str) -> int:
        return sum(1 for pattern in self.patterns if pattern.search(text))


class MechanismCatalog:
    """Immutable, versioned set of mechanisms."""

    def __init__(self, mechanisms: tuple[Mechanism, ...], version: str, sha256: str) -> None:
        self.mechanisms = mechanisms
        self.version = version
        self.sha256 = sha256
        self._by_id = {m.id: m for m in mechanisms}

    def get(self, mechanism_id: str) -> Mechanism | None:
        return self._by_id.get(mechanism_id)

    def match(self, text: str) -> list[tuple[Mechanism, float]]:
        """Return matching mechanisms, strongest first.

        Strength rewards several independent phrasings of the same failure and mechanisms that identify their
        cause more precisely, so "certificate expired" outranks the generic "connection failed" beside it.
        """
        scored = []
        for mechanism in self.mechanisms:
            hits = mechanism.hits(text)
            if hits:
                scored.append((mechanism, hits + mechanism.intrinsic))
        scored.sort(key=lambda pair: pair[1], reverse=True)
        return scored

    def domain_scores(self, text: str) -> list[tuple[str, float]]:
        totals: dict[str, float] = {}
        for mechanism, strength in self.match(text):
            totals[mechanism.domain] = totals.get(mechanism.domain, 0.0) + strength
        return sorted(totals.items(), key=lambda pair: pair[1], reverse=True)


@lru_cache(maxsize=1)
def load_catalog() -> MechanismCatalog:
    """Parse and validate the catalogue once per process."""
    raw_text = _CATALOG_PATH.read_text(encoding="utf-8")
    data = yaml.safe_load(raw_text)
    canonical = {member.value for member in FailureDomain}
    mechanisms: list[Mechanism] = []
    seen: set[str] = set()
    for entry in data["mechanisms"]:
        if entry["id"] in seen:
            raise ValueError(f"Duplicate mechanism id '{entry['id']}'.")
        seen.add(entry["id"])
        family = entry.get("canonical_class", entry["class"])
        if family not in canonical:
            raise ValueError(f"Mechanism '{entry['id']}' has unknown canonical class '{family}'.")
        mechanisms.append(
            Mechanism(
                id=entry["id"],
                title=entry["title"],
                domain=entry["class"],
                canonical_class=family,
                intrinsic=float(entry["intrinsic"]),
                patterns=tuple(re.compile(p, re.IGNORECASE) for p in entry["patterns"]),
                explained_by={str(k): float(v) for k, v in entry["explained_by"].items()},
                needs=entry["needs"],
            )
        )
    digest = hashlib.sha256(raw_text.replace("\r\n", "\n").encode("utf-8")).hexdigest()
    return MechanismCatalog(tuple(mechanisms), str(data["version"]), digest)

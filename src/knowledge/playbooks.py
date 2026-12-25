"""Loads the response playbooks that accompany the mechanism catalogue."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import yaml

_PATH = Path(__file__).with_name("playbooks.yaml")


@dataclass(frozen=True)
class Advice:
    title: str
    description: str


@dataclass(frozen=True)
class Playbook:
    mechanism_id: str
    contain: Advice | None
    resolve: Advice
    prevent: Advice
    no_action: str
    watch: str
    backfill: bool


@dataclass(frozen=True)
class PlaybookLibrary:
    version: str
    sha256: str
    default: Playbook
    by_mechanism: dict[str, Playbook]

    def get(self, mechanism_id: str) -> Playbook:
        return self.by_mechanism.get(mechanism_id, self.default)


@lru_cache(maxsize=1)
def load_playbooks() -> PlaybookLibrary:
    raw = _PATH.read_bytes()
    data = yaml.safe_load(raw.decode("utf-8"))
    base = data["default"]

    def build(mechanism_id: str, entry: dict) -> Playbook:
        def advice(key: str) -> Advice | None:
            value = entry.get(key) or (base.get(key) if key != "contain" else None)
            return Advice(value["title"], value["description"]) if value else None

        return Playbook(
            mechanism_id, advice("contain"), advice("resolve"), advice("prevent"),  # type: ignore[arg-type]
            entry.get("no_action", base["no_action"]), entry.get("watch", base["watch"]), bool(entry.get("backfill")),
        )

    return PlaybookLibrary(
        str(data["version"]), hashlib.sha256(raw).hexdigest(), build("", base), {key: build(key, entry) for key, entry in data["playbooks"].items()}
    )

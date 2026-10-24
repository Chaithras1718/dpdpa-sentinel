"""Offline mode: bundled groups of synthetic events that replay through the real rule engine with no network.

Each dataset is a small JSON file in `backend/offline/`: a titled group of events. Events may contain tokens such as
`{aadhaar}`, `{pan}` or `{mobile}`; they are filled with freshly generated FAKE values each time a group plays
(valid checksums, so the detectors behave exactly as they would on real data) and nothing sensitive is stored in the files.
"""
from __future__ import annotations

import asyncio
import json
import random
import re
import string
import time
from collections import deque
from pathlib import Path
from typing import Any, Callable

from .detectors import verhoeff_check_digit, verhoeff_valid
from .models import Event
from .pipeline import validate_event

# From a checkout the repo's backend/offline wins; an installed wheel carries a copy at sentinel/_offline.
_REPO = Path(__file__).resolve().parent.parent / "offline"
DEFAULT_DIR = _REPO if _REPO.is_dir() else Path(__file__).resolve().parent / "_offline"


class DatasetError(Exception):
    """An offline dataset file is malformed. Raised at startup so a broken file never fails silently."""


# ------------------------------------------------------------------ fake value generators
def _digits(r: random.Random, n: int) -> str:
    return "".join(r.choices(string.digits, k=n))


def _aadhaar(r: random.Random) -> str:
    base = str(r.randint(2, 9)) + _digits(r, 10)
    return base + verhoeff_check_digit(base)


def _spaced(a: str) -> str:
    return f"{a[:4]} {a[4:8]} {a[8:]}"


def _lookalike(r: random.Random) -> str:
    while True:  # a 12-digit number that FAILS the Verhoeff checksum: it must not be flagged
        n = str(r.randint(2, 9)) + _digits(r, 11)
        if not verhoeff_valid(n):
            return _spaced(n)


def _pan(r: random.Random) -> str:
    up = string.ascii_uppercase
    return "".join(r.choices(up, k=3)) + "P" + r.choice(up) + _digits(r, 4) + r.choice(up)


def _card(r: random.Random) -> str:
    body = "4" + _digits(r, 14)
    total = 0
    for i, ch in enumerate(reversed(body)):
        d = int(ch) * (2 if i % 2 == 0 else 1)
        total += d - 9 if d > 9 else d
    return body + str((10 - total % 10) % 10)


def _ip(r: random.Random) -> str:
    while True:  # public addresses only; private ranges are intentionally ignored by the detector
        a, b, c, d = r.randint(11, 223), r.randint(0, 255), r.randint(0, 255), r.randint(1, 254)
        if a not in (10, 127, 172, 192, 169, 100, 198, 203):
            return f"{a}.{b}.{c}.{d}"


GENERATORS: dict[str, Callable[[random.Random], str]] = {
    "aadhaar": _aadhaar,
    "aadhaar_spaced": lambda r: _spaced(_aadhaar(r)),
    "lookalike": _lookalike,
    "pan": _pan,
    "mobile": lambda r: str(r.randint(6, 9)) + _digits(r, 9),
    "card": _card,
    "email": lambda r: f"{r.choice(['asha', 'ravi', 'meera', 'kabir', 'sneha'])}{r.randint(10, 99)}@example.com",
    "ip": _ip,
    "user": lambda r: "user_" + "".join(r.choices("0123456789abcdef", k=8)),
    "order": lambda r: "ORD" + _digits(r, 8),
}
_TOKEN = re.compile(r"\{(" + "|".join(sorted(GENERATORS, key=len, reverse=True)) + r")\}")
_NOW = re.compile(r"^\{now(?:-(\d+))?\}$")


def expand(value: Any, r: random.Random, now: float) -> Any:
    """Fill the tokens in a dataset event. `{now-3600}` becomes a timestamp one hour ago (a number)."""
    if isinstance(value, dict):
        return {k: expand(v, r, now) for k, v in value.items()}
    if isinstance(value, list):
        return [expand(v, r, now) for v in value]
    if isinstance(value, str):
        m = _NOW.match(value)
        if m:
            return now - int(m.group(1) or 0)
        return _TOKEN.sub(lambda t: GENERATORS[t.group(1)](r), value)
    return value


# ------------------------------------------------------------------ datasets
class Group:
    def __init__(self, gid: str, title: str, description: str, section: str, events: list[dict]):
        self.id, self.title, self.description, self.section, self.events = gid, title, description, section, events

    @property
    def total(self) -> int:
        return len(self.events)


def load_groups(directory: str | Path | None = None) -> list[Group]:
    base = Path(directory or DEFAULT_DIR)
    groups: list[Group] = []
    for path in sorted(base.glob("*.json")):
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
            groups.append(Group(doc["id"], doc["title"], doc.get("description", ""), doc.get("section", ""), list(doc["events"])))
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise DatasetError(f"{path.name}: {exc}") from exc
    ids = [g.id for g in groups]
    if len(ids) != len(set(ids)):
        raise DatasetError("duplicate dataset ids")
    return groups


class OfflinePlayer:
    """Plays dataset groups through `emit` at a steady pace, one event at a time, and tracks progress."""

    def __init__(self, groups: list[Group], speed: float = 4.0, seed: int = 2026):
        self.groups = {g.id: g for g in groups}
        self.order = [g.id for g in groups]
        self.speed = max(0.2, speed)
        self.seed = seed
        self.sent = {gid: 0 for gid in self.order}
        self.queue: deque[str] = deque()
        self.current: str | None = None
        self._plays = 0
        self._generation = 0
        self._wake = asyncio.Event()

    # -- control
    def run(self, gid: str) -> None:
        if gid not in self.groups:
            raise KeyError(gid)
        if gid not in self.queue and gid != self.current:
            self.sent[gid] = 0
            self.queue.append(gid)
            self._wake.set()

    def run_all(self) -> None:
        for gid in self.order:
            self.run(gid)

    def reset(self) -> None:
        self.queue.clear()
        self.current = None
        self.sent = {gid: 0 for gid in self.order}
        self._generation += 1

    @property
    def playing(self) -> bool:
        return bool(self.current or self.queue)

    def state(self, gid: str) -> str:
        if gid == self.current:
            return "running"
        if gid in self.queue:
            return "queued"
        return "done" if self.sent[gid] >= self.groups[gid].total else "idle"

    def expanded(self, gid: str, now: float | None = None) -> list[dict]:
        """The group's events with fresh fake values. Deterministic for a given seed and play number."""
        r = random.Random(f"{self.seed}:{gid}:{self._plays}")
        now = now or time.time()
        return [expand(e, r, now) for e in self.groups[gid].events]

    def validate(self) -> None:
        """Every event in every dataset must be a valid Sentinel event."""
        for gid in self.order:
            for i, raw in enumerate(self.expanded(gid)):
                try:
                    ev = Event(**raw)
                    validate_event(ev)
                except Exception as exc:
                    raise DatasetError(f"{gid} event #{i + 1}: {exc}") from exc

    # -- playback
    async def loop(self, emit: Callable[[Event], bool]) -> None:
        while True:
            await self._wake.wait()
            self._wake.clear()
            while self.queue:
                gid, gen = self.queue.popleft(), self._generation
                self.current = gid
                self._plays += 1
                for raw in self.expanded(gid):
                    if gen != self._generation:
                        break
                    ev = Event(**raw)
                    ev.group = gid
                    emit(ev)
                    self.sent[gid] += 1
                    await asyncio.sleep(1 / self.speed)
                if gen == self._generation:
                    self.current = None

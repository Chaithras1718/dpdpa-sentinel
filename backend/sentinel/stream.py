"""Live public data source: Wikimedia EventStreams `recentchange` (Server-Sent Events).

https://stream.wikimedia.org/v2/stream/recentchange is a free, unauthenticated, continuously
updating feed of every edit and log action across Wikimedia projects. We treat each change as a
line of application telemetry. Anonymous editors appear in it by IP address, and edit summaries
occasionally contain emails or phone numbers, so it is a genuine, unscripted source of personal
data in free text - a realistic stand-in for production logs.

The data is public by design. Findings demonstrate the detectors on real streaming text; they are
not claims that Wikimedia has breached any law. Evidence is masked and nothing raw is stored.
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
import threading
import time
import urllib.request
from collections import deque
from dataclasses import dataclass, field
from typing import AsyncIterator, Callable

from .models import Event

log = logging.getLogger("sentinel.stream")
URL = "https://stream.wikimedia.org/v2/stream/recentchange"
_CTRL = re.compile(r"[\x00-\x1f\x7f]+")
# Projects we show as their own "service"; everything else is grouped so the dashboard stays readable.
FOCUS_WIKIS = {"enwiki", "dewiki", "frwiki", "eswiki", "jawiki", "ruwiki", "commonswiki", "wikidatawiki",
               "hiwiki", "tawiki", "tewiki", "bnwiki", "mrwiki", "mlwiki", "knwiki", "guwiki"}


def _clean(value, limit: int) -> str:
    return _CTRL.sub(" ", str(value or "")).strip()[:limit]


def change_to_event(d: dict, include_bots: bool = False) -> Event | None:
    """Map one recentchange record to a telemetry log event, or None if it is unusable.

    Bot edits are skipped by default: they carry no personal identifiers and are about half the traffic.
    """
    if d.get("bot") and not include_bots:
        return None
    meta = d.get("meta") or {}
    wiki = _clean(d.get("wiki"), 40)
    kind = _clean(d.get("type"), 20)
    if not wiki or not kind or d.get("user") is None:
        return None
    service = f"wiki-{wiki}" if wiki in FOCUS_WIKIS else "wiki-other"
    message = (f"mw.{kind} wiki={wiki} user={_clean(d.get('user'), 80)} title={_clean(d.get('title'), 200)} "
               f"comment={_clean(d.get('comment'), 500)}")
    ts = d.get("timestamp")
    ev = Event(
        id=("wm-" + str(meta.get("id", "")))[:64] if meta.get("id") else None,
        ts=float(ts) if isinstance(ts, (int, float)) else None,
        service=service, env="prod", type="log", level="INFO", sink="public", message=message,
    )
    ev._train = True
    return ev


@dataclass
class StreamStatus:
    source: str = "wikimedia"
    enabled: bool = False
    connected: bool = False
    received: int = 0
    accepted: int = 0
    dropped: int = 0
    skipped: int = 0
    reconnects: int = 0
    last_event_ts: float = 0.0
    last_error: str = ""
    started: float = field(default_factory=time.time)
    _recent: deque = field(default_factory=lambda: deque(maxlen=2000), repr=False)

    def mark_accepted(self) -> None:
        self.accepted += 1
        self.last_event_ts = time.time()
        self._recent.append(self.last_event_ts)

    def eps(self, horizon: float = 10.0) -> float:
        now = time.time()
        n = sum(1 for t in self._recent if now - t <= horizon)
        return round(n / horizon, 2)

    def to_dict(self) -> dict:
        return {"source": self.source, "enabled": self.enabled, "connected": self.connected,
                "received": self.received, "accepted": self.accepted, "dropped": self.dropped, "skipped": self.skipped,
                "reconnects": self.reconnects, "events_per_sec": self.eps(),
                "last_event_ts": self.last_event_ts or None, "last_error": self.last_error}


class RateLimiter:
    """Token bucket so a busy public feed cannot overwhelm a small instance."""

    def __init__(self, per_second: float, clock: Callable[[], float] = time.monotonic):
        self.rate, self.capacity, self.clock = per_second, max(1.0, per_second * 2), clock
        self.tokens, self.last = self.capacity, clock()

    def allow(self) -> bool:
        now = self.clock()
        self.tokens = min(self.capacity, self.tokens + (now - self.last) * self.rate)
        self.last = now
        if self.tokens >= 1:
            self.tokens -= 1
            return True
        return False


async def consume(lines: AsyncIterator[str], enqueue: Callable[[Event], bool], status: StreamStatus,
                  limiter: RateLimiter) -> None:
    """Parse SSE lines and hand accepted events to `enqueue` (returns False when the queue is full)."""
    async for line in lines:
        if not line.startswith("data:"):
            continue
        status.received += 1
        try:
            ev = change_to_event(json.loads(line[5:].strip()))
        except (ValueError, TypeError):
            continue
        if ev is None:
            status.skipped += 1
            continue
        if not limiter.allow():  # the cap applies to events we would analyse, so skipped bots do not use it up
            status.dropped += 1
            continue
        if enqueue(ev):
            status.mark_accepted()
        else:
            status.dropped += 1


async def sse_lines(url: str, headers: dict[str, str], status: StreamStatus, read_timeout: float = 60.0) -> AsyncIterator[str]:
    """Yield SSE lines from a blocking urllib connection running in a daemon thread.

    Wikimedia's edge answers 403 to httpx's request fingerprint but accepts urllib, and urllib
    keeps this dependency-free. Lines are handed to the event loop through a bounded queue; if the
    loop falls behind, lines are dropped rather than blocking the socket.
    """
    loop = asyncio.get_running_loop()
    q: asyncio.Queue = asyncio.Queue(maxsize=2000)
    stop = threading.Event()

    def put(item) -> None:
        try:
            q.put_nowait(item)
        except asyncio.QueueFull:
            if isinstance(item, tuple):  # the end marker must always get through
                q.get_nowait()
                q.put_nowait(item)

    def reader() -> None:
        error: Exception | None = None
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=read_timeout) as resp:
                loop.call_soon_threadsafe(setattr, status, "connected", True)
                for raw in resp:
                    if stop.is_set():
                        break
                    loop.call_soon_threadsafe(put, raw.decode("utf-8", "replace").rstrip("\r\n"))
        except Exception as exc:  # network errors are expected on a long-lived stream
            error = exc
        finally:
            try:
                loop.call_soon_threadsafe(put, ("end", error))
            except RuntimeError:  # loop already closed during shutdown
                pass

    threading.Thread(target=reader, name="wikimedia-sse", daemon=True).start()
    try:
        while True:
            item = await q.get()
            if isinstance(item, tuple):
                if item[1] is not None:
                    raise item[1]
                return
            yield item
    finally:
        stop.set()


async def run_wikimedia(enqueue: Callable[[Event], bool], status: StreamStatus, max_eps: float, contact: str,
                        url: str = URL) -> None:
    """Connect, consume, and reconnect forever with exponential backoff."""
    headers = {"Accept": "text/event-stream",
               "User-Agent": f"dpdpa-sentinel/1.0 (compliance-monitoring demo; {contact or 'no contact set'})"}
    if not contact:
        log.warning("SENTINEL_STREAM_CONTACT is empty - Wikimedia asks API clients to identify themselves with a contact")
    limiter = RateLimiter(max_eps)
    backoff = 1.0
    status.enabled = True
    while True:
        started = time.monotonic()
        try:
            await consume(sse_lines(url, headers, status), enqueue, status, limiter)
            status.last_error = "stream closed by server"
        except asyncio.CancelledError:
            status.connected = False
            raise
        except Exception as exc:
            status.last_error = f"{type(exc).__name__}: {exc}"[:200]
        log.warning("stream interrupted: %s", status.last_error)
        status.connected = False
        status.reconnects += 1
        if time.monotonic() - started > 30:  # it ran for a while, so retry quickly
            backoff = 1.0
        await asyncio.sleep(backoff)
        backoff = min(backoff * 2, 60.0)

"""Live public data source: GitHub public push events -> commit metadata.

`GET /events` lists recent public pushes but, since GitHub trimmed that payload, no longer carries
commit authors or emails. We therefore fetch each pushed head commit (`GET /repos/{repo}/commits/{sha}`)
and treat its author email as personal data in telemetry. Git author emails are public metadata, widely
considered personal data, and common, which makes this a far richer real stream than most.

Privacy by construction: the event we build contains only a hashed repository id, the branch and the
email. Author names, commit subjects and repository owners are deliberately left out, and addresses
at `noreply.github.com` (GitHub's pseudonymous form) are not treated as personal data. The pipeline then
redacts the email before anything is stored.

Rate limits: unauthenticated GitHub allows 60 requests/hour, enough for a trickle. Set
`SENTINEL_GITHUB_TOKEN` (a fine-grained token with no scopes is enough for public data) for 5,000/hour.
The token is only ever sent to api.github.com and is never logged or returned by the API.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import OrderedDict, deque
from typing import Awaitable, Callable

from .models import Event
from .stream import RateLimiter, StreamStatus

log = logging.getLogger("sentinel.github")
API = "https://api.github.com"
_CTRL = re.compile(r"[\x00-\x1f\x7f]+")
Transport = Callable[[str, dict], "tuple[int, dict, bytes]"]


def _clean(value, limit: int) -> str:
    return _CTRL.sub(" ", str(value or "")).strip()[:limit]


def commit_to_event(repo: str, ref: str, detail: dict) -> Event | None:
    """Build a minimal telemetry line from a commit. Returns None if there is no usable author email."""
    c = detail.get("commit") or {}
    email = _clean((c.get("author") or {}).get("email"), 120)
    sha = _clean(detail.get("sha"), 40)
    if not email or not sha:
        return None
    if email.lower().endswith("noreply.github.com"):
        email = "noreply"  # GitHub's pseudonymous address: not personal data
    repo_id = "r_" + hashlib.sha1(repo.encode()).hexdigest()[:8]
    branch = _clean(ref.rsplit("/", 1)[-1], 60) or "unknown"
    ev = Event(id=f"gh-{sha[:16]}", service="github-commits", env="prod", type="log", level="INFO", sink="public",
               message=f"git.commit repo={repo_id} branch={branch} email={email}")
    ev._train = True
    return ev


def plan_gap(remaining: int | None, reset: float, now: float, reserve: int, min_gap: float) -> float:
    """Seconds to wait before the next request so the remaining budget lasts until the window resets."""
    if remaining is None:
        return min_gap
    usable = remaining - reserve
    if usable <= 0:
        return max(0.0, reset - now) + 1.0
    return max(min_gap, max(0.0, reset - now) / usable)


def _request(url: str, headers: dict, timeout: float = 20.0) -> tuple[int, dict, bytes]:
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read()
    except urllib.error.HTTPError as e:  # 304, 403, 404 ... are normal outcomes here
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()[:2000]


async def run_github(enqueue: Callable[[Event], bool], status: StreamStatus, token: str, max_eps: float, contact: str,
                     transport: Transport | None = None,
                     sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
                     clock: Callable[[], float] = time.time,
                     max_iterations: int | None = None) -> None:
    """Poll push events, fetch each new head commit within the rate budget, and enqueue it."""
    transport = transport or _request
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
               "User-Agent": f"dpdpa-sentinel/1.0 (compliance-monitoring demo; {contact or 'no contact set'})"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    else:
        log.warning("SENTINEL_GITHUB_TOKEN is not set - limited to 60 requests/hour, so the GitHub source is a trickle")
    min_gap, base_poll, reserve = (0.5, 60.0, 20) if token else (20.0, 180.0, 6)
    limiter = RateLimiter(max_eps)
    budget: dict = {"remaining": None, "reset": 0.0}
    seen: OrderedDict[str, None] = OrderedDict()
    pending: deque[tuple[str, str, str]] = deque(maxlen=500)  # (repo, head sha, ref); oldest dropped first
    etag, next_poll, errors, loops = None, 0.0, 0, 0
    status.enabled = True

    async def call(url: str, extra: dict | None = None) -> tuple[int, dict, bytes]:
        st, hd, body = await asyncio.to_thread(transport, url, {**headers, **(extra or {})})
        if "x-ratelimit-remaining" in hd:
            budget["remaining"] = int(hd["x-ratelimit-remaining"])
            budget["reset"] = float(hd.get("x-ratelimit-reset", 0) or 0)
        return st, hd, body

    while max_iterations is None or loops < max_iterations:
        loops += 1
        try:
            now = clock()
            rem = budget["remaining"]
            if rem is not None and rem - reserve <= 0 and budget["reset"] > now:
                wait = min(budget["reset"] - now + 1, 3700)
                status.connected, status.last_error = False, f"rate limited; resuming in {int(wait)}s"
                await sleep(wait)
                budget["remaining"] = None
                continue
            if now >= next_poll:
                st, hd, body = await call(f"{API}/events?per_page=100", {"If-None-Match": etag} if etag else None)
                status.connected, status.last_error = st in (200, 304), ("" if st in (200, 304) else f"HTTP {st}")
                if st == 200:
                    etag = hd.get("etag") or etag
                    for e in reversed(json.loads(body)):
                        if e.get("type") != "PushEvent" or e.get("id") in seen:
                            continue
                        seen[e["id"]] = None
                        while len(seen) > 5000:
                            seen.popitem(last=False)
                        p, repo = e.get("payload") or {}, (e.get("repo") or {}).get("name")
                        if repo and p.get("head"):
                            if len(pending) == pending.maxlen:
                                status.dropped += 1
                            pending.append((repo, p["head"], p.get("ref", "")))
                            status.received += 1
                next_poll = now + max(float(hd.get("x-poll-interval", 0) or 0), base_poll)
                errors = 0
            elif pending:
                repo, sha, ref = pending.pop()  # newest first keeps the feed fresh when the budget is tight
                st, _, body = await call(f"{API}/repos/{repo}/commits/{urllib.parse.quote(sha)}")
                if st == 200:
                    ev = commit_to_event(repo, ref, json.loads(body))
                    if ev is None:
                        status.skipped += 1
                    elif not limiter.allow():
                        status.dropped += 1
                    elif enqueue(ev):
                        status.mark_accepted()
                    else:
                        status.dropped += 1
                else:
                    status.skipped += 1  # repo deleted, private or force-pushed away
                await sleep(plan_gap(budget["remaining"], budget["reset"], clock(), reserve, min_gap))
            else:
                await sleep(max(1.0, min(5.0, next_poll - now)))
        except asyncio.CancelledError:
            status.connected = False
            raise
        except Exception as exc:
            errors += 1
            status.connected, status.last_error = False, f"{type(exc).__name__}: {exc}"[:200]
            log.warning("github source error: %s", status.last_error)
            await sleep(min(30.0 * errors, 300.0))

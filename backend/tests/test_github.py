import asyncio
import json

from sentinel.config import Settings
from sentinel.github import commit_to_event, plan_gap, run_github
from sentinel.models import Event
from sentinel.stream import StreamStatus


def commit(sha="a" * 40, email="dev.person@example.org", name="Dev Person", subject="Fix bug for Dev"):
    return {"sha": sha, "commit": {"author": {"name": name, "email": email}, "message": subject + "\n\nbody"}}


# ------------------------------------------------------------------ mapping and privacy
def test_commit_event_keeps_email_only():
    ev = commit_to_event("octo/secret-project", "refs/heads/feature/x", commit())
    assert ev.service == "github-commits" and ev.sink == "public" and ev._train is True
    assert ev.id == "gh-" + "a" * 16
    assert "email=dev.person@example.org" in ev.message and "branch=x" in ev.message
    for leaked in ("Dev Person", "Fix bug", "octo", "secret-project"):
        assert leaked not in ev.message


def test_noreply_and_missing_emails():
    ev = commit_to_event("o/r", "refs/heads/main", commit(email="123+dev@users.noreply.github.com"))
    assert "email=noreply" in ev.message and "@" not in ev.message
    assert commit_to_event("o/r", "refs/heads/main", commit(email="")) is None
    assert commit_to_event("o/r", "refs/heads/main", {"commit": {}}) is None


def test_real_email_flows_through_pipeline_and_is_redacted(pipeline):
    ev = commit_to_event("o/r", "refs/heads/main", commit())
    result, record = pipeline.process(ev)
    assert {v["rule_id"] for v in result.violations} == {"PII-LOG-005"}
    assert "dev.person" not in str(record) and "dev.person" not in str(pipeline.store.get_event(record["id"]))
    result, _ = pipeline.process(commit_to_event("o/r", "refs/heads/main", commit("b" * 40, "1+x@users.noreply.github.com")))
    assert result.status == "compliant"


def test_plan_gap():
    assert plan_gap(None, 0, 0, 20, 0.5) == 0.5
    assert plan_gap(5000, 3600, 0, 20, 0.5) == pytest_approx(3600 / 4980)   # spread the budget over the window
    assert plan_gap(5000, 100, 0, 20, 0.5) == 0.5                           # never faster than the floor
    assert plan_gap(50, 100, 0, 20, 0.5) == pytest_approx(100 / 30)
    assert plan_gap(10, 100, 0, 20, 0.5) == 101.0  # exhausted: wait for the reset


def pytest_approx(v):
    import pytest
    return pytest.approx(v)


# ------------------------------------------------------------------ run loop with a fake transport
class Fake:
    def __init__(self, token=True):
        self.now = 1000.0
        self.calls, self.sleeps = [], []
        self.remaining = 5000
        self.events_etag = 'W/"e1"'
        self.push_events = [
            {"id": "1", "type": "PushEvent", "repo": {"name": "o/a"}, "payload": {"head": "1" * 40, "ref": "refs/heads/main"}},
            {"id": "2", "type": "PushEvent", "repo": {"name": "o/b"}, "payload": {"head": "2" * 40, "ref": "refs/heads/dev"}},
            {"id": "3", "type": "WatchEvent", "repo": {"name": "o/c"}, "payload": {}},
            {"id": "4", "type": "PushEvent", "repo": {"name": "o/gone"}, "payload": {"head": "4" * 40, "ref": "refs/heads/x"}},
        ]

    def clock(self):
        return self.now

    async def sleep(self, s):
        self.sleeps.append(s)
        self.now += s

    def transport(self, url, headers):
        self.calls.append((url, dict(headers)))
        self.remaining -= 1
        rl = {"x-ratelimit-remaining": str(self.remaining), "x-ratelimit-reset": str(self.now + 3600)}
        if url.endswith("/events?per_page=100"):
            if headers.get("If-None-Match") == self.events_etag:
                return 304, rl, b""
            return 200, {**rl, "etag": self.events_etag, "x-poll-interval": "60"}, json.dumps(self.push_events).encode()
        if "/o/gone/" in url:
            return 404, rl, b"{}"
        sha = url.rsplit("/", 1)[-1]
        email = "noreply" if sha.startswith("2") else "real.person@example.com"
        return 200, rl, json.dumps(commit(sha, email + ("" if "@" in email else "@users.noreply.github.com"))).encode()


def run(fake, token="tok", iterations=30, max_eps=100.0):
    got, status = [], StreamStatus(source="github")
    asyncio.run(run_github(lambda ev: got.append(ev) or True, status, token, max_eps, "me@example.com",
                           transport=fake.transport, sleep=fake.sleep, clock=fake.clock, max_iterations=iterations))
    return got, status


def test_run_fetches_each_new_push_once_and_uses_etag():
    f = Fake()
    got, status = run(f, iterations=40)
    urls = [c[0] for c in f.calls]
    assert sum(u.endswith("/events?per_page=100") for u in urls) >= 2          # polled again after the interval
    assert any(c[1].get("If-None-Match") == f.events_etag for c in f.calls)    # conditional request on the 2nd poll
    commit_urls = [u for u in urls if "/commits/" in u]
    assert len(commit_urls) == len(set(commit_urls)) == 3                      # no duplicates; WatchEvent ignored
    assert {e.id for e in got} == {"gh-" + "1" * 16, "gh-" + "2" * 16}
    assert status.received == 3 and status.accepted == 2 and status.skipped == 1 and status.connected is True


def test_token_goes_only_in_authorization_header_and_never_into_events():
    f = Fake()
    got, _ = run(f, token="ghp_SECRET")
    assert all(c[1].get("Authorization") == "Bearer ghp_SECRET" for c in f.calls)
    assert all("ghp_SECRET" not in e.message for e in got)
    assert all("Authorization" not in c[1] for c in run_unauth().calls)


def run_unauth():
    f = Fake()
    run(f, token="", iterations=6)
    return f


def test_waits_for_reset_when_budget_exhausted():
    f = Fake()
    f.remaining = 22  # after a couple of calls the reserve of 20 is hit
    got, status = run(f, iterations=12)
    assert any(s > 3000 for s in f.sleeps)  # slept until the window reset
    assert "rate limited" in status.last_error or status.connected


def test_unauthenticated_mode_is_throttled_hard():
    f = Fake()
    run(f, token="", iterations=10)
    commit_sleeps = [s for s in f.sleeps if s >= 20]
    assert commit_sleeps, "unauthenticated mode must space requests out"


def test_transport_errors_back_off_and_recover():
    f = Fake()
    real = f.transport
    state = {"n": 0}

    def flaky(url, headers):
        state["n"] += 1
        if state["n"] == 1:
            raise OSError("network down")
        return real(url, headers)

    f.transport = flaky
    got, status = run(f, iterations=15)
    assert 30.0 in f.sleeps and len(got) == 2


# ------------------------------------------------------------------ settings
def test_stream_setting_parsing():
    assert Settings(stream="wikimedia, GitHub").streams == frozenset({"wikimedia", "github"})
    assert Settings(stream="off").streams == frozenset() and Settings().streams == frozenset()
    assert "ghp_x" not in repr(Settings(github_token="ghp_x"))

import pytest
from fastapi.testclient import TestClient

from sentinel.config import load_config
from sentinel.engine import EVALUATORS
from sentinel.models import Event
from sentinel.pipeline import Pipeline
from sentinel.store import Store
from shopeasy.app import ShopSettings, create_app
from shopeasy.security import DEMO_STAFF
from shopeasy.telemetry import Telemetry

PASSWORDS = {u: p for u, p, _, _ in DEMO_STAFF}


class World:
    """A running ShopEasy wired to a recorder, plus a real Sentinel engine to judge what it emitted."""

    def __init__(self, client: TestClient, events: list[dict], db_path: str):
        self.client, self.events = client, events
        self.cfg = load_config(known_kinds=set(EVALUATORS))

    def login(self, role: str) -> dict:
        self.client.cookies.clear()
        path = "/api/admin/login" if role == "admin" else "/api/staff/login"  # administrators have their own window
        r = self.client.post(path, json={"username": role, "password": PASSWORDS[role]})
        assert r.status_code == 200, r.text
        return r.json()

    def logout(self) -> None:
        self.client.cookies.clear()

    def set_switch(self, key: str, value: bool) -> None:
        self.login("admin")
        assert self.client.post("/api/staff/settings", json={"key": key, "value": value}).status_code == 200
        self.logout()

    def signup(self, email="asha@example.org", newsletter=False, **extra):
        body = {"name": "Asha Rao", "email": email, "phone": "9876543210", "newsletter": newsletter, **extra}
        return self.client.post("/api/signup", json=body)

    def verdicts(self, events=None) -> dict[str, set[str]]:
        """Run events through Sentinel's real pipeline. Returns {rule_id: {services}} for every violation."""
        store = Store(":memory:")
        pipe = Pipeline(self.cfg, store, "test-key")
        found: dict[str, set[str]] = {}
        for raw in (events if events is not None else self.events):
            result, _ = pipe.process(Event(**raw))
            for v in result.violations:
                found.setdefault(v["rule_id"], set()).add(raw["service"])
        store.close()
        return found

    def mark(self) -> int:
        return len(self.events)

    def since(self, mark: int) -> list[dict]:
        return self.events[mark:]


@pytest.fixture()
def world(tmp_path):
    events: list[dict] = []
    tel = Telemetry(sender=lambda batch: events.extend(batch))
    settings = ShopSettings(db_path=str(tmp_path / "shop.db"), log_file=str(tmp_path / "shop.log"), public_rate_per_min=10_000)
    with TestClient(create_app(settings, tel)) as client:
        yield World(client, events, settings.db_path)

"""Telemetry client: sends what ShopEasy actually does to DPDPA Sentinel, without ever slowing a request.

Events carry field *names* and masked-by-design descriptions, never customer values, except for log
lines, which are sent exactly as the application wrote them. That is the point: if a developer logs raw
personal data, Sentinel sees it the same way a log shipper would.
"""
from __future__ import annotations

import json
import logging
import queue
import threading
import time
import urllib.error
import urllib.request
from typing import Callable

log = logging.getLogger("shopeasy.telemetry")


class Telemetry:
    def __init__(self, url: str = "", key: str = "", enabled: bool = True, sender: Callable[[list[dict]], None] | None = None):
        self.url, self.key, self.enabled = url.rstrip("/"), key, enabled and bool(url or sender)
        self.sender = sender            # tests: receive batches synchronously instead of using the network
        self.sent = self.failed = self.dropped = 0
        self.last_error = ""
        self._q: queue.Queue = queue.Queue(maxsize=5000)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self.enabled and self.sender is None and not self._thread:
            self._thread = threading.Thread(target=self._run, name="telemetry", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def emit(self, event: dict) -> None:
        if not self.enabled:
            return
        event.setdefault("env", "prod")
        event.setdefault("ts", time.time())
        if self.sender is not None:
            self.sender([event])
            self.sent += 1
            return
        try:
            self._q.put_nowait(event)
        except queue.Full:
            self.dropped += 1

    def _post(self, batch: list[dict]) -> None:
        req = urllib.request.Request(
            self.url + "/v1/events/batch", data=json.dumps(batch).encode(), method="POST",
            headers={"Content-Type": "application/json", **({"X-API-Key": self.key} if self.key else {})})
        with urllib.request.urlopen(req, timeout=5) as resp:
            resp.read()

    def _run(self) -> None:
        while not self._stop.is_set():
            batch: list[dict] = []
            try:
                batch.append(self._q.get(timeout=0.5))
                while len(batch) < 100:
                    batch.append(self._q.get_nowait())
            except queue.Empty:
                pass
            if not batch:
                continue
            try:
                self._post(batch)
                self.sent += len(batch)
                self.last_error = ""
            except (urllib.error.URLError, OSError, ValueError) as exc:
                self.failed += len(batch)  # monitoring must never take the shop down, so the batch is dropped
                self.last_error = f"{type(exc).__name__}: {exc}"[:160]
                time.sleep(2)

    def stats(self) -> dict:
        return {"enabled": self.enabled, "target": self.url or "(test sender)", "sent": self.sent,
                "failed": self.failed, "dropped": self.dropped, "queued": self._q.qsize(), "last_error": self.last_error}


# ------------------------------------------------------------------ event builders (match Sentinel's schema)
def ev_log(service: str, level: str, message: str, sink: str = "log_store") -> dict:
    return {"service": service, "type": "log", "level": level, "message": message, "sink": sink}


def ev_api(service: str, endpoint: str, purpose: str, fields: list[str], principal: str | None = None) -> dict:
    out = {"service": service, "type": "api_request", "endpoint": endpoint, "purpose": purpose, "fields": fields}
    if principal:
        out["principal_id"] = principal
    return out


def ev_consent(service: str, principal: str, purpose: str, action: str) -> dict:
    return {"service": service, "type": "consent", "principal_id": principal, "purpose": purpose, "action": action}


def ev_transfer(service: str, destination: str, categories: list[str], country: str = "US") -> dict:
    return {"service": service, "type": "transfer", "destination": destination, "destination_country": country,
            "categories": categories}


def ev_erasure(service: str, principal: str, requested_at: float, stores: list[dict]) -> dict:
    return {"service": service, "type": "erasure", "principal_id": principal, "requested_at": requested_at, "stores": stores}


def ev_schema(service: str, table: str, columns: list[dict], retention: dict | None) -> dict:
    out = {"service": service, "type": "schema", "table": table, "columns": columns}
    if retention:
        out["retention"] = retention
    return out


def ev_db_write(service: str, table: str, purpose: str, columns: list[str], principal: str | None = None, operation: str = "insert") -> dict:
    """A database write: which table, which columns were written and for what purpose. Never the values."""
    out = {"service": service, "type": "db_write", "table": table, "operation": operation, "purpose": purpose, "columns": columns}
    if principal:
        out["principal_id"] = principal
    return out

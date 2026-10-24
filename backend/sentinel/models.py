"""Event schema accepted by the ingestion gateway."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, model_validator

EventType = Literal["log", "api_request", "processing", "schema", "erasure", "consent", "transfer", "drift"]
EXTERNAL_TYPES = frozenset({"log", "api_request", "processing", "schema", "erasure", "consent", "transfer"})


def to_epoch(v: float | int | datetime | None) -> float | None:
    if v is None:
        return None
    if isinstance(v, datetime):
        if v.tzinfo is None:
            v = v.replace(tzinfo=timezone.utc)
        return v.timestamp()
    return float(v)


def flatten_keys(obj: Any, prefix: str = "", depth: int = 0) -> list[str]:
    """Leaf key paths of a nested payload. Only key *names* are used - values are never retained."""
    out: list[str] = []
    if not isinstance(obj, dict):
        return out
    for k, v in obj.items():
        path = f"{prefix}.{k}" if prefix else str(k)
        if isinstance(v, dict) and v and depth < 5:
            out.extend(flatten_keys(v, path, depth + 1))
        elif isinstance(v, list) and v and all(isinstance(i, dict) for i in v) and depth < 5:
            for item in v:
                out.extend(flatten_keys(item, path, depth + 1))
        else:
            out.append(path)
    return list(dict.fromkeys(out))


class Column(BaseModel):
    name: str
    type: str | None = None
    encrypted: bool | None = None
    pii: bool | None = None
    retention: Any | None = None


class StoreState(BaseModel):
    name: str
    status: Literal["cleared", "residual", "pending", "error"]
    residual_records: int | None = Field(default=None, ge=0)


DB_WRITE_TYPES = frozenset({"db_write", "database_write", "db_event"})


class Event(BaseModel):
    """One telemetry event. Fields are optional per `type`; see README for the matrix."""

    model_config = ConfigDict(extra="ignore")

    @model_validator(mode="before")
    @classmethod
    def _database_write(cls, data: Any) -> Any:
        """A database write is a processing event on a table: the columns written are the attributes collected,
        checked against the declared purpose exactly like an API payload. Only column NAMES are kept, never values."""
        if not isinstance(data, dict) or str(data.get("type", "")).lower() not in DB_WRITE_TYPES:
            return data
        d = dict(data)
        raw = d.pop("columns", None) or d.pop("fields", None) or list((d.get("row") or d.get("values") or {}).keys())
        names = [c if isinstance(c, str) else str((c or {}).get("name", "")) for c in raw if c]
        d.pop("row", None), d.pop("values", None)
        table, op = str(d.get("table") or "table")[:100], str(d.get("operation") or "insert")[:16].lower()
        d.update(type="processing", table=table, operation=op, fields=[n for n in names if n][:500],
                 endpoint=d.get("endpoint") or f"db:{table}.{op}")
        return d

    id: str | None = Field(default=None, max_length=64)
    ts: float | datetime | None = None
    service: str = Field(min_length=1, max_length=100)
    env: Literal["prod", "staging", "dev"] = "prod"
    type: EventType
    group: str | None = Field(default=None, max_length=64)   # optional label to group related events (e.g. an offline dataset)

    # log
    message: str | None = Field(default=None, max_length=20000)
    level: str | None = Field(default=None, max_length=16)
    sink: str | None = Field(default=None, max_length=64)
    context: dict[str, Any] | None = None

    # api_request / processing
    endpoint: str | None = Field(default=None, max_length=200)
    purpose: str | None = Field(default=None, max_length=100)
    fields: list[str] | None = Field(default=None, max_length=500)
    payload: dict[str, Any] | None = None
    principal_id: str | None = Field(default=None, max_length=128)
    is_child: bool | None = None
    principal_age: int | None = Field(default=None, ge=0, le=130)
    parental_consent: bool | None = None

    # schema, and db_write (which becomes a `processing` event on a table)
    operation: str | None = Field(default=None, max_length=16)
    table: str | None = Field(default=None, max_length=200)
    columns: list[Column] | None = Field(default=None, max_length=1000)
    retention: Any | None = None

    # erasure
    requested_at: float | datetime | None = None
    stores: list[StoreState] | None = Field(default=None, max_length=100)

    # consent
    action: Literal["granted", "withdrawn"] | None = None

    # transfer
    destination: str | None = Field(default=None, max_length=300)
    destination_country: str | None = Field(default=None, max_length=8)
    categories: list[str] | None = Field(default=None, max_length=100)

    # Server-side only (private attributes cannot be set from request JSON).
    _ml_score: float | None = PrivateAttr(default=None)   # online-model score for log text
    _train: bool = PrivateAttr(default=False)             # True only for events from our own live stream

    def collected_fields(self) -> list[str]:
        names = list(self.fields or []) + flatten_keys(self.payload or {})
        return list(dict.fromkeys(names))

    def is_minor(self) -> bool:
        return bool(self.is_child) or (self.principal_age is not None and self.principal_age < 18)

"""Configuration: rule catalogue, purpose registry and runtime settings."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .auth import parse_users

# Accounts seeded only when SENTINEL_DEMO=1 and SENTINEL_USERS is unset.
DEMO_USERS = (("admin", "Sentinel@2026", "admin"), ("dpo", "Privacy@2026", "dpo"), ("analyst", "Viewer@2026", "viewer"))

SEVERITIES = ("low", "medium", "high", "critical")
ACTIONS = ("alert", "redact", "block")
PILLARS = ("purpose_limitation", "pii_leakage", "retention_erasure")
ENV_NAMES = ("prod", "staging", "dev")

_REPO_CONFIG = Path(__file__).resolve().parent.parent / "config"
# From a checkout the repo's config/ wins; an installed wheel carries a copy at sentinel/_config.
DEFAULT_CONFIG_DIR = _REPO_CONFIG if _REPO_CONFIG.is_dir() else Path(__file__).resolve().parent / "_config"


class ConfigError(Exception):
    """Raised at startup when the rule catalogue or registry is invalid."""


def norm(name: str) -> str:
    """snake_case a field name: 'userAadhaarNo' / 'user-aadhaar-no' -> 'user_aadhaar_no'."""
    s = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", str(name))
    return re.sub(r"[^a-z0-9]+", "_", s.lower()).strip("_")


@dataclass(frozen=True)
class Rule:
    id: str
    pillar: str
    kind: str
    title: str
    severity: str
    clause: str
    clause_text: str
    penalty_ref: str
    remediation: str
    snippet: str
    applies_to: tuple[str, ...]
    action: str
    params: dict[str, Any]


@dataclass
class Purpose:
    name: str
    description: str
    allowed: frozenset[str]
    requires_consent: bool
    behavioural: bool


@dataclass
class Config:
    rules: list[Rule]
    purposes: dict[str, Purpose]
    services: dict[str, frozenset[str]]
    approved_processors: tuple[str, ...]
    restricted_countries: frozenset[str]
    erasure_sla_hours: float
    risk: dict[str, Any]
    service_penalty: dict[str, int]
    external_sinks: frozenset[str]
    sensitive_classes: frozenset[str]
    organisation: dict[str, str] = field(default_factory=dict)
    _class_res: list[tuple[str, re.Pattern]] = field(default_factory=list, repr=False)

    # ------------------------------------------------------------------ field helpers
    def classify(self, path: str) -> str | None:
        """Data class of a (possibly dotted) field path, judged on the leaf name first."""
        for seg in reversed(str(path).split(".")):
            n = norm(seg)
            for cls, rx in self._class_res:
                if rx.search(n):
                    return cls
        return None

    def is_sensitive(self, path: str) -> bool:
        return self.classify(path) in self.sensitive_classes

    @staticmethod
    def covered(path: str, allowed: frozenset[str]) -> bool:
        """A path is covered if it, or any parent path, is in the allowed set."""
        segs = str(path).split(".")
        return any(norm(".".join(segs[: i + 1])) in allowed for i in range(len(segs)))

    def rule(self, rule_id: str) -> Rule | None:
        return next((r for r in self.rules if r.id == rule_id), None)

    def is_approved_destination(self, dest: str | None) -> bool:
        if not dest:
            return False
        d = dest.lower().split("://")[-1].split("/")[0].split(":")[0]
        return any(d == a or d.endswith("." + a) for a in self.approved_processors)


def _load_yaml(path: Path) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"{path} must contain a mapping at the top level")
    return data


def _class_regexes(field_classes: dict[str, list[str]]) -> list[tuple[str, re.Pattern]]:
    out = []
    for cls, tokens in field_classes.items():
        toks = sorted({norm(t) for t in tokens}, key=len, reverse=True)
        if not toks:
            continue
        out.append((cls, re.compile(r"(?:^|_)(?:" + "|".join(re.escape(t) for t in toks) + r")(?:$|_)")))
    return out


def load_config(config_dir: str | Path | None = None, known_kinds: set[str] | None = None) -> Config:
    base = Path(config_dir or os.environ.get("SENTINEL_CONFIG_DIR") or DEFAULT_CONFIG_DIR)
    rules_doc = _load_yaml(base / "rules.yaml")
    purposes_doc = _load_yaml(base / "purposes.yaml")

    rules: list[Rule] = []
    seen: set[str] = set()
    for i, raw in enumerate(rules_doc.get("rules") or []):
        missing = [k for k in ("id", "pillar", "kind", "title", "severity", "clause", "applies_to") if k not in raw]
        if missing:
            raise ConfigError(f"rule #{i} is missing {missing}")
        rid = raw["id"]
        if rid in seen:
            raise ConfigError(f"duplicate rule id {rid}")
        seen.add(rid)
        if raw["severity"] not in SEVERITIES:
            raise ConfigError(f"{rid}: severity must be one of {SEVERITIES}")
        if raw["pillar"] not in PILLARS:
            raise ConfigError(f"{rid}: pillar must be one of {PILLARS}")
        action = raw.get("action", "alert")
        if action not in ACTIONS:
            raise ConfigError(f"{rid}: action must be one of {ACTIONS}")
        if known_kinds is not None and raw["kind"] not in known_kinds:
            raise ConfigError(f"{rid}: unknown rule kind '{raw['kind']}'")
        rules.append(
            Rule(
                id=rid,
                pillar=raw["pillar"],
                kind=raw["kind"],
                title=raw["title"],
                severity=raw["severity"],
                clause=f"DPDPA {raw['clause']}",
                clause_text=raw.get("clause_text", ""),
                penalty_ref=raw.get("penalty_ref", ""),
                remediation=raw.get("remediation", "").strip(),
                snippet=(raw.get("snippet") or "").rstrip(),
                applies_to=tuple(raw["applies_to"]),
                action=action,
                params=dict(raw.get("params") or {}),
            )
        )

    purposes: dict[str, Purpose] = {}
    for name, p in (purposes_doc.get("purposes") or {}).items():
        purposes[name] = Purpose(
            name=name,
            description=p.get("description", ""),
            allowed=frozenset(norm(f) for f in p.get("allowed_fields", [])),
            requires_consent=bool(p.get("requires_consent", False)),
            behavioural=bool(p.get("behavioural", False)),
        )
    services = {
        svc: frozenset(plist) for svc, plist in (purposes_doc.get("services") or {}).items()
    }
    for svc, plist in services.items():
        unknown = plist - set(purposes)
        if unknown:
            raise ConfigError(f"service '{svc}' references unknown purposes {sorted(unknown)}")

    risk = rules_doc.get("risk") or {}
    for key in ("severity_points", "env_multiplier", "level_thresholds"):
        if key not in risk:
            raise ConfigError(f"rules.yaml risk.{key} is required")

    return Config(
        rules=rules,
        purposes=purposes,
        services=services,
        approved_processors=tuple(a.lower() for a in purposes_doc.get("approved_processors") or []),
        restricted_countries=frozenset(c.upper() for c in purposes_doc.get("restricted_countries") or []),
        erasure_sla_hours=float(purposes_doc.get("erasure_sla_hours", 72)),
        organisation={str(k): str(v) for k, v in (purposes_doc.get("organisation") or {}).items()},
        risk=risk,
        service_penalty=dict(rules_doc.get("service_penalty") or {"critical": 25, "high": 15, "medium": 8, "low": 3}),
        external_sinks=frozenset(rules_doc.get("external_sinks") or []),
        sensitive_classes=frozenset(rules_doc.get("sensitive_classes") or []),
        _class_res=_class_regexes(rules_doc.get("field_classes") or {}),
    )


@dataclass
class Settings:
    db_path: str = "data/sentinel.db"
    config_dir: str | None = None
    api_keys: tuple[str, ...] = ()
    pseudonym_key: str = "dev-only-change-me"
    queue_size: int = 10000
    retention_days: float = 30
    demo: bool = False
    log_level: str = "INFO"
    stream: str = "off"                 # "wikimedia" connects to the live public feed
    stream_max_eps: float = 5.0
    stream_contact: str = ""            # identifies you to Wikimedia / GitHub, per their API etiquette
    github_token: str = field(default="", repr=False)  # optional; raises GitHub's limit from 60 to 5000 requests/hour
    public_read: bool = False           # dashboard and read APIs open; writes still need a key
    cors_origins: str = "http://127.0.0.1:5173,http://localhost:5173"  # frontend dev server(s) allowed to call the API
    frontend_dir: str | None = None     # folder with index.html to serve at "/" (default: ../frontend if present)
    offline: bool = False               # run from bundled datasets only: no network, nothing saved, zero on every refresh
    offline_speed: float = 4.0          # events per second while a dataset plays
    offline_dir: str | None = None      # folder of dataset JSON files (default: backend/offline)
    simulate: bool = False              # background simulated company services (clearly labelled)
    simulate_rate: float = 0.5          # scenarios per second
    model_path: str = "data/model.json"
    users: tuple[tuple[str, str, str], ...] = field(default=(), repr=False)  # (name, password, role) dashboard accounts
    session_secret: str = field(default="", repr=False)  # signs session cookies; random per process when empty
    session_hours: float = 8
    cookie_secure: bool = False         # set true when served over HTTPS
    sso_secret: str = field(default="", repr=False)  # company-portal signing secret; when set, the portal's sign-in is the only way in
    sso_login_url: str = "http://127.0.0.1:9000/staff"  # where signed-out people are sent

    @property
    def streams(self) -> frozenset[str]:
        """Enabled live sources from SENTINEL_STREAM, e.g. "wikimedia,github"."""
        if self.offline:  # offline means no network at all
            return frozenset()
        return frozenset(s.strip().lower() for s in self.stream.split(",") if s.strip() and s.strip().lower() != "off")

    @classmethod
    def from_env(cls) -> "Settings":
        e = os.environ
        keys = tuple(k.strip() for k in e.get("SENTINEL_API_KEYS", "").split(",") if k.strip())
        demo = e.get("SENTINEL_DEMO", "0").lower() in ("1", "true", "yes")
        users = parse_users(e.get("SENTINEL_USERS", ""))
        if demo and not users:  # demo convenience only; set SENTINEL_USERS for anything real
            users = DEMO_USERS
        return cls(
            db_path=e.get("SENTINEL_DB", "data/sentinel.db"),
            config_dir=e.get("SENTINEL_CONFIG_DIR"),
            api_keys=keys,
            pseudonym_key=e.get("SENTINEL_PSEUDONYM_KEY", "dev-only-change-me"),
            queue_size=int(e.get("SENTINEL_QUEUE_SIZE", "10000")),
            retention_days=float(e.get("SENTINEL_RETENTION_DAYS", "30")),
            demo=e.get("SENTINEL_DEMO", "0").lower() in ("1", "true", "yes"),
            log_level=e.get("SENTINEL_LOG_LEVEL", "INFO"),
            stream=e.get("SENTINEL_STREAM", "off").lower(),
            stream_max_eps=float(e.get("SENTINEL_STREAM_MAX_EPS", "5")),
            stream_contact=e.get("SENTINEL_STREAM_CONTACT", ""),
            github_token=e.get("SENTINEL_GITHUB_TOKEN", ""),
            public_read=e.get("SENTINEL_PUBLIC_READ", "0").lower() in ("1", "true", "yes"),
            cors_origins=e.get("SENTINEL_CORS_ORIGINS", "http://127.0.0.1:5173,http://localhost:5173"),
            frontend_dir=e.get("SENTINEL_FRONTEND_DIR") or None,
            offline=e.get("SENTINEL_OFFLINE", "0").lower() in ("1", "true", "yes"),
            offline_speed=float(e.get("SENTINEL_OFFLINE_SPEED", "4")),
            offline_dir=e.get("SENTINEL_OFFLINE_DIR") or None,
            simulate=e.get("SENTINEL_SIMULATE", "0").lower() in ("1", "true", "yes"),
            simulate_rate=float(e.get("SENTINEL_SIMULATE_RATE", "0.5")),
            model_path=e.get("SENTINEL_MODEL_PATH", "data/model.json"),
            users=users,
            session_secret=e.get("SENTINEL_SESSION_SECRET", ""),
            session_hours=float(e.get("SENTINEL_SESSION_HOURS", "8")),
            cookie_secure=e.get("SENTINEL_COOKIE_SECURE", "0").lower() in ("1", "true", "yes"),
            sso_secret=e.get("SENTINEL_SSO_SECRET", ""),
            sso_login_url=e.get("SENTINEL_LOGIN_URL", "http://127.0.0.1:9000/staff"),
        )

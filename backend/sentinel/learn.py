"""Online learning on the live stream: a leak-likelihood model and a per-service drift monitor.

There are no human labels on a public stream, so the model is trained by *weak supervision*:
the deterministic rule engine labels each log line (PII found / not found) and the model learns
the text shapes that go with those labels - for example `user=<dotted numbers>` or `name@host`.
It is scored test-then-train (prequential), so the quality numbers it reports are always on data
it has not yet seen. Those numbers measure agreement with the rules, not ground truth, and the
model can only be trusted to raise *review* hints (ML-001), never to assert a breach.

Features are hashed shapes (digits become length buckets, letters collapse), not raw text, and
only events from our own stream are ever trained on - never customer telemetry.
"""
from __future__ import annotations

import json
import math
import re
import time
import zlib
from collections import deque
from pathlib import Path

DIM = 1 << 18
MODEL_VERSION = 1
_WORD = re.compile(r"[^\s,;()\[\]{}\"']+")
_KEYVAL = re.compile(r"(\w+)=([^\s,;]+)")
_DIGITS = re.compile(r"\d+")
_LETTERS = re.compile(r"[A-Za-z]+")


def _h(feature: str) -> int:
    return zlib.crc32(feature.encode("utf-8", "ignore")) % DIM  # stable across processes, unlike hash()


def shape(token: str) -> str:
    """'203.0.113.5' -> '#3.#1.#3.#1', 'jo@x.org' -> 'a@a.a'; keeps the structure, drops the content."""
    s = _DIGITS.sub(lambda m: f"#{min(len(m.group()), 12)}", token)
    return _LETTERS.sub("a", s)[:40]


def features(text: str) -> list[int]:
    feats: list[str] = ["bias"]
    for key, value in _KEYVAL.findall(text)[:12]:
        feats.append(f"kv:{key.lower()}|{shape(value)}")
    for tok in _WORD.findall(text)[:80]:
        sh = shape(tok)
        feats.append("s:" + sh)
        if "@" in tok:
            feats.append("has_at")
        if tok.isalpha() and 2 < len(tok) < 16:
            feats.append("w:" + tok.lower())
    digit_runs = [len(m) for m in _DIGITS.findall(text)]
    for n in digit_runs[:8]:
        feats.append(f"run:{min(n, 14)}")
    return list({_h(f) for f in feats})


class OnlineLeakModel:
    """Logistic regression with AdaGrad over hashed features, trained one event at a time."""

    def __init__(self, window: int = 5000, min_samples: int = 2000, min_f1: float = 0.7, lr: float = 0.4,
                 min_positives: int = 30, replay_every: int = 6):
        self.w: dict[int, float] = {}
        self.g: dict[int, float] = {}
        self.bias = 0.0
        self.samples = 0
        self.positives = 0
        self.suspects = 0
        self.lr, self.min_samples, self.min_f1 = lr, min_samples, min_f1
        self.min_positives, self.replay_every = min_positives, replay_every
        self._replay: deque[list[int]] = deque(maxlen=300)  # recent positives, re-learned to offset their rarity
        self._recent: deque[tuple[bool, bool]] = deque(maxlen=window)
        self._tp = self._fp = self._fn = self._tn = 0

    # -- inference
    def score_features(self, feats: list[int]) -> float:
        z = self.bias + sum(self.w.get(i, 0.0) for i in feats)
        z = max(-30.0, min(30.0, z))
        return 1.0 / (1.0 + math.exp(-z))

    def predict(self, text: str) -> float:
        return self.score_features(features(text))

    # -- training (test-then-train)
    def learn(self, text: str, label: bool) -> float:
        feats = features(text)
        p = self.score_features(feats)  # predicted before it has seen this event
        self._record(p >= 0.5, label)
        self._step(feats, label)
        self.samples += 1
        self.positives += int(label)
        if label:
            self._replay.append(feats)
        elif self._replay and self.samples % self.replay_every == 0:
            self._step(self._replay[self.samples % len(self._replay)], True)  # replay: not counted in metrics
        return p

    def _step(self, feats: list[int], label: bool) -> None:
        err = (1.0 if label else 0.0) - self.score_features(feats)
        weight = 3.0 if label else 1.0  # positives are the minority class
        for i in feats + [-1]:
            grad = -err * weight
            g = self.g.get(i, 0.0) + grad * grad
            self.g[i] = g
            step = self.lr * grad / (math.sqrt(g) + 1e-8)
            if i == -1:
                self.bias -= step
            else:
                self.w[i] = self.w.get(i, 0.0) - step

    def _record(self, pred: bool, label: bool) -> None:
        if len(self._recent) == self._recent.maxlen:  # evict the oldest from the running counts
            op, ol = self._recent[0]
            self._tp -= op and ol
            self._fp -= op and not ol
            self._fn -= (not op) and ol
            self._tn -= (not op) and not ol
        self._recent.append((pred, label))
        self._tp += pred and label
        self._fp += pred and not label
        self._fn += (not pred) and label
        self._tn += (not pred) and not label

    # -- reporting
    def metrics(self) -> dict:
        tp, fp, fn = self._tp, self._fp, self._fn
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        return {
            "samples": self.samples, "positives": self.positives, "window": len(self._recent),
            "precision": round(precision, 3), "recall": round(recall, 3), "f1": round(f1, 3),
            "window_positives": tp + fn, "min_positives": self.min_positives,
            "trusted": self.trusted(), "suspects": self.suspects, "features": len(self.w),
        }

    def trusted(self) -> bool:
        """Only raise review hints once the model has seen enough data - including enough leaks to
        measure itself on - and agrees with the rules."""
        if self.samples < self.min_samples:
            return False
        tp, fp, fn = self._tp, self._fp, self._fn
        if tp + fn < self.min_positives:
            return False
        denom = 2 * tp + fp + fn
        return denom > 0 and (2 * tp / denom) >= self.min_f1

    # -- persistence
    def save(self, path: str | Path) -> None:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps({
            "version": MODEL_VERSION, "bias": self.bias, "samples": self.samples, "positives": self.positives,
            "w": {str(k): round(v, 5) for k, v in self.w.items() if abs(v) > 1e-4},
            "g": {str(k): round(v, 5) for k, v in self.g.items()},
        }), encoding="utf-8")
        tmp.replace(p)

    @classmethod
    def load(cls, path: str | Path, **kw) -> "OnlineLeakModel":
        m = cls(**kw)
        try:
            d = json.loads(Path(path).read_text(encoding="utf-8"))
            if d.get("version") != MODEL_VERSION:
                return m
            m.bias, m.samples, m.positives = d["bias"], d["samples"], d["positives"]
            m.w = {int(k): v for k, v in d["w"].items()}
            m.g = {int(k): v for k, v in d["g"].items()}
        except (OSError, ValueError, KeyError):
            return cls(**kw)
        return m


class DriftMonitor:
    """Learns each service's normal rate of PII-bearing events and flags sudden jumps.

    Counts are bucketed into windows of `window` events. The baseline is an exponentially weighted
    mean and variance of window fractions, so a persistent shift becomes the new normal instead of
    alerting forever.
    """

    def __init__(self, window: int = 200, warmup: int = 5, k: float = 4.0, min_delta: float = 0.08, alpha: float = 0.2):
        self.window, self.warmup, self.k, self.min_delta, self.alpha = window, warmup, k, min_delta, alpha
        self._state: dict[str, dict] = {}
        self.alerts = 0

    def observe(self, service: str, positive: bool) -> dict | None:
        s = self._state.setdefault(service, {"n": 0, "pos": 0, "mean": 0.0, "var": 0.0, "windows": 0, "last": 0.0, "ts": 0.0})
        s["n"] += 1
        s["pos"] += int(positive)
        if s["n"] < self.window:
            return None
        frac = s["pos"] / s["n"]
        alert = None
        if s["windows"] >= self.warmup and frac > s["mean"] + max(self.k * math.sqrt(s["var"]), self.min_delta):
            alert = {"service": service, "fraction": round(frac, 4), "baseline": round(s["mean"], 4), "window": self.window}
            self.alerts += 1
        if s["windows"] == 0:
            s["mean"], s["var"] = frac, 0.0
        else:
            diff = frac - s["mean"]
            s["mean"] += self.alpha * diff
            s["var"] = (1 - self.alpha) * (s["var"] + self.alpha * diff * diff)
        s["windows"] += 1
        s["last"], s["ts"] = frac, time.time()
        s["n"] = s["pos"] = 0
        return alert

    def snapshot(self) -> list[dict]:
        return sorted(
            ({"service": k, "baseline": round(v["mean"], 3), "last": round(v["last"], 3), "windows": v["windows"]}
             for k, v in self._state.items()),
            key=lambda x: -x["last"],
        )

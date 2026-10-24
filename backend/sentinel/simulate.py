"""Traffic simulator: `python -m sentinel.simulate --url http://127.0.0.1:8000 --rate 2`."""
from __future__ import annotations

import argparse
import json
import time
import urllib.error
import urllib.request

from .demo import SCENARIOS, random_scenario


def post(url: str, key: str | None, events: list[dict]) -> int:
    req = urllib.request.Request(
        url.rstrip("/") + "/v1/events/batch",
        data=json.dumps(events).encode(),
        headers={"Content-Type": "application/json", **({"X-API-Key": key} if key else {})},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status
    except urllib.error.HTTPError as exc:
        print(f"  ! HTTP {exc.code}: {exc.read().decode()[:200]}")
        return exc.code


def main() -> None:
    ap = argparse.ArgumentParser(description="Send synthetic (fake) telemetry to a running Sentinel")
    ap.add_argument("--url", default="http://127.0.0.1:8000")
    ap.add_argument("--key", default=None, help="API key (X-API-Key)")
    ap.add_argument("--rate", type=float, default=2.0, help="scenarios per second")
    ap.add_argument("--bad-ratio", type=float, default=0.25, help="share of violating scenarios")
    ap.add_argument("--count", type=int, default=0, help="stop after N scenarios (0 = run forever)")
    ap.add_argument("--scenario", choices=sorted(SCENARIOS), help="send one named scenario and exit")
    args = ap.parse_args()

    if args.scenario:
        post(args.url, args.key, SCENARIOS[args.scenario][2]())
        print(f"sent {args.scenario}")
        return

    sent = 0
    print(f"simulating {args.rate}/s against {args.url} (Ctrl+C to stop)")
    try:
        while not args.count or sent < args.count:
            name, events = random_scenario(args.bad_ratio)
            status = post(args.url, args.key, events)
            sent += 1
            print(f"[{sent}] {name:<22} -> {status}")
            time.sleep(1 / max(args.rate, 0.01))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()

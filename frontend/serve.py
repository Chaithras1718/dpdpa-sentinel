"""Tiny dev server for the dashboard: `python serve.py` then open http://127.0.0.1:5173.

The page calls the backend API (default http://127.0.0.1:8000, see config.js), so start the backend too.
"""
import argparse
import functools
import http.server
from pathlib import Path


class NoCacheHandler(http.server.SimpleHTTPRequestHandler):
    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def log_message(self, fmt, *args):  # keep the terminal quiet
        pass


def main() -> None:
    ap = argparse.ArgumentParser(description="Serve the DPDPA Sentinel dashboard")
    ap.add_argument("--port", type=int, default=5173)
    ap.add_argument("--host", default="127.0.0.1")
    args = ap.parse_args()
    handler = functools.partial(NoCacheHandler, directory=str(Path(__file__).resolve().parent))
    with http.server.ThreadingHTTPServer((args.host, args.port), handler) as srv:
        print(f"Dashboard:  http://{args.host}:{args.port}   (backend API expected at port 8000)")
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()

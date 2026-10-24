"""One web address for the whole product: the company portal at `/` and the DPDPA Sentinel engine at `/engine/`.

Both apps keep their own code and tests; this file only mounts them side by side so they share an origin
(and therefore the portal's signed session cookie, which is what lets the privacy team through to the engine).

    PORTAL_SECRET   one shared secret: signs portal sessions and is trusted by the engine
    PORTAL_KEY      machine key the store uses to send telemetry to the engine
    SHOP_STAFF      real staff accounts "user:123456:role:Full Name,..." (required: no demo accounts are created)
"""
from __future__ import annotations

import os
import sys
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for sub in ("backend", "company"):  # source checkout; the Docker image has both packages on the path already
    if (ROOT / sub).is_dir() and str(ROOT / sub) not in sys.path:
        sys.path.insert(0, str(ROOT / sub))


def configure_env(port: str) -> None:
    """Derive both apps' settings from the few deployment variables, without overriding anything set explicitly."""
    secret, key, env = os.environ.get("PORTAL_SECRET", ""), os.environ.get("PORTAL_KEY", ""), os.environ.setdefault
    if len(secret) < 16 or len(key) < 16:
        raise SystemExit("PORTAL_SECRET and PORTAL_KEY must each be set to a random value of at least 16 characters.")
    if not os.environ.get("SHOP_STAFF"):
        raise SystemExit('SHOP_STAFF must be set to your real accounts, e.g. "alice:482913:admin:Alice A,priya:730154:privacy:Priya P".')
    os.environ["SHOP_OPEN_LOGIN"] = "0"  # forced off on the web: passwords are always checked
    for name, value in {
        "SHOP_SESSION_SECRET": secret, "SENTINEL_SSO_SECRET": secret, "SENTINEL_SESSION_SECRET": secret,
        "SENTINEL_API_KEYS": key, "SENTINEL_KEY": key,
        "SENTINEL_URL": f"http://127.0.0.1:{port}/engine",      # the store reports to the engine through this same server
        "SENTINEL_PUBLIC_URL": "/engine/", "SENTINEL_LOGIN_URL": "/staff",
        "SHOP_DATA_TEAM": "-",                                   # the any-password demo shortcut must never exist on the web
        "SENTINEL_COOKIE_SECURE": "1", "SENTINEL_PUBLIC_READ": "0",
        "SENTINEL_FRONTEND_DIR": str(ROOT / "frontend"),
    }.items():
        env(name, value)


def create_app():
    from starlette.applications import Starlette
    from starlette.routing import Mount

    from sentinel.app import create_app as create_engine
    from sentinel.config import Settings
    from shopeasy.app import create_app as create_portal

    configure_env(os.environ.get("PORT", "8000"))
    engine, portal = create_engine(Settings.from_env()), create_portal()

    @asynccontextmanager
    async def lifespan(_app):
        async with AsyncExitStack() as stack:  # mounted apps do not get lifespan events, so run them here (engine first)
            await stack.enter_async_context(engine.router.lifespan_context(engine))
            await stack.enter_async_context(portal.router.lifespan_context(portal))
            yield

    return Starlette(routes=[Mount("/engine", app=engine), Mount("/", app=portal)], lifespan=lifespan)


if __name__ == "__main__":
    import uvicorn

    port = os.environ.get("PORT", "8000")
    uvicorn.run(create_app(), host=os.environ.get("HOST", "0.0.0.0"), port=int(port), proxy_headers=True, forwarded_allow_ips="*")

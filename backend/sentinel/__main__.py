"""`python -m sentinel` starts the gateway."""
import os

import uvicorn

if __name__ == "__main__":
    uvicorn.run(
        "sentinel.app:create_app",
        factory=True,
        host=os.environ.get("SENTINEL_HOST", "127.0.0.1"),
        port=int(os.environ.get("SENTINEL_PORT") or os.environ.get("PORT") or "8000"),  # PORT is set by Render/Heroku
        log_level=os.environ.get("SENTINEL_LOG_LEVEL", "info").lower(),
    )

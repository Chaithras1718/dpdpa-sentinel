"""`python -m shopeasy` starts the company app on http://127.0.0.1:9000."""
import os

import uvicorn

if __name__ == "__main__":
    uvicorn.run("shopeasy.app:create_app", factory=True, host=os.environ.get("SHOP_HOST", "127.0.0.1"),
                port=int(os.environ.get("SHOP_PORT", "9000")), log_level="info")

from __future__ import annotations

import os
import sys

try:
    import fastapi  # noqa: F401
    import pydantic  # noqa: F401
    import uvicorn
except ModuleNotFoundError as error:
    missing = error.name or "required package"
    print(
        (
            f"Missing dependency: {missing}\n"
            "Install project dependencies, then run again.\n"
            "Example:\n"
            "  cd autonomous-behavior-ids\n"
            "  python3 -m venv .venv\n"
            "  source .venv/bin/activate\n"
            "  python -m pip install -r requirements.txt\n"
            "  python main.py\n"
        ),
        file=sys.stderr,
    )
    raise SystemExit(1) from error

from backend.config import Settings


if __name__ == "__main__":
    settings = Settings()
    uvicorn.run(
        "backend.api:app",
        host=settings.host,
        port=settings.port,
        reload=os.getenv("IDS_RELOAD", "0") == "1",
    )

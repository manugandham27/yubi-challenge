"""Vercel serverless ASGI entrypoint for VoxGuard FastAPI backend."""

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

# Vercel's deployment filesystem is read-only; default SQLite storage to /tmp unless Postgres URL is set
if os.getenv("VERCEL") and not os.getenv("VOXGUARD_DATABASE_URL"):
    os.environ["VOXGUARD_DATABASE_URL"] = "sqlite:////tmp/voxguard.db"

from voxguard.main import create_app  # noqa: E402

app = create_app()

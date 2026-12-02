"""Vercel entry point for the React SPA and its same-origin FastAPI API."""
import mimetypes
import os
from pathlib import Path
import sys

from fastapi import HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

ROOT = Path(__file__).resolve().parent
WEB = ROOT / "frontend/dist"
sys.path.insert(0, str(ROOT / "backend"))

os.environ["HOSTED_MODE"] = "true"
for name, default in {
    "ENVIRONMENT": "production",
    "DEMO_MODE": "true",
    "POSTGRES_SSL": "true",
    "DB_POOL_SIZE": "1",
    "DB_MAX_OVERFLOW": "1",
    "THREAT_INTEL_ENABLED": "false",
    "TIMEZONE": "America/Lima",
    "MPLCONFIGDIR": "/tmp/soc-lite-matplotlib",
    "OPENBLAS_NUM_THREADS": "1",
    "OMP_NUM_THREADS": "1",
}.items():
    os.environ.setdefault(name, default)

required = (
    "POSTGRES_HOST", "POSTGRES_USER", "POSTGRES_PASSWORD",
    "SECRET_KEY", "INGEST_API_KEY", "INTERNAL_SERVICE_TOKEN",
)
missing = [name for name in required if not os.environ.get(name)]
if missing:
    raise RuntimeError("Configura las variables de Vercel: " + ", ".join(missing))

from app.main import app  # noqa: E402

app.router.routes[:] = [route for route in app.router.routes if route.path != "/"]
mimetypes.add_type("text/javascript", ".js")
app.mount("/assets", StaticFiles(directory=WEB / "assets", check_dir=False), name="react-assets")


@app.get("/{page:path}", include_in_schema=False)
async def frontend(page: str):
    if page.split("/", 1)[0] in {"api", "static", "metrics"}:
        raise HTTPException(404)
    return FileResponse(WEB / "index.html", headers={"Cache-Control": "no-cache"})

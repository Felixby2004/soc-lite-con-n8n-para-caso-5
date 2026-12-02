"""Start the public demo's web UI, API and model queue in a single process."""
import asyncio
from contextlib import asynccontextmanager, closing, suppress
import mimetypes
import os
from pathlib import Path
from urllib.parse import unquote, urlsplit

import psycopg2
import uvicorn
from fastapi import HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles


def bootstrap():
    dsn = os.environ["CLOUD_DATABASE_URL"]
    uri = urlsplit(dsn)
    password = os.environ["CLOUD_ADMIN_PASSWORD"]
    if not 12 <= len(password.encode()) <= 72:
        raise ValueError("CLOUD_ADMIN_PASSWORD must contain 12–72 UTF-8 bytes.")
    os.environ.update(
        POSTGRES_HOST=uri.hostname or "",
        POSTGRES_PORT=str(uri.port or 5432),
        POSTGRES_DB=unquote(uri.path.lstrip("/")),
        POSTGRES_USER=unquote(uri.username or ""),
        POSTGRES_PASSWORD=unquote(uri.password or ""),
    )
    db = Path("db")
    with closing(psycopg2.connect(dsn)) as connection, connection.cursor() as cursor:
        cursor.execute("SELECT to_regclass('soclite.users')")
        if cursor.fetchone()[0] is None:
            schema = (db / "schema.sql").read_text(encoding="utf-8")
            schema = "\n".join(line for line in schema.splitlines() if "CREATE EXTENSION IF NOT EXISTS \"pg_stat_statements\"" not in line)
            cursor.execute(schema)
        seed = (db / "seed.sql").read_text(encoding="utf-8")
        grants, marker, _ = seed.partition("INSERT INTO users")
        if not marker:
            raise RuntimeError("Cannot find the boundary of the permissions seed.")
        cursor.execute(grants + "\nCOMMIT;")
        for migration in sorted(db.glob("0[3-7]-*.sql")):
            cursor.execute(migration.read_text(encoding="utf-8"))
        cursor.execute("SET search_path TO soclite, public")
        cursor.execute(
            """INSERT INTO users (username, email, full_name, hashed_password, is_system)
               VALUES ('admin', 'admin@example.org', 'SOC-Lite', crypt(%s, gen_salt('bf',12)), true)
               ON CONFLICT (username) DO NOTHING""",
            (password,),
        )
        cursor.execute(
            """INSERT INTO user_roles (user_id, role_id)
               SELECT u.id, r.id FROM users u CROSS JOIN roles r WHERE u.username='admin' AND r.code='admin'
               ON CONFLICT DO NOTHING"""
        )
        connection.commit()


def main():
    bootstrap()
    from app.main import app  # Settings must be loaded after the database URL has been read.
    from app.services.access_ml_worker import serve

    api_lifespan = app.router.lifespan_context

    @asynccontextmanager
    async def lifespan(application):
        async with api_lifespan(application):
            worker = asyncio.create_task(serve())
            try:
                yield
            finally:
                worker.cancel()
                with suppress(asyncio.CancelledError):
                    await worker

    app.router.lifespan_context = lifespan
    app.router.routes[:] = [route for route in app.router.routes if route.path != "/"]
    mimetypes.add_type("text/javascript", ".js")
    app.mount("/assets", StaticFiles(directory="web/assets"))

    @app.get("/{page:path}", include_in_schema=False)
    async def frontend(page: str):
        if page == "api" or page.startswith("api/"):
            raise HTTPException(404)
        return FileResponse("web/index.html", headers={"Cache-Control": "no-cache"})

    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "10000")))


if __name__ == "__main__":
    main()

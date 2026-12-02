from uuid import UUID

from sqlalchemy.orm import configure_mappers

from app.core.security import create_refresh_token, decode_token
from app import models  # noqa: F401


def test_cors_origins_support_compose_json_and_env_csv(monkeypatch):
    from app.core.config import Settings
    for value in ('["http://localhost:5173", "http://localhost:8080"]',
                  'http://localhost:5173, http://localhost:8080'):
        monkeypatch.setenv("CORS_ORIGINS", value)
        assert Settings().CORS_ORIGINS == ["http://localhost:5173", "http://localhost:8080"]


def test_application_imports_all_routes():
    from app.main import app
    assert "/api/v1/auth/login" in {route.path for route in app.routes}


def test_all_orm_relationships_can_be_configured():
    configure_mappers()


def test_refresh_token_identifier_matches_database_uuid_column():
    first = decode_token(create_refresh_token(1, "demo"))
    second = decode_token(create_refresh_token(1, "demo"))
    assert str(UUID(first["jti"])) == first["jti"]
    assert first["jti"] != second["jti"]
    assert first["typ"] == "refresh"

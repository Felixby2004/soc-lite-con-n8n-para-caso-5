import json
from datetime import datetime, timezone
from ipaddress import IPv4Address
from unittest.mock import Mock

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.enums import AuditAction
from app.services.audit_service import AuditService


@pytest.mark.asyncio
async def test_user_update_audit_snapshots_can_be_written_as_json():
    db = Mock(spec=AsyncSession)
    login_at = datetime(2026, 12, 3, 15, 0, tzinfo=timezone.utc)
    before = {"full_name": "Administrador", "last_login_at": login_at,
              "last_login_ip": IPv4Address("192.0.2.1")}
    after = {**before, "full_name": "Administrador de prueba"}
    entry = await AuditService(db).log(
        module="users", action=AuditAction.UPDATE, entity_id=1, before=before, after=after,
    )

    persisted = json.loads(json.dumps({"before": entry.before_data, "after": entry.after_data,
                                       "changes": entry.changes}))
    assert persisted["before"]["last_login_at"] == login_at.isoformat()
    assert persisted["after"]["last_login_ip"] == "192.0.2.1"
    assert persisted["changes"] == {
        "full_name": {"from": "Administrador", "to": "Administrador de prueba"},
    }
    db.commit.assert_awaited_once()

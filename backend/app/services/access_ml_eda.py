"""EDA de procedencia y cobertura: ausencia no equivale a señal negativa."""
from collections import Counter
from datetime import timedelta

from sqlalchemy import func, select

from app.models import AccessLog
from app.services.access_ml_data import FEATURES, dataset_fingerprint, describe
from app.services.access_ml_methodology import FEATURE_VERSION
from app.services.access_service import DEMO_SOURCE


def deduplicate(rows):
    seen = set()
    unique = []
    for row in sorted(rows, key=lambda r: (r.timestamp, r.event_key)):
        key = (row.source, row.content_hash or row.event_key) if row.content_hash or row.event_key else None
        if key is not None and key in seen:
            continue
        if key is not None:
            seen.add(key)
        unique.append(row)
    return unique


def eda_summary(rows, total, scope):
    unique = deduplicate(rows)
    n = len(rows)
    index = list(FEATURES)
    count = lambda code: sum(row.features[index.index(code)] > 0 for row in rows)
    coverage = {
        "ip": count("has_ip"), "device": count("has_device"),
        "vpn_network_known": sum(row.features[3] > 0 or row.features[4] > 0 for row in rows),
        "vpn_or_proxy": count("vpn_or_proxy"), "geolocation": count("has_geo"),
        "schedule": n, "history": count("history"),
    }
    return {
        "scope": scope, "source_kind": "synthetic" if scope == "demo" else "operational_reviewed",
        "sources": dict(Counter(row.source for row in rows)), "feature_version": FEATURE_VERSION,
        "dataset_sha256": dataset_fingerprint(unique), "total_events": total,
        "reviewed_events": n, "unlabeled_events": max(0, total - n),
        "synthetic_events": n if scope == "demo" else 0,
        "duplicates": n - len(unique), "unique_events": len(unique),
        "duplicate_policy": "Se excluyen repeticiones de huella por fuente; identificador si no hay huella. No se deduplica por atributos similares.",
        "coverage": {key: {"present": value, "total": n, "ratio": value / n if n else None}
                     for key, value in coverage.items()},
        "coverage_population": "Eventos revisados de entrenamiento, no toda la ingesta",
        "balance": {"expected": n - sum(r.label for r in rows), "anomalous": sum(r.label for r in rows)},
        "selection_bias": "Las revisiones no son una muestra aleatoria: priorizar alertas puede sobreestimar detección y alterar prevalencia. No se extrapola a accesos sin etiqueta.",
        "limitations": ["IoC excluido de ML: el catálogo no conserva vigencia histórica de alta.",
                        "Las señales de perfil son snapshots de ingesta con ventanas estrictamente anteriores al acceso; una ingesta tardía puede tener historial incompleto.",
                        "La huella de ingesta incluye el identificador: no detecta duplicados semánticos con otro identificador.",
                        "No se mezclan eventos operativos con datos sintéticos."],
        "dataset": describe(unique),
    }


async def population_summary(db, scope, days, now):
    if scope == "demo":
        return None
    filters = (AccessLog.source != DEMO_SOURCE,
               AccessLog.occurred_at.between(now - timedelta(days=days), now))
    row = (await db.execute(select(
        func.count(), func.min(AccessLog.occurred_at), func.max(AccessLog.occurred_at),
        func.count().filter(AccessLog.source_ip.is_not(None)),
        func.count().filter(AccessLog.device_id.is_not(None)),
        func.count().filter(AccessLog.latitude.is_not(None)),
        func.count().filter(AccessLog.network.in_(("direct", "vpn", "proxy"))),
    ).select_from(AccessLog).where(*filters))).one()
    sources = await db.execute(select(AccessLog.source, func.count()).where(*filters).group_by(AccessLog.source))
    return {"events": row[0], "from_at": row[1].isoformat() if row[1] else None,
            "to_at": row[2].isoformat() if row[2] else None,
            "coverage_counts": dict(zip(("ip", "device", "geolocation", "network_known"), row[3:], strict=True)),
            "sources": dict(sources.all())}

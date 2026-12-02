"""Entrenamiento y evaluación experimental de accesos."""
import json
from functools import lru_cache
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import Response
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError

from app.api.deps import CurrentUser, DbSession, require_permissions, utcnow
from app.core.config import settings
from app.models import AccessModelRun
from app.models.enums import AuditAction, AuditResult
from app.schemas.access import AccessBatch
from app.schemas.access_evaluation import EvaluationFormat
from app.schemas.access_ml import DataScope, FinalComparisonRequest, ModelConfiguration, ModelRunDetail, ModelRunSummary
from app.services.access_evaluation_report import MEDIA_TYPES
from app.services.access_ml_data import (
    DEMO_VERSION, FEATURES, OUTER_FOLDS, chronological_split, describe, feature_vector, load_training_data,
)
from app.services.access_ml_eda import deduplicate, eda_summary, population_summary
from app.services.access_ml_methodology import methodology
from app.services.access_ml_training import evaluate_frozen, validate_development
from app.services.access_ml_predict import explain_prediction
from app.services.access_ml_report import render_model_report
from app.services.access_service import active_iocs, assess_event, validate_access_time
from app.services.audit_service import AuditService

router = APIRouter(prefix="/access/models", tags=["Modelos de acceso"])
ModelReader = Annotated[CurrentUser, Depends(require_permissions("access:read"))]
ModelTrainer = Annotated[CurrentUser, Depends(require_permissions("access:read", "access:train"))]
ModelExporter = Annotated[CurrentUser, Depends(require_permissions("access:read", "reports:export"))]
ModelPredictor = Annotated[CurrentUser, Depends(require_permissions("access:read", "access:write"))]


@lru_cache
def published_comparison():
    path = Path(__file__).resolve().parents[5] / "docs/evidencias/comparacion-final.json"
    return json.loads(path.read_text(encoding="utf-8-sig"))


@router.get("/published-comparison")
async def research_comparison(db: DbSession):
    """Comparación sintética publicada con el artículo."""
    try:
        comparison = published_comparison()
    except FileNotFoundError as error:
        raise HTTPException(404, "La evidencia del artículo no se incluyó en este despliegue.") from error
    if not settings.HOSTED_MODE:
        return comparison
    rows = await db.execute(text("SELECT partition, count(*) FROM research_access_samples GROUP BY partition"))
    return {**comparison, "database_partitions": {partition: total for partition, total in rows}}


def require_scope(scope: DataScope) -> None:
    if scope == "demo" and not settings.DEMO_MODE:
        raise HTTPException(404, "La fuente simulada no está habilitada.")


async def get_run(db: DbSession, run_id: int, *, completed=False) -> AccessModelRun:
    run = await db.get(AccessModelRun, run_id)
    if run is None:
        raise HTTPException(404, "Ejecución no encontrada.")
    if completed and run.status != "completed":
        raise HTTPException(409, "La ejecución todavía no tiene un modelo entrenado.")
    return run


@router.get("/methodology")
async def methodology_catalog(current: ModelReader):
    return {
        **methodology(),
        "training_in_web": not settings.HOSTED_MODE,
        "streamlit_url": settings.STREAMLIT_ENGINE_URL or None,
    }


@router.get("/dataset")
async def dataset(
    db: DbSession, current: ModelReader, scope: DataScope = "operation",
    days: Annotated[int, Query(ge=14, le=365)] = 90,
):
    require_scope(scope)
    now = utcnow()
    try:
        rows, total = await load_training_data(db, scope, days, now)
    except ValueError as error:
        raise HTTPException(422, str(error)) from error
    partitions = None
    reason = None
    final_reason = None
    unique_rows = deduplicate(rows)
    try:
        parts = chronological_split(unique_rows)
        partitions = dict(zip(("development", "validation", "test"), (describe(part) for part in parts), strict=True))
        if {row.label for row in parts[2]} != {0, 1}:
            final_reason = "La prueba final necesita eventos esperados y anómalos. Para evaluarla, reúne ejemplos de ambas clases en un período de prueba posterior."
        validate_development(unique_rows)
    except ValueError as error:
        reason = str(error)
    return {
        **describe(rows), "total_events": total, "scope": scope,
        "demo_version": DEMO_VERSION if scope == "demo" else None, "partitions": partitions,
        "reason": reason, "final_reason": final_reason,
        "features": [{"code": code, "label": label, "present": sum(row.features[i] != 0 for row in rows),
                      "measurement": "activación no nula, no cobertura"}
                     for i, (code, label) in enumerate(FEATURES.items())],
        "eda": eda_summary(rows, total, scope),
        "population": await population_summary(db, scope, days, now),
        "viability": {"viable": reason is None, "outer_folds": 5, "inner_folds": 3, "reason": reason},
    }


@router.get("/runs", response_model=list[ModelRunSummary])
async def runs(db: DbSession, current: ModelReader, scope: DataScope | None = None,
               algorithm: str | None = None, status: str | None = None):
    query = select(AccessModelRun)
    if scope:
        query = query.where(AccessModelRun.configuration["scope"].astext == scope)
    if algorithm:
        query = query.where(AccessModelRun.configuration["algorithm"].astext == algorithm)
    if status:
        query = query.where(AccessModelRun.status == status)
    return list(await db.scalars(query.order_by(AccessModelRun.id.desc()).limit(100)))


@router.post("/runs", status_code=202, response_model=ModelRunDetail)
async def enqueue(body: ModelConfiguration, db: DbSession, current: ModelTrainer):
    if settings.HOSTED_MODE:
        raise HTTPException(409, "Para entrenar en el despliegue web, abre el motor de Streamlit.")
    require_scope(body.scope)
    run = AccessModelRun(
        requested_by=current.id, status="queued", configuration=body.model_dump(),
        progress={"completed": 0, "total": (OUTER_FOLDS + 1) * body.trials, "trials": [],
                  "stage": "queued", "deduplication": "Índice único PostgreSQL: una ejecución activa global.",
                  "requested_at": utcnow().isoformat()},
    )
    db.add(run)
    try:
        await db.commit()
    except IntegrityError as error:
        await db.rollback()
        await AuditService(db).log(module="access", action=AuditAction.CREATE, entity="access_model_run",
                                   result=AuditResult.FAILURE, detail="Ejecución duplicada/activa rechazada por restricción de cola",
                                   after=body.model_dump())
        raise HTTPException(409, "Ya hay una ejecución en cola o en curso; se evitó duplicar el trabajo.") from error
    await AuditService(db).log(
        module="access", action=AuditAction.CREATE, entity="access_model_run", entity_id=run.id,
        detail="Entrenamiento de accesos encolado", after=body.model_dump(),
    )
    return run


@router.post("/compare-final")
async def compare_final(body: FinalComparisonRequest, db: DbSession, current: ModelTrainer):
    ids = sorted(set(body.run_ids))
    if len(ids) != 3:
        raise HTTPException(422, "Selecciona tres ejecuciones distintas: M1, M2 y M3.")
    selected = list(await db.scalars(select(AccessModelRun).where(AccessModelRun.id.in_(ids))
                                    .order_by(AccessModelRun.id).with_for_update()))
    if len(selected) != 3 or any(r.status != "completed" or not r.result or not r.result.get("freeze") for r in selected):
        raise HTTPException(409, "Las tres ejecuciones deben existir y estar completadas/congeladas.")
    if {r.configuration["algorithm"] for r in selected} != {"logistic", "tree", "forest"}:
        raise HTTPException(422, "La comparación requiere exactamente M1, M2 y M3.")
    scopes = {r.configuration["scope"] for r in selected}
    hashes = {r.result.get("dataset_sha256") for r in selected}
    tests = {r.result.get("test_sha256") for r in selected}
    if len(scopes) != 1 or len(hashes) != 1 or len(tests) != 1 or None in tests:
        raise HTTPException(409, "Las ejecuciones necesitan la misma procedencia, huella y prueba congelada; no se mezclan fuentes ni versiones antiguas.")
    scope, test_hash = next(iter(scopes)), next(iter(tests))
    require_scope(scope)
    # Serializa aperturas del mismo conjunto incluso si las cohortes no comparten filas.
    event_hash = selected[0].result.get("test_event_sha256", test_hash)
    await db.execute(select(func.pg_advisory_xact_lock(func.hashtextextended(f"soclite:final:{event_hash}", 0))))
    exposed = list(await db.scalars(select(AccessModelRun).where(
        func.coalesce(AccessModelRun.result["test_event_sha256"].astext,
                      AccessModelRun.result["test_sha256"].astext) == event_hash,
        AccessModelRun.result["final_evaluation"]["opened_at"].astext.is_not(None))))
    if any(r.id not in ids for r in exposed):
        raise HTTPException(409, "Esta prueba ya fue abierta con otra cohorte. Recoge un período final nuevo para una comparación independiente.")
    if any(r.result.get("final_evaluation") and r.result["final_evaluation"].get("comparison_run_ids") != ids for r in selected):
        raise HTTPException(409, "Una ejecución ya pertenece a otra comparación final.")
    for run in selected:
        if not run.result.get("final_evaluation"):
            try:
                final = await run_in_threadpool(evaluate_frozen, run.result, run.artifact, run.configuration["seed"])
            except (ValueError, KeyError) as error:
                raise HTTPException(409, str(error)) from error
            final["comparison_run_ids"] = ids
            run.result = {**run.result, "final_evaluation": final,
                          "freeze": {**run.result["freeze"], "test_opened": True}}
    await db.commit()
    await AuditService(db).log(module="access", action=AuditAction.READ, entity="access_model_final",
                               detail="Apertura explícita de prueba final para reglas/M1/M2/M3", after={"run_ids": ids, "test_sha256": test_hash})
    first = selected[0].result["final_evaluation"]
    return {"dataset_sha256": selected[0].result["dataset_sha256"], "test_sha256": test_hash,
            "scope": scope, "test": first["test"], "opened_at": first["opened_at"],
            "comparison_run_ids": ids, "heuristic": first["heuristic"],
            "models": [{"run_id": r.id, "algorithm": r.configuration["algorithm"],
                        **r.result["final_evaluation"]["model"]} for r in selected],
            "warning": "Resultados sintéticos: sólo verifican software." if scope == "demo" else
                       "Eventos revisados; posible sesgo de selección. No extrapolar a eventos sin etiqueta."}


@router.get("/runs/{run_id}", response_model=ModelRunDetail)
async def run_detail(run_id: int, db: DbSession, current: ModelReader):
    return await get_run(db, run_id)


@router.get("/runs/{run_id}/export")
async def export_model(run_id: int, db: DbSession, current: ModelExporter, format: EvaluationFormat = "pdf"):
    run = await get_run(db, run_id, completed=True)
    content = await run_in_threadpool(render_model_report, run.id, run.configuration, run.result, format)
    await AuditService(db).log(
        module="access", action=AuditAction.EXPORT, entity="access_model_run", entity_id=run_id,
        detail=f"Exportación del entrenamiento en {format}",
    )
    return Response(
        content=content, media_type=MEDIA_TYPES[format],
        headers={"Content-Disposition": f'attachment; filename="modelo-accesos-{run_id}.{format}"'},
    )


@router.post("/runs/{run_id}/predict")
async def predict(run_id: int, body: AccessBatch, db: DbSession, current: ModelPredictor):
    run = await get_run(db, run_id, completed=True)
    if len(body.events) != 1:
        raise HTTPException(422, "La inferencia individual requiere exactamente un acceso.")
    event = body.events[0]
    now = utcnow()
    try:
        validate_access_time(body.events, now)
        preview = await assess_event(db, body.source, event, await active_iocs(db, body, now))
        features = feature_vector(
            event.outcome, event.source_ip is not None, event.device_id is not None,
            event.network, preview.baseline_size, (signal.code for signal in preview.signals),
            event.occurred_at, event.location is not None,
        )
        prediction = explain_prediction(run.artifact, features, run.result["model"]["threshold"])
    except ValueError as error:
        raise HTTPException(422, str(error)) from error
    await AuditService(db).log(
        module="access", action=AuditAction.READ, entity="access_model_prediction", entity_id=run_id,
        detail="Predicción individual de acceso",
    )
    return {"run_id": run_id, "scope": run.configuration["scope"], "heuristic": preview, **prediction}

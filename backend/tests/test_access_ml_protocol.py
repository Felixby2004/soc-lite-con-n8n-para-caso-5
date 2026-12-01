"""Regresiones del protocolo: portabilidad, procedencia y cierre de la prueba."""
import copy
import json
from dataclasses import replace
from datetime import timedelta
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from app.schemas.access_ml import FinalComparisonRequest, ModelConfiguration, ModelRunDetail
from app.services.access_ml_data import FEATURES, chronological_split, feature_vector, simulated_rows
from app.services.access_ml_eda import deduplicate, eda_summary
from app.services.access_ml_methodology import FEATURE_VERSION, methodology
from app.services.access_ml_predict import probability
from app.services.access_ml_training import (
    arrays, evaluate_frozen, frozen_signature, make_model, serialize_model,
    temporal_folds, train_model, validate_development,
)


@pytest.mark.parametrize("algorithm,parameters", [
    ("logistic", {"C": 1, "class_weight": None}),
    ("tree", {"max_depth": 5, "min_samples_leaf": 5, "criterion": "gini", "class_weight": None}),
    ("forest", {"n_estimators": 200, "max_depth": 8, "min_samples_leaf": 4, "max_features": "sqrt", "class_weight": None}),
])
def test_all_models_json_roundtrip_reproduces_sklearn(algorithm, parameters):
    development, validation, _ = chronological_split(simulated_rows())
    x, y = arrays(development)
    config = ModelConfiguration(algorithm=algorithm)
    model = make_model(config, parameters).fit(x, y)
    artifact = json.loads(json.dumps(serialize_model(model, config, x)))
    x_val, _ = arrays(validation)
    portable = [probability(artifact, r.features) for r in validation]
    assert portable == pytest.approx(model.predict_proba(x_val)[:, 1], abs=1e-12)
    assert artifact["feature_version"] == FEATURE_VERSION
    if algorithm == "forest":
        assert model.n_jobs == 1
        assert len(artifact["trees"]) == 200


def test_feature_contract_excludes_ioc_identity_review_and_total_score():
    row = simulated_rows()[0]
    regular = feature_vector("success", True, True, "vpn", 25, [], row.timestamp, True)
    ioc_added = feature_vector("success", True, True, "vpn", 25, ["ioc_match"], row.timestamp, True)
    assert regular == ioc_added
    assert len(regular) == len(FEATURES)
    assert not {"account", "note", "score", "heuristic_score", "ioc_match"}.intersection(FEATURES)
    local = row.timestamp.astimezone(__import__("datetime").timezone(timedelta(hours=-5)))
    assert feature_vector("success", True, True, "vpn", 25, [], local, True) == regular
    assert regular[-1] == 1


def test_eda_distinguishes_coverage_activation_duplicates_and_unlabeled():
    rows = simulated_rows()[:24]
    eda = eda_summary(rows + [rows[0]], 30, "operation")
    assert eda["duplicates"] == 1
    assert eda["unique_events"] == 24
    assert eda["unlabeled_events"] == 5
    assert eda["synthetic_events"] == 0
    assert eda["coverage"]["schedule"]["ratio"] == 1
    assert eda["selection_bias"]
    assert len(deduplicate(rows + [rows[0]])) == 24
    # Similitud de variables no prueba duplicación: claves diferentes se conservan.
    assert len(deduplicate([rows[0], replace(rows[0], event_key="different-id")])) == 2


def test_insufficient_days_or_single_class_explains_missing_evidence():
    with pytest.raises(ValueError, match="días"):
        list(temporal_folds(simulated_rows()[:24], 5, 4))
    rows = [replace(row, label=0) for row in simulated_rows()]
    with pytest.raises(ValueError, match="esperados y anómalos"):
        validate_development(rows)


@pytest.mark.asyncio
async def test_dataset_allows_training_when_only_final_test_lacks_one_class(monkeypatch):
    from app.api.v1.routers import access_models as api

    development, validation, test = chronological_split(simulated_rows())
    rows = [*development, *validation, *(replace(row, label=0) for row in test)]

    async def load_data(*args):
        return rows, len(rows)

    async def summarize_population(*args):
        return None

    monkeypatch.setattr(api, "load_training_data", load_data)
    monkeypatch.setattr(api, "population_summary", summarize_population)
    response = await api.dataset(None, None, "operation", 90)

    assert response["reason"] is None
    assert response["viability"]["viable"] is True
    assert response["partitions"]["test"]["anomalous"] == 0
    assert "esperados y anómalos" in response["final_reason"]


@pytest.fixture(scope="module")
def frozen_run():
    rows = simulated_rows()
    trials = []
    result, artifact = train_model(rows, len(rows), ModelConfiguration(trials=3), trials.append)
    return result, artifact, trials


def test_training_keeps_final_closed_and_records_real_budget(frozen_run):
    result, artifact, trials = frozen_run
    assert result["evaluation_stage"] == "validation"
    assert result["final_evaluation"] is None
    assert not result["freeze"]["test_opened"]
    assert len(trials) == 18
    assert result["budget"]["total_trials"] == 18
    assert result["budget"]["seed"] == 42
    assert result["artifact_verification"]["checked_on"] == "validation"
    assert result["artifact_verification"]["max_probability_error"] < 1e-10
    assert all(t["duration_seconds"] is not None for t in trials)
    assert all(s["stop_reason"] == "trial_budget" for s in result["budget"]["searches"])
    assert result["freeze"]["signature"] == frozen_signature(artifact, result["model"]["threshold"])
    assert not any(t["stage"] == "test" for t in trials)


def test_final_evaluation_opens_frozen_holdout_and_checks_tampering(frozen_run):
    result, artifact, _ = frozen_run
    final = evaluate_frozen(result, artifact, 42)
    assert sum(final["model"]["confusion"].values()) == 180
    assert final["test_sha256"] == result["test_sha256"]
    assert final["heuristic"]["events"] == final["model"]["events"] == 180
    assert final["model"]["false_positive_rate"] >= 0
    altered = copy.deepcopy(artifact)
    altered["intercept"] += 1
    with pytest.raises(ValueError, match="congelación"):
        evaluate_frozen(result, altered, 42)
    altered = copy.deepcopy(artifact)
    altered["holdout"][0]["label"] ^= 1
    with pytest.raises(ValueError, match="huella"):
        evaluate_frozen(result, altered, 42)


def test_final_requires_both_classes_without_training_access(frozen_run):
    result, artifact, _ = frozen_run
    from app.services.access_ml_data import TrainingRow, dataset_fingerprint
    from datetime import datetime
    artifact = copy.deepcopy(artifact)
    for r in artifact["holdout"]:
        r["label"] = 0
    rows = [TrainingRow(datetime.fromisoformat(r["timestamp"]), r["label"], tuple(r["features"]), r["heuristic_score"],
                        r["source"], r["event_key"], r["content_hash"], r["geo_available"]) for r in artifact["holdout"]]
    result = {**result, "test_sha256": dataset_fingerprint(rows)}
    with pytest.raises(ValueError, match="Prueba final congelada"):
        evaluate_frozen(result, artifact, 42)


def test_api_schema_never_exposes_artifact_or_private_holdout():
    assert "artifact" not in ModelRunDetail.model_fields
    assert "holdout" not in ModelRunDetail.model_fields
    config = ModelConfiguration()
    assert config.trials == 8 and config.seed == 42 and config.timeout_seconds == 120
    catalog = methodology()
    assert [m["id"] for m in catalog["models"]] == ["M1", "M2", "M3"]


class FakeDb:
    def __init__(self, runs, exposed=()):
        self.responses = iter((runs, exposed))
        self.commits = 0
    async def scalars(self, query):
        return next(self.responses)
    async def execute(self, query):
        return None
    async def commit(self):
        self.commits += 1


@pytest.mark.asyncio
async def test_compare_api_idempotent_and_rejects_exposed_other_cohort(frozen_run, monkeypatch):
    from app.api.v1.routers import access_models as api
    result, artifact, _ = frozen_run
    final = evaluate_frozen(result, artifact, 42)
    final["comparison_run_ids"] = [1, 2, 3]
    runs = [SimpleNamespace(id=i, status="completed", configuration={"algorithm": a, "scope": "operation", "seed": 42},
                            result={**result, "final_evaluation": final})
            for i, a in enumerate(("logistic", "tree", "forest"), 1)]
    async def no_audit(*args, **kwargs):
        return None
    monkeypatch.setattr(api.AuditService, "log", no_audit)
    db = FakeDb(runs, runs)
    response = await api.compare_final(FinalComparisonRequest(run_ids=[3, 1, 2]), db, None)
    assert response["comparison_run_ids"] == [1, 2, 3]
    assert response["opened_at"] == final["opened_at"]
    assert len(response["models"]) == 3
    assert db.commits == 1
    other = SimpleNamespace(id=99)
    with pytest.raises(HTTPException) as error:
        await api.compare_final(FinalComparisonRequest(run_ids=[1, 2, 3]), FakeDb(runs, [other]), None)
    assert error.value.status_code == 409


@pytest.mark.asyncio
async def test_compare_api_rejects_incompatible_dataset(frozen_run):
    from app.api.v1.routers import access_models as api
    result, _, _ = frozen_run
    runs = [SimpleNamespace(id=i, status="completed", configuration={"algorithm": a, "scope": "operation"},
                            result={**result, "dataset_sha256": str(i)})
            for i, a in enumerate(("logistic", "tree", "forest"), 1)]
    with pytest.raises(HTTPException) as error:
        await api.compare_final(FinalComparisonRequest(run_ids=[1, 2, 3]), FakeDb(runs), None)
    assert error.value.status_code == 409


def test_report_stage_and_final_provenance(frozen_run):
    from app.services.access_ml_report import render_model_report
    from io import BytesIO
    from openpyxl import load_workbook
    result, artifact, _ = frozen_run
    config = ModelConfiguration().model_dump()
    book = load_workbook(BytesIO(render_model_report(7, config, result, "xlsx")))
    assert "Métricas en validación" in book.sheetnames
    assert "Procedencia y congelación" in book.sheetnames
    final = {**result, "final_evaluation": evaluate_frozen(result, artifact, 42)}
    book = load_workbook(BytesIO(render_model_report(7, config, final, "xlsx")))
    assert "Métricas en prueba final" in book.sheetnames


def test_test_event_identity_does_not_change_with_labels():
    from app.services.access_ml_data import event_fingerprint
    rows = simulated_rows()[-180:]
    assert event_fingerprint(rows) == event_fingerprint([replace(r, label=1-r.label) for r in rows])


@pytest.mark.asyncio
async def test_worker_persists_failure_cause_and_progress(monkeypatch):
    from app.services import access_ml_worker as worker
    from datetime import datetime, timezone
    saved = []
    class ReadSession:
        async def __aenter__(self):
            return self
        async def __aexit__(self, *args):
            return False
    async def failing_data(*args):
        raise ValueError("Faltan ambas clases en el período solicitado.")
    async def save(run_id, **values):
        saved.append(values)
    monkeypatch.setattr(worker, "AsyncSessionLocal", ReadSession)
    monkeypatch.setattr(worker, "load_training_data", failing_data)
    monkeypatch.setattr(worker, "save", save)
    await worker.execute(77, ModelConfiguration(scope="operation").model_dump(), datetime.now(timezone.utc))
    failure = saved[-1]
    assert failure["status"] == "failed"
    assert "ambas clases" in failure["error"]
    assert failure["progress"]["failure"]["type"] == "ValueError"
    assert failure["progress"]["completed"] == 0
    assert failure["progress"]["total"] == 48


@pytest.mark.asyncio
async def test_duplicate_enqueue_is_rejected_and_audited(monkeypatch):
    from app.api.v1.routers import access_models as api
    from app.models.enums import AuditResult
    from sqlalchemy.exc import IntegrityError
    audit = []
    class DuplicateDb:
        def add(self, run):
            pass
        async def commit(self):
            raise IntegrityError("duplicate active", None, Exception("constraint"))
        async def rollback(self):
            pass
    async def record(*args, **kwargs):
        audit.append(kwargs)
    monkeypatch.setattr(api.AuditService, "log", record)
    with pytest.raises(HTTPException) as error:
        await api.enqueue(ModelConfiguration(scope="operation"), DuplicateDb(), SimpleNamespace(id=1))
    assert error.value.status_code == 409
    assert audit[0]["result"] == AuditResult.FAILURE

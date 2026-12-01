"""Desarrollo anidado temporal; la prueba sólo se abre mediante confirmación explícita."""
from collections import defaultdict
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
import platform
from pathlib import Path
from time import perf_counter
from typing import Callable, Sequence
import warnings

import numpy as np
import optuna
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.exceptions import ConvergenceWarning
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, precision_recall_curve, roc_auc_score, roc_curve
from sklearn.model_selection import TimeSeriesSplit
from sklearn.tree import DecisionTreeClassifier

from app.schemas.access_evaluation import AccessConfusion
from app.schemas.access_ml import ModelConfiguration
from app.services.access_evaluation import evaluation_metrics
from app.services.access_ml_data import (
    DEMO_VERSION, FEATURES, INNER_FOLDS, OUTER_FOLDS, TrainingRow, chronological_split, dataset_fingerprint, event_fingerprint, describe, utc_day,
)
from app.services.access_ml_eda import deduplicate, eda_summary
from app.services.access_ml_methodology import FEATURE_VERSION, model_card
from app.services.access_ml_predict import probability as artifact_probability
from app.services.access_scoring import ALERT_THRESHOLD


def resource_metadata():
    limit = None
    source = None
    for location in ("/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"):
        try:
            value = Path(location).read_text().strip()
            if value != "max" and 0 < int(value) < 2 ** 60:
                limit, source = int(value), location
                break
        except (OSError, ValueError):
            continue
    return {"cpu_count": os.cpu_count(), "model_n_jobs": 1, "python": platform.python_version(),
            "platform": platform.platform(), "memory_limit_bytes": limit, "memory_limit_source": source,
            "memory_limit_note": None if limit else "Sin límite cgroup legible; no equivale a memoria libre medida."}


def require_classes(rows: Sequence[TrainingRow], context: str) -> None:
    if {row.label for row in rows} != {0, 1}:
        raise ValueError(f"{context} necesita ejemplos esperados y anómalos. Amplía el período o revisa más accesos de ambas clases.")


def temporal_folds(rows: Sequence[TrainingRow], folds: int, min_train_days: int = 1):
    groups = defaultdict(list)
    for row in rows:
        groups[utc_day(row)].append(row)
    days = sorted(groups)
    size = min(len(days) // (folds + 1), (len(days) - min_train_days) // folds)
    if size < 1:
        raise ValueError(f"Se necesitan al menos {min_train_days + folds} días UTC para {folds} pliegues temporales; hay {len(days)}.")
    for i, (train, validation) in enumerate(TimeSeriesSplit(n_splits=folds, test_size=size).split(days), 1):
        yield i, [row for j in train for row in groups[days[j]]], [row for j in validation for row in groups[days[j]]]


def validate_development(rows):
    development, validation, _ = chronological_split(rows)
    require_classes(development, "Desarrollo")
    require_classes(validation, "Validación de umbral")
    for index, train, outer in temporal_folds(development, OUTER_FOLDS, INNER_FOLDS + 1):
        require_classes(train, f"Entrenamiento externo {index}")
        require_classes(outer, f"Validación externa {index}")
        for inner, inner_train, inner_val in temporal_folds(train, INNER_FOLDS):
            require_classes(inner_train, f"Entrenamiento interno {inner} del externo {index}")
            require_classes(inner_val, f"Validación interna {inner} del externo {index}")
    for inner, inner_train, inner_val in temporal_folds(development, INNER_FOLDS):
        require_classes(inner_train, f"Entrenamiento interno {inner} de búsqueda de desarrollo completo")
        require_classes(inner_val, f"Validación interna {inner} de búsqueda de desarrollo completo")
    return development, validation


def arrays(rows: Sequence[TrainingRow]):
    return np.asarray([row.features for row in rows]), np.asarray([row.label for row in rows])


def make_model(config: ModelConfiguration, parameters: dict):
    if config.algorithm == "logistic":
        return LogisticRegression(max_iter=600, solver="liblinear", random_state=config.seed, **parameters)
    if config.algorithm == "forest":
        return RandomForestClassifier(n_jobs=1, random_state=config.seed, **parameters)
    return DecisionTreeClassifier(random_state=config.seed, **parameters)


def sample_parameters(trial: optuna.Trial, config: ModelConfiguration) -> dict:
    class_weight = trial.suggest_categorical("class_weight", [None, "balanced"])
    if config.algorithm == "logistic":
        return {"C": trial.suggest_float("C", 0.015, 40.0, log=True), "class_weight": class_weight}
    if config.algorithm == "forest":
        return {"n_estimators": trial.suggest_categorical("n_estimators", [100, 200]),
                "max_depth": trial.suggest_int("max_depth", 3, 10),
                "min_samples_leaf": trial.suggest_int("min_samples_leaf", 2, 12),
                "max_features": trial.suggest_categorical("max_features", ["sqrt", 0.75]),
                "class_weight": class_weight}
    return {"max_depth": trial.suggest_int("max_depth", 2, 9),
            "min_samples_leaf": trial.suggest_int("min_samples_leaf", 2, 20),
            "criterion": trial.suggest_categorical("criterion", ["gini", "entropy"]), "class_weight": class_weight}


def fit_model(config, parameters, x, y):
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", ConvergenceWarning)
        model = make_model(config, parameters).fit(x, y)
    diagnostics = {"converged": not any(issubclass(w.category, ConvergenceWarning) for w in caught),
                   "warnings": [str(w.message) for w in caught]}
    if config.algorithm == "logistic":
        diagnostics.update(n_iter=int(max(model.n_iter_)), iteration_limit_reached=bool(max(model.n_iter_) >= 600))
    return model, diagnostics


def tune(rows, config, fold: int, record: Callable[[dict], None]) -> optuna.Study:
    splits = []
    for inner, train, validation in temporal_folds(rows, INNER_FOLDS):
        require_classes(train, f"Desarrollo interno {inner} de la búsqueda {fold}")
        require_classes(validation, f"Validación interna {inner} de la búsqueda {fold}")
        splits.append((arrays(train), arrays(validation)))

    def objective(trial: optuna.Trial) -> float:
        parameters = sample_parameters(trial, config)
        scores, diagnostics = [], []
        for (x_train, y_train), (x_val, y_val) in splits:
            model, diagnostic = fit_model(config, parameters, x_train, y_train)
            diagnostics.append(diagnostic)
            scores.append(float(average_precision_score(y_val, model.predict_proba(x_val)[:, 1])))
        trial.set_user_attr("inner_scores", scores)
        trial.set_user_attr("fit_diagnostics", diagnostics)
        return float(np.mean(scores))

    def on_trial(study, trial):
        best = study.best_value if any(t.state == optuna.trial.TrialState.COMPLETE for t in study.trials) else None
        record({"stage": "outer" if fold <= OUTER_FOLDS else "development_search", "fold": fold,
                "number": trial.number + 1, "state": trial.state.name, "value": trial.value, "best": best,
                "params": trial.params, "inner_scores": trial.user_attrs.get("inner_scores", []),
                "fit_diagnostics": trial.user_attrs.get("fit_diagnostics", []),
                "duration_seconds": trial.duration.total_seconds() if trial.duration else None})

    started = perf_counter()
    study = optuna.create_study(direction="maximize", sampler=optuna.samplers.TPESampler(seed=config.seed, n_startup_trials=3),
                                pruner=optuna.pruners.NopPruner())
    study.enqueue_trial(model_card(config.algorithm)["initial"])
    study.optimize(objective, n_trials=config.trials, timeout=config.timeout_seconds, callbacks=[on_trial])
    study.set_user_attr("budget", {"fold": fold, "trials_requested": config.trials, "trials_completed": len(study.trials),
                                  "timeout_seconds": config.timeout_seconds, "duration_seconds": perf_counter() - started,
                                  "stop_reason": "trial_budget" if len(study.trials) == config.trials else "time_budget",
                                  "timeout_policy": "Límite entre ensayos; un ajuste en curso termina, por eso puede superarse."})
    return study


def choose_threshold(labels, probabilities) -> float:
    precision, recall, thresholds = precision_recall_curve(labels, probabilities)
    sums = precision[:-1] + recall[:-1]
    f1 = np.divide(2 * precision[:-1] * recall[:-1], sums, out=np.zeros_like(sums), where=sums != 0)
    return float(thresholds[np.flatnonzero(np.isclose(f1, f1.max(), atol=1e-12, rtol=0))[-1]])


def curve_points(x, y) -> list[dict]:
    indices = np.unique(np.linspace(0, len(x) - 1, min(101, len(x)), dtype=int))
    return [{"x": float(x[i]), "y": float(y[i])} for i in indices]


def evaluate_scores(labels, scores, threshold: float) -> dict:
    labels, scores = np.asarray(labels), np.asarray(scores)
    flagged, positive = scores >= threshold, labels == 1
    matrix = AccessConfusion(true_positive=int(np.count_nonzero(flagged & positive)),
                             false_positive=int(np.count_nonzero(flagged & ~positive)),
                             false_negative=int(np.count_nonzero(~flagged & positive)),
                             true_negative=int(np.count_nonzero(~flagged & ~positive)))
    fpr, tpr, _ = roc_curve(labels, scores)
    precision, recall, _ = precision_recall_curve(labels, scores)
    return {**evaluation_metrics(matrix), "confusion": matrix.model_dump(), "threshold": threshold,
            "events": len(labels), "false_positive_rate": matrix.false_positive / (matrix.false_positive + matrix.true_negative)
            if matrix.false_positive + matrix.true_negative else None,
            "accuracy": float(np.mean(flagged == positive)),
            "roc_auc": float(roc_auc_score(labels, scores)),
            "average_precision": float(average_precision_score(labels, scores)),
            "roc": curve_points(fpr, tpr), "pr": curve_points(recall[::-1], precision[::-1])}


def paired_comparison(rows, labels, probabilities, threshold: float, heuristic, seed: int) -> dict:
    differences = (probabilities >= threshold) == (labels == 1)
    reference = (heuristic >= ALERT_THRESHOLD / 100) == (labels == 1)
    groups = defaultdict(list)
    for row, correct, baseline_correct in zip(rows, differences, reference):
        groups[utc_day(row)].append(int(correct) - int(baseline_correct))
    observed = float(np.mean(differences) - np.mean(reference))
    result = {"difference": observed, "days": len(groups), "interval": None, "p_value": None, "replicates": 0}
    if len(groups) < 5:
        return result
    rng = np.random.default_rng(seed)
    sums = np.array([sum(block) for block in groups.values()])
    sizes = np.array([len(block) for block in groups.values()])
    trials = 2_000
    sampled = rng.integers(0, len(groups), size=(trials, len(groups)))
    boot = sums[sampled].sum(axis=1) / sizes[sampled].sum(axis=1)
    shuffled = rng.choice([-1, 1], size=(trials, len(groups))) @ sums
    p = (1 + np.count_nonzero(np.abs(shuffled) >= abs(sums.sum()))) / (trials + 1)
    return {**result, "interval": np.quantile(boot, [0.025, 0.975]).tolist(), "p_value": float(p), "replicates": trials}


def serialize_tree(tree):
    return {"left": tree.children_left.tolist(), "right": tree.children_right.tolist(),
            "feature": tree.feature.tolist(), "cut": tree.threshold.tolist(),
            "probability": (tree.value[:, 0, 1] / tree.value[:, 0, :].sum(axis=1)).tolist()}


def serialize_model(model, config: ModelConfiguration, development) -> dict:
    artifact = {"version": 2, "feature_version": FEATURE_VERSION, "algorithm": config.algorithm,
                "features": list(FEATURES), "reference": np.median(development, axis=0).tolist()}
    if config.algorithm == "logistic":
        return {**artifact, "coefficients": model.coef_[0].tolist(), "intercept": float(model.intercept_[0])}
    if config.algorithm == "forest":
        return {**artifact, "trees": [serialize_tree(estimator.tree_) for estimator in model.estimators_]}
    return {**artifact, **serialize_tree(model.tree_)}


def frozen_signature(artifact, threshold):
    core = {key: value for key, value in artifact.items() if key != "holdout"}
    return sha256(json.dumps({"model": core, "threshold": threshold}, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def train_model(rows, total: int, config: ModelConfiguration, record: Callable[[dict], None]) -> tuple[dict, dict]:
    started = perf_counter()
    optuna.logging.set_verbosity(optuna.logging.WARNING)
    eda = eda_summary(rows, total, config.scope)
    rows = deduplicate(rows)
    development, validation = validate_development(rows)
    _, _, test = chronological_split(rows)
    folds, searches = [], []
    for index, train, outer_val in temporal_folds(development, OUTER_FOLDS, INNER_FOLDS + 1):
        study = tune(train, config, index, record)
        searches.append(study.user_attrs["budget"])
        x_val, y_val = arrays(outer_val)
        model, diagnostics = fit_model(config, study.best_params, *arrays(train))
        folds.append({"fold": index, "train": describe(train), "validation": describe(outer_val),
                      "best_inner_ap": study.best_value,
                      "average_precision": float(average_precision_score(y_val, model.predict_proba(x_val)[:, 1])),
                      "params": study.best_params, "fit_diagnostics": diagnostics})

    final = tune(development, config, OUTER_FOLDS + 1, record)
    searches.append(final.user_attrs["budget"])
    x_dev, y_dev = arrays(development)
    model, diagnostics = fit_model(config, final.best_params, x_dev, y_dev)
    artifact = serialize_model(model, config, x_dev)
    # Comprueba JSON de ida/vuelta, no sólo el objeto en memoria.
    artifact = json.loads(json.dumps(artifact))
    x_validation, y_validation = arrays(validation)
    validation_scores = np.asarray([artifact_probability(artifact, values) for values in x_validation])
    maximum_error = float(np.max(np.abs(validation_scores - model.predict_proba(x_validation)[:, 1])))
    if maximum_error > 1e-10:
        raise ValueError(f"El artefacto recargado no reproduce inferencias: error {maximum_error}.")
    threshold = choose_threshold(y_validation, validation_scores)
    heuristic = np.asarray([row.heuristic_score / 100 for row in validation])
    # Snapshot privado persistido en JSONB. No se puntúa ni publica la prueba al entrenar.
    artifact["holdout"] = [{"timestamp": r.timestamp.isoformat(), "label": r.label, "features": list(r.features),
                             "heuristic_score": r.heuristic_score, "source": r.source, "event_key": r.event_key,
                             "content_hash": r.content_hash, "geo_available": r.geo_available} for r in test]
    now = datetime.now(timezone.utc).isoformat()
    result = {
        "dataset_sha256": dataset_fingerprint(rows), "test_sha256": dataset_fingerprint(test),
        "test_event_sha256": event_fingerprint(test),
        "total_events": total, "dataset": describe(rows), "eda": eda,
        "demo_version": DEMO_VERSION if config.scope == "demo" else None,
        "partitions": {"development": describe(development), "validation": describe(validation), "test": describe(test)},
        "outer_folds": folds, "mean_outer_ap": float(np.mean([f["average_precision"] for f in folds])),
        "best_params": final.best_params, "best_inner_ap": final.best_value,
        "model": evaluate_scores(y_validation, validation_scores, threshold),
        "heuristic": evaluate_scores(y_validation, heuristic, ALERT_THRESHOLD / 100),
        "paired": paired_comparison(validation, y_validation, validation_scores, threshold, heuristic, config.seed),
        "evaluation_stage": "validation", "final_evaluation": None,
        "freeze": {"at": now, "signature": frozen_signature(artifact, threshold), "threshold": threshold,
                   "threshold_criterion": "Máximo F1 en validación; empate favorece umbral mayor y menos alertas.",
                   "baseline_threshold": ALERT_THRESHOLD / 100, "test_opened": False},
        "parameter_card": {**model_card(config.algorithm), "selected": final.best_params, "fit_diagnostics": diagnostics},
        "budget": {"sampler": "TPESampler", "seed": config.seed, "trials_per_search": config.trials,
                   "searches": searches, "total_trials": sum(s["trials_completed"] for s in searches),
                   "duration_seconds": perf_counter() - started,
                   "stop_reason": "time_budget" if any(s["stop_reason"] == "time_budget" for s in searches) else "trial_budget",
                   "pruning": False,
                   "resources": resource_metadata()},
        "artifact_verification": {"json_roundtrip": True, "max_probability_error": maximum_error,
                                  "checked_on": "validation", "events": len(validation)},
        "preprocessing": {"feature_version": FEATURE_VERSION, "timezone": "UTC", "learned_transforms": [],
                          "scaling": "Tamaño historial /100 fijo; hora cíclica seno/coseno; resto binario.",
                          "fold_policy": "No hay transformaciones aprendidas globalmente; cada modelo se ajusta sólo con su entrenamiento.",
                          "excluded": ["account", "review_note", "reviewer", "heuristic_total", "ioc_match"],
                          "history_policy": "Snapshot de señales de ingesta con occurred_at estrictamente menor, sin revisiones humanas."},
        "versions": {"scikit_learn": sklearn.__version__, "optuna": optuna.__version__},
    }
    return result, artifact


def evaluate_frozen(result, artifact, seed):
    if not result.get("freeze") or result["freeze"]["signature"] != frozen_signature(artifact, result["model"]["threshold"]):
        raise ValueError("El modelo o umbral ya no corresponde a la congelación registrada.")
    rows = [TrainingRow(datetime.fromisoformat(r["timestamp"]), r["label"], tuple(r["features"]), r["heuristic_score"],
                        r["source"], r["event_key"], r["content_hash"], r.get("geo_available")) for r in artifact["holdout"]]
    if dataset_fingerprint(rows) != result["test_sha256"] or event_fingerprint(rows) != result["test_event_sha256"]:
        raise ValueError("La prueba no coincide con la huella congelada.")
    require_classes(rows, "Prueba final congelada")
    _, labels = arrays(rows)
    scores = np.asarray([artifact_probability(artifact, r.features) for r in rows])
    heuristic = np.asarray([r.heuristic_score / 100 for r in rows])
    threshold = result["model"]["threshold"]
    subgroups = []
    groups = {"VPN/proxy": [i for i, r in enumerate(rows) if r.features[4] > 0],
              "Sin VPN/proxy": [i for i, r in enumerate(rows) if r.features[4] == 0],
              "Con historial": [i for i, r in enumerate(rows) if r.features[5] > 0],
              "Sin historial": [i for i, r in enumerate(rows) if r.features[5] == 0]}
    for source in sorted({r.source for r in rows}):
        groups[f"Fuente: {source}"] = [i for i, r in enumerate(rows) if r.source == source]
    for name, indices in groups.items():
        enough = len(indices) >= 20 and set(labels[indices]) == {0, 1}
        subgroups.append({"label": name, "events": len(indices),
                          "reason": None if enough else "Se requieren al menos 20 eventos y ambas clases.",
                          "model": evaluate_scores(labels[indices], scores[indices], threshold) if enough else None,
                          "heuristic": evaluate_scores(labels[indices], heuristic[indices], ALERT_THRESHOLD / 100) if enough else None})
    return {"opened_at": datetime.now(timezone.utc).isoformat(), "test_sha256": result["test_sha256"],
            "test": describe(rows), "model": evaluate_scores(labels, scores, threshold),
            "heuristic": evaluate_scores(labels, heuristic, ALERT_THRESHOLD / 100),
            "paired": paired_comparison(rows, labels, scores, threshold, heuristic, seed), "subgroups": subgroups}

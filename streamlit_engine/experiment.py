"""Shared entry point for operating the Cyber Soft engine without a database."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.services.access_ml_data import (  # noqa: E402
    DEMO_VERSION, FEATURES, chronological_split, dataset_fingerprint, simulated_rows,
)

ALGORITHMS = ("logistic", "tree", "forest")


def dataset_csv():
    import csv
    from io import StringIO

    buffer = StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(["source", "event_key", "timestamp_utc", "partition", "label",
                     "heuristic_score", "geo_available", *FEATURES])
    for split, rows in zip(("development", "validation", "test"), chronological_split(simulated_rows())):
        for row in rows:
            writer.writerow([row.source, row.event_key, row.timestamp.isoformat(), split, row.label,
                             row.heuristic_score, int(row.geo_available), *row.features])
    return buffer.getvalue()


def run_experiment(record):
    from app.schemas.access_ml import ModelConfiguration
    from app.services.access_ml_training import train_model

    rows = simulated_rows()
    return {
        algorithm: train_model(rows, len(rows), ModelConfiguration(algorithm=algorithm),
                               lambda progress: record(algorithm, progress))
        for algorithm in ALGORITHMS
    }

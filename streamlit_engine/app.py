import json
import os
from pathlib import Path
import sys
from urllib.parse import urlsplit

import httpx
import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from streamlit_engine.experiment import (
    ALGORITHMS, ROOT, chronological_split, dataset_fingerprint,
    run_experiment, simulated_rows,
)
from app.services.access_ml_training import evaluate_frozen

st.set_page_config(page_title="Cyber Soft | Modelos", page_icon="🔎", layout="wide")
english = st.sidebar.selectbox("Idioma / Language", ("Español", "English")) == "English"


def tr(es, en):
    return en if english else es


@st.cache_data(ttl=120, show_spinner=False)
def fetch_comparison(web_url, expected_fingerprint, partition_sizes):
    response = httpx.get(f"{web_url}/api/v1/access/models/published-comparison", timeout=10)
    response.raise_for_status()
    comparison = response.json()
    if comparison["scope"] != "demo" or comparison["dataset_sha256"] != expected_fingerprint:
        raise ValueError("Unexpected dataset")
    if {model["algorithm"] for model in comparison["models"]} != set(ALGORITHMS):
        raise ValueError("Unexpected models")
    if "database_partitions" in comparison and comparison["database_partitions"] != partition_sizes:
        raise ValueError("Unexpected database partitions")
    return comparison


web_url = os.getenv("SOC_LITE_WEB_URL", "").strip().rstrip("/")
web_origin = urlsplit(web_url)
valid_web_url = web_origin.scheme == "https" or (
    web_origin.scheme == "http" and web_origin.hostname in {"localhost", "127.0.0.1"}
)
valid_web_url = valid_web_url and bool(web_origin.hostname) and not (
    web_origin.username or web_origin.password or web_origin.path or web_origin.query or web_origin.fragment
)
if web_url and valid_web_url:
    st.sidebar.link_button(tr("Abrir Cyber Soft", "Open Cyber Soft"), f"{web_url}/access?tab=models")

names = {
    "logistic": tr("M1 · Regresión logística", "M1 · Logistic regression"),
    "tree": tr("M2 · Árbol de decisión", "M2 · Decision tree"),
    "forest": tr("M3 · Bosque aleatorio", "M3 · Random forest"),
}
rules = tr("Reglas de Cyber Soft", "Cyber Soft rules")


def show_results(items):
    rows = []
    curves = []
    for model, metrics in items.items():
        confusion = metrics["confusion"]
        rows.append({
            tr("Método", "Method"): model,
            "AP": metrics["average_precision"],
            "F1": metrics["f1"],
            tr("Sensibilidad", "Recall"): metrics["recall"],
            tr("Falsos positivos", "False positives"): confusion["false_positive"],
            tr("Aciertos anómalos", "True positives"): confusion["true_positive"],
            tr("Umbral", "Threshold"): metrics["threshold"],
        })
        curves.extend({"Recall": p["x"], "Precision": p["y"], "Model": model} for p in metrics["pr"])
    st.dataframe(pd.DataFrame(rows).round(4), hide_index=True, width="stretch")
    st.caption(tr("Curvas de precisión y sensibilidad", "Precision–recall curves"))
    st.line_chart(pd.DataFrame(curves), x="Recall", y="Precision", color="Model")


st.title(tr("Motor de modelos Cyber Soft", "Cyber Soft model engine"))
st.caption(tr("Entrenamiento en Python con el mismo motor de la aplicación web.",
              "Python training with the same engine as the web application."))
rows = simulated_rows()
fingerprint = dataset_fingerprint(rows)
development, validation, test = chronological_split(rows)
for column, (label, part) in zip(st.columns(3), (
    (tr("Desarrollo", "Development"), development),
    (tr("Validación", "Validation"), validation),
    (tr("Prueba reservada", "Held-out test"), test),
)):
    column.metric(label, len(part))
st.caption(f"synthetic-auth-v2 · SHA-256 {fingerprint}")
st.download_button(tr("Descargar conjunto sintético", "Download synthetic dataset"),
                   (ROOT / "data/synthetic-auth-v2.csv").read_bytes(), "synthetic-auth-v2.csv", "text/csv")

archived, experiment = st.tabs([
    tr("Resultados del artículo", "Paper results"), tr("Entrenar y evaluar", "Train and evaluate"),
])
with archived:
    comparison = json.loads((ROOT / "docs/evidencias/comparacion-final.json").read_text(encoding="utf-8-sig"))
    if web_url:
        try:
            if not valid_web_url:
                raise ValueError("Invalid SOC_LITE_WEB_URL")
            comparison = fetch_comparison(web_url, fingerprint, {
                "development": len(development), "validation": len(validation), "test": len(test),
            })
        except (httpx.HTTPError, ValueError, KeyError, TypeError):
            st.warning(tr("No se pudo validar la conexión con Cyber Soft. Se muestra la evidencia del repositorio.",
                          "Could not verify the connection to Cyber Soft. Showing the repository evidence."))
        else:
            st.success(tr("Resultados verificados en la API de Cyber Soft.", "Results verified through the Cyber Soft API."))
    if comparison["dataset_sha256"] != fingerprint:
        st.error(tr("La huella del conjunto del artículo ha cambiado.", "The paper dataset fingerprint has changed."))
    else:
        st.subheader(tr("Prueba final archivada · ejecuciones 3, 4 y 5", "Archived final test · runs 3, 4 and 5"))
        show_results({**{names[row["algorithm"]]: row for row in comparison["models"]},
                      rules: comparison["heuristic"]})

with experiment:
    st.caption(tr("Experimento sintético aislado. Cada ajuste usa la semilla 42 y ocho ensayos por búsqueda.",
                  "Isolated synthetic experiment. Each model uses seed 42 and eight trials per search."))
    if st.button(tr("Entrenar los tres modelos", "Train all three models"), type="primary",
                 disabled="final_metrics" in st.session_state):
        progress = st.empty()
        with st.spinner(tr("Ejecutando validación temporal…", "Running temporal validation…")):
            st.session_state.trained = run_experiment(
                lambda algorithm, step: progress.caption(names[algorithm] + " · " + str(step.get("number", ""))))
        progress.empty()
    trained = st.session_state.get("trained")
    if trained:
        results = {model: value[0] for model, value in trained.items()}
        st.subheader(tr("Validación y umbrales congelados", "Validation and frozen thresholds"))
        show_results({**{names[m]: results[m]["model"] for m in ALGORITHMS},
                      rules: results["logistic"]["heuristic"]})
        if st.button(tr("Abrir prueba final", "Open final test"), disabled="final_metrics" in st.session_state):
            final = {m: evaluate_frozen(*trained[m], 42) for m in ALGORITHMS}
            st.session_state.final_metrics = final
        if "final_metrics" in st.session_state:
            st.subheader(tr("Prueba final · 180 accesos", "Final test · 180 events"))
            final = st.session_state.final_metrics
            show_results({**{names[m]: final[m]["model"] for m in ALGORITHMS},
                          rules: final["logistic"]["heuristic"]})

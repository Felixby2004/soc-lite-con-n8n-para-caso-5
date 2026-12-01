"""Contrato público de diseño experimental y recomendaciones, no resultados medidos."""
FEATURE_VERSION = "auth-features-v2-point-in-time"

MODEL_CARDS = {
    "logistic": {
        "id": "M1", "name": "Regresión logística", "existing": True,
        "purpose": "Referencia lineal interpretable y de bajo coste; C limita la complejidad.",
        "initial": {"C": 1.0, "class_weight": None},
        "search": {"C": {"low": 0.015, "high": 40.0, "log": True}, "class_weight": [None, "balanced"]},
        "fixed": {"solver": "liblinear", "max_iter": 600},
        "stopping": "Convergencia o 600 iteraciones por ajuste; se registra n_iter y advertencias.",
    },
    "tree": {
        "id": "M2", "name": "Árbol de decisión", "existing": True,
        "purpose": "Interacciones no lineales explicables; profundidad y hojas limitan sobreajuste.",
        "initial": {"max_depth": 5, "min_samples_leaf": 5, "criterion": "gini", "class_weight": None},
        "search": {"max_depth": {"low": 2, "high": 9}, "min_samples_leaf": {"low": 2, "high": 20},
                   "criterion": ["gini", "entropy"], "class_weight": [None, "balanced"]},
        "fixed": {}, "stopping": "Límites de profundidad, tamaño mínimo de hoja o pureza.",
    },
    "forest": {
        "id": "M3", "name": "Bosque aleatorio", "existing": False,
        "purpose": "Nuevo candidato: promedia árboles para reducir varianza; búsqueda acotada por muestra y memoria.",
        "initial": {"n_estimators": 200, "max_depth": 8, "min_samples_leaf": 4,
                    "max_features": "sqrt", "class_weight": None},
        "search": {"n_estimators": [100, 200], "max_depth": {"low": 3, "high": 10},
                   "min_samples_leaf": {"low": 2, "high": 12}, "max_features": ["sqrt", 0.75],
                   "class_weight": [None, "balanced"]},
        "fixed": {"n_jobs": 1}, "stopping": "Cada ajuste termina al construir n_estimators árboles; sin poda.",
    },
}


def model_card(algorithm: str) -> dict:
    return {**MODEL_CARDS[algorithm], "optimization_metric": "average_precision",
            "sampler": "Optuna TPE", "seed": 42, "trials_per_search": 8,
            "timeout_seconds_per_search": 120, "pruning": False,
            "reason": "No hay una métrica intermedia homogénea entre los tres algoritmos.",
            "recommendation": "Incluir el valor inicial como primer ensayo y seleccionar por AP temporal interna, no por prueba."}


def methodology() -> dict:
    return {
        "feature_version": FEATURE_VERSION,
        "models": [model_card(algorithm) | {"algorithm": algorithm} for algorithm in MODEL_CARDS],
        "workflow": [
            {"id": "eda", "title": "EDA y depuración", "input": "Eventos por origen y revisiones humanas",
             "transformation": "Fechas UTC, procedencia, duplicados, clases y cobertura",
             "evidence": "Huella SHA-256, días, Esperado/Anómalo y sesgo de revisión"},
            {"id": "preprocessing", "title": "Preprocesamiento", "input": "Eventos únicos ordenados por días UTC",
             "transformation": "Variables deterministas disponibles al acceso; sin identidad, nota ni puntaje total",
             "evidence": "Versión de atributos, cobertura, exclusiones y ventanas estrictamente anteriores"},
            {"id": "training", "title": "Entrenamiento", "input": "70 % desarrollo por días",
             "transformation": "Ventana expansiva anidada 5 externos / 3 internos; TPE semilla 42, 8 ensayos/búsqueda",
             "evidence": "AP interna/externa, parámetros, tiempos, convergencia y fallos"},
            {"id": "freeze", "title": "Evaluación y congelación", "input": "15 % validación posterior",
             "transformation": "Umbral por F1; en empate mayor umbral para limitar falsos positivos",
             "evidence": "Modelo y umbral congelados; prueba no abierta"},
            {"id": "final", "title": "Prueba final explícita", "input": "15 % prueba idéntica para reglas y M1–M3",
             "transformation": "Acción separada de comparación; sin reajuste",
             "evidence": "Matrices, AP, precisión, sensibilidad, F1, FPR y curvas PR; origen separado"},
        ],
        "split": {"development": 0.70, "validation": 0.15, "test": 0.15,
                  "outer_folds": 5, "inner_folds": 3, "unit": "día UTC", "fallback": "No reducir silenciosamente; explicar los datos faltantes."},
        "warnings": ["La selección de accesos revisados puede sesgar las estimaciones.",
                     "La demostración sintética valida el recorrido del software, no eficacia operativa.",
                     "La explicación LLM/Ollama apoya el triaje humano; no entrena los clasificadores.",
                     "Prueba final reutilizada en nuevas ejecuciones deja de ser evidencia confirmatoria independiente."],
    }

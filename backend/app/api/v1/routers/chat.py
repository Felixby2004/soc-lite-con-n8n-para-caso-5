"""SOC-Lite · Asistente conversacional de seguridad impulsado por Gemini."""
from __future__ import annotations

from typing import Any
import re
from unicodedata import normalize

import httpx
from fastapi import APIRouter, HTTPException, status

from app.api.deps import AuthenticatedUser
from app.core.config import settings
from app.schemas.chat import ChatRequest, ChatResponse

router = APIRouter(prefix="/chat", tags=["Asistente IA"])

LOCAL_TOPICS = (
    ({"jmeter", "jdbc", "http", "latencia", "latency", "rendimiento", "performance"},
     "En Administración → Rendimiento JMeter puedes comparar las consultas HTTP y PostgreSQL por nivel de carga y descargar los resultados.",
     "Under Administration → JMeter Performance, compare HTTP and PostgreSQL queries by load level and download the results."),
    ({"modelo", "modelos", "model", "models", "entrenar", "train", "streamlit"},
     "En Monitoreo de accesos → Modelos puedes entrenar y comparar regresión logística, árbol de decisión y bosque aleatorio. La prueba final se abre después de fijar los umbrales.",
     "Under Access Monitoring → Models, you can train and compare logistic regression, decision trees and random forests. The final test is opened after thresholds are frozen."),
    ({"auditoria", "audit", "bitacora", "registro", "log"},
     "Gobierno → Bitácora muestra las acciones registradas, su fecha y su resultado. Tu rol determina si tienes acceso.",
     "Governance → Audit Log shows recorded actions, their timestamps and outcomes. Access depends on your role."),
    ({"alerta", "alertas", "alert", "alerts", "phishing"},
     "En Alertas puedes revisar la severidad y el estado. Para investigar una alerta, revisa su evidencia y compárala con la actividad esperada antes de escalarla.",
     "Under Alerts, check severity and status. Review the evidence against expected activity before escalating an alert."),
)


def local_reply(message: str, language: str) -> str:
    plain = normalize("NFKD", message.lower()).encode("ascii", "ignore").decode()
    words = set(re.findall(r"[a-z]+", plain))
    for terms, spanish, english in LOCAL_TOPICS:
        if words & terms:
            return english if language == "en" else spanish
    return ("Local assistant. Ask me where to find models, JMeter, the audit log or alerts."
            if language == "en"
            else "Asistente local. Pregúntame dónde consultar los modelos, JMeter, la bitácora o las alertas.")


@router.post("", response_model=ChatResponse, summary="Consultar al asistente de seguridad")
async def chat_with_gemini(payload: ChatRequest, _current: AuthenticatedUser) -> ChatResponse:
    if payload.messages[-1].role != "user":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="El último mensaje debe ser una consulta del usuario.",
        )
    if not settings.GEMINI_API_KEY:
        return ChatResponse(reply=local_reply(payload.messages[-1].content, payload.language))

    contents: list[dict[str, Any]] = []
    for message in payload.messages:
        role = "user" if message.role == "user" else "model"
        if role == "model" and not contents:
            continue
        if contents and contents[-1]["role"] == role:
            parts = contents[-1]["parts"]
            parts[0]["text"] += f"\n{message.content}"
        else:
            contents.append({"role": role, "parts": [{"text": message.content}]})
    request_body = {
        "systemInstruction": {
            "parts": [{
                "text": (
                    "Eres el asistente de SOC-Lite. Ayudas a analistas con conceptos y buenas prácticas "
                    "defensivas de ciberseguridad. Responde en el idioma de la consulta, con claridad. "
                    "No afirmes que puedes consultar los datos internos del sistema ni ejecutar acciones. "
                    "No solicites secretos, credenciales ni datos personales."
                )
            }]
        },
        "contents": contents,
        "generationConfig": {"temperature": 0.4, "maxOutputTokens": 700},
    }

    url = (
        "https://generativelanguage.googleapis.com/v1beta/models/"
        f"{settings.GEMINI_MODEL}:generateContent"
    )
    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.post(url, params={"key": settings.GEMINI_API_KEY}, json=request_body)
            response.raise_for_status()
    except httpx.TimeoutException as exc:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="Gemini tardó demasiado en responder. Inténtalo nuevamente.",
        ) from exc
    except httpx.HTTPStatusError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="No fue posible obtener una respuesta de Gemini. Verifica la configuración e inténtalo nuevamente.",
        ) from exc
    except httpx.RequestError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="No fue posible conectar con Gemini. Inténtalo nuevamente.",
        ) from exc

    try:
        data = response.json()
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Gemini devolvió una respuesta inválida.",
        ) from exc

    candidates = data.get("candidates") if isinstance(data, dict) else None
    candidate = candidates[0] if isinstance(candidates, list) and candidates else None
    content = candidate.get("content") if isinstance(candidate, dict) else None
    parts = content.get("parts", []) if isinstance(content, dict) else []
    reply = " ".join(
        part["text"].strip()
        for part in parts
        if isinstance(part, dict) and isinstance(part.get("text"), str) and part["text"].strip()
    )
    if not reply:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Gemini no devolvió texto para esta consulta. Reformúlala e inténtalo nuevamente.",
        )
    return ChatResponse(reply=reply)

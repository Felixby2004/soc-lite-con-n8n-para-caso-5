"""Cyber Soft · Asistente conversacional de seguridad impulsado por Gemini."""
from __future__ import annotations

from typing import Any
import logging
import re
from unicodedata import normalize

import httpx
from fastapi import APIRouter, HTTPException, status

from app.api.deps import AuthenticatedUser
from app.core.config import settings
from app.schemas.chat import ChatRequest, ChatResponse

router = APIRouter(prefix="/chat", tags=["Asistente IA"])
logger = logging.getLogger("soclite.chat")


def gemini_error(response: httpx.Response, language: str) -> HTTPException:
    try:
        body = response.json()
    except ValueError:
        body = {}
    error = body.get("error", {}) if isinstance(body, dict) else {}
    error = error if isinstance(error, dict) else {}
    details = error.get("details", [])
    reasons = {
        item.get("reason") for item in details
        if isinstance(item, dict) and isinstance(item.get("reason"), str)
    } if isinstance(details, list) else set()
    code = response.status_code
    provider_message = str(error.get("message", "")).lower()
    if reasons & {"API_KEY_INVALID", "API_KEY_EXPIRED"} or "api key not valid" in provider_message or code == 401:
        category = "invalid_key"
        es = "Gemini rechazó la clave API. Revisa GEMINI_API_KEY en Vercel y vuelve a desplegar."
        en = "Gemini rejected the API key. Check GEMINI_API_KEY in Vercel and redeploy."
    elif "leaked" in provider_message:
        category = "blocked_key"
        es = "Google bloqueó la clave API. Crea una nueva clave en Google AI Studio, actualiza GEMINI_API_KEY en Vercel y vuelve a desplegar."
        en = "Google blocked the API key. Create a new key in Google AI Studio, update GEMINI_API_KEY in Vercel and redeploy."
    elif code == 429:
        category = "quota"
        es = "Gemini alcanzó la cuota o el límite de solicitudes del proyecto. Revisa Usage y Rate limits en Google AI Studio y vuelve a intentar cuando haya cuota disponible."
        en = "Gemini reached the project's quota or request limit. Check Usage and Rate limits in Google AI Studio and retry when quota is available."
    elif code == 404:
        category = "model"
        es = "El modelo configurado no está disponible para esta API. Revisa GEMINI_MODEL en Vercel con los modelos disponibles para tu proyecto."
        en = "The configured model is unavailable for this API. Check GEMINI_MODEL in Vercel against the models available to your project."
    elif code == 403:
        category = "permissions"
        es = "Google denegó el acceso a Gemini. Revisa los permisos y restricciones de la clave y que la API esté habilitada en su proyecto de Google."
        en = "Google denied access to Gemini. Check the key's permissions and restrictions and that the API is enabled in its Google project."
    elif code == 400 and error.get("status") == "FAILED_PRECONDITION":
        category = "precondition"
        es = "El proyecto de Google no cumple los requisitos para usar Gemini. Revisa la disponibilidad por región y la configuración de facturación en Google AI Studio."
        en = "The Google project does not meet Gemini's requirements. Check regional availability and billing settings in Google AI Studio."
    elif code >= 500:
        category = "unavailable"
        es = "Gemini está temporalmente fuera de servicio. Inténtalo nuevamente en unos momentos."
        en = "Gemini is temporarily unavailable. Please retry shortly."
    else:
        category = "request"
        es = f"Gemini rechazó la solicitud (HTTP {code}). Revisa la configuración de la clave y del modelo."
        en = f"Gemini rejected the request (HTTP {code}). Check the API key and model settings."
    logger.warning("Gemini rechazó la solicitud: HTTP %s; causa %s", code, category)
    return HTTPException(status_code=503 if code == 429 or code >= 500 else 502,
                         detail=en if language == "en" else es)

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
    api_key = (settings.GEMINI_API_KEY or "").strip()
    if not api_key:
        return ChatResponse(reply=local_reply(payload.messages[-1].content, payload.language))
    model = settings.GEMINI_MODEL.strip().removeprefix("models/")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", model):
        raise HTTPException(502, "Revisa GEMINI_MODEL en Vercel. Debe contener el identificador del modelo.")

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
                    "Eres el asistente de Cyber Soft. Ayudas a analistas con conceptos y buenas prácticas "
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
        f"{model}:generateContent"
    )
    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.post(url, headers={"x-goog-api-key": api_key}, json=request_body)
            response.raise_for_status()
    except httpx.TimeoutException as exc:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="Gemini tardó demasiado en responder. Inténtalo nuevamente.",
        ) from exc
    except httpx.HTTPStatusError as exc:
        raise gemini_error(exc.response, payload.language) from None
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

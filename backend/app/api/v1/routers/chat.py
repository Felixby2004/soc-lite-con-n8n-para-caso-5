"""SOC-Lite · Asistente conversacional de seguridad impulsado por Gemini."""
from __future__ import annotations

from typing import Any

import httpx
from fastapi import APIRouter, HTTPException, status

from app.api.deps import AuthenticatedUser
from app.core.config import settings
from app.schemas.chat import ChatRequest, ChatResponse

router = APIRouter(prefix="/chat", tags=["Asistente IA"])


@router.post("", response_model=ChatResponse, summary="Consultar al asistente de seguridad")
async def chat_with_gemini(payload: ChatRequest, _current: AuthenticatedUser) -> ChatResponse:
    if not settings.GEMINI_API_KEY:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="El asistente IA no está configurado. Define GEMINI_API_KEY en el entorno del backend.",
        )
    if payload.messages[-1].role != "user":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="El último mensaje debe ser una consulta del usuario.",
        )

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

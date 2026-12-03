"""Cyber Soft · Contratos para el chat asistido por Gemini."""
from typing import Literal

from pydantic import BaseModel, Field, field_validator, model_validator


class ChatMessage(BaseModel):
    role: Literal["user", "assistant"]
    content: str = Field(min_length=1, max_length=4000)

    @field_validator("content")
    @classmethod
    def strip_content(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("El mensaje no puede estar vacío.")
        return value


class ChatRequest(BaseModel):
    language: Literal["es", "en"] = "es"
    messages: list[ChatMessage] = Field(min_length=1, max_length=20)

    @model_validator(mode="after")
    def limit_conversation_size(self) -> "ChatRequest":
        if sum(len(message.content) for message in self.messages) > 12000:
            raise ValueError("La conversación supera el límite de 12.000 caracteres.")
        return self


class ChatResponse(BaseModel):
    reply: str

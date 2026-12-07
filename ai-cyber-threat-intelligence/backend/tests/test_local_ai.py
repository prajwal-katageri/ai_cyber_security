import asyncio
import json

import httpx
import pytest

from app.core.config import settings
from app.services.local_ai import (
    LocalModelInvalidResponse,
    generate_incident_summary,
    generate_local_chat_reply,
)


def test_generate_incident_summary_uses_local_model_and_validates_references(monkeypatch):
    monkeypatch.setattr(settings, "ollama_model", "gemma3:4b")
    response_content = {
        "summary": "Repeated failed logins were observed from one source.",
        "why_flagged": "The events matched a repeated authentication failure rule.",
        "evidence": [{"event_id": 7, "reason": "The login attempt failed."}],
        "recommended_steps": ["Review the affected account's authentication history."],
        "limitations": "This evidence does not confirm compromise.",
    }

    def handle(request):
        body = json.loads(request.content)
        assert request.url.path == "/api/chat"
        assert body["model"] == "gemma3:4b"
        assert body["stream"] is False
        assert "limitations" in body["format"]["properties"]
        return httpx.Response(
            200,
            json={"message": {"content": json.dumps(response_content)}},
        )

    async def invoke():
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(handle),
        ) as client:
            return await generate_incident_summary(
                {"incident_id": 1},
                [{"event_id": 7, "event_type": "failed_login"}],
                client=client,
            )

    result = asyncio.run(invoke())
    assert result["summary"] == response_content["summary"]
    assert result["evidence"][0]["event_id"] == 7


def test_generate_incident_summary_rejects_unprovided_event_reference():
    response_content = {
        "summary": "A suspicious event was observed.",
        "why_flagged": "A detection rule matched.",
        "evidence": [{"event_id": 999, "reason": "Unprovided event."}],
        "recommended_steps": ["Review the event."],
        "limitations": "This does not confirm compromise.",
    }

    def handle(_request):
        return httpx.Response(
            200,
            json={"message": {"content": json.dumps(response_content)}},
        )

    async def invoke():
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(handle),
        ) as client:
            return await generate_incident_summary(
                {"incident_id": 1},
                [{"event_id": 7, "event_type": "failed_login"}],
                client=client,
            )

    with pytest.raises(LocalModelInvalidResponse):
        asyncio.run(invoke())


def test_generate_local_chat_reply_uses_local_ollama_chat_endpoint(monkeypatch):
    monkeypatch.setattr(settings, "ollama_model", "llama3.2:3b")

    def handle(request):
        body = json.loads(request.content)
        assert request.url.path == "/api/chat"
        assert body["model"] == "llama3.2:3b"
        assert body["messages"][0]["role"] == "system"
        assert body["messages"][1] == {
            "role": "user",
            "content": "How do I triage repeated failed logins?",
        }
        return httpx.Response(
            200,
            json={"message": {"content": "Review the account's recent sign-in history."}},
        )

    async def invoke():
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(handle),
        ) as client:
            return await generate_local_chat_reply(
                [{"role": "user", "content": "How do I triage repeated failed logins?"}],
                client=client,
            )

    result = asyncio.run(invoke())
    assert result == {
        "reply": "Review the account's recent sign-in history.",
        "model": "llama3.2:3b",
    }

"""The /llm egress proxy: forwards OpenAI-style calls to LLM_UPSTREAM_URL, guards with a token, and
never leaks the caller's proxy token upstream. httpx is faked so no real model is needed."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sphinx.core import llm_proxy as LP  # noqa: E402


class _FakeResp:
    def __init__(self, status_code=200, content=b'{"data":[{"id":"m"}]}', headers=None):
        self.status_code = status_code
        self.content = content
        self.headers = headers or {"content-type": "application/json"}


class _FakeClient:
    calls: list = []
    next_resp = None

    def __init__(self, *a, **k):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    async def request(self, method, url, content=None, headers=None):
        _FakeClient.calls.append({"method": method, "url": url, "content": content, "headers": headers or {}})
        return _FakeClient.next_resp or _FakeResp()


@pytest.fixture
def client(monkeypatch):
    _FakeClient.calls = []
    _FakeClient.next_resp = None
    monkeypatch.setattr(LP.httpx, "AsyncClient", _FakeClient)
    app = FastAPI()
    app.include_router(LP.router)
    return TestClient(app)


def test_forwards_get_to_upstream(client, monkeypatch):
    monkeypatch.setenv("LLM_UPSTREAM_URL", "http://model:1234")
    monkeypatch.delenv("LLM_PROXY_TOKEN", raising=False)
    monkeypatch.delenv("LLM_UPSTREAM_API_KEY", raising=False)
    r = client.get("/llm/v1/models")
    assert r.status_code == 200
    assert r.json()["data"][0]["id"] == "m"
    assert _FakeClient.calls[0]["url"] == "http://model:1234/v1/models"
    assert _FakeClient.calls[0]["method"] == "GET"


def test_forwards_post_body_and_path(client, monkeypatch):
    monkeypatch.setenv("LLM_UPSTREAM_URL", "http://model:1234/")   # trailing slash tolerated
    monkeypatch.delenv("LLM_PROXY_TOKEN", raising=False)
    _FakeClient.next_resp = _FakeResp(content=b'{"choices":[{"message":{"content":"ok"}}]}')
    r = client.post("/llm/v1/chat/completions", json={"model": "m", "messages": []})
    assert r.status_code == 200
    call = _FakeClient.calls[0]
    assert call["url"] == "http://model:1234/v1/chat/completions"
    assert call["method"] == "POST"
    assert b'"messages"' in call["content"]


def test_missing_upstream_is_503(client, monkeypatch):
    monkeypatch.delenv("LLM_UPSTREAM_URL", raising=False)
    assert client.get("/llm/v1/models").status_code == 503


def test_token_required_and_not_forwarded(client, monkeypatch):
    monkeypatch.setenv("LLM_UPSTREAM_URL", "http://model:1234")
    monkeypatch.setenv("LLM_PROXY_TOKEN", "s3cret")
    monkeypatch.delenv("LLM_UPSTREAM_API_KEY", raising=False)
    assert client.get("/llm/v1/models").status_code == 401
    assert client.get("/llm/v1/models", headers={"Authorization": "Bearer nope"}).status_code == 401
    r = client.get("/llm/v1/models", headers={"Authorization": "Bearer s3cret"})
    assert r.status_code == 200
    fwd = {k.lower(): v for k, v in _FakeClient.calls[-1]["headers"].items()}
    assert "authorization" not in fwd                     # proxy token must not leak upstream


def test_upstream_api_key_replaces_caller_auth(client, monkeypatch):
    monkeypatch.setenv("LLM_UPSTREAM_URL", "http://model:1234")
    monkeypatch.setenv("LLM_PROXY_TOKEN", "s3cret")
    monkeypatch.setenv("LLM_UPSTREAM_API_KEY", "realkey")
    r = client.get("/llm/v1/models", headers={"Authorization": "Bearer s3cret"})
    assert r.status_code == 200
    fwd = {k.lower(): v for k, v in _FakeClient.calls[-1]["headers"].items()}
    assert fwd.get("authorization") == "Bearer realkey"

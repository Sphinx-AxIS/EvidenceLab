"""LLM egress proxy — the only path from the sealed REPL to a model.

The REPL container has no network egress (sphinx_internal is `internal: true`). The forensic-triage
harness it runs for sweep/ask, and the REPL sandbox, must still reach an OpenAI-style model that lives
off-box (e.g. LM Studio on the analyst's Windows host). The api container is the one component the
compose topology already trusts with egress, so it forwards those calls here and nowhere else.

Flow:
  harness/REPL  ->  http://api:8000/llm/<path>   (this proxy, reachable only on the internal network)
                ->  ${LLM_UPSTREAM_URL}/<path>    (the real model; only api can route to it)

The harness LLM client appends `/v1/...` to its base URL, so TRIAGE_LLM_URL is `http://api:8000/llm`
(no /v1) and this proxy just forwards whatever sub-path arrives. Requests are plain request/response
JSON (the client uses stream:false), so no streaming relay is needed.

Config (environment on the api container; set via docker/.env):
  LLM_UPSTREAM_URL       base URL of the real model WITHOUT /v1, e.g. http://192.168.76.1:1234 (required)
  LLM_UPSTREAM_API_KEY   bearer token the real model needs, if any (optional)
  LLM_PROXY_TOKEN        if set, callers must send `Authorization: Bearer <token>`; the api port is
                         host-published, so set this to stop anyone else on the network using the proxy
  LLM_PROXY_TIMEOUT      seconds to wait on the upstream (default 900)
"""

from __future__ import annotations

import logging
import os

import httpx
from fastapi import APIRouter, HTTPException, Request, Response

log = logging.getLogger(__name__)

router = APIRouter(prefix="/llm", tags=["llm-proxy"])

# Hop-by-hop headers (RFC 7230 6.1) plus ones httpx/Starlette must set themselves.
_DROP_REQ = {"host", "content-length", "connection", "keep-alive", "transfer-encoding", "upgrade",
             "proxy-authorization", "proxy-authenticate", "te", "trailer", "authorization"}
_DROP_RESP = {"content-length", "content-encoding", "transfer-encoding", "connection", "keep-alive",
              "content-type"}  # content-type is re-applied via media_type


def _upstream() -> str:
    return (os.environ.get("LLM_UPSTREAM_URL") or "").rstrip("/")


@router.api_route("/{path:path}", methods=["GET", "POST"])
async def proxy(path: str, request: Request) -> Response:
    upstream = _upstream()
    if not upstream:
        raise HTTPException(503, "LLM proxy upstream not configured: set LLM_UPSTREAM_URL on the api container "
                                 "to the model's base URL (without /v1), e.g. http://192.168.76.1:1234")

    token = os.environ.get("LLM_PROXY_TOKEN") or ""
    if token and request.headers.get("authorization", "") != f"Bearer {token}":
        raise HTTPException(401, "LLM proxy: missing or invalid token")

    target = f"{upstream}/{path}"
    if request.url.query:
        target = f"{target}?{request.url.query}"

    headers = {k: v for k, v in request.headers.items() if k.lower() not in _DROP_REQ}
    up_key = os.environ.get("LLM_UPSTREAM_API_KEY") or ""
    if up_key:                                   # never forward the caller's proxy token; use the real key
        headers["Authorization"] = f"Bearer {up_key}"

    body = await request.body()
    timeout = float(os.environ.get("LLM_PROXY_TIMEOUT", "900"))
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            up = await client.request(request.method, target, content=body, headers=headers)
    except httpx.HTTPError as e:
        log.warning("LLM proxy: upstream request to %s failed: %s", target, e)
        raise HTTPException(502, f"LLM proxy: upstream request failed: {e}")

    out_headers = {k: v for k, v in up.headers.items() if k.lower() not in _DROP_RESP}
    return Response(content=up.content, status_code=up.status_code, headers=out_headers,
                    media_type=up.headers.get("content-type"))

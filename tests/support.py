"""A scripted server inside the test, and clients that talk to it."""

from __future__ import annotations

import asyncio
import threading
from typing import Any

import httpx

from locksmith_sdk import AgentClient, AsyncAgentClient

from .conftest import CANARY

URL = "https://locksmith.test"
GW = "https://gateway.test"
NOW = 1_900_000_000.0


def token_body(token: str, expires_in: float) -> dict[str, Any]:
    return {
        "access_token": token,
        "token_type": "Bearer",
        "expires_in": expires_in,
        "expires_at": "2000-01-01T00:00:00Z",  # ignored: a wrong local clock would misread it
    }


class Recorder:
    """A MockTransport handler that records requests and answers exchanges and grants."""

    def __init__(self, expires_in: float = 900, delay: float = 0.0) -> None:
        self.requests: list[httpx.Request] = []
        self.exchanges = 0
        self.expires_in = expires_in
        self.delay = delay
        self.lock = threading.Lock()

    def __call__(self, request: httpx.Request) -> httpx.Response:
        with self.lock:
            self.requests.append(request)
        if request.url.path in ("/v1/agent-tokens", "/v1/workload-tokens"):
            with self.lock:
                self.exchanges += 1
                n = self.exchanges
            if self.delay:
                threading.Event().wait(self.delay)
            return httpx.Response(200, json=token_body(f"agent-token-{n}", self.expires_in))
        if request.url.path == "/v1/grants":
            return httpx.Response(
                200, json={"agent_id": "0190d8a4-0000-7000-8000-0000000000a1", "grants": []}
            )
        if request.url.path == "/v1/relay":
            return httpx.Response(200, json={"status": 201, "headers": [], "body": "ok"})
        return httpx.Response(404, json={"error": "not_found", "request_id": "r"})


def agent(rec: Recorder, **kw: Any) -> AgentClient:
    c = AgentClient(
        gateway_url=GW,
        control_plane_url=URL,
        enrollment_secret=CANARY["enrollment_secret"],
        transport=httpx.MockTransport(rec),
        **kw,
    )
    c._now = lambda: NOW
    return c


def async_agent(rec: Recorder) -> AsyncAgentClient:
    """An async client whose token exchange takes long enough for other tasks to ask for it too."""

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/agent-tokens":
            await asyncio.sleep(0.05)
        return rec(request)

    c = AsyncAgentClient(
        gateway_url=GW,
        control_plane_url=URL,
        enrollment_secret=CANARY["enrollment_secret"],
        transport=httpx.MockTransport(handler),
    )
    c._now = lambda: NOW
    return c

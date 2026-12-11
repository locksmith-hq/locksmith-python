"""Unit tests for what the shared scenarios cannot script: concurrency, the refresh window, request
shapes, redaction of every holder and model, and error parsing."""

from __future__ import annotations

import asyncio
import base64
import copy
import json
import pickle
import threading
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from locksmith import AgentClient, AsyncAgentClient, Locksmith, LocksmithError, Secret
from locksmith.management.api.agents import list_agents
from locksmith.management.models.agent_enrollment import AgentEnrollment
from locksmith.management.models.agent_token import AgentToken
from locksmith.management.types import Response

from .conftest import CANARY
from .test_scenarios import Seen, assert_no_canary

URL = "https://locksmith.test"
GW = "https://gateway.test"
NOW = datetime(2030, 1, 1, tzinfo=timezone.utc)


def token_body(token: str, expires_at: datetime) -> dict:
    return {
        "access_token": token,
        "token_type": "Bearer",
        "expires_in": 900,
        "expires_at": expires_at.isoformat().replace("+00:00", "Z"),
    }


class Recorder:
    """A MockTransport handler that records requests and answers exchanges and grants."""

    def __init__(self, expires_in: timedelta = timedelta(minutes=15), delay: float = 0.0) -> None:
        self.requests: list[httpx.Request] = []
        self.exchanges = 0
        self.expires_in = expires_in
        self.delay = delay
        self.lock = threading.Lock()
        self.now = NOW  # the server's clock, for the expiry it hands out

    def __call__(self, request: httpx.Request) -> httpx.Response:
        with self.lock:
            self.requests.append(request)
        if request.url.path in ("/v1/agent-tokens", "/v1/workload-tokens"):
            with self.lock:
                self.exchanges += 1
                n = self.exchanges
            if self.delay:
                threading.Event().wait(self.delay)
            return httpx.Response(200, json=token_body(f"agent-token-{n}", self.now + self.expires_in))
        if request.url.path == "/v1/grants":
            return httpx.Response(
                200, json={"agent_id": "0190d8a4-0000-7000-8000-0000000000a1", "grants": []}
            )
        if request.url.path == "/v1/relay":
            return httpx.Response(200, json={"status": 201, "headers": [], "body": "ok"})
        return httpx.Response(404, json={"error": "not_found", "request_id": "r"})


def agent(rec: Recorder, **kw) -> AgentClient:
    c = AgentClient(
        gateway_url=GW,
        control_plane_url=URL,
        enrollment_secret=CANARY["enrollment_secret"],
        transport=httpx.MockTransport(rec),
        **kw,
    )
    c._now = lambda: NOW
    return c


# -- token handling ------------------------------------------------------------------------------------


def test_concurrent_callers_share_one_exchange() -> None:
    rec = Recorder(delay=0.05)
    c = agent(rec)
    errors: list[BaseException] = []

    def call() -> None:
        try:
            c.list_grants()
        except BaseException as e:  # noqa: BLE001
            errors.append(e)

    threads = [threading.Thread(target=call) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    assert rec.exchanges == 1
    assert {r.headers["authorization"] for r in rec.requests if r.url.path == "/v1/grants"} == {
        "Bearer agent-token-1"
    }


def test_concurrent_async_callers_share_one_exchange() -> None:
    rec = Recorder()

    async def main() -> None:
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
        async with c:
            await asyncio.gather(*(c.list_grants() for _ in range(8)))

    asyncio.run(main())
    assert rec.exchanges == 1


def test_refreshes_within_60_seconds_of_expiry_before_the_call() -> None:
    rec = Recorder()
    c = agent(rec)
    c.list_grants()
    assert rec.exchanges == 1
    c._now = lambda: NOW + timedelta(minutes=15) - timedelta(seconds=61)
    c.list_grants()
    assert rec.exchanges == 1  # still fresh
    later = NOW + timedelta(minutes=15) - timedelta(seconds=59)
    rec.now = later
    c._now = lambda: later
    c.list_grants()
    assert rec.exchanges == 2  # inside the window: exchanged before the call
    assert rec.requests[-1].headers["authorization"] == "Bearer agent-token-2"


def test_a_token_that_arrives_stale_is_exchanged_once_more_not_forever() -> None:
    rec = Recorder(expires_in=timedelta(seconds=-5))
    c = agent(rec)
    c.list_grants()
    assert rec.exchanges == 2
    assert [r.url.path for r in rec.requests] == ["/v1/agent-tokens", "/v1/agent-tokens", "/v1/grants"]


def test_exchange_sends_no_authorization_header() -> None:
    rec = Recorder()
    agent(rec).list_grants()
    assert "authorization" not in rec.requests[0].headers


def test_workload_oidc_token_callback_is_read_on_each_exchange() -> None:
    rec = Recorder()
    reads: list[int] = []

    def oidc() -> str:
        reads.append(1)
        return CANARY["oidc_token"]

    c = AgentClient(
        gateway_url=GW,
        control_plane_url=URL,
        workload_policy="lsw_x",
        oidc_token=oidc,
        transport=httpx.MockTransport(rec),
    )
    c._now = lambda: NOW
    c.list_grants()
    assert json.loads(rec.requests[0].content) == {"policy": "lsw_x", "token": CANARY["oidc_token"]}
    assert len(reads) == 1


def test_options_are_checked() -> None:
    with pytest.raises(ValueError):
        AgentClient(gateway_url=GW, control_plane_url=URL)
    with pytest.raises(ValueError):
        AgentClient(gateway_url=GW, control_plane_url=URL, enrollment_secret="x", workload_policy="p")
    with pytest.raises(ValueError):
        AgentClient(gateway_url=GW, control_plane_url=URL, workload_policy="p")
    with pytest.raises(ValueError):
        AgentClient(gateway_url=GW, enrollment_secret="x")  # no control plane URL


# -- relay ---------------------------------------------------------------------------------------------


def test_relay_sends_text_as_body_and_bytes_as_body_base64() -> None:
    rec = Recorder()
    c = agent(rec)
    r = c.relay("s", 1, "PUT", "https://api.test/x", headers={"x-a": "1"}, body=b"\xff\x00")
    wire = json.loads(rec.requests[-1].content)
    assert wire["body_base64"] == base64.b64encode(b"\xff\x00").decode() and "body" not in wire
    assert wire["headers"] == [["x-a", "1"]]
    assert (r.status, r.body, r.text()) == (201, b"ok", "ok")
    c.relay("s", 1, "POST", "https://api.test/x", body="héllo")
    wire = json.loads(rec.requests[-1].content)
    assert wire["body"] == "héllo" and "body_base64" not in wire and "headers" not in wire


def test_gateway_auth_refuses_another_origin() -> None:
    rec = Recorder()
    c = agent(rec)
    with httpx.Client(transport=httpx.MockTransport(rec)) as h:
        with pytest.raises(LocksmithError):
            h.get("https://evil.test/v1/grants", auth=c.auth)
        h.get(f"{GW}/v1/grants", auth=c.auth)
    assert rec.requests[-1].headers["authorization"] == "Bearer agent-token-1"


# -- errors --------------------------------------------------------------------------------------------


def test_server_text_that_echoes_a_held_secret_is_scrubbed() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            401,
            json={
                "type": "about:blank",
                "title": "Unauthorized",
                "status": 401,
                "detail": f"bad secret {CANARY['enrollment_secret']}",
            },
        )

    c = AgentClient(
        gateway_url=GW,
        control_plane_url=URL,
        enrollment_secret=CANARY["enrollment_secret"],
        transport=httpx.MockTransport(handler),
    )
    with pytest.raises(LocksmithError) as info:
        c.list_grants()
    seen = Seen()
    seen.add(info.value)
    assert_no_canary(seen, "")
    assert info.value.detail == "bad secret <redacted>"


def test_non_json_error_and_transport_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "down.test":
            raise httpx.ConnectError(f"cannot reach {request.headers.get('authorization')}")
        return httpx.Response(502, text="<html>bad gateway</html>")

    with Locksmith(URL, token=CANARY["person_token"], transport=httpx.MockTransport(handler)) as ls:
        with pytest.raises(LocksmithError) as info:
            ls.call(list_agents)
        assert (info.value.status, info.value.title) == (502, "Bad Gateway")
    with Locksmith(
        "https://down.test", token=CANARY["person_token"], transport=httpx.MockTransport(handler)
    ) as ls:
        with pytest.raises(LocksmithError) as info:
            ls.call(list_agents)
        assert info.value.status == 0
        assert info.value.__cause__ is None and info.value.__suppress_context__
        seen = Seen()
        seen.add(info.value)
        assert_no_canary(seen, "")


def test_errors_pickle_without_losing_fields() -> None:
    e = LocksmithError(403, error="no_grant", request_id="r1")
    e2 = pickle.loads(pickle.dumps(e))
    assert (e2.status, e2.error, e2.request_id, str(e2)) == (403, "no_grant", "r1", str(e))


def test_person_token_callback_is_asked_per_request() -> None:
    asked: list[int] = []
    seen_auth: list[str] = []

    def token() -> str:
        asked.append(1)
        return f"person-{len(asked)}"

    def handler(request: httpx.Request) -> httpx.Response:
        seen_auth.append(request.headers["authorization"])
        return httpx.Response(200, json={"items": []})

    with Locksmith(URL, token=token, transport=httpx.MockTransport(handler)) as ls:
        assert list(ls.paginate(list_agents)) == []
        ls.call(list_agents.sync)  # a function of the module works too
    assert seen_auth == ["Bearer person-1", "Bearer person-2"]


# -- redaction -----------------------------------------------------------------------------------------


def test_secret_never_shows_its_value() -> None:
    s = Secret(CANARY["agent_token"])
    for text in (str(s), repr(s), f"{s}", f"{s!r}", f"{s:>40}", str([s]), str({"k": s})):
        assert CANARY["agent_token"] not in text
    with pytest.raises(TypeError):
        pickle.dumps(s)
    with pytest.raises(TypeError):
        copy.copy(s)
    with pytest.raises(TypeError):
        copy.deepcopy(s)
    with pytest.raises(TypeError):
        json.dumps(s)
    assert s.reveal() == CANARY["agent_token"]


def test_generated_models_and_responses_hide_credentials() -> None:
    enrollment = AgentEnrollment.from_dict(
        {
            "agent": {
                "id": "agt_a",
                "name": "a",
                "description": "",
                "created_at": "2026-12-01T00:00:00Z",
                "updated_at": "2026-12-01T00:00:00Z",
            },
            "enrollment_secret": CANARY["enrollment_secret"],
        }
    )
    tok = AgentToken.from_dict(token_body(CANARY["agent_token"], NOW))
    raw = Response(
        status_code=200, content=json.dumps({"t": CANARY["agent_token"]}).encode(), headers={}, parsed=None
    )
    for obj in (enrollment, tok, raw):
        assert all(v not in repr(obj) and v not in str(obj) for v in CANARY.values())
    assert enrollment.enrollment_secret == CANARY["enrollment_secret"]  # still usable


def test_clients_hide_their_credentials() -> None:
    c = agent(Recorder())
    c.list_grants()
    ls = Locksmith(URL, token=CANARY["person_token"], org="org_team")
    seen = Seen()
    seen.add(c, c.auth, c._current, ls, ls.api, ls._auth)
    assert_no_canary(seen, "")
    assert "org_team" in repr(ls)


def test_the_leak_check_itself_catches_a_leak() -> None:
    seen = Seen()
    seen.add(f"oops {CANARY['person_token']}")
    with pytest.raises(AssertionError):
        assert_no_canary(seen, "")

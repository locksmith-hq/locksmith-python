"""Unit tests for what the shared scenarios cannot script: concurrency, the refresh window, request
shapes, redaction of every holder and model, and error parsing."""

from __future__ import annotations

import asyncio
import base64
import copy
import json
import pickle
import threading
from http import HTTPStatus
from typing import Any

import httpx
import pytest

from locksmith_sdk import AgentClient, AsyncAgentClient, Locksmith, LocksmithError, Secret
from locksmith_sdk.management.api.agents import delete_agent, list_agents
from locksmith_sdk.management.api.certificates import get_certificate_revocation_list
from locksmith_sdk.management.models.agent_enrollment import AgentEnrollment
from locksmith_sdk.management.models.agent_token import AgentToken
from locksmith_sdk.management.types import Response

from .conftest import CANARY
from .test_scenarios import Seen, assert_no_canary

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
    c._now = lambda: NOW + 900 - 61
    c.list_grants()
    assert rec.exchanges == 1  # still fresh
    c._now = lambda: NOW + 900 - 59
    c.list_grants()
    assert rec.exchanges == 2  # inside the window: exchanged before the call
    assert rec.requests[-1].headers["authorization"] == "Bearer agent-token-2"


def test_a_token_that_arrives_stale_is_used_once() -> None:
    rec = Recorder(expires_in=30)
    c = agent(rec)
    c.list_grants()
    c.list_grants()
    assert [r.url.path for r in rec.requests] == ["/v1/agent-tokens", "/v1/grants"] * 2


def test_a_cancelled_task_does_not_cancel_the_shared_exchange() -> None:
    rec = Recorder()

    async def main() -> None:
        async def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/v1/agent-tokens":
                await asyncio.sleep(0.05)
            return rec(request)

        async with AsyncAgentClient(
            gateway_url=GW,
            control_plane_url=URL,
            enrollment_secret=CANARY["enrollment_secret"],
            transport=httpx.MockTransport(handler),
        ) as c:
            impatient = asyncio.create_task(c.list_grants())
            patient = asyncio.create_task(c.list_grants())
            await asyncio.sleep(0.01)
            impatient.cancel()
            assert (await patient).grants == []
            with pytest.raises(asyncio.CancelledError):
                await impatient

    asyncio.run(main())
    assert rec.exchanges == 1


def test_authenticate_exchanges_now() -> None:
    rec = Recorder()
    c = agent(rec)
    c.authenticate()
    c.list_grants()
    assert [r.url.path for r in rec.requests] == ["/v1/agent-tokens", "/v1/grants"]


def test_async_token_callbacks() -> None:
    async def token() -> str:
        return "from-async"

    seen_auth: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_auth.append(request.headers["authorization"])
        return httpx.Response(200, json={"items": [], "agent_id": "a", "grants": [], "upstreams": []})

    async def main() -> None:
        async with AsyncAgentClient(
            gateway_url=GW, token=token, transport=httpx.MockTransport(handler)
        ) as agent_client:
            await agent_client.list_mcp_upstreams()
        async with Locksmith(URL, token=token, async_transport=httpx.MockTransport(handler)) as ls:
            await ls.call_async(list_agents)

    asyncio.run(main())
    assert seen_auth == ["Bearer from-async"] * 2
    with AgentClient(gateway_url=GW, token=token, transport=httpx.MockTransport(handler)) as sync_client:
        with pytest.raises(TypeError, match="async client"):
            sync_client.list_grants()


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
    empties: tuple[dict[str, Any], ...] = (
        {"enrollment_secret": ""},
        {"token": ""},
        {"workload_policy": "", "oidc_token": "x"},
        {"workload_policy": "p", "oidc_token": ""},
    )
    for empty in empties:
        with pytest.raises(ValueError, match="empty"):
            AgentClient(gateway_url=GW, control_plane_url=URL, **empty)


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


@pytest.mark.parametrize("body", ["not json", "null", "[]", "{}"])
def test_an_unexpected_success_body_is_an_sdk_error(body: str) -> None:
    c = AgentClient(
        gateway_url=GW, token="t", transport=httpx.MockTransport(lambda _: httpx.Response(200, text=body))
    )
    for call in (
        c.list_grants,
        c.list_mcp_upstreams,
        c.aws_credentials,
        lambda: c.relay("s", 1, "GET", "https://x/"),
        lambda: c.kms.encrypt("k", b"x"),
        lambda: c.kms.verify("k", b"m", b"s"),
    ):
        with pytest.raises(LocksmithError, match="unexpected"):
            call()


def test_kms_takes_bytes_only() -> None:
    with pytest.raises(TypeError, match="plaintext must be bytes"):
        agent(Recorder()).kms.encrypt("k", "text")  # type: ignore[arg-type]


@pytest.mark.parametrize("bad", ["", ".", ".."])
def test_ids_stay_in_their_path_segment(bad: str) -> None:
    rec = Recorder()
    with pytest.raises(ValueError, match="an id must not"):
        agent(rec).kms.sign(bad, b"m")
    with Locksmith(URL, token="t", transport=httpx.MockTransport(rec)) as ls:
        with pytest.raises(ValueError, match="an id must not"):
            delete_agent.sync_detailed(bad, client=ls.api)


def test_the_api_key_comes_from_the_environment_unless_a_token_is_given(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request.headers["authorization"])
        return httpx.Response(200, json={"items": []})

    transport = httpx.MockTransport(handler)
    monkeypatch.setenv("LOCKSMITH_API_KEY", "lsuk_from-env")
    with Locksmith(URL, transport=transport) as ls:
        ls.call(list_agents)
        assert "lsuk_" not in repr(ls)
    with Locksmith(URL, token="person", transport=transport) as ls:
        ls.call(list_agents)
    assert sent == ["Bearer lsuk_from-env", "Bearer person"]
    # An empty token given on purpose is a mistake, not a reason to sign in as someone else.
    with pytest.raises(ValueError, match="token is empty"):
        Locksmith(URL, token="")
    monkeypatch.setenv("LOCKSMITH_API_KEY", "")
    with pytest.raises(ValueError, match="LOCKSMITH_API_KEY"):
        Locksmith(URL)


def test_binary_answers_come_back_as_files() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"\x30\xff", headers={"content-type": "application/pkix-crl"})

    with Locksmith(URL, token="t", transport=httpx.MockTransport(handler)) as ls:
        assert ls.call(get_certificate_revocation_list, ca_id="ca_a").payload.read() == b"\x30\xff"


def test_paging_stops_when_the_server_repeats_a_cursor() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"items": [], "next": "same"})

    with Locksmith(URL, token="t", transport=httpx.MockTransport(handler)) as ls:
        with pytest.raises(LocksmithError, match="repeated a page cursor"):
            list(ls.pages(list_agents))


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


def test_a_gateway_refusal_says_why() -> None:
    token = CANARY["agent_token"]
    why = "this secret can only be used on https://api.example.com"

    def refused(message: object) -> LocksmithError:
        body = {"error": "no_grant", "message": message, "request_id": "r1"}
        transport = httpx.MockTransport(lambda _: httpx.Response(403, json=body))
        with (
            AgentClient(gateway_url=GW, token=token, transport=transport) as c,
            pytest.raises(LocksmithError) as info,
        ):
            c.list_grants()
        return info.value

    e = refused(why)
    assert (e.error, e.detail, e.request_id) == ("no_grant", why, "r1")
    assert str(e) == f"403 no_grant: {why} (request_id r1)"
    assert refused({"not": "text"}).detail is None
    # Even a gateway that echoed the token could not leak it through here.
    echoed = refused(f"bad token {token}")
    assert token not in f"{echoed} {echoed!r}"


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
                "kind": "agent_identity",
                "limits": None,
                "created_at": "2026-12-01T00:00:00Z",
                "updated_at": "2026-12-01T00:00:00Z",
            },
            "enrollment_secret": CANARY["enrollment_secret"],
        }
    )
    tok = AgentToken.from_dict(token_body(CANARY["agent_token"], 900))
    raw: Response[None] = Response(
        status_code=HTTPStatus.OK,
        content=json.dumps({"t": CANARY["agent_token"]}).encode(),
        headers={},
        parsed=None,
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

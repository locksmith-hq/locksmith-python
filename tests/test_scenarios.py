"""Every scenario in fixtures/scenarios, run against fixtures/mock_server.py with the sync and the async
clients, then a leak check: no canary value in any error, repr, str, JSON form or log line."""

from __future__ import annotations

import asyncio
import inspect
import json
import logging
from collections.abc import Callable
from typing import Any

import pytest

from locksmith_sdk import AgentClient, AsyncAgentClient, Locksmith, LocksmithError
from locksmith_sdk.management.api.agents import get_agent, list_agents

from .conftest import CANARY, SCENARIOS

SECRET_ID = "0190d8a4-0000-7000-8000-000000000001"


class Seen:
    """Everything a scenario produced that a person or a log could see."""

    def __init__(self) -> None:
        self.texts: list[str] = []

    def add(self, *objs: Any) -> None:
        for o in objs:
            self.texts += [str(o), repr(o), f"{o}", f"{o!r}"]
            try:
                self.texts.append(json.dumps(o, default=repr))
            except (TypeError, ValueError):
                pass
            to_dict = getattr(o, "to_dict", None)
            if callable(to_dict):
                self.texts.append(json.dumps(to_dict(), default=str))
            if isinstance(o, BaseException):
                self.texts += [str(a) for a in o.args]
                self.texts += [repr(v) for v in vars(o).values()]


def _agent(url: str, cls: type, scenario: str) -> Any:
    if scenario == "workload-token":
        return cls(
            gateway_url=url,
            control_plane_url=url,
            workload_policy="lsw_ci_deploy",
            oidc_token=CANARY["oidc_token"],
        )
    return cls(gateway_url=url, control_plane_url=url, enrollment_secret=CANARY["enrollment_secret"])


def _expect_error(seen: Seen, fn: Callable[[], Any]) -> LocksmithError:
    with pytest.raises(LocksmithError) as info:
        fn()
    seen.add(info.value)
    return info.value


async def _aexpect_error(seen: Seen, coro: Any) -> LocksmithError:
    with pytest.raises(LocksmithError) as info:
        await coro
    seen.add(info.value)
    return info.value


# -- scenario flows: sync -------------------------------------------------------------------------------


def run_sync(scenario: str, url: str, seen: Seen) -> None:
    if scenario.startswith("management-"):
        org = "org_team" if scenario == "management-org-header" else None
        with Locksmith(url, token=CANARY["person_token"], org=org) as ls:
            seen.add(ls, ls.api)
            if scenario == "management-paging":
                agents = list(ls.paginate(list_agents, limit=2))
                assert [a.id for a in agents] == ["agt_a", "agt_b", "agt_c"]
                seen.add(*agents)
            elif scenario == "management-org-header":
                agent = ls.call(get_agent, agent_id="agt_a")
                assert agent.id == "agt_a"
                seen.add(agent)
            elif scenario == "management-problem":
                err = _expect_error(seen, lambda: ls.call(get_agent, agent_id="agt_missing"))
                assert (err.status, err.title, err.detail) == (404, "Not Found", "no such agent")
            else:
                raise AssertionError(f"no flow for {scenario}")
        return

    with _agent(url, AgentClient, scenario) as agent:
        seen.add(agent)
        if scenario in ("agent-relay", "workload-token", "agent-token-refresh"):
            grants = agent.list_grants()
            seen.add(grants, *grants.grants)
            if scenario == "agent-token-refresh":
                agent.list_grants()  # the first token was used once; this call exchanges again first
            else:
                g = grants.grants[0]
                assert (str(g.secret_id), g.secret_name, g.current_version) == (
                    SECRET_ID,
                    "OPENAI_API_KEY",
                    3,
                )
            if scenario == "agent-relay":
                g = grants.grants[0]
                assert (g.project, g.environment) == ("Checkout", "production")
                r = agent.relay(
                    g.secret_id,
                    g.current_version,
                    "POST",
                    "https://api.openai.com/v1/chat/completions",
                    headers=[("content-type", "application/json")],
                    body='{"model":"x"}',
                )
                seen.add(r)
                assert r.status == 200
                assert r.header("Content-Type") == "application/json"
                assert r.json() == {"id": "chatcmpl-1", "key": "[REDACTED]"}
        elif scenario == "relay-binary":
            r = agent.relay(SECRET_ID, 3, "GET", "https://api.openai.com/v1/files/file-1/content")
            seen.add(r)
            assert (r.status, r.body) == (404, b"\x00\x01\x02\xff")
            assert r.headers == [("content-type", "application/octet-stream")]
        elif scenario == "relay-refused":
            err = _expect_error(
                seen, lambda: agent.relay(SECRET_ID, 3, "GET", "https://api.openai.com/v1/models")
            )
            assert (err.status, err.error, err.request_id) == (403, "no_grant", "req-403")
        elif scenario == "gateway-unauthenticated":
            err = _expect_error(seen, agent.list_grants)
            assert (err.status, err.error, err.request_id) == (401, "unauthenticated", "req-401")
        elif scenario == "enrollment-refused":
            err = _expect_error(seen, agent.list_grants)
            assert (err.status, err.title, err.detail) == (401, "Unauthorized", "invalid enrollment secret")
        elif scenario == "aws-credentials":
            creds = agent.aws_credentials(role_arn="arn:aws:iam::000000000000:role/deploy", duration_secs=900)
            seen.add(creds, creds.secret_access_key, creds.session_token)
            assert creds.access_key_id == "ASIAEXAMPLE"
            assert creds.secret_access_key.reveal() == CANARY["aws_secret"]
            assert creds.session_token.reveal() == CANARY["aws_session"]
            doc = json.loads(creds.credential_process_json())
            assert doc["Version"] == 1 and doc["Expiration"] == "2099-01-01T00:15:00Z"
        else:
            asyncio.run(run_shared(scenario, agent, seen))


# -- scenario flows: one body for both clients ------------------------------------------------------------


async def run_shared(scenario: str, agent: Any, seen: Seen) -> None:
    """The flows written once: `call` awaits what the async client returns."""

    async def call(value: Any) -> Any:
        return await value if inspect.isawaitable(value) else value

    async def refused(fn: Callable[[], Any]) -> LocksmithError:
        with pytest.raises(LocksmithError) as info:
            await call(fn())
        seen.add(info.value)
        return info.value

    seen.add(agent)
    if scenario == "token-rejected":
        assert (await refused(agent.list_grants)).status == 401
        assert (await call(agent.list_grants())).grants == []  # with a new token
    elif scenario == "redirect-refused":
        assert (await refused(agent.list_grants)).status == 307
    elif scenario == "bad-request-reason":
        err = await refused(lambda: agent.aws_credentials(role_arn="not-an-arn"))
        assert (err.status, err.error, err.reason, err.request_id) == (
            400,
            "bad_request",
            "role_arn",
            "req-400",
        )
    elif scenario == "gcp-credentials":
        creds = await call(agent.gcp_credentials(secret_id=SECRET_ID, duration_secs=900))
        assert creds.access_token.reveal() == CANARY["gcp_token"]
        assert creds.service_account == "deploy@example-project.iam.gserviceaccount.com"
        assert creds.expires_at.isoformat() == "2099-01-01T00:15:00+00:00"
        seen.add(creds, creds.access_token)
    elif scenario == "approval-required":
        request = (SECRET_ID, 3, "GET", "https://api.openai.com/v1/models")
        err = await refused(lambda: agent.relay(*request))
        assert (err.status, err.error) == (403, "approval_required")
        assert err.detail == "A person must approve this call first."
        assert err.approval_url == "https://locksmith.example.com/approvals/apv_orders"
        # Asks for the most the gateway allows, 50.
        assert await call(agent.approval_status(err.approval_id, wait_secs=60)) == "approved"
        assert (await call(agent.relay(*request))).json() == {"data": []}
    elif scenario == "mcp-upstreams":
        assert await call(agent.list_mcp_upstreams()) == ["github", "linear"]
    elif scenario == "kms-encrypt":
        secret = CANARY["kms_plaintext"].encode()
        sealed = await call(agent.kms.encrypt("kms_orders", secret, context=b"order=42"))
        assert sealed.key_version == 1
        opened = await call(agent.kms.decrypt("kms_orders", sealed.ciphertext, context=b"order=42"))
        assert opened.plaintext == secret
        moved = await call(
            agent.kms.re_encrypt(
                "kms_orders", sealed.ciphertext, context=b"order=42", new_context=b"order=43"
            )
        )
        assert (moved.key_version, moved.source_key_version) == (2, 1)
        data_key = await call(agent.kms.generate_data_key("kms_orders"))
        assert data_key.plaintext == CANARY["kms_data_key"].encode() and data_key.ciphertext
        seen.add(agent.kms, sealed, opened, moved, data_key)
    elif scenario == "kms-sign":
        message = b"release-1.2.3"
        signed = await call(agent.kms.sign("kms_orders", message))
        assert (await call(agent.kms.verify("kms_orders", message, signed.signature))).valid
        mac = await call(agent.kms.generate_mac("kms_orders", message))
        checked = await call(agent.kms.verify_mac("kms_orders", message, mac.mac))
        assert checked.valid is False and not checked
        seen.add(signed, mac, checked)
    else:
        raise AssertionError(f"no flow for {scenario}")


# -- scenario flows: async ------------------------------------------------------------------------------


async def run_async(scenario: str, url: str, seen: Seen) -> None:
    if scenario.startswith("management-"):
        org = "org_team" if scenario == "management-org-header" else None
        async with Locksmith(url, token=lambda: CANARY["person_token"], org=org) as ls:
            seen.add(ls)
            if scenario == "management-paging":
                agents = [a async for a in ls.paginate_async(list_agents, limit=2)]
                assert [a.id for a in agents] == ["agt_a", "agt_b", "agt_c"]
            elif scenario == "management-org-header":
                agent = await ls.call_async(get_agent, agent_id="agt_a")
                assert agent.id == "agt_a"
            elif scenario == "management-problem":
                err = await _aexpect_error(seen, ls.call_async(get_agent, agent_id="agt_missing"))
                assert (err.status, err.title, err.detail) == (404, "Not Found", "no such agent")
        return

    async with _agent(url, AsyncAgentClient, scenario) as agent:
        seen.add(agent)
        if scenario in ("agent-relay", "workload-token", "agent-token-refresh"):
            grants = await agent.list_grants()
            seen.add(grants)
            if scenario == "agent-token-refresh":
                await agent.list_grants()
            if scenario == "agent-relay":
                g = grants.grants[0]
                r = await agent.relay(
                    g.secret_id,
                    g.current_version,
                    "POST",
                    "https://api.openai.com/v1/chat/completions",
                    headers={"content-type": "application/json"},
                    body='{"model":"x"}',
                )
                seen.add(r)
                assert r.json()["key"] == "[REDACTED]"
        elif scenario == "relay-binary":
            r = await agent.relay(SECRET_ID, 3, "GET", "https://api.openai.com/v1/files/file-1/content")
            assert (r.status, r.body) == (404, b"\x00\x01\x02\xff")
        elif scenario == "relay-refused":
            err = await _aexpect_error(
                seen, agent.relay(SECRET_ID, 3, "GET", "https://api.openai.com/v1/models")
            )
            assert (err.status, err.error, err.request_id) == (403, "no_grant", "req-403")
        elif scenario == "gateway-unauthenticated":
            err = await _aexpect_error(seen, agent.list_grants())
            assert (err.status, err.error) == (401, "unauthenticated")
        elif scenario == "enrollment-refused":
            err = await _aexpect_error(seen, agent.list_grants())
            assert (err.status, err.title) == (401, "Unauthorized")
        elif scenario == "aws-credentials":
            creds = await agent.aws_credentials(
                role_arn="arn:aws:iam::000000000000:role/deploy", duration_secs=900
            )
            seen.add(creds)
            assert creds.secret_access_key.reveal() == CANARY["aws_secret"]
        else:
            await run_shared(scenario, agent, seen)


# -- tests ----------------------------------------------------------------------------------------------


def assert_no_canary(seen: Seen, logs: str) -> None:
    blob = "\n".join(seen.texts) + "\n" + logs
    leaked = [name for name, value in CANARY.items() if value in blob]
    assert not leaked, f"canary values leaked: {leaked}"


@pytest.mark.parametrize("mode", ["sync", "async"])
@pytest.mark.parametrize("scenario", SCENARIOS)
def test_scenario(scenario: str, mode: str, mock_server: Any, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    server = mock_server(scenario)
    seen = Seen()
    if mode == "sync":
        run_sync(scenario, server.url, seen)
    else:
        asyncio.run(run_async(scenario, server.url, seen))
    result = server.verify()
    assert result["ok"], result["errors"]
    # The canary check, on every scenario: errors, reprs, strs, JSON forms, the clients and the logs.
    assert seen.texts, "the scenario produced nothing to check"
    assert_no_canary(seen, caplog.text)

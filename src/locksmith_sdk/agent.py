"""The agent client: get and refresh an agent token, list grants, relay calls, credentials, KMS, MCP.

It never holds or returns a stored secret value: the gateway injects the secret into the relayed call and
redacts the answer. The only credentials it keeps are the agent's own (enrollment secret or OIDC token, and
the short-lived agent token), each in a `Secret` holder.
"""

from __future__ import annotations

import asyncio
import threading
from collections.abc import AsyncGenerator, Generator
from typing import Any
from uuid import UUID

import httpx
from typing_extensions import Unpack

from ._agent_base import AgentBase, AgentOptions, ApprovalStatus, Headers, longer, origin
from ._agent_types import AwsCredentials, GcpCredentials, RelayResponse
from ._auth import aresolve, resolve
from ._gateway.models.grant_list import GrantList
from ._kms import AgentKms, AsyncAgentKms
from ._secret import Secret
from .errors import DEFAULT_TIMEOUT, LocksmithError, transport_error


class _GatewayAuth(httpx.Auth):
    """Adds the agent token for the gateway's origin only, and refuses any other origin."""

    def __init__(self, client: AgentClient | AsyncAgentClient) -> None:
        self._client = client

    def __repr__(self) -> str:
        return "GatewayAuth(<redacted>)"

    def _check(self, request: httpx.Request) -> None:
        if origin(str(request.url)) != self._client._gateway_origin:
            raise LocksmithError(0, title="refused to send the agent token to another origin")

    def sync_auth_flow(self, request: httpx.Request) -> Generator[httpx.Request, httpx.Response, None]:
        self._check(request)
        if not isinstance(self._client, AgentClient):
            raise TypeError("use this auth with an httpx.AsyncClient")
        token = self._client._token()
        request.headers["Authorization"] = "Bearer " + token.reveal()
        response = yield request
        if response.status_code == 401:
            self._client._refused(token)

    async def async_auth_flow(self, request: httpx.Request) -> AsyncGenerator[httpx.Request, httpx.Response]:
        self._check(request)
        if isinstance(self._client, AsyncAgentClient):
            token = await self._client._token()
        else:
            token = await asyncio.to_thread(self._client._token)
        request.headers["Authorization"] = "Bearer " + token.reveal()
        response = yield request
        if response.status_code == 401:
            self._client._refused(token)


class AgentClient(AgentBase):
    """The agent client (blocking). Thread-safe: concurrent callers share one token exchange.

        from locksmith_sdk import AgentClient

        with AgentClient(
            gateway_url="https://gateway.example.com",
            control_plane_url="https://locksmith.example.com",
            enrollment_secret=os.environ["LOCKSMITH_ENROLLMENT_SECRET"],
        ) as agent:
            grant = agent.list_grants().grants[0]
            r = agent.relay(grant.secret_id, grant.current_version, "GET", "https://api.example.com/v1/me")
            print(r.status, r.text())

    Exactly one of: `enrollment_secret`; `workload_policy` with `oidc_token` (a str or a callable that
    reads a fresh one, for example from a Kubernetes projected token file); or `token`, an agent token
    you already have (a str or a callable). `AsyncAgentClient` also takes async callables.
    URLs and the enrollment secret fall back to
    LOCKSMITH_GATEWAY_URL, LOCKSMITH_CONTROL_PLANE_URL and LOCKSMITH_ENROLLMENT_SECRET.
    """

    def __init__(
        self,
        *,
        timeout: float | httpx.Timeout = DEFAULT_TIMEOUT,
        transport: httpx.BaseTransport | None = None,
        **options: Unpack[AgentOptions],
    ) -> None:
        super().__init__(**options)
        self._lock = threading.Lock()
        self.kms = AgentKms(lambda path, body: self._kms_result(self._send("POST", path, body)))
        self._http = httpx.Client(timeout=timeout, transport=transport, follow_redirects=False)
        self._auth = _GatewayAuth(self)

    @property
    def auth(self) -> httpx.Auth:
        """An `httpx.Auth` that adds a fresh agent token for the gateway's origin and refuses any other,
        for MCP or HTTP clients talking to the gateway directly."""
        return self._auth

    def _token(self) -> Secret:
        if self._static is not None:
            return resolve(self._static)
        with self._lock:
            return self._fresh() or self._exchange()

    def _exchange(self) -> Secret:
        """Exchange once and keep the token. The caller holds the lock."""
        oidc = resolve(self._oidc) if self._oidc is not None else None
        url, body = self._exchange_request(oidc)
        sent_at = self._now()
        try:
            response = self._http.post(url, json=body)
        except httpx.HTTPError as exc:
            raise transport_error(exc) from None
        self._current = self._accept_exchange(response, sent_at, oidc)
        return self._current.secret

    def authenticate(self) -> None:
        """Exchange now, so a bad credential fails at start-up rather than on the first call. Does nothing
        for a `token` given directly."""
        if self._static is None:
            with self._lock:
                self._exchange()

    def _send(self, method: str, path: str, json: Any = None, wait: float = 0) -> httpx.Response:
        timeout = longer(self._http.timeout, wait)
        try:
            return self._http.request(method, self._url(path), json=json, auth=self._auth, timeout=timeout)
        except httpx.HTTPError as exc:
            raise transport_error(exc) from None

    def list_grants(self) -> GrantList:
        """The agent's unexpired grants: ids, names and versions, never a value."""
        return self._grants_result(self._send("GET", "/v1/grants"))

    def relay(
        self,
        secret_id: str | UUID,
        version: int,
        method: str,
        url: str,
        *,
        headers: Headers | None = None,
        body: str | bytes | bytearray | memoryview | None = None,
    ) -> RelayResponse:
        """Have the gateway send one HTTP call with the granted secret injected.

        A `str` body goes as text (`body`), bytes as `body_base64`. The upstream's status comes back in
        the result, whatever it is; `LocksmithError` is raised only when the gateway itself refuses.
        """
        wire = self._relay_body(secret_id, version, method, url, headers, body)
        return self._relay_result(self._send("POST", "/v1/relay", wire))

    def aws_credentials(
        self,
        *,
        role_arn: str | None = None,
        secret_id: str | UUID | None = None,
        duration_secs: int | None = None,
    ) -> AwsCredentials:
        """Short-lived AWS credentials for a bound role, in the `credential_process` shape."""
        wire = self._credentials_body(secret_id, duration_secs, role_arn)
        return self._aws_result(self._send("POST", "/v1/aws/credentials", wire))

    def gcp_credentials(
        self, *, secret_id: str | UUID | None = None, duration_secs: int | None = None
    ) -> GcpCredentials:
        """A short-lived Google Cloud access token for a bound service account."""
        wire = self._credentials_body(secret_id, duration_secs)
        return self._gcp_result(self._send("POST", "/v1/gcp/credentials", wire))

    def approval_status(self, approval_id: str, *, wait_secs: int = 0) -> ApprovalStatus:
        """Whether a person approved a call the gateway held (`LocksmithError.approval_id`).

        With `wait_secs`, up to 50, the gateway waits that long for a decision before it answers, on top of
        the client's `timeout`. Once the status is `approved`, make the same call again.
        """
        path, wait = self._approval_call(approval_id, wait_secs)
        return self._approval_result(self._send("GET", path, wait=wait))

    def list_mcp_upstreams(self) -> list[str]:
        """Names of the upstream MCP servers this agent may use through the gateway."""
        return self._upstreams_result(self._send("GET", "/v1/mcp/upstreams"))

    def close(self) -> None:
        self._current = None
        self._http.close()

    def __enter__(self) -> AgentClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


class AsyncAgentClient(AgentBase):
    """The agent client for asyncio. Same options and methods as `AgentClient`, awaited. Concurrent tasks
    share one token exchange."""

    def __init__(
        self,
        *,
        timeout: float | httpx.Timeout = DEFAULT_TIMEOUT,
        transport: httpx.AsyncBaseTransport | None = None,
        **options: Unpack[AgentOptions],
    ) -> None:
        super().__init__(**options)
        self._inflight: asyncio.Task[Secret] | None = None
        self.kms = AsyncAgentKms(self._kms_post)
        self._http = httpx.AsyncClient(timeout=timeout, transport=transport, follow_redirects=False)
        self._auth = _GatewayAuth(self)

    @property
    def auth(self) -> httpx.Auth:
        return self._auth

    async def _token(self) -> Secret:
        if self._static is not None:
            return await aresolve(self._static)
        return self._fresh() or await self._shared_exchange()

    async def _shared_exchange(self) -> Secret:
        """One exchange for every task that needs it. A task that is cancelled does not cancel it."""
        if self._inflight is None:
            self._inflight = asyncio.create_task(self._exchange())
            self._inflight.add_done_callback(self._exchange_done)
        return await asyncio.shield(self._inflight)

    def _exchange_done(self, task: asyncio.Task[Secret]) -> None:
        self._inflight = None
        if not task.cancelled():
            task.exception()  # seen here, so asyncio does not log it when every waiter has gone

    async def _exchange(self) -> Secret:
        oidc = await aresolve(self._oidc) if self._oidc is not None else None
        url, body = self._exchange_request(oidc)
        sent_at = self._now()
        try:
            response = await self._http.post(url, json=body)
        except httpx.HTTPError as exc:
            raise transport_error(exc) from None
        self._current = self._accept_exchange(response, sent_at, oidc)
        return self._current.secret

    async def authenticate(self) -> None:
        """Exchange now, so a bad credential fails at start-up rather than on the first call. Does nothing
        for a `token` given directly."""
        if self._static is None:
            await self._shared_exchange()

    async def _kms_post(self, path: str, body: dict[str, str]) -> Any:
        return self._kms_result(await self._send("POST", path, body))

    async def _send(self, method: str, path: str, json: Any = None, wait: float = 0) -> httpx.Response:
        timeout = longer(self._http.timeout, wait)
        try:
            return await self._http.request(
                method, self._url(path), json=json, auth=self._auth, timeout=timeout
            )
        except httpx.HTTPError as exc:
            raise transport_error(exc) from None

    async def list_grants(self) -> GrantList:
        return self._grants_result(await self._send("GET", "/v1/grants"))

    async def relay(
        self,
        secret_id: str | UUID,
        version: int,
        method: str,
        url: str,
        *,
        headers: Headers | None = None,
        body: str | bytes | bytearray | memoryview | None = None,
    ) -> RelayResponse:
        wire = self._relay_body(secret_id, version, method, url, headers, body)
        return self._relay_result(await self._send("POST", "/v1/relay", wire))

    async def aws_credentials(
        self,
        *,
        role_arn: str | None = None,
        secret_id: str | UUID | None = None,
        duration_secs: int | None = None,
    ) -> AwsCredentials:
        wire = self._credentials_body(secret_id, duration_secs, role_arn)
        return self._aws_result(await self._send("POST", "/v1/aws/credentials", wire))

    async def gcp_credentials(
        self, *, secret_id: str | UUID | None = None, duration_secs: int | None = None
    ) -> GcpCredentials:
        wire = self._credentials_body(secret_id, duration_secs)
        return self._gcp_result(await self._send("POST", "/v1/gcp/credentials", wire))

    async def approval_status(self, approval_id: str, *, wait_secs: int = 0) -> ApprovalStatus:
        path, wait = self._approval_call(approval_id, wait_secs)
        return self._approval_result(await self._send("GET", path, wait=wait))

    async def list_mcp_upstreams(self) -> list[str]:
        return self._upstreams_result(await self._send("GET", "/v1/mcp/upstreams"))

    async def aclose(self) -> None:
        if self._inflight is not None:
            self._inflight.cancel()
        self._current = None
        await self._http.aclose()

    async def __aenter__(self) -> AsyncAgentClient:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()

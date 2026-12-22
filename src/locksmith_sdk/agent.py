"""The agent client: get and refresh an agent token, list grants, relay calls, AWS credentials, KMS, MCP.

It never holds or returns a stored secret value: the gateway injects the secret into the relayed call and
redacts the answer. The only credentials it keeps are the agent's own (enrollment secret or OIDC token, and
the short-lived agent token), each in a `Secret` holder.
"""

from __future__ import annotations

import asyncio
import base64
import os
import threading
import time
from collections.abc import AsyncGenerator, Callable, Generator, Mapping, Sequence
from typing import Any, TypeVar
from uuid import UUID

import httpx
from dateutil.parser import isoparse

from ._agent_types import AwsCredentials, RelayResponse
from ._auth import Source, TokenSource, aresolve, as_source, resolve
from ._gateway.models.grant_list import GrantList
from ._kms import AgentKms, AsyncAgentKms
from ._secret import Secret
from .errors import DEFAULT_TIMEOUT, LocksmithError, from_response, transport_error

T = TypeVar("T")

# A token with less than this many seconds left is exchanged again before a call.
REFRESH_BEFORE = 60.0

Headers = Mapping[str, str] | Sequence[Sequence[str]]


def _env(name: str) -> str | None:
    return os.environ.get(name) or None


def _base(url: str | None, what: str) -> str:
    if not url or "://" not in url:
        raise ValueError(f"{what} must be an absolute URL")
    return url.rstrip("/")


def _origin(url: str) -> str:
    u = httpx.URL(url)
    port = f":{u.port}" if u.port else ""
    return f"{u.scheme}://{u.host}{port}".lower()


class _Token:
    __slots__ = ("secret", "refresh_at")

    def __init__(self, secret: Secret, refresh_at: float) -> None:
        self.secret = secret
        self.refresh_at = refresh_at

    def __repr__(self) -> str:
        return "_Token(<redacted>)"


class _AgentBase:
    """Configuration and the parts with no I/O, shared by the sync and async clients."""

    def __init__(
        self,
        *,
        gateway_url: str | None = None,
        control_plane_url: str | None = None,
        enrollment_secret: str | Secret | None = None,
        workload_policy: str | None = None,
        oidc_token: TokenSource | None = None,
        token: TokenSource | None = None,
    ) -> None:
        self._gateway_url = _base(gateway_url or _env("LOCKSMITH_GATEWAY_URL"), "gateway_url")
        if enrollment_secret is None and workload_policy is None and token is None:
            enrollment_secret = _env("LOCKSMITH_ENROLLMENT_SECRET")
        given = [enrollment_secret is not None, workload_policy is not None, token is not None]
        if sum(given) != 1:
            raise ValueError(
                "give exactly one of enrollment_secret, workload_policy (with oidc_token) or token"
            )
        if workload_policy == "":
            raise ValueError("workload_policy is empty")
        if workload_policy is not None and oidc_token is None:
            raise ValueError("workload_policy needs oidc_token")
        if oidc_token is not None and workload_policy is None:
            raise ValueError("oidc_token needs workload_policy")

        self._enrollment: Secret | None = None
        self._oidc: Source | None = None
        self._policy = workload_policy
        self._static: Source | None = None
        if enrollment_secret is not None:
            if callable(enrollment_secret):
                raise TypeError("enrollment_secret must be a str or a Secret")
            self._enrollment = resolve(as_source(enrollment_secret, "enrollment_secret"))
        elif workload_policy is not None:
            self._oidc = as_source(oidc_token, "oidc_token")  # type: ignore[arg-type]
        else:
            self._static = as_source(token)  # type: ignore[arg-type]

        self._control_plane_url: str | None = None
        if self._static is None:
            self._control_plane_url = _base(
                control_plane_url or _env("LOCKSMITH_CONTROL_PLANE_URL"), "control_plane_url"
            )
        self._gateway_origin = _origin(self._gateway_url)
        self._current: _Token | None = None
        self._now: Callable[[], float] = time.time

    def __repr__(self) -> str:
        if self._enrollment is not None:
            how = "enrollment_secret=<redacted>"
        elif self._policy is not None:
            how = f"workload_policy={self._policy!r}, oidc_token=<redacted>"
        else:
            how = "token=<redacted>"
        return f"{type(self).__name__}(gateway_url={self._gateway_url!r}, {how})"

    @property
    def gateway_url(self) -> str:
        return self._gateway_url

    @property
    def mcp_url(self) -> str:
        """The gateway's MCP endpoint, for MCP clients (use `auth` for the token)."""
        return f"{self._gateway_url}/mcp"

    # -- secrets held, for scrubbing server text -------------------------------------------------------
    def _secrets(self) -> list[Secret | None]:
        held: list[Secret | None] = [self._enrollment]
        for src in (self._oidc, self._static):
            if isinstance(src, Secret):
                held.append(src)
        if self._current is not None:
            held.append(self._current.secret)
        return held

    def _error(self, response: httpx.Response, *used: Secret | None) -> LocksmithError:
        return from_response(response.status_code, response.content, [*self._secrets(), *used])

    # -- token exchange ---------------------------------------------------------------------------------
    def _fresh(self) -> Secret | None:
        current = self._current
        return current.secret if current is not None and self._now() < current.refresh_at else None

    def _exchange_request(self, oidc: Secret | None) -> tuple[str, dict[str, str]]:
        """The URL and JSON body of the exchange. Sent without an Authorization header."""
        assert self._control_plane_url is not None
        if self._enrollment is not None:
            return (
                f"{self._control_plane_url}/v1/agent-tokens",
                {"enrollment_secret": self._enrollment.reveal()},
            )
        assert oidc is not None and self._policy is not None
        return (
            f"{self._control_plane_url}/v1/workload-tokens",
            {"policy": self._policy, "token": oidc.reveal()},
        )

    def _refused(self, token: Secret) -> None:
        """Drop a token the gateway refused, unless a newer one already took its place."""
        if self._current is not None and self._current.secret is token:
            self._current = None

    def _accept_exchange(self, response: httpx.Response, sent_at: float, oidc: Secret | None) -> _Token:
        """The token, whose life is counted from `sent_at` on our own clock: comparing `expires_at` with a
        wrong local clock would make a good token look stale, or a dead one good."""
        if response.status_code != 200:
            raise self._error(response, oidc)
        try:
            body = response.json()
            secret = Secret(body["access_token"])
            lifetime = float(body.get("expires_in") or 0)
        except (ValueError, KeyError, TypeError, AttributeError):
            raise LocksmithError(response.status_code, title="unexpected token response") from None
        if not secret:
            raise LocksmithError(response.status_code, title="unexpected token response")
        return _Token(secret, sent_at + lifetime - REFRESH_BEFORE)

    # -- gateway requests -------------------------------------------------------------------------------
    def _url(self, path: str) -> str:
        return f"{self._gateway_url}{path}"

    @staticmethod
    def _relay_body(
        secret_id: str | UUID,
        version: int,
        method: str,
        url: str,
        headers: Headers | None,
        body: str | bytes | bytearray | memoryview | None,
    ) -> dict[str, Any]:
        wire: dict[str, Any] = {"secret_id": str(secret_id), "version": version, "method": method, "url": url}
        if headers is not None:
            items = headers.items() if isinstance(headers, Mapping) else headers
            wire["headers"] = [[str(k), str(v)] for k, v in items]
        if isinstance(body, str):
            wire["body"] = body
        elif body is not None:
            wire["body_base64"] = base64.b64encode(bytes(body)).decode("ascii")
        return wire

    def _parsed(self, response: httpx.Response, what: str, make: Callable[[Any], T]) -> T:
        """Build a result from a 200's JSON. Raises for anything else, without quoting the body."""
        if response.status_code != 200:
            raise self._error(response)
        try:
            return make(response.json())
        except (ValueError, KeyError, TypeError, AttributeError):  # binascii.Error is a ValueError
            raise LocksmithError(response.status_code, title=f"unexpected {what} response") from None

    def _relay_result(self, response: httpx.Response) -> RelayResponse:
        def make(data: Any) -> RelayResponse:
            if data.get("body_base64") is not None:
                content = base64.b64decode(data["body_base64"], validate=True)
            else:
                content = str(data.get("body") or "").encode("utf-8")
            headers = [(str(k), str(v)) for k, v in data.get("headers") or []]
            return RelayResponse(status=int(data["status"]), headers=headers, body=content)

        return self._parsed(response, "relay", make)

    @staticmethod
    def _aws_body(
        role_arn: str | None, secret_id: str | UUID | None, duration_secs: int | None
    ) -> dict[str, Any]:
        wire: dict[str, Any] = {}
        if role_arn is not None:
            wire["role_arn"] = role_arn
        if secret_id is not None:
            wire["secret_id"] = str(secret_id)
        if duration_secs is not None:
            wire["duration_secs"] = duration_secs
        return wire

    def _aws_result(self, response: httpx.Response) -> AwsCredentials:
        def make(d: Any) -> AwsCredentials:
            secret_access_key, session_token = Secret(d["SecretAccessKey"]), Secret(d["SessionToken"])
            if not (d["AccessKeyId"] and secret_access_key and session_token):
                raise ValueError
            return AwsCredentials(
                version=int(d["Version"]),
                access_key_id=str(d["AccessKeyId"]),
                secret_access_key=secret_access_key,
                session_token=session_token,
                expiration=isoparse(d["Expiration"]),
            )

        return self._parsed(response, "credentials", make)

    def _grants_result(self, response: httpx.Response) -> GrantList:
        return self._parsed(response, "grants", GrantList.from_dict)

    def _upstreams_result(self, response: httpx.Response) -> list[str]:
        return self._parsed(response, "upstreams", lambda d: [str(u) for u in d["upstreams"]])

    def _kms_result(self, response: httpx.Response) -> Any:
        return self._parsed(response, "KMS", lambda d: d)


class _GatewayAuth(httpx.Auth):
    """Adds the agent token for the gateway's origin only, and refuses any other origin."""

    def __init__(self, client: AgentClient | AsyncAgentClient) -> None:
        self._client = client

    def __repr__(self) -> str:
        return "GatewayAuth(<redacted>)"

    def _check(self, request: httpx.Request) -> None:
        if _origin(str(request.url)) != self._client._gateway_origin:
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


class AgentClient(_AgentBase):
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
        gateway_url: str | None = None,
        control_plane_url: str | None = None,
        enrollment_secret: str | Secret | None = None,
        workload_policy: str | None = None,
        oidc_token: TokenSource | None = None,
        token: TokenSource | None = None,
        timeout: float | httpx.Timeout = DEFAULT_TIMEOUT,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        super().__init__(
            gateway_url=gateway_url,
            control_plane_url=control_plane_url,
            enrollment_secret=enrollment_secret,
            workload_policy=workload_policy,
            oidc_token=oidc_token,
            token=token,
        )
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

    def _send(self, method: str, path: str, json: Any = None) -> httpx.Response:
        try:
            return self._http.request(method, self._url(path), json=json, auth=self._auth)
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
        wire = self._aws_body(role_arn, secret_id, duration_secs)
        return self._aws_result(self._send("POST", "/v1/aws/credentials", wire))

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


class AsyncAgentClient(_AgentBase):
    """The agent client for asyncio. Same options and methods as `AgentClient`, awaited. Concurrent tasks
    share one token exchange."""

    def __init__(
        self,
        *,
        gateway_url: str | None = None,
        control_plane_url: str | None = None,
        enrollment_secret: str | Secret | None = None,
        workload_policy: str | None = None,
        oidc_token: TokenSource | None = None,
        token: TokenSource | None = None,
        timeout: float | httpx.Timeout = DEFAULT_TIMEOUT,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        super().__init__(
            gateway_url=gateway_url,
            control_plane_url=control_plane_url,
            enrollment_secret=enrollment_secret,
            workload_policy=workload_policy,
            oidc_token=oidc_token,
            token=token,
        )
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

    async def _send(self, method: str, path: str, json: Any = None) -> httpx.Response:
        try:
            return await self._http.request(method, self._url(path), json=json, auth=self._auth)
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
        wire = self._aws_body(role_arn, secret_id, duration_secs)
        return self._aws_result(await self._send("POST", "/v1/aws/credentials", wire))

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

"""What the sync and the async agent clients share: the options, and every step with no I/O."""

from __future__ import annotations

import base64
import os
import time
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Literal, TypedDict, TypeVar
from uuid import UUID

import httpx
from dateutil.parser import isoparse

from ._agent_types import AwsCredentials, GcpCredentials, RelayResponse
from ._auth import Source, TokenSource, as_source, resolve
from ._gateway.models.approval_status_status import ApprovalStatusStatus
from ._gateway.models.grant_list import GrantList
from ._paths import path_segment
from ._secret import Secret
from .errors import LocksmithError, from_response

T = TypeVar("T")

# A token with less than this many seconds left is exchanged again before a call.
REFRESH_BEFORE = 60.0

# The longest the gateway holds a question about an approval open, in seconds.
MAX_APPROVAL_WAIT = 50

ApprovalStatus = Literal["waiting", "approved", "denied", "expired"]

Headers = Mapping[str, str] | Sequence[Sequence[str]]


def _env(name: str) -> str | None:
    return os.environ.get(name) or None


def _base(url: str | None, what: str) -> str:
    if not url or "://" not in url:
        raise ValueError(f"{what} must be an absolute URL")
    return url.rstrip("/")


def origin(url: str) -> str:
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


class AgentOptions(TypedDict, total=False):
    """The options both agent clients take. `AgentClient` says what each one is."""

    gateway_url: str | None
    control_plane_url: str | None
    enrollment_secret: str | Secret | None
    workload_policy: str | None
    oidc_token: TokenSource | None
    token: TokenSource | None


class AgentBase:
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
        self._gateway_origin = origin(self._gateway_url)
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
    def _credentials_body(
        secret_id: str | UUID | None, duration_secs: int | None, role_arn: str | None = None
    ) -> dict[str, Any]:
        given = {
            "role_arn": role_arn,
            "secret_id": None if secret_id is None else str(secret_id),
            "duration_secs": duration_secs,
        }
        return {name: value for name, value in given.items() if value is not None}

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

    def _gcp_result(self, response: httpx.Response) -> GcpCredentials:
        def make(d: Any) -> GcpCredentials:
            access_token = Secret(d["access_token"])
            if not (access_token and d["service_account"]):
                raise ValueError
            return GcpCredentials(
                access_token=access_token,
                service_account=str(d["service_account"]),
                expires_at=isoparse(d["expires_at"]),
            )

        return self._parsed(response, "credentials", make)

    @staticmethod
    def _approval_call(approval_id: str, wait_secs: int) -> tuple[str, int]:
        """The path that asks about an approval, and how long the gateway may hold the answer."""
        wait = max(0, min(int(wait_secs), MAX_APPROVAL_WAIT))
        path = f"/v1/approvals/{path_segment(approval_id)}"
        return (f"{path}?wait={wait}" if wait else path), wait

    def _approval_result(self, response: httpx.Response) -> ApprovalStatus:
        def make(d: Any) -> ApprovalStatus:
            status: ApprovalStatus = ApprovalStatusStatus(d["status"]).value
            return status

        return self._parsed(response, "approval", make)

    def _grants_result(self, response: httpx.Response) -> GrantList:
        return self._parsed(response, "grants", GrantList.from_dict)

    def _upstreams_result(self, response: httpx.Response) -> list[str]:
        return self._parsed(response, "upstreams", lambda d: [str(u) for u in d["upstreams"]])

    def _kms_result(self, response: httpx.Response) -> Any:
        return self._parsed(response, "KMS", lambda d: d)


def longer(timeout: httpx.Timeout, wait: float) -> httpx.Timeout:
    """`timeout` for a call the gateway may hold open for `wait` seconds before it answers."""
    read = None if timeout.read is None else timeout.read + wait
    return httpx.Timeout(connect=timeout.connect, read=read, write=timeout.write, pool=timeout.pool)

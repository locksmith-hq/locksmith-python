"""KMS operations an agent runs with a key it has a grant on. The key never leaves Locksmith."""

from __future__ import annotations

import base64
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote
from uuid import UUID

from .errors import LocksmithError

BytesLike = bytes | bytearray | memoryview


@dataclass(frozen=True)
class KmsCiphertext:
    ciphertext: bytes
    key_version: int | None
    source_key_version: int | None = None
    """After `re_encrypt`: the version the ciphertext was under before."""


@dataclass(frozen=True)
class KmsPlaintext:
    """A decrypted value. Its repr leaves the plaintext out."""

    plaintext: bytes = field(repr=False)
    key_version: int | None


@dataclass(frozen=True)
class KmsDataKey:
    """A new data key: encrypt locally with `plaintext`, drop it, and keep `ciphertext` to decrypt it later.
    Its repr leaves the plaintext out."""

    plaintext: bytes = field(repr=False)
    ciphertext: bytes
    key_version: int | None


@dataclass(frozen=True)
class KmsSignature:
    signature: bytes
    key_version: int | None


@dataclass(frozen=True)
class KmsMac:
    mac: bytes
    key_version: int | None


@dataclass(frozen=True)
class KmsVerification:
    """Whether the signature or MAC checks out. False is a result, not an error."""

    valid: bool
    key_version: int | None

    def __bool__(self) -> bool:
        return self.valid


def _request(key: str | UUID, operation: str, **inputs: BytesLike | None) -> tuple[str, dict[str, str]]:
    if not str(key):
        raise ValueError("key is empty")
    body = {}
    for name, value in inputs.items():
        if value is None:
            continue
        if not isinstance(value, BytesLike):
            raise TypeError(f"{name} must be bytes")
        body[name] = base64.b64encode(value).decode("ascii")
    return f"/v1/kms/keys/{quote(str(key), safe='')}/{operation}", body


def _parse(make: Callable[[dict[str, Any]], Any], answer: Any) -> Any:
    try:
        return make(answer)
    except (KeyError, TypeError, ValueError, AttributeError):
        raise LocksmithError(200, title="unexpected KMS response") from None


def _bytes(answer: dict[str, Any], name: str) -> bytes:
    return base64.b64decode(answer[name], validate=True)


def _ciphertext(a: dict[str, Any]) -> KmsCiphertext:
    return KmsCiphertext(_bytes(a, "ciphertext"), a.get("key_version"), a.get("source_key_version"))


def _plaintext(a: dict[str, Any]) -> KmsPlaintext:
    return KmsPlaintext(_bytes(a, "plaintext"), a.get("key_version"))


def _data_key(a: dict[str, Any]) -> KmsDataKey:
    return KmsDataKey(_bytes(a, "plaintext"), _bytes(a, "ciphertext"), a.get("key_version"))


def _signature(a: dict[str, Any]) -> KmsSignature:
    return KmsSignature(_bytes(a, "signature"), a.get("key_version"))


def _mac(a: dict[str, Any]) -> KmsMac:
    return KmsMac(_bytes(a, "mac"), a.get("key_version"))


def _verification(a: dict[str, Any]) -> KmsVerification:
    if not isinstance(a["valid"], bool):
        raise ValueError
    return KmsVerification(a["valid"], a.get("key_version"))


class AgentKms:
    """`agent.kms`: each method takes the key's id or public id (`kms_...`) and works on bytes."""

    def __init__(self, post: Callable[[str, dict[str, str]], Any]) -> None:
        self._post = post

    def encrypt(
        self, key: str | UUID, plaintext: BytesLike, *, context: BytesLike | None = None
    ) -> KmsCiphertext:
        """`context` is bound to the ciphertext, and needed again to decrypt it."""
        return _parse(
            _ciphertext, self._post(*_request(key, "encrypt", plaintext=plaintext, context=context))
        )

    def decrypt(
        self, key: str | UUID, ciphertext: BytesLike, *, context: BytesLike | None = None
    ) -> KmsPlaintext:
        return _parse(
            _plaintext, self._post(*_request(key, "decrypt", ciphertext=ciphertext, context=context))
        )

    def re_encrypt(
        self,
        key: str | UUID,
        ciphertext: BytesLike,
        *,
        context: BytesLike | None = None,
        new_context: BytesLike | None = None,
    ) -> KmsCiphertext:
        """Encrypt again under the key's newest version, and under `new_context` when it is given."""
        request = _request(key, "re_encrypt", ciphertext=ciphertext, context=context, new_context=new_context)
        return _parse(_ciphertext, self._post(*request))

    def generate_data_key(self, key: str | UUID, *, context: BytesLike | None = None) -> KmsDataKey:
        return _parse(_data_key, self._post(*_request(key, "generate_data_key", context=context)))

    def sign(self, key: str | UUID, message: BytesLike) -> KmsSignature:
        return _parse(_signature, self._post(*_request(key, "sign", message=message)))

    def verify(self, key: str | UUID, message: BytesLike, signature: BytesLike) -> KmsVerification:
        return _parse(
            _verification, self._post(*_request(key, "verify", message=message, signature=signature))
        )

    def generate_mac(self, key: str | UUID, message: BytesLike) -> KmsMac:
        return _parse(_mac, self._post(*_request(key, "generate_mac", message=message)))

    def verify_mac(self, key: str | UUID, message: BytesLike, mac: BytesLike) -> KmsVerification:
        return _parse(_verification, self._post(*_request(key, "verify_mac", message=message, mac=mac)))


class AsyncAgentKms:
    """`agent.kms` of the async client: the methods of `AgentKms`, awaited."""

    def __init__(self, post: Callable[[str, dict[str, str]], Awaitable[Any]]) -> None:
        self._post = post

    async def encrypt(
        self, key: str | UUID, plaintext: BytesLike, *, context: BytesLike | None = None
    ) -> KmsCiphertext:
        return _parse(
            _ciphertext, await self._post(*_request(key, "encrypt", plaintext=plaintext, context=context))
        )

    async def decrypt(
        self, key: str | UUID, ciphertext: BytesLike, *, context: BytesLike | None = None
    ) -> KmsPlaintext:
        return _parse(
            _plaintext, await self._post(*_request(key, "decrypt", ciphertext=ciphertext, context=context))
        )

    async def re_encrypt(
        self,
        key: str | UUID,
        ciphertext: BytesLike,
        *,
        context: BytesLike | None = None,
        new_context: BytesLike | None = None,
    ) -> KmsCiphertext:
        request = _request(key, "re_encrypt", ciphertext=ciphertext, context=context, new_context=new_context)
        return _parse(_ciphertext, await self._post(*request))

    async def generate_data_key(self, key: str | UUID, *, context: BytesLike | None = None) -> KmsDataKey:
        return _parse(_data_key, await self._post(*_request(key, "generate_data_key", context=context)))

    async def sign(self, key: str | UUID, message: BytesLike) -> KmsSignature:
        return _parse(_signature, await self._post(*_request(key, "sign", message=message)))

    async def verify(self, key: str | UUID, message: BytesLike, signature: BytesLike) -> KmsVerification:
        return _parse(
            _verification, await self._post(*_request(key, "verify", message=message, signature=signature))
        )

    async def generate_mac(self, key: str | UUID, message: BytesLike) -> KmsMac:
        return _parse(_mac, await self._post(*_request(key, "generate_mac", message=message)))

    async def verify_mac(self, key: str | UUID, message: BytesLike, mac: BytesLike) -> KmsVerification:
        return _parse(_verification, await self._post(*_request(key, "verify_mac", message=message, mac=mac)))

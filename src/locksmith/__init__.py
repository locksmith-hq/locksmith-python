"""Locksmith SDK for Python.

- `Locksmith`: the management API (generated from spec/control-plane.json into `locksmith.management`),
  with auth, the org header, errors and paging.
- `AgentClient` / `AsyncAgentClient`: the agent API (token exchange and refresh, grants, relay, AWS
  credentials, MCP upstreams).
- `LocksmithError`: raised for every failed call.
- `Secret`: the holder that keeps credentials out of reprs, logs and errors.
"""

from ._agent_types import AwsCredentials, RelayResponse
from ._management import Locksmith
from ._secret import Secret
from .agent import AgentClient, AsyncAgentClient
from .errors import LocksmithError

__version__ = "0.1.0b1"

__all__ = [
    "AgentClient",
    "AsyncAgentClient",
    "AwsCredentials",
    "Locksmith",
    "LocksmithError",
    "RelayResponse",
    "Secret",
    "__version__",
]

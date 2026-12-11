# locksmith-sdk (Python)

The Python SDK for [Locksmith](https://github.com/locksmith-hq/locksmith), Apache-2.0. Import name `locksmith`,
Python 3.10 or newer, built on [httpx](https://www.python-httpx.org/).

- `Locksmith`: the management API (agents, secrets, grants, projects and so on), for a person or an admin tool.
  The operations are generated from `spec/control-plane.json` into `locksmith.management`.
- `AgentClient` and `AsyncAgentClient`: the agent API. An agent gets a short-lived token, lists its grants and
  has the gateway relay calls with the secret injected. It never holds a secret value.
- `LocksmithError`: raised for every failed call.

Version `0.1.0b1`. Nothing is published to PyPI yet.

## Install (from source)

```sh
git clone https://github.com/locksmith-hq/locksmith-sdks
pip install ./locksmith-sdks/python          # or: uv add ./locksmith-sdks/python
```

## Management client

```python
from locksmith import Locksmith, LocksmithError
from locksmith.management.api.agents import create_agent, get_agent, list_agents
from locksmith.management.models import NewAgent

with Locksmith("https://locksmith.example.com", token=person_token, org="org_team") as ls:
    for agent in ls.paginate(list_agents, limit=50):  # follows `next` as `cursor` across pages
        print(agent.id, agent.name)

    created = ls.call(create_agent, body=NewAgent(name="deploy-bot"))
    # created.enrollment_secret is shown only once; it never appears in repr() or str()

    try:
        ls.call(get_agent, agent_id="agt_missing")
    except LocksmithError as e:
        print(e.status, e.title, e.detail)  # 404 Not Found no such agent
```

- `token` is the person's access token from the install's OIDC issuer, or a callable that returns a fresh one
  (it is asked on every request).
- `org` sends `X-Locksmith-Org` to act in a team workspace; leave it out for the personal one.
- `ls.call(endpoint, **args)` takes any module under `locksmith.management.api` (or one of its functions) and
  returns the parsed 2xx body. A non-2xx raises `LocksmithError` with `status`, `title` and `detail` from the
  problem body.
- `ls.pages(...)` yields whole pages, `ls.paginate(...)` yields items. `call_async`, `pages_async` and
  `paginate_async` are the asyncio versions (use `async with Locksmith(...)`).
- `ls.api` is the generated `AuthenticatedClient`, already wired to the auth and org header, for calling the
  generated `sync_detailed` / `asyncio_detailed` functions directly.

## Agent client

```python
import os
from locksmith import AgentClient

with AgentClient(
    gateway_url="https://gateway.example.com",
    control_plane_url="https://locksmith.example.com",
    enrollment_secret=os.environ["LOCKSMITH_ENROLLMENT_SECRET"],
) as agent:
    grant = agent.list_grants().grants[0]
    r = agent.relay(
        grant.secret_id,
        grant.current_version,
        "POST",
        "https://api.openai.com/v1/chat/completions",
        headers={"content-type": "application/json"},
        body='{"model": "gpt-x"}',
    )
    print(r.status, r.json())  # the upstream's status, even a 4xx or 5xx, is data

    creds = agent.aws_credentials(role_arn="arn:aws:iam::123456789012:role/deploy")
    print(creds.credential_process_json())  # for an AWS CLI credential_process helper

    print(agent.list_mcp_upstreams())
```

`AsyncAgentClient` takes the same options and has the same methods, awaited (`async with`).

- **Tokens.** Give exactly one of `enrollment_secret`; `workload_policy="lsw_..."` with `oidc_token` (a CI or
  Kubernetes OIDC token, or a callable that reads a fresh one); or `token`, an agent token you already have.
  The client exchanges at the control plane (`POST /v1/agent-tokens` or `/v1/workload-tokens`, with no
  `Authorization` header) and exchanges again before a call once the token is expired or within 60 seconds
  of `expires_at`. A token that arrives already stale is exchanged once more, never in a loop. Concurrent
  threads (or tasks, with `AsyncAgentClient`) share one exchange.
- **URLs.** `gateway_url` and `control_plane_url` are separate. They and the enrollment secret fall back to
  `LOCKSMITH_GATEWAY_URL`, `LOCKSMITH_CONTROL_PLANE_URL` and `LOCKSMITH_ENROLLMENT_SECRET`.
- **Relay.** A `str` body is sent as text (`body`), bytes as `body_base64`. The result is a `RelayResponse`
  with `status`, `headers` (a list of pairs) and `body` (bytes, decoded from either form), plus `text()`,
  `json()` and `header(name)`.
- **Errors.** A gateway refusal raises `LocksmithError` with `status`, `error` (a slug such as `no_grant`) and
  `request_id`; a refused exchange raises it with `status`, `title` and `detail`. No call is retried.
- **MCP.** `agent.mcp_url` and `agent.auth` (an `httpx.Auth` that adds a fresh token for the gateway's origin
  and refuses any other) are there for MCP or HTTP clients that talk to the gateway directly.

## Secrets stay out of output

The enrollment secret, OIDC token, agent token, person token and the AWS secret key and session token are kept
in `locksmith.Secret` holders: `str`, `repr`, f-strings and logs show `<redacted>`, and they cannot be
pickled, copied or JSON-encoded. `creds.secret_access_key.reveal()` (or `credential_process_json()`) is the
deliberate way to get an AWS value out. Generated models hide their credential fields (`enrollment_secret`,
`access_token`, `token`, `value`, `password` and the like) from `repr`, and error messages carry only fixed
fields of the error body, with any value the client holds scrubbed out.

## Regenerate

The generated code lives in `src/locksmith/management` (from `spec/control-plane.json`) and
`src/locksmith/_gateway` (from `spec/gateway.json`, used for the agent client's grant types). Every file is
marked as generated; do not edit it by hand. After a spec sync:

```sh
cd python
uv run python scripts/generate.py           # runs openapi-python-client 0.29.1 through uvx
uv run python scripts/generate.py --check   # what CI runs: the committed code matches spec/
```

The spec needs no pre-processing. `scripts/generate.py` lists the few mechanical changes it makes to the
generator's output (Python 3.10 support and repr redaction).

## Test

```sh
cd python
uv sync
uv run pytest           # every fixtures/scenarios file, sync and async, plus the canary leak check
uv run ruff check . && uv run ruff format --check .
```

For each scenario the tests start `python3 ../fixtures/mock_server.py <scenario>`, run its flow and then
require `GET /__mock/verify` to report `ok`. The scenarios use the values in `fixtures/canary.json` as their
inputs, and each test fails if any of them shows up in an error, a `str`/`repr`/JSON form, a client or a log
line.

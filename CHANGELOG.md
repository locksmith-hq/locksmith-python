# Changelog

## Unreleased (0.1.0b1)

First version in its own repository, moved from `locksmith-sdks` with its history.

### Added

- `agent.kms`: encrypt, decrypt, re-encrypt, data keys, sign, verify and MACs with a KMS key the agent has a grant on.
- The management client covers the whole current API (324 operations).
- `gcp_credentials`: a short-lived Google Cloud access token for a bound service account.
- `approval_status`, `LocksmithError.approval_id` and `approval_url`: wait for a person to approve a call the gateway held, then make it
  again.
- `authenticate()` on both agent clients, to exchange the token up front.
- Async token callables for `AsyncAgentClient` and the management client's `_async` calls.
- `LocksmithError.reason`.
- `LocksmithError.detail` and the error's text say why the gateway refused a call, when it explains it.
- `Locksmith` signs in with an API key: pass it as `token`, or leave `token` out and set `LOCKSMITH_API_KEY`.

### Fixed

- A token's life is counted from `expires_in` on the local clock, so a wrong system clock no longer causes an exchange
  before every call or the use of a dead token.
- After the gateway refuses a token with 401, the next call exchanges again instead of failing until the token expires.
- A call makes at most one token exchange.
- Cancelling one task no longer cancels the token exchange that other tasks are waiting for.
- An empty token or enrollment secret is refused when the client is made.
- An unexpected success body raises `LocksmithError` instead of `KeyError` or `TypeError`.
- Paging raises an error when a server repeats a cursor, instead of looping forever.
- An id of `..` is refused. It used to be dropped from the URL, so the call reached another resource.
- Certificate chains, revocation lists and log exports come back as files instead of `None`.

### Changed

- The import name is `locksmith_sdk`: `locksmith` on PyPI belongs to another project.
- Every call times out after 30 seconds by default, and redirects are never followed.

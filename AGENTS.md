# Working in locksmith-python

- Read README.md first.
- `spec/control-plane.json` and `spec/gateway.json` come from the public `locksmith` repository. Update them with
  `python3 spec/sync.py --ref <commit>`, never by hand, then regenerate. CI compares them with the commit in `spec/SOURCE`.
- `fixtures/` and `spec/sensitive.json` are this repository's own copy. The other SDKs have the same files, and nothing
  keeps them equal: make a change to them in every SDK.
- Generated code is committed and marked as generated. Regenerate it with `uv run python scripts/generate.py` rather than editing it.
- Every behaviour of the agent client is covered by a scenario in `fixtures/scenarios`, shared with the SDKs in the
  other languages. A new behaviour starts there, then gets a test here. Run the tests with `uv run pytest`.
- CI fails when the tests run less than 85% of the code we write (the README says how to check). Test behaviour a caller can see,
  never a line for its own sake, and never lower the number.
- Aim for files under 500 lines; none may pass 1,000, tests included (`scripts/check-file-length.sh`, in CI; generated
  files do not count). Split a file by what its parts do, each with a name that says it.
- Tokens and secrets are never logged, printed, put in an error or exposed by a string or debug form. Use `Secret` and `repr=False`.
- Never add a call that returns a stored secret value.
- Nothing here publishes to a package registry.
- PR titles are Conventional Commits (`feat: ...`, `fix: ...`).

# Working in locksmith-python

- Read README.md first.
- `spec/` and `fixtures/` are copies: change them in `locksmith-sdks` and sync. CI compares them with
  `spec/SHARED.json`.
- Generated code is committed and marked as generated. Regenerate it with `uv run python scripts/generate.py` rather than editing it.
- Every behaviour of the agent client is covered by a scenario in `fixtures/scenarios`, shared with the SDKs in the
  other languages. A new behaviour starts there, then gets a test here. Run the tests with `uv run pytest`.
- CI fails when the tests run less than 85% of the code we write (the README says how to check). Test behaviour a caller can see,
  never a line for its own sake, and never lower the number.
- CI fails when the tests run less than 85% of the code we write (the README says how to check). Test behaviour a caller can see,
  never a line for its own sake, and never lower the number.
- Tokens and secrets are never logged, printed, put in an error or exposed by a string or debug form. Use `Secret` and `repr=False`.
- Never add a call that returns a stored secret value.
- Nothing here publishes to a package registry.
- PR titles are Conventional Commits (`feat: ...`, `fix: ...`).

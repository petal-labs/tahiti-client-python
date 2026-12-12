## Summary

<!-- Explain what changed, why it changed, and its effect on callers. -->

Closes #

## Verification

<!-- List the exact commands used to validate this change. -->

- [ ] `uv sync --frozen`
- [ ] `uv run ruff check src tests examples && uv run ruff format --check src tests examples`
- [ ] `uv run mypy src tests examples`
- [ ] `uv run pytest`
- [ ] `./tests/python_package_release_contract.sh`

## Checklist

- [ ] The change is focused and described clearly.
- [ ] New behavior and error paths are covered by tests (both sync and `asyncio` where applicable).
- [ ] `README.md` and `CHANGELOG.md` are updated where needed.
- [ ] Zero runtime dependencies remain in `pyproject.toml`.
- [ ] No TLS downgrade, ambient root fallback, `Any` escape hatch, or proxy/redirect/decompression behavior was introduced.
- [ ] No secrets, credentials, or sensitive data are included.
- [ ] Any breaking changes or compatibility notes are documented.

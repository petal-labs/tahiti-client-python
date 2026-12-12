# Contributing to Tahiti Python Client

Thank you for your interest in `tahiti-client-python` (`tahiti-client`). This guide explains how to set up your environment, make changes, and open a pull request.

## Code of Conduct

Follow the rules in [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) in all issues, pull requests, and discussions.

## Prerequisites

- **Python** — Supports Python `>= 3.12`. Use the default toolchain pinned in [`.python-version`](.python-version) (`3.14.10`, which links OpenSSL `>= 3.5` for native hybrid `X25519MLKEM768` testing).
- **uv** — Run `uv sync --frozen` to install the hash-pinned dev toolchain from [`uv.lock`](uv.lock).

## Workflow

1. Create a branch from an up-to-date `main`.
   - Issue work: `feature/issue-<number>-<short-slug>`
   - Bug fix: `fix/<short-slug>`
   - Documentation: `docs/<short-slug>`
2. Write failing tests first when fixing bugs or adding behavior, then make the smallest passing change.
3. Make small, focused commits with semantic messages, such as `feat(client): ...`, `fix(transport): ...`, or `docs(client): ...`.
4. Run all linting, strict typing, test, and wheel contract checks before pushing.
5. Open a pull request against `main` and wait for CI checks to pass on both Python 3.14 and Python 3.12.

## Security Coding Rules

Every pull request must follow these rules:

- **Zero runtime dependencies.** Keep `dependencies = []` in `pyproject.toml` and build the transport exclusively on the Python standard library (`ssl`, `socket`, `asyncio`).
- **Fail closed.** Reject non-HTTPS origins, missing or invalid CA roots, TLS versions below 1.3, `check_hostname = False`, `CERT_NONE`, unknown JSON fields, duplicate keys, `NaN`/`Infinity`, trailing bytes, compressed responses, redirects, ambiguous `Transfer-Encoding` + `Content-Length`, and oversized wire bodies.
- **Keep TLS 1.3 and hybrid PQC by default.** Never downgrade `minimum_version`/`maximum_version` below `ssl.TLSVersion.TLSv1_3` or call `set_ecdh_curve()`/`set_groups()` in the default `KeyExchangePolicy.HYBRID` mode.
- **Keep strict typing and PEP 561 cleanliness.** Maintain `mypy --strict` with `disallow_any_explicit = true` across `src/`, `tests/`, and `examples/`.
- **Do not log secrets or payloads.** Never expose private keys, certificates, URLs, headers, or untrusted request/response bodies in `TahitiClientError`, exception causes, logs, or telemetry.

## Checks

Run these commands from the repository root:

```sh
uv sync --frozen
uv run ruff check src tests examples
uv run ruff format --check src tests examples
uv run mypy src tests examples
uv run pytest
./tests/python_package_release_contract.sh
```

## Protocol Changes

The canonical Tahiti HTTP protocol lives in [`petal-labs/tahiti`](https://github.com/petal-labs/tahiti). Do not change `protocol/openapi.yaml` or `protocol/fixtures/` independently here; update them upstream in `petal-labs/tahiti` first, sync `protocol/`, update typed models and decoders in `src/tahiti_client/`, and verify all golden conformance fixtures pass across both `TahitiClient` and `AsyncTahitiClient`.

## License

By contributing to `tahiti-client-python`, you agree that your contributions are licensed under the MIT License in [`LICENSE`](LICENSE).

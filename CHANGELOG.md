# Changelog

All notable changes to `tahiti-client` will be documented in this file.

## [1.9.0] - 2026-12-12

### Added

- Initial versioned, strictly typed (`py.typed`, `mypy --strict`, zero `Any`) Python 3.12+ protocol client (`tahiti-client==1.9.0`) with zero runtime dependencies and both synchronous (`TahitiClient`) and `asyncio` (`AsyncTahitiClient`) APIs covering all 9 OpenAPI v1.9.0 operations (`create_sandbox`, `release_sandbox`, `exec`, `read_file`, `list_files`, `write_file`, `create_directory`, `get_lease`, `renew_lease`).
- Zero-dependency ADR-038 HTTPS/TLS 1.3 HTTP/1.1 transport built exclusively on the Python standard library (`ssl`, `socket`, `asyncio`):
  - HTTPS origin only, TLS 1.3 only, ALPN `http/1.1`, `Connection: close` (one isolated connection per call).
  - Hybrid post-quantum `X25519MLKEM768` key exchange by default on OpenSSL >= 3.5 (e.g. Python 3.14+), with explicit `KeyExchangePolicy.CLASSICAL` opt-out for legacy middleboxes.
  - Explicit caller-supplied CA roots (no OS trust store fallback), optional mTLS client identity (`ClientIdentity.from_pem` / `ClientIdentity.from_files`), no redirects, no ambient `HTTP_PROXY`/`HTTPS_PROXY`, no transparent decompression, and a 65,536-byte wire limit.
  - Immediate socket abort/close on `asyncio.CancelledError`, `cancel_event`, and per-call deadline expiry.
- Client-side request validation and strict RFC 8259 JSON decoding (rejecting duplicate keys, `NaN`/`Infinity`, BOM, invalid UTF-8, trailing bytes, unknown fields, and booleans disguised as integers), plus strict base64/SHA-256 helpers and redacted `TahitiClientError` exceptions.
- Full conformance test suite replaying all 53 shared golden HTTP fixtures against both sync and async clients, OpenAPI 1:1 parity test, PQC `X25519MLKEM768` wire-handshake and TLS 1.2 rejection tests, negative security tests, cancellation/timeout/concurrency tests, live-service integration test harness, and external wheel release contract (`tests/python_package_release_contract.sh`).

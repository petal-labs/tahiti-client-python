# Security Policy

Security is a primary goal of the Tahiti Python client (`tahiti-client`). This document explains how to report a vulnerability and summarizes the repository's security boundaries.

## Supported Versions

We provide security fixes for the latest release and the `main` branch.

| Version | Supported |
| --- | --- |
| `main` / latest `1.x` | Yes |
| Earlier snapshots | No |

## Reporting a Vulnerability

**Do not open a public GitHub issue for a security vulnerability.**

Report vulnerabilities privately through GitHub Security Advisories:

1. Open the **Security** tab in `petal-labs/tahiti-client-python`.
2. Select **Report a vulnerability**.
3. Describe the affected package version, Python/OpenSSL version, reproduction steps, and security impact.

For vulnerabilities in the Tahiti control-plane service, guest helper, or sandbox isolation rather than this Python client, report them through GitHub Security Advisories in [`petal-labs/tahiti`](https://github.com/petal-labs/tahiti/security/advisories/new).

Include a minimal proof of concept if you can. Do not test against systems you do not own.

## Response Process

- **Acknowledgment:** We aim to acknowledge your report within 3 business days.
- **Triage:** We confirm the issue, assess severity, and agree on a fix timeline with you.
- **Fix and disclosure:** We develop a fix in a private branch, publish a patched release, and credit you in the advisory if you wish.

## Security Invariants

`tahiti-client` enforces ADR-038 transport and protocol invariants fail-closed across both `TahitiClient` and `AsyncTahitiClient`:

- **Zero runtime dependencies:** Built exclusively on the Python standard library (`ssl`, `socket`, `asyncio`).
- **TLS 1.3 only with hybrid post-quantum key exchange:** Locks `minimum_version` and `maximum_version` to `ssl.TLSVersion.TLSv1_3` with ALPN `http/1.1`, defaults to `KeyExchangePolicy.HYBRID` (advertising hybrid `X25519MLKEM768` first on OpenSSL >= 3.5 without pinning classical-only curves), and provides an explicit `KeyExchangePolicy.CLASSICAL` opt-out for legacy middleboxes.
- **Explicit trust anchors and verified certificates:** Uses `ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)` with `verify_mode = CERT_REQUIRED`, `check_hostname = True`, and caller-supplied PEM CA roots only (never calling `load_default_certs()`), plus optional mTLS identity validated eagerly at construction time.
- **Isolated transport and strict closed-schema decoding:** One connection per call (`Connection: close`, no socket pooling), no redirects, no ambient `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`, no transparent decompression, 65,536-byte wire limit, strict RFC 8259 JSON parsing rejecting duplicate keys and `NaN`/`Infinity`, and redacted `TahitiClientError` exceptions with `__cause__` suppressed that never echo payloads, URLs, credentials, or raw socket/SSL errors.
- **Version fencing and immediate cancellation:** Data-plane and renewal responses negotiated below required minor versions fail closed with `ErrorKind.INCOMPATIBLE_VERSION`, and `asyncio.CancelledError`, `cancel_event`, and per-call `timeout` immediately abort/close sockets.

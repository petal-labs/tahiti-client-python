# Tahiti Python Client

Official versioned, strictly typed Python (`>= 3.12`) protocol client
(`tahiti-client`) for the [Tahiti](https://github.com/petal-labs/tahiti) agent
sandbox.

## Protocol Contract

- **Package version:** `1.9.0` (matches Tahiti protocol minor version)
- **Protocol version:** `1.9.0` (synced from `petal-labs/tahiti@d0a10de`)
- **OpenAPI specification:** [`protocol/openapi.yaml`](protocol/openapi.yaml)
- **Golden HTTP conformance fixtures:** `protocol/fixtures/http/*.json`
- **Runtime requirements:** Python `>= 3.12`, PEP 561 typed (`py.typed`), **zero runtime dependencies**.

## Security Invariants (ADR-038)

- **Synchronous and `asyncio` clients:** Both [`TahitiClient`](src/tahiti_client/client.py) and [`AsyncTahitiClient`](src/tahiti_client/client.py) share the same zero-dependency HTTP/1.1 + TLS 1.3 protocol core built exclusively on Python's standard library (`ssl`, `socket`, `asyncio`).
- **Strict TLS 1.3 & mTLS:** HTTPS origin only (`base_url` rejects `http://`, credentials, paths, queries, and fragments), TLS 1.3 only (`minimum_version = maximum_version = ssl.TLSVersion.TLSv1_3`), ALPN `http/1.1`, explicit caller-supplied CA roots (`ca_pem` / `ca_file`, never calling `load_default_certs()`), and optional mTLS client identity (`ClientIdentity.from_pem` / `ClientIdentity.from_files`).
- **Hybrid Post-Quantum Key Exchange (`X25519MLKEM768`):** `key_exchange` defaults to `KeyExchangePolicy.HYBRID` and never pins classical-only curves. When running on **OpenSSL >= 3.5** (`ssl.OPENSSL_VERSION_INFO >= (3, 5, 0)`, such as standalone Python 3.14 pinned in [`.python-version`](.python-version)), OpenSSL advertises hybrid `X25519MLKEM768` first with automatic fallback to classical curves against older servers. *(Note: system Python 3.12 builds on Debian 12 / Ubuntu 24.04 typically link OpenSSL 3.0 without native ML-KEM; run on Python linked against OpenSSL >= 3.5 for native post-quantum key exchange.)* Callers behind legacy middleboxes that drop larger hybrid `ClientHello` records may opt out explicitly with `key_exchange=KeyExchangePolicy.CLASSICAL`.
- **Isolated per-call connections:** Every call uses a fresh socket with `Connection: close` (no pooling), never follows redirects, never reads `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY`, rejects non-identity `Content-Encoding` (no transparent decompression), and enforces the 65,536-byte wire limit.
- **Strict validation & redacted errors:** Every outgoing request is validated before opening a socket (rejecting forged identity fields, invalid paths/identifiers, SHA-256 mismatches, and oversized payloads). Every incoming JSON response is parsed strictly under RFC 8259 (rejecting duplicate keys, `NaN`/`Infinity`, BOM, invalid UTF-8, trailing bytes, unknown fields, and booleans disguised as integers). All failures raise [`TahitiClientError`](src/tahiti_client/errors.py) carrying only a stable `ErrorKind` (plus HTTP `status` and `ErrorCode` for `ErrorKind.SERVER`) with `__cause__` suppressed and zero payloads, URLs, credentials, or raw socket/SSL text.
- **Immediate cancellation:** `asyncio` task cancellation (`asyncio.CancelledError`), `cancel_event` (`asyncio.Event` / `threading.Event`), and per-call `timeout` deadlines immediately abort/close the underlying socket so nothing outlives the caller.

## Installation

```sh
pip install tahiti-client
# or
uv add tahiti-client
```

## Usage

### Synchronous (`TahitiClient`)

```python
import time
from tahiti_client import (
    PROTOCOL_VERSION,
    ClientIdentity,
    ExecRequest,
    SandboxSpec,
    SandboxState,
    TahitiClient,
)

with TahitiClient(
    "https://tahiti.example.internal:8443",
    ca_file="/path/to/tahiti-ca.pem",
    identity=ClientIdentity.from_files("/path/to/client.crt", "/path/to/client.key"),
    timeout=60.0,
) as client:
    idempotency_key = "claim-demo-1"
    spec = SandboxSpec(
        version=PROTOCOL_VERSION,
        sandbox_id="demo-1",
        image="ghcr.io/petal-labs/tahiti-guest@sha256:...",
        scopes=["process.exec"],
    )

    claim = client.create_sandbox(idempotency_key, spec)
    while claim.state is SandboxState.PENDING:
        time.sleep(2.0)
        claim = client.create_sandbox(idempotency_key, spec)

    try:
        result = client.exec(
            claim.lease_id,
            ExecRequest(
                version=PROTOCOL_VERSION,
                sandbox_id=claim.sandbox_id,
                argv=["/bin/echo", "hello from tahiti"],
                timeout_ms=10_000,
                scopes=["process.exec"],
            ),
        )
        if result is not None:
            print(result.stdout_bytes().decode("utf-8"), end="")
    finally:
        client.release_sandbox(idempotency_key, claim.sandbox_id)
```

### Asynchronous (`AsyncTahitiClient`)

```python
import asyncio
from tahiti_client import AsyncTahitiClient, ClientIdentity, KeyExchangePolicy

async def main() -> None:
    async with AsyncTahitiClient(
        "https://tahiti.example.internal:8443",
        ca_file="/path/to/tahiti-ca.pem",
        identity=ClientIdentity.from_files("/path/to/client.crt", "/path/to/client.key"),
        # Use KeyExchangePolicy.CLASSICAL only behind legacy middleboxes:
        key_exchange=KeyExchangePolicy.HYBRID,
    ) as client:
        lease = await client.get_lease("lease_01", timeout=10.0)
        print(lease.sandbox_id, lease.expires_at_unix_ms)

asyncio.run(main())
```

A complete runnable example covering directory creation, SHA-256 file writes,
reads, listings, command execution, lease renewal, and cleanup lives in
[`examples/basic.py`](examples/basic.py):

```sh
TAHITI_URL=https://localhost:8443 \
TAHITI_CA_CERT=/path/to/ca.pem \
TAHITI_CLIENT_CERT=/path/to/client.crt \
TAHITI_CLIENT_KEY=/path/to/client.key \
TAHITI_IMAGE=ghcr.io/petal-labs/tahiti-guest@sha256:... \
  uv run python examples/basic.py
```

## Verification

```sh
uv sync --frozen
uv run ruff check src tests examples
uv run ruff format --check src tests examples
uv run mypy src tests examples
uv run pytest
./tests/python_package_release_contract.sh
```

## Contributing & Security

- See [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) for development setup and contribution guidelines.
- Report security vulnerabilities privately following [`SECURITY.md`](SECURITY.md).

## License

Licensed under the [MIT License](LICENSE).

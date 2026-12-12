#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR

WORKDIR="$(mktemp -d)"
cleanup() {
  rm -rf "${WORKDIR}"
}
trap cleanup EXIT

DIST_DIR="${WORKDIR}/dist"
CONSUMER_DIR="${WORKDIR}/consumer"
mkdir -p "${DIST_DIR}" "${CONSUMER_DIR}"

cd "${ROOT_DIR}"

# Build the wheel into an isolated temporary directory.
uv build --wheel --out-dir "${DIST_DIR}" >/dev/null
WHEEL_PATH="$(find "${DIST_DIR}" -maxdepth 1 -name 'tahiti_client-*.whl' | head -n 1)"
readonly WHEEL_PATH

if [[ -z "${WHEEL_PATH}" || ! -f "${WHEEL_PATH}" ]]; then
  printf 'Package release contract failed: no wheel produced in %s\n' "${DIST_DIR}" >&2
  exit 1
fi

PYTHON_BIN="${ROOT_DIR}/.venv/bin/python"
if [[ ! -x "${PYTHON_BIN}" ]]; then
  PYTHON_BIN="$(command -v python3)"
fi
readonly PYTHON_BIN

# Create an external virtualenv outside the repo and install ONLY the wheel (no editable/path override, no runtime deps).
uv venv --quiet --python "${PYTHON_BIN}" "${CONSUMER_DIR}/.venv"
uv pip install --quiet --python "${CONSUMER_DIR}/.venv/bin/python" --no-deps "${WHEEL_PATH}"

cat > "${CONSUMER_DIR}/consumer.py" <<'EOF'
from __future__ import annotations

import asyncio
import json
import socket
import ssl
import subprocess
import tempfile
import threading
from pathlib import Path

from tahiti_client import (
    OPERATIONS,
    PROTOCOL_MAJOR,
    PROTOCOL_MINOR,
    PROTOCOL_VERSION,
    AsyncTahitiClient,
    KeyExchangePolicy,
    Lease,
    TahitiClient,
    TahitiClientError,
    __version__,
    decode_exec_stdout,
    decode_file_read_data,
)

assert __version__ == "1.9.0"
assert PROTOCOL_MAJOR == 1
assert PROTOCOL_MINOR == 9
assert len(OPERATIONS) == 9


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="tahiti-py-consumer-") as tmp:
        base = Path(tmp)
        key_path = base / "key.pem"
        cert_path = base / "cert.pem"
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-384",
                "-keyout",
                str(key_path),
                "-out",
                str(cert_path),
                "-days",
                "1",
                "-nodes",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=DNS:localhost,IP:127.0.0.1",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        ctx.set_alpn_protocols(["http/1.1"])

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(8)
        port = int(srv.getsockname()[1])
        stop = threading.Event()
        srv.settimeout(0.1)

        payload = json.dumps(
            {
                "version": {"major": PROTOCOL_VERSION.major, "minor": PROTOCOL_VERSION.minor},
                "lease_id": "lease_pkg",
                "sandbox_id": "sbx_pkg",
                "expires_at_unix_ms": 1794787200000,
            },
            separators=(",", ":"),
        ).encode("utf-8")
        raw_resp = (
            b"HTTP/1.1 200 OK\r\n"
            b"Tahiti-Protocol-Version: 1.9\r\n"
            b"Content-Type: application/json\r\n"
            + f"Content-Length: {len(payload)}\r\n\r\n".encode("ascii")
            + payload
        )

        def serve() -> None:
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                try:
                    with ctx.wrap_socket(conn, server_side=True) as tls_conn:
                        tls_conn.recv(4096)
                        tls_conn.sendall(raw_resp)
                except OSError:
                    pass

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            url = f"https://localhost:{port}"
            ca_pem = cert_path.read_bytes()

            sync_client = TahitiClient(url, ca_pem=ca_pem, key_exchange=KeyExchangePolicy.HYBRID)
            lease_sync: Lease = sync_client.get_lease("lease_pkg")
            assert lease_sync.lease_id == "lease_pkg"

            async_client = AsyncTahitiClient(url, ca_file=cert_path)
            lease_async: Lease = asyncio.run(async_client.get_lease("lease_pkg"))
            assert lease_async.lease_id == "lease_pkg"
        finally:
            stop.set()
            srv.close()
            thread.join(timeout=2.0)

    _ = (TahitiClientError, decode_exec_stdout, decode_file_read_data)


if __name__ == "__main__":
    main()
EOF

# Run mypy --strict from the repo's locked toolchain against the external consumer's venv Python,
# proving PEP 561 py.typed declarations work from the installed wheel.
uv run --no-sync mypy --strict --python-executable "${CONSUMER_DIR}/.venv/bin/python" "${CONSUMER_DIR}/consumer.py"

# Execute the consumer strictly inside the isolated venv.
"${CONSUMER_DIR}/.venv/bin/python" "${CONSUMER_DIR}/consumer.py"

printf 'Python package release contract passed (%s)\n' "$(basename "${WHEEL_PATH}")"

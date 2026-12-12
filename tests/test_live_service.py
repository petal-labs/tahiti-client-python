"""Live-service integration test mirroring crates/tahiti-client/tests/live_service.rs.

Skipped automatically unless TAHITI_LIVE_URL is set.
Required env vars when enabled:
  - TAHITI_LIVE_URL
  - TAHITI_LIVE_CA_CERT
  - TAHITI_LIVE_CLIENT_CERT
  - TAHITI_LIVE_CLIENT_KEY
  - TAHITI_LIVE_IMAGE
"""

from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

from tahiti_client import (
    PROTOCOL_VERSION,
    ClientIdentity,
    DirectoryCreateRequest,
    ExecRequest,
    FileListRequest,
    FileReadRequest,
    FileWriteRequest,
    LeaseRenewRequest,
    SandboxSpec,
    SandboxState,
    TahitiClient,
    sha256_hex,
)

LIVE_URL = os.environ.get("TAHITI_LIVE_URL")


@pytest.mark.skipif(not LIVE_URL, reason="needs a deployed tahiti service (set TAHITI_LIVE_URL)")
def test_every_operation_against_live_service() -> None:
    assert LIVE_URL is not None
    ca_path = Path(os.environ["TAHITI_LIVE_CA_CERT"])
    cert_path = Path(os.environ["TAHITI_LIVE_CLIENT_CERT"])
    key_path = Path(os.environ["TAHITI_LIVE_CLIENT_KEY"])
    image = os.environ["TAHITI_LIVE_IMAGE"]
    sandbox_id = os.environ.get("TAHITI_LIVE_SANDBOX_ID", "py-live-test")
    idempotency_key = f"claim-{sandbox_id}-{int(time.time())}"

    client = TahitiClient(
        LIVE_URL,
        ca_file=ca_path,
        identity=ClientIdentity.from_files(cert_path, key_path),
        timeout=60.0,
    )
    spec = SandboxSpec(
        version=PROTOCOL_VERSION,
        sandbox_id=sandbox_id,
        image=image,
        scopes=["process.exec", "fs.read", "fs.write"],
    )

    claim = client.create_sandbox(idempotency_key, spec)
    try:
        while claim.state is SandboxState.PENDING:
            time.sleep(2.0)
            claim = client.create_sandbox(idempotency_key, spec)
        assert claim.state is SandboxState.READY

        lease_id = claim.lease_id
        fetched = client.get_lease(lease_id)
        assert fetched.lease_id == lease_id

        client.create_directory(
            lease_id,
            DirectoryCreateRequest(
                version=PROTOCOL_VERSION,
                sandbox_id=sandbox_id,
                path="live",
                parents=True,
                scopes=["fs.write"],
            ),
        )

        payload = b"hello from tahiti-client-python\n"
        written = client.write_file(
            lease_id,
            FileWriteRequest(
                version=PROTOCOL_VERSION,
                sandbox_id=sandbox_id,
                path="live/hello.txt",
                size=len(payload),
                sha256=sha256_hex(payload),
                overwrite=True,
                scopes=["fs.write"],
            ),
            payload,
        )
        assert written.size == len(payload)

        read_res = client.read_file(
            lease_id,
            FileReadRequest(
                version=PROTOCOL_VERSION,
                sandbox_id=sandbox_id,
                path="live/hello.txt",
                max_bytes=1024,
                scopes=["fs.read"],
            ),
        )
        assert read_res.data_bytes() == payload

        listing = client.list_files(
            lease_id,
            FileListRequest(
                version=PROTOCOL_VERSION,
                sandbox_id=sandbox_id,
                path="live",
                scopes=["fs.read"],
            ),
        )
        assert any(entry.name == "hello.txt" for entry in listing.entries)

        exec_res = client.exec(
            lease_id,
            ExecRequest(
                version=PROTOCOL_VERSION,
                sandbox_id=sandbox_id,
                argv=["/bin/cat", "hello.txt"],
                cwd="live",
                timeout_ms=10_000,
                scopes=["process.exec"],
            ),
        )
        if exec_res is not None:
            assert exec_res.stdout_bytes() == payload

        renewed = client.renew_lease(
            lease_id,
            LeaseRenewRequest(version=PROTOCOL_VERSION, sandbox_id=sandbox_id),
        )
        assert renewed.lease_id == lease_id
    finally:
        status = client.release_sandbox(idempotency_key, sandbox_id, timeout=30.0)
        assert status.state is SandboxState.STOPPED

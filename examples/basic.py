"""End-to-end example demonstrating ``tahiti-client`` against a Tahiti service.

Required environment variables:
  - TAHITI_URL: HTTPS origin of the Tahiti service (e.g. https://localhost:8443)
  - TAHITI_CA_CERT: path to the PEM CA bundle that issued the server certificate
  - TAHITI_CLIENT_CERT: path to the client mTLS certificate chain (PEM)
  - TAHITI_CLIENT_KEY: path to the client mTLS private key (PEM)
  - TAHITI_IMAGE: digest-pinned sandbox image (registry/repo@sha256:...)

Optional environment variables:
  - TAHITI_SANDBOX_ID: sandbox identifier (defaults to "example-sandbox")
  - TAHITI_KEY_EXCHANGE: set to "classical" behind legacy middleboxes that drop
    hybrid X25519MLKEM768 ClientHello records (defaults to "hybrid")

Run with:
  uv run python examples/basic.py
"""

from __future__ import annotations

import os
import time

from tahiti_client import (
    PROTOCOL_VERSION,
    ClientIdentity,
    DirectoryCreateRequest,
    ExecRequest,
    FileListRequest,
    FileReadRequest,
    FileWriteRequest,
    KeyExchangePolicy,
    LeaseRenewRequest,
    SandboxSpec,
    SandboxState,
    TahitiClient,
    sha256_hex,
)


def _required_env(name: str) -> str:
    value = os.environ.get(name, "")
    if not value:
        raise RuntimeError(f"Missing required environment variable {name}")
    return value


def main() -> None:
    base_url = _required_env("TAHITI_URL")
    ca_path = _required_env("TAHITI_CA_CERT")
    cert_path = _required_env("TAHITI_CLIENT_CERT")
    key_path = _required_env("TAHITI_CLIENT_KEY")
    image = _required_env("TAHITI_IMAGE")
    sandbox_id = os.environ.get("TAHITI_SANDBOX_ID") or "example-sandbox"
    key_exchange = (
        KeyExchangePolicy.CLASSICAL
        if os.environ.get("TAHITI_KEY_EXCHANGE") == "classical"
        else KeyExchangePolicy.HYBRID
    )

    # Build an mTLS TLS 1.3 client (hybrid X25519MLKEM768 by default on OpenSSL >= 3.5).
    with TahitiClient(
        base_url,
        ca_file=ca_path,
        identity=ClientIdentity.from_files(cert_path, key_path),
        key_exchange=key_exchange,
        timeout=60.0,
    ) as client:
        idempotency_key = f"claim-{sandbox_id}"
        spec = SandboxSpec(
            version=PROTOCOL_VERSION,
            sandbox_id=sandbox_id,
            image=image,
            scopes=["process.exec", "fs.read", "fs.write"],
        )

        # 1. Acquire a sandbox and replay with the same idempotency key until ready.
        claim = client.create_sandbox(idempotency_key, spec)
        while claim.state is SandboxState.PENDING:
            time.sleep(2.0)
            claim = client.create_sandbox(idempotency_key, spec)

        try:
            if claim.state is not SandboxState.READY:
                raise RuntimeError(f"Sandbox entered unexpected state: {claim.state.value}")
            lease_id = claim.lease_id
            print(f"sandbox {claim.sandbox_id} ready under lease {lease_id}")

            # 2. Create a directory and atomically write a file into /workspace.
            directory = "demo"
            client.create_directory(
                lease_id,
                DirectoryCreateRequest(
                    version=PROTOCOL_VERSION,
                    sandbox_id=sandbox_id,
                    path=directory,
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
                    path=f"{directory}/greeting.txt",
                    size=len(payload),
                    sha256=sha256_hex(payload),
                    overwrite=True,
                    scopes=["fs.write"],
                ),
                payload,
            )
            print(f"wrote {written.size} bytes (sha256={written.sha256})")

            # 3. Read the file back and list the directory.
            read_result = client.read_file(
                lease_id,
                FileReadRequest(
                    version=PROTOCOL_VERSION,
                    sandbox_id=sandbox_id,
                    path=f"{directory}/greeting.txt",
                    max_bytes=32_768,
                    scopes=["fs.read"],
                ),
            )
            print(f"read back: {read_result.data_bytes().decode('utf-8').rstrip()}")

            listing = client.list_files(
                lease_id,
                FileListRequest(
                    version=PROTOCOL_VERSION,
                    sandbox_id=sandbox_id,
                    path=directory,
                    scopes=["fs.read"],
                ),
            )
            print(f"entries in {directory}/: {len(listing.entries)}")

            # 4. Execute a command directly (no shell) and inspect bounded v1.9 output.
            exec_result = client.exec(
                lease_id,
                ExecRequest(
                    version=PROTOCOL_VERSION,
                    sandbox_id=sandbox_id,
                    argv=["/bin/cat", "greeting.txt"],
                    cwd=directory,
                    timeout_ms=10_000,
                    scopes=["process.exec"],
                ),
            )
            if exec_result is not None:
                stdout = exec_result.stdout_bytes().decode("utf-8", errors="replace").rstrip()
                stderr = exec_result.stderr_bytes().decode("utf-8", errors="replace").rstrip()
                exit_str = "-" if exec_result.exit_code is None else str(exec_result.exit_code)
                print(
                    f"exec {exec_result.termination.value} "
                    f"(exit={exit_str}, duration={exec_result.duration_ms}ms)"
                )
                print(f"stdout: {stdout}")
                if stderr:
                    print(f"stderr: {stderr}")
            else:
                print("exec accepted (server negotiated protocol 1.6-1.8)")

            # 5. Renew the active lease when running longer workloads.
            renewed = client.renew_lease(
                lease_id,
                LeaseRenewRequest(version=PROTOCOL_VERSION, sandbox_id=sandbox_id),
            )
            print(f"lease renewed until {renewed.expires_at_unix_ms}")
        finally:
            # Always release the sandbox on exit using the same idempotency key.
            status = client.release_sandbox(idempotency_key, sandbox_id, timeout=30.0)
            print(f"sandbox {status.sandbox_id} released ({status.state.value})")


if __name__ == "__main__":
    main()

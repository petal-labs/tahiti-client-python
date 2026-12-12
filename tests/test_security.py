"""Negative security tests: forged identity, strict JSON, framing, proxy ignore, redaction."""

from __future__ import annotations

import asyncio
import json
import ssl

import pytest

from tahiti_client import (
    MAX_MESSAGE_BYTES,
    PROTOCOL_VERSION,
    AsyncTahitiClient,
    ErrorKind,
    SandboxSpec,
    TahitiClient,
    TahitiClientError,
    decode_base64,
)
from tahiti_client.strict_json import parse_strict_json_bytes
from tests.support import RawTlsServer, RecordedRequest, build_raw_http_response, generate_test_pki


def _json_headers() -> dict[str, str]:
    return {
        "Tahiti-Protocol-Version": "1.9",
        "Content-Type": "application/json",
    }


def test_forged_identity_and_untyped_requests_rejected_before_connect() -> None:
    pki = generate_test_pki()
    server = RawTlsServer(pki, lambda _r, _c: build_raw_http_response(200, _json_headers(), b"{}"))
    try:
        client = TahitiClient(server.base_url, ca_pem=pki.ca_cert_pem)
        async_client = AsyncTahitiClient(server.base_url, ca_pem=pki.ca_cert_pem)

        class ForgedSpec(SandboxSpec):
            tenant_id: str = "forged-tenant"

        forged_dict: object = {
            "version": {"major": 1, "minor": 9},
            "sandbox_id": "sbx_1",
            "image": "img@sha256:abc",
            "scopes": ["process.exec"],
            "tenant_id": "evil-tenant",
        }
        forged_sub = ForgedSpec(
            version=PROTOCOL_VERSION,
            sandbox_id="sbx_1",
            image="img@sha256:abc",
            scopes=["process.exec"],
        )

        for bad_spec in (forged_dict, forged_sub):
            with pytest.raises(TahitiClientError) as exc_info:
                client.create_sandbox("idem-1", bad_spec)  # type: ignore[arg-type]
            assert exc_info.value.kind is ErrorKind.INVALID_REQUEST

            with pytest.raises(TahitiClientError) as exc_info:
                asyncio.run(async_client.create_sandbox("idem-1", bad_spec))  # type: ignore[arg-type]
            assert exc_info.value.kind is ErrorKind.INVALID_REQUEST

        # CR/LF header injection in idempotency key / lease id rejected before connect.
        with pytest.raises(TahitiClientError) as exc_info:
            client.get_lease("lease_1\r\nX-Tenant: evil")
        assert exc_info.value.kind is ErrorKind.INVALID_REQUEST

        assert server.connections == 0
    finally:
        server.close()
        pki.cleanup()


def test_strict_json_rejects_duplicates_nan_infinity_bom_trailing_and_depth() -> None:
    bad_payloads = [
        b'{"a":1,"a":2}',
        b'{"outer":{"k":1,"k":2}}',
        b'{"x":NaN}',
        b'{"x":Infinity}',
        b'{"x":-Infinity}',
        b'{"a":1} trailing',
        b'{"a":1}{"b":2}',
        b'\xef\xbb\xbf{"a":1}',
        b"\xff\xfe",
        b"",
        b"   ",
        b"[" * 40 + b"]" * 40,
    ]
    for raw in bad_payloads:
        with pytest.raises(TahitiClientError) as exc_info:
            parse_strict_json_bytes(raw)
        assert exc_info.value.kind is ErrorKind.MALFORMED_RESPONSE


def test_malformed_json_responses_over_wire() -> None:
    pki = generate_test_pki()
    payloads = [
        # Duplicate keys
        b'{"version":{"major":1,"minor":9},"lease_id":"l1","lease_id":"l2","sandbox_id":"s1","expires_at_unix_ms":100}',
        # NaN
        b'{"version":{"major":1,"minor":9},"lease_id":"l1","sandbox_id":"s1","expires_at_unix_ms":NaN}',
        # Boolean disguised as int
        b'{"version":{"major":1,"minor":9},"lease_id":"l1","sandbox_id":"s1","expires_at_unix_ms":true}',
        # Trailing garbage
        b'{"version":{"major":1,"minor":9},"lease_id":"l1","sandbox_id":"s1","expires_at_unix_ms":100}garbage',
    ]
    idx = 0

    def handler(_req: RecordedRequest, _conn: ssl.SSLSocket) -> bytes:
        nonlocal idx
        body = payloads[idx % len(payloads)]
        idx += 1
        return build_raw_http_response(200, _json_headers(), body)

    server = RawTlsServer(pki, handler)
    try:
        client = TahitiClient(server.base_url, ca_pem=pki.ca_cert_pem)
        for _ in payloads:
            with pytest.raises(TahitiClientError) as exc_info:
                client.get_lease("l1")
            assert exc_info.value.kind is ErrorKind.MALFORMED_RESPONSE
    finally:
        server.close()
        pki.cleanup()


def test_compression_redirects_smuggling_and_oversized_chunked_rejected() -> None:
    pki = generate_test_pki()
    valid_lease = json.dumps(
        {
            "version": {"major": 1, "minor": 9},
            "lease_id": "lease_1",
            "sandbox_id": "sbx_1",
            "expires_at_unix_ms": 1794787200000,
        },
        separators=(",", ":"),
    ).encode("utf-8")

    big_chunk = b"a" * (MAX_MESSAGE_BYTES + 10)
    chunked_oversized = (
        b"HTTP/1.1 200 OK\r\n"
        b"Tahiti-Protocol-Version: 1.9\r\n"
        b"Content-Type: application/json\r\n"
        b"Transfer-Encoding: chunked\r\n\r\n"
        + f"{len(big_chunk):x}\r\n".encode("ascii")
        + big_chunk
        + b"\r\n0\r\n\r\n"
    )

    cases: list[tuple[bytes, ErrorKind]] = [
        # Compressed response rejected (no transparent decompression)
        (
            build_raw_http_response(
                200, {**_json_headers(), "Content-Encoding": "gzip"}, valid_lease
            ),
            ErrorKind.MALFORMED_RESPONSE,
        ),
        # Redirect never followed
        (
            build_raw_http_response(
                302,
                {
                    "Location": "https://evil.example/steal",
                    "Tahiti-Protocol-Version": "1.9",
                },
                b"",
            ),
            ErrorKind.MALFORMED_RESPONSE,
        ),
        # Both Transfer-Encoding and Content-Length (smuggling defense)
        (
            b"HTTP/1.1 200 OK\r\n"
            b"Tahiti-Protocol-Version: 1.9\r\n"
            b"Content-Type: application/json\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"Content-Length: 5\r\n\r\n0\r\n\r\n",
            ErrorKind.MALFORMED_RESPONSE,
        ),
        # Oversized chunked wire body
        (chunked_oversized, ErrorKind.RESPONSE_TOO_LARGE),
        # Oversized Content-Length
        (
            b"HTTP/1.1 200 OK\r\n"
            b"Tahiti-Protocol-Version: 1.9\r\n"
            b"Content-Type: application/json\r\n"
            + f"Content-Length: {MAX_MESSAGE_BYTES + 1}\r\n\r\n".encode("ascii"),
            ErrorKind.RESPONSE_TOO_LARGE,
        ),
    ]
    current = 0

    def handler(_req: RecordedRequest, _conn: ssl.SSLSocket) -> bytes:
        return cases[current][0]

    server = RawTlsServer(pki, handler)
    try:
        sync_client = TahitiClient(server.base_url, ca_pem=pki.ca_cert_pem)
        async_client = AsyncTahitiClient(server.base_url, ca_pem=pki.ca_cert_pem)

        for i, (_, expected_kind) in enumerate(cases):
            current = i
            with pytest.raises(TahitiClientError) as exc_info:
                sync_client.get_lease("lease_1")
            assert exc_info.value.kind is expected_kind

            with pytest.raises(TahitiClientError) as exc_info:
                asyncio.run(async_client.get_lease("lease_1"))
            assert exc_info.value.kind is expected_kind
    finally:
        server.close()
        pki.cleanup()


def test_ambient_proxy_env_vars_are_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    pki = generate_test_pki()
    body = json.dumps(
        {
            "version": {"major": 1, "minor": 9},
            "lease_id": "lease_direct",
            "sandbox_id": "sbx_direct",
            "expires_at_unix_ms": 1794787200000,
        },
        separators=(",", ":"),
    ).encode("utf-8")
    server = RawTlsServer(pki, lambda _r, _c: build_raw_http_response(200, _json_headers(), body))
    try:
        monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
        monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1")
        monkeypatch.setenv("ALL_PROXY", "http://127.0.0.1:1")
        monkeypatch.setenv("http_proxy", "http://127.0.0.1:1")
        monkeypatch.setenv("https_proxy", "http://127.0.0.1:1")

        sync_client = TahitiClient(server.base_url, ca_pem=pki.ca_cert_pem)
        assert sync_client.get_lease("lease_direct").lease_id == "lease_direct"

        async_client = AsyncTahitiClient(server.base_url, ca_pem=pki.ca_cert_pem)
        assert asyncio.run(async_client.get_lease("lease_direct")).lease_id == "lease_direct"
    finally:
        server.close()
        pki.cleanup()


def test_redacted_errors_never_leak_sensitive_data() -> None:
    pki = generate_test_pki()
    secret_marker = "SECRET-TOKEN-9f86d081884c7d65"
    err_body = json.dumps(
        {
            "version": {"major": 1, "minor": 9},
            "code": "forbidden",
            "message": f"denied for {secret_marker}",
        },
        separators=(",", ":"),
    ).encode("utf-8")
    server = RawTlsServer(
        pki,
        lambda _r, _c: build_raw_http_response(403, {"Content-Type": "application/json"}, err_body),
    )
    try:
        client = TahitiClient(server.base_url, ca_pem=pki.ca_cert_pem)
        with pytest.raises(TahitiClientError) as exc_info:
            client.get_lease("lease_1")
        err = exc_info.value
        assert err.kind is ErrorKind.SERVER
        assert err.status == 403
        assert secret_marker not in str(err)
        assert secret_marker not in repr(err)
        assert "localhost" not in str(err)
        assert "localhost" not in repr(err)
        assert err.__cause__ is None
    finally:
        server.close()
        pki.cleanup()


def test_decode_base64_strict_checks() -> None:
    assert decode_base64("aGVsbG8=", 16) == b"hello"
    assert decode_base64("", 0) == b""
    for bad in ("not-base64!", "aGVsbG8", "aGVs\nbG8=", "AAAB=="):
        with pytest.raises(TahitiClientError) as exc_info:
            decode_base64(bad, 64)
        assert exc_info.value.kind is ErrorKind.INVALID_REQUEST
    with pytest.raises(TahitiClientError) as exc_info:
        decode_base64("aGVsbG8=", 4)
    assert exc_info.value.kind is ErrorKind.INVALID_REQUEST

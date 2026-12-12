"""TLS 1.3, post-quantum X25519MLKEM768, classical opt-out, mTLS, and constructor tests."""

from __future__ import annotations

import asyncio
import json
import math
import ssl

import pytest

from tahiti_client import (
    PROTOCOL_VERSION,
    AsyncTahitiClient,
    ClientIdentity,
    ErrorKind,
    KeyExchangePolicy,
    TahitiClient,
    TahitiClientError,
)
from tests.support import (
    GROUP_X25519,
    GROUP_X25519MLKEM768,
    TLS_VERSION_1_3,
    HandshakeSpyProxy,
    RawTlsServer,
    RecordedRequest,
    build_raw_http_response,
    generate_test_pki,
)


def _lease_response(_req: RecordedRequest, _conn: ssl.SSLSocket) -> bytes:
    body = json.dumps(
        {
            "version": {"major": PROTOCOL_VERSION.major, "minor": PROTOCOL_VERSION.minor},
            "lease_id": "lease_tls",
            "sandbox_id": "sbx_tls",
            "expires_at_unix_ms": 1794787200000,
        },
        separators=(",", ":"),
    ).encode("utf-8")
    return build_raw_http_response(
        200,
        {
            "Tahiti-Protocol-Version": "1.9",
            "Content-Type": "application/json",
        },
        body,
    )


def test_constructor_rejects_invalid_origins_and_config() -> None:
    pki = generate_test_pki()
    try:
        bad_urls = [
            "",
            "http://localhost:8443",
            "https://user:pass@localhost:8443",
            "https://localhost:8443/v1",
            "https://localhost:8443?foo=bar",
            "https://localhost:8443#frag",
            " https://localhost:8443",
            "https://localhost:8443\r\n",
            "https://localhost:99999",
            "ftp://localhost:8443",
        ]
        for url in bad_urls:
            with pytest.raises(TahitiClientError) as exc_info:
                TahitiClient(url, ca_pem=pki.ca_cert_pem)
            assert exc_info.value.kind is ErrorKind.INVALID_REQUEST

        # Missing CA roots (never fall back to OS CA store).
        with pytest.raises(TahitiClientError) as exc_info:
            TahitiClient("https://localhost:8443")
        assert exc_info.value.kind is ErrorKind.INVALID_REQUEST

        # Garbage CA PEM.
        with pytest.raises(TahitiClientError) as exc_info:
            TahitiClient("https://localhost:8443", ca_pem=b"not a pem cert")
        assert exc_info.value.kind is ErrorKind.INVALID_REQUEST

        # Invalid key_exchange policy.
        with pytest.raises(TahitiClientError) as exc_info:
            TahitiClient("https://localhost:8443", ca_pem=pki.ca_cert_pem, key_exchange="rsa")
        assert exc_info.value.kind is ErrorKind.INVALID_REQUEST

        # Invalid timeouts (non-positive, NaN, inf, bool).
        for bad_timeout in (0.0, -1.0, math.nan, math.inf, True):
            with pytest.raises(TahitiClientError) as exc_info:
                TahitiClient(
                    "https://localhost:8443",
                    ca_pem=pki.ca_cert_pem,
                    timeout=bad_timeout,
                )
            assert exc_info.value.kind is ErrorKind.INVALID_REQUEST

        # Partial / invalid ClientIdentity.
        with pytest.raises(TahitiClientError) as exc_info:
            TahitiClient(
                "https://localhost:8443",
                ca_pem=pki.ca_cert_pem,
                identity=ClientIdentity(cert_pem=pki.client_cert_pem),
            )
        assert exc_info.value.kind is ErrorKind.INVALID_REQUEST

        with pytest.raises(TahitiClientError) as exc_info:
            TahitiClient(
                "https://localhost:8443",
                ca_pem=pki.ca_cert_pem,
                identity=ClientIdentity.from_pem(pki.client_cert_pem, b"invalid key"),
            )
        assert exc_info.value.kind is ErrorKind.INVALID_REQUEST
    finally:
        pki.cleanup()


def test_pqc_hybrid_default_and_classical_opt_out() -> None:
    pki = generate_test_pki()
    server = RawTlsServer(pki, _lease_response, require_client_cert=True)
    proxy = HandshakeSpyProxy(server.port)
    try:
        identity = ClientIdentity.from_pem(pki.client_cert_pem, pki.client_key_pem)

        # 1. Default HYBRID policy (sync + async)
        sync_hybrid = TahitiClient(proxy.base_url, ca_pem=pki.ca_cert_pem, identity=identity)
        lease = sync_hybrid.get_lease("lease_tls")
        assert lease.lease_id == "lease_tls"

        async_hybrid = AsyncTahitiClient(
            proxy.base_url,
            ca_file=pki.ca_cert_path,
            identity=ClientIdentity.from_files(pki.client_cert_path, pki.client_key_path),
        )
        lease_async = asyncio.run(async_hybrid.get_lease("lease_tls"))
        assert lease_async.lease_id == "lease_tls"

        assert len(server.requests) == 2
        for rec in server.requests:
            assert rec.tls_version == "TLSv1.3"
            assert rec.alpn == "http/1.1"

        assert len(proxy.captures) >= 2
        for cap in proxy.captures[:2]:
            assert cap.client_supported_versions == [TLS_VERSION_1_3]
            assert cap.client_alpn == ["http/1.1"]
            if ssl.OPENSSL_VERSION_INFO >= (3, 5, 0):
                assert GROUP_X25519MLKEM768 in cap.client_supported_groups
                assert GROUP_X25519MLKEM768 in cap.client_key_share_groups
                assert cap.server_selected_group == GROUP_X25519MLKEM768

        # 2. Explicit CLASSICAL opt-out omits X25519MLKEM768 even on OpenSSL >= 3.5
        proxy.captures.clear()
        classical = TahitiClient(
            proxy.base_url,
            ca_pem=pki.ca_cert_pem,
            identity=identity,
            key_exchange=KeyExchangePolicy.CLASSICAL,
        )
        assert classical.get_lease("lease_tls").lease_id == "lease_tls"
        assert len(proxy.captures) == 1
        cap_cls = proxy.captures[0]
        assert cap_cls.client_supported_versions == [TLS_VERSION_1_3]
        assert GROUP_X25519MLKEM768 not in cap_cls.client_supported_groups
        assert GROUP_X25519MLKEM768 not in cap_cls.client_key_share_groups
        assert cap_cls.server_selected_group == GROUP_X25519
    finally:
        proxy.close()
        server.close()
        pki.cleanup()


def test_hybrid_falls_back_to_classical_server() -> None:
    pki = generate_test_pki()
    server = RawTlsServer(pki, _lease_response, ecdh_curve="X25519")
    proxy = HandshakeSpyProxy(server.port)
    try:
        client = TahitiClient(proxy.base_url, ca_pem=pki.ca_cert_pem)
        lease = client.get_lease("lease_tls")
        assert lease.lease_id == "lease_tls"
        assert len(proxy.captures) == 1
        assert proxy.captures[0].server_selected_group == GROUP_X25519
    finally:
        proxy.close()
        server.close()
        pki.cleanup()


def test_tls12_only_server_rejected() -> None:
    pki = generate_test_pki()
    server = RawTlsServer(
        pki,
        _lease_response,
        min_version=ssl.TLSVersion.TLSv1_2,
        max_version=ssl.TLSVersion.TLSv1_2,
    )
    try:
        for policy in (KeyExchangePolicy.HYBRID, KeyExchangePolicy.CLASSICAL):
            sync_client = TahitiClient(server.base_url, ca_pem=pki.ca_cert_pem, key_exchange=policy)
            with pytest.raises(TahitiClientError) as exc_info:
                sync_client.get_lease("lease_tls")
            assert exc_info.value.kind is ErrorKind.TRANSPORT

            async_client = AsyncTahitiClient(
                server.base_url, ca_pem=pki.ca_cert_pem, key_exchange=policy
            )
            with pytest.raises(TahitiClientError) as exc_info:
                asyncio.run(async_client.get_lease("lease_tls"))
            assert exc_info.value.kind is ErrorKind.TRANSPORT
    finally:
        server.close()
        pki.cleanup()


def test_mtls_rejects_anonymous_caller_and_untrusted_server_rejected() -> None:
    pki = generate_test_pki()
    mtls_server = RawTlsServer(pki, _lease_response, require_client_cert=True)
    untrusted_server = RawTlsServer(pki, _lease_response, untrusted=True)
    try:
        anon = TahitiClient(mtls_server.base_url, ca_pem=pki.ca_cert_pem)
        with pytest.raises(TahitiClientError) as exc_info:
            anon.get_lease("lease_tls")
        assert exc_info.value.kind is ErrorKind.TRANSPORT

        # Untrusted server rejected without consulting OS roots.
        client_untrusted = TahitiClient(untrusted_server.base_url, ca_pem=pki.ca_cert_pem)
        with pytest.raises(TahitiClientError) as exc_info:
            client_untrusted.get_lease("lease_tls")
        assert exc_info.value.kind is ErrorKind.TRANSPORT
        assert "localhost" not in str(exc_info.value)
        assert exc_info.value.__cause__ is None
    finally:
        mtls_server.close()
        untrusted_server.close()
        pki.cleanup()

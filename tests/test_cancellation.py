"""Cancellation, timeout, immediate socket close, and concurrency isolation tests."""

from __future__ import annotations

import asyncio
import json
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from tahiti_client import (
    PROTOCOL_VERSION,
    AsyncTahitiClient,
    ErrorKind,
    TahitiClient,
    TahitiClientError,
)
from tests.support import (
    RawTlsServer,
    RecordedRequest,
    TestPki,
    build_raw_http_response,
    generate_test_pki,
)


def _make_hanging_server(
    pki_closed_event: threading.Event,
    request_arrived: threading.Event,
) -> tuple[RawTlsServer, TestPki]:
    pki = generate_test_pki()

    def handler(_req: RecordedRequest, conn: ssl.SSLSocket) -> bytes | None:
        request_arrived.set()
        conn.settimeout(5.0)
        try:
            # Wait for client to close/abort socket without sending a response.
            data = conn.recv(1024)
            if not data:
                pki_closed_event.set()
        except OSError:
            pki_closed_event.set()
        return None

    server = RawTlsServer(pki, handler)
    return server, pki


def test_asyncio_task_cancellation_closes_socket_immediately() -> None:
    closed = threading.Event()
    arrived = threading.Event()
    server, pki = _make_hanging_server(closed, arrived)
    try:

        async def run() -> None:
            client = AsyncTahitiClient(server.base_url, ca_pem=pki.ca_cert_pem, timeout=10.0)
            task = asyncio.create_task(client.get_lease("lease_cancel"))
            while not arrived.is_set():
                await asyncio.sleep(0.01)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task

        start = time.monotonic()
        asyncio.run(run())
        assert closed.wait(timeout=1.5), "server did not observe socket close after cancel"
        assert time.monotonic() - start < 2.0
    finally:
        server.close()
        pki.cleanup()


def test_async_and_sync_cancel_event() -> None:
    closed_async = threading.Event()
    arrived_async = threading.Event()
    server, pki = _make_hanging_server(closed_async, arrived_async)
    try:
        # Already-set async cancel_event opens zero connections.
        async def run_already_set() -> None:
            ev = asyncio.Event()
            ev.set()
            client = AsyncTahitiClient(server.base_url, ca_pem=pki.ca_cert_pem)
            with pytest.raises(TahitiClientError) as exc_info:
                await client.get_lease("lease_1", cancel_event=ev)
            assert exc_info.value.kind is ErrorKind.CANCELLED

        asyncio.run(run_already_set())
        assert server.connections == 0

        # Mid-flight async cancel_event aborts socket immediately.
        async def run_midflight() -> None:
            ev = asyncio.Event()
            client = AsyncTahitiClient(server.base_url, ca_pem=pki.ca_cert_pem, timeout=10.0)

            async def trigger() -> None:
                while not arrived_async.is_set():
                    await asyncio.sleep(0.01)
                ev.set()

            trigger_task = asyncio.create_task(trigger())
            with pytest.raises(TahitiClientError) as exc_info:
                await client.get_lease("lease_1", cancel_event=ev)
            await trigger_task
            assert exc_info.value.kind is ErrorKind.CANCELLED

        asyncio.run(run_midflight())
        assert closed_async.wait(timeout=1.5)

        # Sync already-set cancel_event opens zero extra connections.
        before = server.connections
        sync_ev = threading.Event()
        sync_ev.set()
        sync_client = TahitiClient(server.base_url, ca_pem=pki.ca_cert_pem)
        with pytest.raises(TahitiClientError) as exc_info:
            sync_client.get_lease("lease_1", cancel_event=sync_ev)
        assert exc_info.value.kind is ErrorKind.CANCELLED
        assert server.connections == before

        # Sync mid-flight cancel_event closes socket immediately.
        closed_async.clear()
        arrived_async.clear()
        live_ev = threading.Event()

        def set_later() -> None:
            arrived_async.wait(timeout=2.0)
            live_ev.set()

        t = threading.Thread(target=set_later, daemon=True)
        t.start()
        with pytest.raises(TahitiClientError) as exc_info:
            sync_client.get_lease("lease_1", timeout=10.0, cancel_event=live_ev)
        assert exc_info.value.kind is ErrorKind.CANCELLED
        assert closed_async.wait(timeout=1.5)
        t.join(timeout=1.0)
    finally:
        server.close()
        pki.cleanup()


def test_per_call_timeout_closes_socket_immediately() -> None:
    closed = threading.Event()
    arrived = threading.Event()
    server, pki = _make_hanging_server(closed, arrived)
    try:
        # Sync timeout
        sync_client = TahitiClient(server.base_url, ca_pem=pki.ca_cert_pem)
        start = time.monotonic()
        with pytest.raises(TahitiClientError) as exc_info:
            sync_client.get_lease("lease_to", timeout=0.15)
        assert exc_info.value.kind is ErrorKind.TIMEOUT
        assert closed.wait(timeout=1.5)
        assert time.monotonic() - start < 2.0

        # Async timeout
        closed.clear()
        arrived.clear()
        async_client = AsyncTahitiClient(server.base_url, ca_pem=pki.ca_cert_pem)
        start = time.monotonic()
        with pytest.raises(TahitiClientError) as exc_info:
            asyncio.run(async_client.get_lease("lease_to", timeout=0.15))
        assert exc_info.value.kind is ErrorKind.TIMEOUT
        assert closed.wait(timeout=1.5)
        assert time.monotonic() - start < 2.0
    finally:
        server.close()
        pki.cleanup()


def test_concurrent_calls_use_isolated_connections_without_crosstalk() -> None:
    pki = generate_test_pki()

    def handler(req: RecordedRequest, _conn: ssl.SSLSocket) -> bytes:
        lease_id = req.path.rsplit("/", 1)[-1]
        body = json.dumps(
            {
                "version": {"major": PROTOCOL_VERSION.major, "minor": PROTOCOL_VERSION.minor},
                "lease_id": lease_id,
                "sandbox_id": f"sbx_{lease_id}",
                "expires_at_unix_ms": 1794787200000,
            },
            separators=(",", ":"),
        ).encode("utf-8")
        return build_raw_http_response(
            200,
            {"Tahiti-Protocol-Version": "1.9", "Content-Type": "application/json"},
            body,
        )

    server = RawTlsServer(pki, handler)
    try:
        n = 16

        # 16 concurrent asyncio calls
        async def run_async() -> list[str]:
            async with AsyncTahitiClient(server.base_url, ca_pem=pki.ca_cert_pem) as client:
                results = await asyncio.gather(
                    *(client.get_lease(f"lease_a_{i}") for i in range(n))
                )
                return [r.lease_id for r in results]

        async_ids = asyncio.run(run_async())
        assert async_ids == [f"lease_a_{i}" for i in range(n)]
        assert server.connections == n

        # 16 concurrent sync thread calls
        with (
            TahitiClient(server.base_url, ca_pem=pki.ca_cert_pem) as client,
            ThreadPoolExecutor(max_workers=n) as pool,
        ):
            sync_results = list(
                pool.map(lambda i: client.get_lease(f"lease_s_{i}").lease_id, range(n))
            )
        assert sync_results == [f"lease_s_{i}" for i in range(n)]
        assert server.connections == 2 * n
    finally:
        server.close()
        pki.cleanup()

"""Synchronous and asyncio Tahiti protocol clients (v1.9.0)."""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Sequence
from pathlib import Path
from types import TracebackType
from typing import Self

from tahiti_client.errors import ErrorKind, TahitiClientError
from tahiti_client.models import (
    DEFAULT_TIMEOUT_SECONDS,
    ClientIdentity,
    DirectoryCreateRequest,
    DirectoryCreateResult,
    ExecRequest,
    ExecResult,
    FileListing,
    FileListRequest,
    FileReadRequest,
    FileReadResult,
    FileWriteRequest,
    FileWriteResult,
    KeyExchangePolicy,
    Lease,
    LeaseRenewRequest,
    PemInput,
    SandboxClaim,
    SandboxSpec,
    SandboxStatus,
)
from tahiti_client.transport import (
    ExchangeRequest,
    ExecExpectation,
    JsonExpectation,
    TransportConfig,
    async_execute_exchange,
    build_transport_config,
    sync_execute_exchange,
)
from tahiti_client.validate import (
    decode_directory_create_result,
    decode_exec_result,
    decode_file_listing,
    decode_file_read_result,
    decode_file_write_result,
    decode_lease,
    decode_sandbox_claim,
    decode_sandbox_status,
    encode_directory_create_request,
    encode_exec_request,
    encode_file_list_request,
    encode_file_read_request,
    encode_file_write_header,
    encode_lease_renew_request,
    encode_sandbox_spec,
    is_valid_idempotency_key,
    is_valid_identifier,
)


def _prepare_create_sandbox(
    idempotency_key: str,
    spec: SandboxSpec,
    timeout: float | None,
) -> ExchangeRequest:
    if not is_valid_idempotency_key(idempotency_key):
        raise TahitiClientError.invalid_request()
    body = encode_sandbox_spec(spec)
    return ExchangeRequest(
        method="POST",
        path="/v1/sandboxes",
        headers={
            "Content-Type": "application/json",
            "Idempotency-Key": idempotency_key,
        },
        body=body,
        expect=JsonExpectation(kind="json", status=200, min_minor=0),
        timeout=timeout,
    )


def _prepare_release_sandbox(
    idempotency_key: str,
    sandbox_id: str,
    timeout: float | None,
) -> ExchangeRequest:
    if not is_valid_idempotency_key(idempotency_key) or not is_valid_identifier(sandbox_id):
        raise TahitiClientError.invalid_request()
    return ExchangeRequest(
        method="POST",
        path=f"/v1/sandboxes/{sandbox_id}/release",
        headers={"Idempotency-Key": idempotency_key},
        body=b"",
        expect=JsonExpectation(kind="json", status=200, min_minor=0),
        timeout=timeout,
    )


def _prepare_exec(
    lease_id: str,
    request: ExecRequest,
    timeout: float | None,
) -> ExchangeRequest:
    if not is_valid_identifier(lease_id):
        raise TahitiClientError.invalid_request()
    body = encode_exec_request(request)
    return ExchangeRequest(
        method="POST",
        path="/v1/exec",
        headers={
            "Content-Type": "application/json",
            "Tahiti-Lease-Id": lease_id,
        },
        body=body,
        expect=ExecExpectation(kind="exec_result_or_accepted", min_minor=6, result_minor=9),
        timeout=timeout,
    )


def _prepare_read_file(
    lease_id: str,
    request: FileReadRequest,
    timeout: float | None,
) -> ExchangeRequest:
    if not is_valid_identifier(lease_id):
        raise TahitiClientError.invalid_request()
    body = encode_file_read_request(request)
    return ExchangeRequest(
        method="POST",
        path="/v1/files/read",
        headers={
            "Content-Type": "application/json",
            "Tahiti-Lease-Id": lease_id,
        },
        body=body,
        expect=JsonExpectation(kind="json", status=200, min_minor=6),
        timeout=timeout,
    )


def _prepare_list_files(
    lease_id: str,
    request: FileListRequest,
    timeout: float | None,
) -> ExchangeRequest:
    if not is_valid_identifier(lease_id):
        raise TahitiClientError.invalid_request()
    body = encode_file_list_request(request)
    return ExchangeRequest(
        method="POST",
        path="/v1/files/list",
        headers={
            "Content-Type": "application/json",
            "Tahiti-Lease-Id": lease_id,
        },
        body=body,
        expect=JsonExpectation(kind="json", status=200, min_minor=6),
        timeout=timeout,
    )


def _prepare_write_file(
    lease_id: str,
    request: FileWriteRequest,
    content: bytes | bytearray | memoryview,
    timeout: float | None,
) -> ExchangeRequest:
    if not is_valid_identifier(lease_id):
        raise TahitiClientError.invalid_request()
    header_json, raw_body = encode_file_write_header(request, content)
    return ExchangeRequest(
        method="POST",
        path="/v1/files/write",
        headers={
            "Content-Type": "application/octet-stream",
            "Tahiti-Lease-Id": lease_id,
            "Tahiti-File-Write": header_json,
        },
        body=raw_body,
        expect=JsonExpectation(kind="json", status=200, min_minor=6),
        timeout=timeout,
    )


def _prepare_create_directory(
    lease_id: str,
    request: DirectoryCreateRequest,
    timeout: float | None,
) -> ExchangeRequest:
    if not is_valid_identifier(lease_id):
        raise TahitiClientError.invalid_request()
    body = encode_directory_create_request(request)
    return ExchangeRequest(
        method="POST",
        path="/v1/files/mkdir",
        headers={
            "Content-Type": "application/json",
            "Tahiti-Lease-Id": lease_id,
        },
        body=body,
        expect=JsonExpectation(kind="json", status=200, min_minor=6),
        timeout=timeout,
    )


def _prepare_get_lease(lease_id: str, timeout: float | None) -> ExchangeRequest:
    if not is_valid_identifier(lease_id):
        raise TahitiClientError.invalid_request()
    return ExchangeRequest(
        method="GET",
        path=f"/v1/leases/{lease_id}",
        headers={},
        body=b"",
        expect=JsonExpectation(kind="json", status=200, min_minor=0),
        timeout=timeout,
    )


def _prepare_renew_lease(
    lease_id: str,
    request: LeaseRenewRequest,
    timeout: float | None,
) -> ExchangeRequest:
    if not is_valid_identifier(lease_id):
        raise TahitiClientError.invalid_request()
    body = encode_lease_renew_request(request)
    return ExchangeRequest(
        method="POST",
        path=f"/v1/leases/{lease_id}/renew",
        headers={"Content-Type": "application/json"},
        body=body,
        expect=JsonExpectation(kind="json", status=200, min_minor=7),
        timeout=timeout,
    )


class TahitiClient:
    """Synchronous versioned client for the Tahiti Sandbox Protocol (v1.9.0).

    Every call opens an isolated TLS 1.3 HTTP/1.1 connection (``Connection: close``)
    verified strictly against caller-supplied CA roots with optional mutual TLS.
    """

    __slots__ = ("_config",)

    def __init__(
        self,
        base_url: str,
        *,
        ca_pem: PemInput | Sequence[PemInput] | None = None,
        ca_file: str | Path | None = None,
        identity: ClientIdentity | None = None,
        key_exchange: KeyExchangePolicy | str = KeyExchangePolicy.HYBRID,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
    ) -> None:
        self._config: TransportConfig = build_transport_config(
            base_url=base_url,
            ca_pem=ca_pem,
            ca_file=ca_file,
            identity=identity,
            key_exchange=key_exchange,
            timeout=timeout,
        )

    def close(self) -> None:
        """No-op because every call closes its own isolated connection."""

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    def create_sandbox(
        self,
        idempotency_key: str,
        spec: SandboxSpec,
        *,
        timeout: float | None = None,
        cancel_event: threading.Event | None = None,
    ) -> SandboxClaim:
        req = _prepare_create_sandbox(idempotency_key, spec, timeout)
        res = sync_execute_exchange(self._config, req, cancel_event=cancel_event)
        if res.json is None:
            raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
        return decode_sandbox_claim(res.json)

    def release_sandbox(
        self,
        idempotency_key: str,
        sandbox_id: str,
        *,
        timeout: float | None = None,
        cancel_event: threading.Event | None = None,
    ) -> SandboxStatus:
        req = _prepare_release_sandbox(idempotency_key, sandbox_id, timeout)
        res = sync_execute_exchange(self._config, req, cancel_event=cancel_event)
        if res.json is None:
            raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
        return decode_sandbox_status(res.json)

    def exec(
        self,
        lease_id: str,
        request: ExecRequest,
        *,
        timeout: float | None = None,
        cancel_event: threading.Event | None = None,
    ) -> ExecResult | None:
        req = _prepare_exec(lease_id, request, timeout)
        res = sync_execute_exchange(self._config, req, cancel_event=cancel_event)
        if res.status == 202:
            return None
        if res.json is None:
            raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
        return decode_exec_result(res.json)

    def read_file(
        self,
        lease_id: str,
        request: FileReadRequest,
        *,
        timeout: float | None = None,
        cancel_event: threading.Event | None = None,
    ) -> FileReadResult:
        req = _prepare_read_file(lease_id, request, timeout)
        res = sync_execute_exchange(self._config, req, cancel_event=cancel_event)
        if res.json is None:
            raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
        return decode_file_read_result(res.json)

    def list_files(
        self,
        lease_id: str,
        request: FileListRequest,
        *,
        timeout: float | None = None,
        cancel_event: threading.Event | None = None,
    ) -> FileListing:
        req = _prepare_list_files(lease_id, request, timeout)
        res = sync_execute_exchange(self._config, req, cancel_event=cancel_event)
        if res.json is None:
            raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
        return decode_file_listing(res.json)

    def write_file(
        self,
        lease_id: str,
        request: FileWriteRequest,
        content: bytes | bytearray | memoryview,
        *,
        timeout: float | None = None,
        cancel_event: threading.Event | None = None,
    ) -> FileWriteResult:
        req = _prepare_write_file(lease_id, request, content, timeout)
        res = sync_execute_exchange(self._config, req, cancel_event=cancel_event)
        if res.json is None:
            raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
        return decode_file_write_result(res.json)

    def create_directory(
        self,
        lease_id: str,
        request: DirectoryCreateRequest,
        *,
        timeout: float | None = None,
        cancel_event: threading.Event | None = None,
    ) -> DirectoryCreateResult:
        req = _prepare_create_directory(lease_id, request, timeout)
        res = sync_execute_exchange(self._config, req, cancel_event=cancel_event)
        if res.json is None:
            raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
        return decode_directory_create_result(res.json)

    def get_lease(
        self,
        lease_id: str,
        *,
        timeout: float | None = None,
        cancel_event: threading.Event | None = None,
    ) -> Lease:
        req = _prepare_get_lease(lease_id, timeout)
        res = sync_execute_exchange(self._config, req, cancel_event=cancel_event)
        if res.json is None:
            raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
        return decode_lease(res.json)

    def renew_lease(
        self,
        lease_id: str,
        request: LeaseRenewRequest,
        *,
        timeout: float | None = None,
        cancel_event: threading.Event | None = None,
    ) -> Lease:
        req = _prepare_renew_lease(lease_id, request, timeout)
        res = sync_execute_exchange(self._config, req, cancel_event=cancel_event)
        if res.json is None:
            raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
        return decode_lease(res.json)


class AsyncTahitiClient:
    """Asynchronous (``asyncio``) versioned client for the Tahiti Sandbox Protocol (v1.9.0).

    Every call opens an isolated TLS 1.3 HTTP/1.1 connection (``Connection: close``)
    and immediately aborts the transport upon task cancellation, ``cancel_event``,
    or per-call deadline expiry.
    """

    __slots__ = ("_config",)

    def __init__(
        self,
        base_url: str,
        *,
        ca_pem: PemInput | Sequence[PemInput] | None = None,
        ca_file: str | Path | None = None,
        identity: ClientIdentity | None = None,
        key_exchange: KeyExchangePolicy | str = KeyExchangePolicy.HYBRID,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
    ) -> None:
        self._config: TransportConfig = build_transport_config(
            base_url=base_url,
            ca_pem=ca_pem,
            ca_file=ca_file,
            identity=identity,
            key_exchange=key_exchange,
            timeout=timeout,
        )

    async def aclose(self) -> None:
        """No-op because every call closes its own isolated connection."""

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def create_sandbox(
        self,
        idempotency_key: str,
        spec: SandboxSpec,
        *,
        timeout: float | None = None,
        cancel_event: asyncio.Event | None = None,
    ) -> SandboxClaim:
        req = _prepare_create_sandbox(idempotency_key, spec, timeout)
        res = await async_execute_exchange(self._config, req, cancel_event=cancel_event)
        if res.json is None:
            raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
        return decode_sandbox_claim(res.json)

    async def release_sandbox(
        self,
        idempotency_key: str,
        sandbox_id: str,
        *,
        timeout: float | None = None,
        cancel_event: asyncio.Event | None = None,
    ) -> SandboxStatus:
        req = _prepare_release_sandbox(idempotency_key, sandbox_id, timeout)
        res = await async_execute_exchange(self._config, req, cancel_event=cancel_event)
        if res.json is None:
            raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
        return decode_sandbox_status(res.json)

    async def exec(
        self,
        lease_id: str,
        request: ExecRequest,
        *,
        timeout: float | None = None,
        cancel_event: asyncio.Event | None = None,
    ) -> ExecResult | None:
        req = _prepare_exec(lease_id, request, timeout)
        res = await async_execute_exchange(self._config, req, cancel_event=cancel_event)
        if res.status == 202:
            return None
        if res.json is None:
            raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
        return decode_exec_result(res.json)

    async def read_file(
        self,
        lease_id: str,
        request: FileReadRequest,
        *,
        timeout: float | None = None,
        cancel_event: asyncio.Event | None = None,
    ) -> FileReadResult:
        req = _prepare_read_file(lease_id, request, timeout)
        res = await async_execute_exchange(self._config, req, cancel_event=cancel_event)
        if res.json is None:
            raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
        return decode_file_read_result(res.json)

    async def list_files(
        self,
        lease_id: str,
        request: FileListRequest,
        *,
        timeout: float | None = None,
        cancel_event: asyncio.Event | None = None,
    ) -> FileListing:
        req = _prepare_list_files(lease_id, request, timeout)
        res = await async_execute_exchange(self._config, req, cancel_event=cancel_event)
        if res.json is None:
            raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
        return decode_file_listing(res.json)

    async def write_file(
        self,
        lease_id: str,
        request: FileWriteRequest,
        content: bytes | bytearray | memoryview,
        *,
        timeout: float | None = None,
        cancel_event: asyncio.Event | None = None,
    ) -> FileWriteResult:
        req = _prepare_write_file(lease_id, request, content, timeout)
        res = await async_execute_exchange(self._config, req, cancel_event=cancel_event)
        if res.json is None:
            raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
        return decode_file_write_result(res.json)

    async def create_directory(
        self,
        lease_id: str,
        request: DirectoryCreateRequest,
        *,
        timeout: float | None = None,
        cancel_event: asyncio.Event | None = None,
    ) -> DirectoryCreateResult:
        req = _prepare_create_directory(lease_id, request, timeout)
        res = await async_execute_exchange(self._config, req, cancel_event=cancel_event)
        if res.json is None:
            raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
        return decode_directory_create_result(res.json)

    async def get_lease(
        self,
        lease_id: str,
        *,
        timeout: float | None = None,
        cancel_event: asyncio.Event | None = None,
    ) -> Lease:
        req = _prepare_get_lease(lease_id, timeout)
        res = await async_execute_exchange(self._config, req, cancel_event=cancel_event)
        if res.json is None:
            raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
        return decode_lease(res.json)

    async def renew_lease(
        self,
        lease_id: str,
        request: LeaseRenewRequest,
        *,
        timeout: float | None = None,
        cancel_event: asyncio.Event | None = None,
    ) -> Lease:
        req = _prepare_renew_lease(lease_id, request, timeout)
        res = await async_execute_exchange(self._config, req, cancel_event=cancel_event)
        if res.json is None:
            raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
        return decode_lease(res.json)

"""Zero-dependency ADR-038 HTTPS/TLS 1.3 HTTP/1.1 transport for sync and asyncio clients."""

from __future__ import annotations

import asyncio
import contextlib
import math
import os
import re
import socket
import ssl
import tempfile
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal
from urllib.parse import urlsplit

from tahiti_client.errors import ErrorKind, TahitiClientError
from tahiti_client.models import (
    DEFAULT_TIMEOUT_SECONDS,
    MAX_MESSAGE_BYTES,
    PROTOCOL_MAJOR,
    PROTOCOL_MINOR,
    ClientIdentity,
    KeyExchangePolicy,
    PemInput,
)
from tahiti_client.strict_json import StrictJsonValue, parse_strict_json_bytes
from tahiti_client.validate import decode_error_envelope

_VERSION_HEADER_VALUE: Final[str] = f"{PROTOCOL_MAJOR}.{PROTOCOL_MINOR}"
_PEM_CERT_BLOCK_RE: Final[re.Pattern[str]] = re.compile(
    r"-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----"
)
_STATUS_LINE_RE: Final[re.Pattern[bytes]] = re.compile(rb"^HTTP/1\.[01] ([0-9]{3})(?: [^\r\n]*)?$")
_HEADER_NAME_RE: Final[re.Pattern[bytes]] = re.compile(rb"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_UINT_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9]+$")
_ALLOWED_OUTGOING_HEADERS: Final[frozenset[str]] = frozenset(
    {
        "Content-Type",
        "Idempotency-Key",
        "Tahiti-Lease-Id",
        "Tahiti-File-Write",
    }
)
_MAX_HEADER_BYTES: Final[int] = 16_384
_MAX_CHUNK_LINE_BYTES: Final[int] = 1_024
_READ_CHUNK_BYTES: Final[int] = 8_192
_SYNC_CANCEL_POLL_SECONDS: Final[float] = 0.05


@dataclass(frozen=True, slots=True)
class ParsedEndpoint:
    host: str
    port: int
    authority: str


@dataclass(frozen=True, slots=True)
class TransportConfig:
    endpoint: ParsedEndpoint
    ssl_context: ssl.SSLContext
    key_exchange: KeyExchangePolicy
    default_timeout: float


@dataclass(frozen=True, slots=True)
class JsonExpectation:
    kind: Literal["json"]
    status: int
    min_minor: int


@dataclass(frozen=True, slots=True)
class ExecExpectation:
    kind: Literal["exec_result_or_accepted"]
    min_minor: int
    result_minor: int


type ResponseExpectation = JsonExpectation | ExecExpectation


@dataclass(frozen=True, slots=True)
class ExchangeRequest:
    method: Literal["GET", "POST"]
    path: str
    headers: Mapping[str, str]
    body: bytes
    expect: ResponseExpectation
    timeout: float | None = None


@dataclass(frozen=True, slots=True)
class RawHttpResponse:
    status: int
    headers: dict[str, list[str]]
    body: bytes


@dataclass(frozen=True, slots=True)
class ExchangeResponse:
    status: int
    json: StrictJsonValue | None


def validate_timeout(timeout: float) -> float:
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, int | float)
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise TahitiClientError.invalid_request()
    return float(timeout)


def parse_endpoint(base_url: str) -> ParsedEndpoint:
    """Validate and parse an HTTPS-only origin with no credentials, path, query, or fragment."""
    if not isinstance(base_url, str) or not base_url or base_url != base_url.strip():
        raise TahitiClientError.invalid_request()
    for ch in base_url:
        code = ord(ch)
        if code <= 0x20 or code >= 0x7F:
            raise TahitiClientError.invalid_request()
    if not base_url.startswith("https://"):
        raise TahitiClientError.invalid_request()
    if "?" in base_url or "#" in base_url:
        raise TahitiClientError.invalid_request()

    after_scheme = base_url[len("https://") :]
    slash_idx = after_scheme.find("/")
    if slash_idx != -1 and slash_idx != len(after_scheme) - 1:
        raise TahitiClientError.invalid_request()
    raw_authority = after_scheme if slash_idx == -1 else after_scheme[:slash_idx]
    if not raw_authority or "@" in raw_authority:
        raise TahitiClientError.invalid_request()

    try:
        parsed = urlsplit(base_url)
        port = parsed.port if parsed.port is not None else 443
    except ValueError:
        raise TahitiClientError.invalid_request() from None

    if (
        parsed.scheme != "https"
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in ("", "/")
        or parsed.query != ""
        or parsed.fragment != ""
        or not parsed.hostname
        or not (1 <= port <= 65_535)
    ):
        raise TahitiClientError.invalid_request()

    host = parsed.hostname
    authority = parsed.netloc
    return ParsedEndpoint(host=host, port=port, authority=authority)


def _decode_pem_text(pem: PemInput) -> str:
    if isinstance(pem, str):
        text = pem
    elif isinstance(pem, bytes | bytearray | memoryview):
        try:
            text = bytes(pem).decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            raise TahitiClientError.invalid_request() from None
    else:
        raise TahitiClientError.invalid_request()
    if not text.strip():
        raise TahitiClientError.invalid_request()
    return text


def _collect_ca_pem(
    ca_pem: PemInput | Sequence[PemInput] | None,
    ca_file: str | Path | None,
) -> str:
    parts: list[str] = []
    if ca_pem is not None:
        if isinstance(ca_pem, str | bytes | bytearray | memoryview):
            parts.append(_decode_pem_text(bytes(ca_pem) if not isinstance(ca_pem, str) else ca_pem))
        elif isinstance(ca_pem, Sequence):
            if not ca_pem:
                raise TahitiClientError.invalid_request()
            for item in ca_pem:
                if not isinstance(item, str | bytes | bytearray | memoryview):
                    raise TahitiClientError.invalid_request()
                parts.append(_decode_pem_text(bytes(item) if not isinstance(item, str) else item))
        else:
            raise TahitiClientError.invalid_request()

    if ca_file is not None:
        if not isinstance(ca_file, str | Path):
            raise TahitiClientError.invalid_request()
        try:
            file_bytes = Path(ca_file).read_bytes()
        except OSError:
            raise TahitiClientError.invalid_request() from None
        parts.append(_decode_pem_text(file_bytes))

    if not parts:
        raise TahitiClientError.invalid_request()

    combined = "\n".join(parts)
    if not _PEM_CERT_BLOCK_RE.search(combined):
        raise TahitiClientError.invalid_request()
    return combined


def _load_identity(ctx: ssl.SSLContext, identity: ClientIdentity) -> None:
    if type(identity) is not ClientIdentity:
        raise TahitiClientError.invalid_request()
    has_pem = identity.cert_pem is not None or identity.key_pem is not None
    has_files = identity.cert_file is not None or identity.key_file is not None
    if has_pem == has_files:
        raise TahitiClientError.invalid_request()

    if has_files:
        if identity.cert_file is None or identity.key_file is None:
            raise TahitiClientError.invalid_request()
        try:
            ctx.load_cert_chain(
                certfile=str(identity.cert_file),
                keyfile=str(identity.key_file),
            )
        except (OSError, ssl.SSLError, ValueError):
            raise TahitiClientError.invalid_request() from None
        return

    if identity.cert_pem is None or identity.key_pem is None:
        raise TahitiClientError.invalid_request()
    cert_text = _decode_pem_text(identity.cert_pem)
    key_text = _decode_pem_text(identity.key_pem)
    if not _PEM_CERT_BLOCK_RE.search(cert_text):
        raise TahitiClientError.invalid_request()

    # CPython's SSLContext.load_cert_chain only accepts file paths; stage PEMs in a
    # private 0700 temp directory with 0600 files and remove immediately after loading.
    try:
        with tempfile.TemporaryDirectory(prefix="tahiti-mtls-") as tmpdir:
            os.chmod(tmpdir, 0o700)
            cert_path = os.path.join(tmpdir, "cert.pem")
            key_path = os.path.join(tmpdir, "key.pem")
            cert_fd = os.open(cert_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.write(cert_fd, cert_text.encode("utf-8"))
            finally:
                os.close(cert_fd)
            key_fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.write(key_fd, key_text.encode("utf-8"))
            finally:
                os.close(key_fd)
            ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
    except (OSError, ssl.SSLError, ValueError):
        raise TahitiClientError.invalid_request() from None


def _normalize_key_exchange(policy: KeyExchangePolicy | str) -> KeyExchangePolicy:
    if isinstance(policy, KeyExchangePolicy):
        return policy
    if type(policy) is str:
        try:
            return KeyExchangePolicy(policy)
        except ValueError:
            pass
    raise TahitiClientError.invalid_request()


def build_transport_config(
    *,
    base_url: str,
    ca_pem: PemInput | Sequence[PemInput] | None = None,
    ca_file: str | Path | None = None,
    identity: ClientIdentity | None = None,
    key_exchange: KeyExchangePolicy | str = KeyExchangePolicy.HYBRID,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> TransportConfig:
    """Validate client configuration eagerly and build a locked-down TLS 1.3 SSLContext."""
    endpoint = parse_endpoint(base_url)
    ca_text = _collect_ca_pem(ca_pem, ca_file)
    kx = _normalize_key_exchange(key_exchange)
    default_timeout = validate_timeout(timeout)

    # SSLContext(PROTOCOL_TLS_CLIENT) enforces verify_mode=CERT_REQUIRED and
    # check_hostname=True WITHOUT loading any OS/ambient default CA certificates.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(["http/1.1"])

    try:
        ctx.load_verify_locations(cadata=ca_text)
    except (OSError, ssl.SSLError, ValueError):
        raise TahitiClientError.invalid_request() from None

    stats = ctx.cert_store_stats()
    if stats.get("x509_ca", 0) + stats.get("x509", 0) < 1:
        raise TahitiClientError.invalid_request()

    if identity is not None:
        _load_identity(ctx, identity)

    if kx is KeyExchangePolicy.CLASSICAL:
        # Explicit opt-out for legacy middleboxes that drop larger hybrid ClientHellos.
        # In HYBRID mode (default), never call set_ecdh_curve() or set_groups() so
        # OpenSSL >= 3.5 advertises X25519MLKEM768 first.
        set_groups = getattr(ctx, "set_groups", None)
        try:
            if callable(set_groups):
                set_groups("X25519:P-256:P-384")
            else:
                ctx.set_ecdh_curve("X25519")
        except (ssl.SSLError, ValueError):
            raise TahitiClientError.invalid_request() from None

    return TransportConfig(
        endpoint=endpoint,
        ssl_context=ctx,
        key_exchange=kx,
        default_timeout=default_timeout,
    )


def _serialize_http11_request(config: TransportConfig, request: ExchangeRequest) -> bytes:
    if "\r" in request.path or "\n" in request.path or "\x00" in request.path:
        raise TahitiClientError.invalid_request()
    lines = [
        f"{request.method} {request.path} HTTP/1.1",
        f"Host: {config.endpoint.authority}",
        "Connection: close",
        f"Tahiti-Protocol-Version: {_VERSION_HEADER_VALUE}",
    ]
    for name, value in request.headers.items():
        if name not in _ALLOWED_OUTGOING_HEADERS:
            raise TahitiClientError.invalid_request()
        if "\r" in value or "\n" in value or "\x00" in value:
            raise TahitiClientError.invalid_request()
        lines.append(f"{name}: {value}")
    if request.method == "POST":
        lines.append(f"Content-Length: {len(request.body)}")
    head = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")
    if request.body:
        return head + request.body
    return head


def _parse_response_head(head_bytes: bytes) -> tuple[int, dict[str, list[str]]]:
    lines = head_bytes.split(b"\r\n")
    if not lines:
        raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
    status_match = _STATUS_LINE_RE.fullmatch(lines[0])
    if status_match is None:
        raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
    status = int(status_match.group(1))
    if status < 200 or status > 599:
        raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)

    headers: dict[str, list[str]] = {}
    for line in lines[1:]:
        colon = line.find(b":")
        if colon <= 0:
            raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
        raw_name = line[:colon]
        if _HEADER_NAME_RE.fullmatch(raw_name) is None:
            raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
        name = raw_name.decode("ascii").lower()
        try:
            value = line[colon + 1 :].decode("latin-1").strip(" \t")
        except UnicodeDecodeError:
            raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE) from None
        headers.setdefault(name, []).append(value)
    return status, headers


def _check_headers_and_framing(
    status: int,
    headers: Mapping[str, list[str]],
) -> tuple[Literal["fixed", "chunked", "eof"], int]:
    # Reject any non-identity Content-Encoding (no transparent decompression).
    for encoding_header in headers.get("content-encoding", ()):
        for token in encoding_header.split(","):
            normalized = token.strip().lower()
            if normalized and normalized != "identity":
                raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)

    te_values = headers.get("transfer-encoding", [])
    cl_values = headers.get("content-length", [])

    # Reject ambiguous framing (RFC 9112 smuggling defense).
    if te_values and cl_values:
        raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)

    if te_values:
        tokens = [
            tok.strip().lower() for header in te_values for tok in header.split(",") if tok.strip()
        ]
        if tokens != ["chunked"]:
            raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
        return ("chunked", 0)

    if cl_values:
        parsed_lengths: set[int] = set()
        for raw_cl in cl_values:
            if not _UINT_RE.fullmatch(raw_cl):
                raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
            parsed_lengths.add(int(raw_cl))
        if len(parsed_lengths) != 1:
            raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
        length = next(iter(parsed_lengths))
        if length > MAX_MESSAGE_BYTES:
            raise TahitiClientError.of(ErrorKind.RESPONSE_TOO_LARGE)
        return ("fixed", length)

    if status in (204, 304):
        return ("fixed", 0)
    return ("eof", 0)


class _SyncBufferedReader:
    """Deadline- and cancel-aware buffered reader over a blocking SSLSocket."""

    __slots__ = ("_buf", "_cancel_event", "_deadline", "_sock")

    def __init__(
        self,
        sock: ssl.SSLSocket,
        deadline: float,
        cancel_event: threading.Event | None,
    ) -> None:
        self._sock = sock
        self._deadline = deadline
        self._cancel_event = cancel_event
        self._buf = bytearray()

    def _read_more(self, limit: int = _READ_CHUNK_BYTES) -> bytes:
        while True:
            if self._cancel_event is not None and self._cancel_event.is_set():
                raise TahitiClientError.of(ErrorKind.CANCELLED)
            remaining = self._deadline - time.monotonic()
            if remaining <= 0:
                raise TahitiClientError.of(ErrorKind.TIMEOUT)
            step = (
                min(remaining, _SYNC_CANCEL_POLL_SECONDS)
                if self._cancel_event is not None
                else remaining
            )
            self._sock.settimeout(step)
            try:
                return self._sock.recv(limit)
            except TimeoutError:
                if self._cancel_event is not None and self._cancel_event.is_set():
                    raise TahitiClientError.of(ErrorKind.CANCELLED) from None
                if time.monotonic() >= self._deadline:
                    raise TahitiClientError.of(ErrorKind.TIMEOUT) from None
            except OSError:
                if self._cancel_event is not None and self._cancel_event.is_set():
                    raise TahitiClientError.of(ErrorKind.CANCELLED) from None
                raise TahitiClientError.of(ErrorKind.TRANSPORT) from None

    def read_until(self, delimiter: bytes, max_bytes: int) -> bytes:
        while True:
            idx = self._buf.find(delimiter)
            if idx != -1:
                if idx > max_bytes:
                    raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
                out = bytes(self._buf[:idx])
                del self._buf[: idx + len(delimiter)]
                return out
            if len(self._buf) > max_bytes + len(delimiter):
                raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
            chunk = self._read_more()
            if not chunk:
                raise TahitiClientError.of(ErrorKind.TRANSPORT)
            self._buf.extend(chunk)

    def read_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self._read_more(max(_READ_CHUNK_BYTES, n - len(self._buf)))
            if not chunk:
                raise TahitiClientError.of(ErrorKind.TRANSPORT)
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def read_until_eof_bounded(self, max_bytes: int) -> bytes:
        while True:
            if len(self._buf) > max_bytes:
                raise TahitiClientError.of(ErrorKind.RESPONSE_TOO_LARGE)
            chunk = self._read_more()
            if not chunk:
                return bytes(self._buf)
            self._buf.extend(chunk)

    def read_chunked_bounded(self, max_bytes: int) -> bytes:
        body = bytearray()
        wire_bytes = 0
        while True:
            size_line = self.read_until(b"\r\n", _MAX_CHUNK_LINE_BYTES)
            wire_bytes += len(size_line) + 2
            semi = size_line.find(b";")
            size_token = (size_line if semi == -1 else size_line[:semi]).strip()
            if not size_token or not all(c in b"0123456789abcdefABCDEF" for c in size_token):
                raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
            chunk_size = int(size_token, 16)
            if chunk_size == 0:
                # Drain optional trailer lines until terminating CRLF.
                while True:
                    trailer = self.read_until(b"\r\n", _MAX_CHUNK_LINE_BYTES)
                    if not trailer:
                        return bytes(body)
            if len(body) + chunk_size > max_bytes or wire_bytes + chunk_size > max_bytes:
                raise TahitiClientError.of(ErrorKind.RESPONSE_TOO_LARGE)
            data = self.read_exact(chunk_size)
            crlf = self.read_exact(2)
            if crlf != b"\r\n":
                raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
            wire_bytes += chunk_size + 2
            body.extend(data)


def _sync_send_all(
    sock: ssl.SSLSocket,
    data: bytes,
    deadline: float,
    cancel_event: threading.Event | None,
) -> None:
    view = memoryview(data)
    sent = 0
    total = len(data)
    while sent < total:
        if cancel_event is not None and cancel_event.is_set():
            raise TahitiClientError.of(ErrorKind.CANCELLED)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TahitiClientError.of(ErrorKind.TIMEOUT)
        step = min(remaining, _SYNC_CANCEL_POLL_SECONDS) if cancel_event is not None else remaining
        sock.settimeout(step)
        try:
            written = sock.send(view[sent:])
        except TimeoutError:
            if cancel_event is not None and cancel_event.is_set():
                raise TahitiClientError.of(ErrorKind.CANCELLED) from None
            if time.monotonic() >= deadline:
                raise TahitiClientError.of(ErrorKind.TIMEOUT) from None
            continue
        except OSError:
            if cancel_event is not None and cancel_event.is_set():
                raise TahitiClientError.of(ErrorKind.CANCELLED) from None
            raise TahitiClientError.of(ErrorKind.TRANSPORT) from None
        if written <= 0:
            raise TahitiClientError.of(ErrorKind.TRANSPORT)
        sent += written


def sync_execute_exchange(
    config: TransportConfig,
    request: ExchangeRequest,
    *,
    cancel_event: threading.Event | None = None,
) -> ExchangeResponse:
    """Execute one isolated synchronous HTTPS/TLS 1.3 HTTP/1.1 exchange."""
    if cancel_event is not None and cancel_event.is_set():
        raise TahitiClientError.of(ErrorKind.CANCELLED)
    timeout = (
        config.default_timeout if request.timeout is None else validate_timeout(request.timeout)
    )
    deadline = time.monotonic() + timeout
    wire_req = _serialize_http11_request(config, request)

    raw_sock: socket.socket | None = None
    tls_sock: ssl.SSLSocket | None = None
    try:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TahitiClientError.of(ErrorKind.TIMEOUT)
        try:
            raw_sock = socket.create_connection(
                (config.endpoint.host, config.endpoint.port),
                timeout=remaining,
            )
            raw_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TahitiClientError.of(ErrorKind.TIMEOUT)
            raw_sock.settimeout(remaining)
            tls_sock = config.ssl_context.wrap_socket(
                raw_sock,
                server_hostname=config.endpoint.host,
            )
        except TahitiClientError:
            raise
        except TimeoutError:
            raise TahitiClientError.of(ErrorKind.TIMEOUT) from None
        except OSError:
            raise TahitiClientError.of(ErrorKind.TRANSPORT) from None

        if tls_sock.version() != "TLSv1.3":
            raise TahitiClientError.of(ErrorKind.TRANSPORT)
        alpn = tls_sock.selected_alpn_protocol()
        if alpn is not None and alpn != "http/1.1":
            raise TahitiClientError.of(ErrorKind.TRANSPORT)

        _sync_send_all(tls_sock, wire_req, deadline, cancel_event)

        reader = _SyncBufferedReader(tls_sock, deadline, cancel_event)
        head = reader.read_until(b"\r\n\r\n", _MAX_HEADER_BYTES)
        status, headers = _parse_response_head(head)
        mode, length = _check_headers_and_framing(status, headers)

        if mode == "fixed":
            body = b"" if length == 0 else reader.read_exact(length)
        elif mode == "chunked":
            body = reader.read_chunked_bounded(MAX_MESSAGE_BYTES)
        else:
            body = reader.read_until_eof_bounded(MAX_MESSAGE_BYTES)

        raw = RawHttpResponse(status=status, headers=headers, body=body)
    finally:
        sock_to_close: socket.socket | None = tls_sock if tls_sock is not None else raw_sock
        if sock_to_close is not None:
            with contextlib.suppress(OSError):
                sock_to_close.close()

    return accept_response(raw, request.expect)


class _AsyncBufferedReader:
    """Bounded buffered reader over an ``asyncio.StreamReader``."""

    __slots__ = ("_buf", "_reader")

    def __init__(self, reader: asyncio.StreamReader) -> None:
        self._reader = reader
        self._buf = bytearray()

    async def _read_more(self, limit: int = _READ_CHUNK_BYTES) -> bytes:
        try:
            return await self._reader.read(limit)
        except OSError:
            raise TahitiClientError.of(ErrorKind.TRANSPORT) from None

    async def read_until(self, delimiter: bytes, max_bytes: int) -> bytes:
        while True:
            idx = self._buf.find(delimiter)
            if idx != -1:
                if idx > max_bytes:
                    raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
                out = bytes(self._buf[:idx])
                del self._buf[: idx + len(delimiter)]
                return out
            if len(self._buf) > max_bytes + len(delimiter):
                raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
            chunk = await self._read_more()
            if not chunk:
                raise TahitiClientError.of(ErrorKind.TRANSPORT)
            self._buf.extend(chunk)

    async def read_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = await self._read_more(max(_READ_CHUNK_BYTES, n - len(self._buf)))
            if not chunk:
                raise TahitiClientError.of(ErrorKind.TRANSPORT)
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    async def read_until_eof_bounded(self, max_bytes: int) -> bytes:
        while True:
            if len(self._buf) > max_bytes:
                raise TahitiClientError.of(ErrorKind.RESPONSE_TOO_LARGE)
            chunk = await self._read_more()
            if not chunk:
                return bytes(self._buf)
            self._buf.extend(chunk)

    async def read_chunked_bounded(self, max_bytes: int) -> bytes:
        body = bytearray()
        wire_bytes = 0
        while True:
            size_line = await self.read_until(b"\r\n", _MAX_CHUNK_LINE_BYTES)
            wire_bytes += len(size_line) + 2
            semi = size_line.find(b";")
            size_token = (size_line if semi == -1 else size_line[:semi]).strip()
            if not size_token or not all(c in b"0123456789abcdefABCDEF" for c in size_token):
                raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
            chunk_size = int(size_token, 16)
            if chunk_size == 0:
                while True:
                    trailer = await self.read_until(b"\r\n", _MAX_CHUNK_LINE_BYTES)
                    if not trailer:
                        return bytes(body)
            if len(body) + chunk_size > max_bytes or wire_bytes + chunk_size > max_bytes:
                raise TahitiClientError.of(ErrorKind.RESPONSE_TOO_LARGE)
            data = await self.read_exact(chunk_size)
            crlf = await self.read_exact(2)
            if crlf != b"\r\n":
                raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
            wire_bytes += chunk_size + 2
            body.extend(data)


async def _async_do_exchange(
    config: TransportConfig,
    wire_req: bytes,
) -> RawHttpResponse:
    writer: asyncio.StreamWriter | None = None
    try:
        try:
            reader, writer = await asyncio.open_connection(
                host=config.endpoint.host,
                port=config.endpoint.port,
                ssl=config.ssl_context,
                server_hostname=config.endpoint.host,
            )
        except OSError:
            raise TahitiClientError.of(ErrorKind.TRANSPORT) from None

        ssl_obj = writer.get_extra_info("ssl_object")
        if not isinstance(ssl_obj, ssl.SSLObject) or ssl_obj.version() != "TLSv1.3":
            raise TahitiClientError.of(ErrorKind.TRANSPORT)
        alpn = ssl_obj.selected_alpn_protocol()
        if alpn is not None and alpn != "http/1.1":
            raise TahitiClientError.of(ErrorKind.TRANSPORT)

        try:
            writer.write(wire_req)
            await writer.drain()
        except OSError:
            raise TahitiClientError.of(ErrorKind.TRANSPORT) from None

        buf_reader = _AsyncBufferedReader(reader)
        head = await buf_reader.read_until(b"\r\n\r\n", _MAX_HEADER_BYTES)
        status, headers = _parse_response_head(head)
        mode, length = _check_headers_and_framing(status, headers)

        if mode == "fixed":
            body = b"" if length == 0 else await buf_reader.read_exact(length)
        elif mode == "chunked":
            body = await buf_reader.read_chunked_bounded(MAX_MESSAGE_BYTES)
        else:
            body = await buf_reader.read_until_eof_bounded(MAX_MESSAGE_BYTES)

        return RawHttpResponse(status=status, headers=headers, body=body)
    finally:
        if writer is not None:
            # Immediately abort the underlying transport so sockets never linger after
            # cancellation, timeout, or Connection: close completion.
            writer.transport.abort()
            writer.close()


async def async_execute_exchange(
    config: TransportConfig,
    request: ExchangeRequest,
    *,
    cancel_event: asyncio.Event | None = None,
) -> ExchangeResponse:
    """Execute one isolated asyncio HTTPS/TLS 1.3 HTTP/1.1 exchange."""
    if cancel_event is not None and cancel_event.is_set():
        raise TahitiClientError.of(ErrorKind.CANCELLED)
    timeout = (
        config.default_timeout if request.timeout is None else validate_timeout(request.timeout)
    )
    wire_req = _serialize_http11_request(config, request)

    if cancel_event is None:
        try:
            raw = await asyncio.wait_for(
                _async_do_exchange(config, wire_req),
                timeout=timeout,
            )
        except TimeoutError:
            raise TahitiClientError.of(ErrorKind.TIMEOUT) from None
        return accept_response(raw, request.expect)

    exchange_task = asyncio.create_task(_async_do_exchange(config, wire_req))
    cancel_task = asyncio.create_task(cancel_event.wait())
    try:
        done, pending = await asyncio.wait(
            {exchange_task, cancel_task},
            timeout=timeout,
            return_when=asyncio.FIRST_COMPLETED,
        )
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)

        if not done:
            raise TahitiClientError.of(ErrorKind.TIMEOUT)
        if cancel_task in done and cancel_event.is_set():
            if not exchange_task.done():
                exchange_task.cancel()
                await asyncio.gather(exchange_task, return_exceptions=True)
            raise TahitiClientError.of(ErrorKind.CANCELLED)
        raw = exchange_task.result()
    except asyncio.CancelledError:
        exchange_task.cancel()
        cancel_task.cancel()
        await asyncio.gather(exchange_task, cancel_task, return_exceptions=True)
        raise

    return accept_response(raw, request.expect)


# --- Response verification & protocol version negotiation ---


def accept_response(
    raw: RawHttpResponse,
    expect: ResponseExpectation,
) -> ExchangeResponse:
    if raw.status == 426:
        raise TahitiClientError.of(ErrorKind.INCOMPATIBLE_VERSION)

    if 400 <= raw.status < 600:
        if not _is_json_content_type(raw.headers):
            raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
        parsed = parse_strict_json_bytes(raw.body)
        envelope = decode_error_envelope(parsed)
        raise TahitiClientError.server(raw.status, envelope.code)

    if isinstance(expect, JsonExpectation):
        if raw.status != expect.status:
            raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
        _negotiated_minor(raw.headers, expect.min_minor)
        if not _is_json_content_type(raw.headers):
            raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
        parsed = parse_strict_json_bytes(raw.body)
        return ExchangeResponse(status=raw.status, json=parsed)

    # ExecExpectation: HTTP 200 (>= 1.9) or HTTP 202 (1.6-1.8)
    if raw.status not in (200, 202):
        raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
    minor = _negotiated_minor(raw.headers, expect.min_minor)
    if raw.status == 200:
        if minor < expect.result_minor or not _is_json_content_type(raw.headers) or not raw.body:
            raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
        parsed = parse_strict_json_bytes(raw.body)
        return ExchangeResponse(status=200, json=parsed)

    # HTTP 202 Accepted (protocol 1.6-1.8)
    if minor >= expect.result_minor or raw.body:
        raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
    return ExchangeResponse(status=202, json=None)


def _negotiated_minor(headers: Mapping[str, list[str]], min_minor: int) -> int:
    values = headers.get("tahiti-protocol-version", [])
    if len(values) != 1:
        raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
    header_value = values[0]
    parts = header_value.split(".")
    if len(parts) != 2:
        raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)

    def _parse_part(text: str) -> int:
        if not text or len(text) > 5 or _UINT_RE.fullmatch(text) is None:
            raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
        num = int(text)
        if num < 0 or num > 65_535:
            raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
        return num

    major = _parse_part(parts[0])
    minor = _parse_part(parts[1])
    if major != PROTOCOL_MAJOR:
        raise TahitiClientError.of(ErrorKind.INCOMPATIBLE_VERSION)
    if minor > PROTOCOL_MINOR:
        raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
    if minor < min_minor:
        raise TahitiClientError.of(ErrorKind.INCOMPATIBLE_VERSION)
    return minor


def _is_json_content_type(headers: Mapping[str, list[str]]) -> bool:
    values = headers.get("content-type", [])
    if len(values) != 1:
        return False
    raw = values[0]
    essence = raw.split(";", 1)[0].strip().lower()
    return essence == "application/json"

"""Shared PKI, raw TLS 1.3/1.2 test server, and ClientHello/ServerHello wire inspector."""

from __future__ import annotations

import contextlib
import os
import select
import socket
import ssl
import subprocess
import tempfile
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

GROUP_X25519MLKEM768: Final[int] = 0x11EC
GROUP_X25519: Final[int] = 0x001D
TLS_VERSION_1_3: Final[int] = 0x0304


@dataclass(frozen=True, slots=True)
class TestPki:
    """Ephemeral test CA, server cert, client mTLS cert, and untrusted CA/server cert."""

    __test__ = False

    _tmpdir: tempfile.TemporaryDirectory[str]
    ca_cert_pem: bytes
    ca_cert_path: Path
    server_cert_path: Path
    server_key_path: Path
    client_cert_pem: bytes
    client_key_pem: bytes
    client_cert_path: Path
    client_key_path: Path
    untrusted_ca_cert_pem: bytes
    untrusted_server_cert_path: Path
    untrusted_server_key_path: Path

    def cleanup(self) -> None:
        self._tmpdir.cleanup()


def _run_openssl(args: list[str]) -> None:
    subprocess.run(
        ["openssl", *args],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def generate_test_pki() -> TestPki:
    tmpdir = tempfile.TemporaryDirectory(prefix="tahiti-py-pki-")
    base = Path(tmpdir.name)

    def _make_ca_and_leaf(prefix: str) -> tuple[Path, Path, Path, Path, Path, Path]:
        ca_key = base / f"{prefix}-ca.key"
        ca_cert = base / f"{prefix}-ca.pem"
        srv_key = base / f"{prefix}-srv.key"
        srv_csr = base / f"{prefix}-srv.csr"
        srv_cert = base / f"{prefix}-srv.pem"
        srv_ext = base / f"{prefix}-srv.ext"
        cli_key = base / f"{prefix}-cli.key"
        cli_csr = base / f"{prefix}-cli.csr"
        cli_cert = base / f"{prefix}-cli.pem"
        cli_ext = base / f"{prefix}-cli.ext"

        _run_openssl(
            [
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-384",
                "-keyout",
                str(ca_key),
                "-out",
                str(ca_cert),
                "-days",
                "2",
                "-nodes",
                "-subj",
                f"/CN=tahiti-{prefix}-ca",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
            ]
        )

        srv_ext.write_text(
            "basicConstraints=CA:FALSE\n"
            "keyUsage=digitalSignature\n"
            "extendedKeyUsage=serverAuth\n"
            "subjectAltName=DNS:localhost,IP:127.0.0.1\n",
            encoding="utf-8",
        )
        _run_openssl(
            [
                "req",
                "-new",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-keyout",
                str(srv_key),
                "-out",
                str(srv_csr),
                "-nodes",
                "-subj",
                "/CN=localhost",
            ]
        )
        _run_openssl(
            [
                "x509",
                "-req",
                "-in",
                str(srv_csr),
                "-CA",
                str(ca_cert),
                "-CAkey",
                str(ca_key),
                "-CAcreateserial",
                "-out",
                str(srv_cert),
                "-days",
                "2",
                "-extfile",
                str(srv_ext),
            ]
        )

        cli_ext.write_text(
            "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n",
            encoding="utf-8",
        )
        _run_openssl(
            [
                "req",
                "-new",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-keyout",
                str(cli_key),
                "-out",
                str(cli_csr),
                "-nodes",
                "-subj",
                "/CN=tahiti-test-workload",
            ]
        )
        _run_openssl(
            [
                "x509",
                "-req",
                "-in",
                str(cli_csr),
                "-CA",
                str(ca_cert),
                "-CAkey",
                str(ca_key),
                "-CAcreateserial",
                "-out",
                str(cli_cert),
                "-days",
                "2",
                "-extfile",
                str(cli_ext),
            ]
        )
        return ca_cert, srv_cert, srv_key, cli_cert, cli_key, ca_key

    ca_cert, srv_cert, srv_key, cli_cert, cli_key, _ = _make_ca_and_leaf("trusted")
    unt_ca, unt_srv_cert, unt_srv_key, _, _, _ = _make_ca_and_leaf("untrusted")

    return TestPki(
        _tmpdir=tmpdir,
        ca_cert_pem=ca_cert.read_bytes(),
        ca_cert_path=ca_cert,
        server_cert_path=srv_cert,
        server_key_path=srv_key,
        client_cert_pem=cli_cert.read_bytes(),
        client_key_pem=cli_key.read_bytes(),
        client_cert_path=cli_cert,
        client_key_path=cli_key,
        untrusted_ca_cert_pem=unt_ca.read_bytes(),
        untrusted_server_cert_path=unt_srv_cert,
        untrusted_server_key_path=unt_srv_key,
    )


@dataclass(slots=True)
class RecordedRequest:
    method: str
    path: str
    headers: dict[str, list[str]]
    body: bytes
    tls_version: str | None
    alpn: str | None


type RawHandler = Callable[[RecordedRequest, ssl.SSLSocket], bytes | None]


def build_raw_http_response(
    status: int,
    headers: dict[str, str] | list[tuple[str, str]],
    body: bytes = b"",
    *,
    reason: str = "OK",
    include_content_length: bool = True,
) -> bytes:
    items = list(headers.items()) if isinstance(headers, dict) else list(headers)
    has_cl = any(k.lower() == "content-length" for k, _ in items)
    has_te = any(k.lower() == "transfer-encoding" for k, _ in items)
    lines = [f"HTTP/1.1 {status} {reason}"]
    for k, v in items:
        lines.append(f"{k}: {v}")
    if include_content_length and not has_cl and not has_te:
        lines.append(f"Content-Length: {len(body)}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body


def _read_http_request(conn: ssl.SSLSocket) -> RecordedRequest | None:
    conn.settimeout(5.0)
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = conn.recv(8192)
        if not chunk:
            return None
        buf.extend(chunk)
    head_end = buf.index(b"\r\n\r\n")
    head_bytes = bytes(buf[:head_end])
    rest = bytearray(buf[head_end + 4 :])
    lines = head_bytes.split(b"\r\n")
    parts = lines[0].decode("ascii").split(" ")
    method, path = parts[0], parts[1]
    headers: dict[str, list[str]] = {}
    for line in lines[1:]:
        colon = line.index(b":")
        name = line[:colon].decode("ascii").lower()
        value = line[colon + 1 :].decode("latin-1").strip()
        headers.setdefault(name, []).append(value)

    content_length = int(headers.get("content-length", ["0"])[0])
    while len(rest) < content_length:
        chunk = conn.recv(max(8192, content_length - len(rest)))
        if not chunk:
            break
        rest.extend(chunk)

    return RecordedRequest(
        method=method,
        path=path,
        headers=headers,
        body=bytes(rest[:content_length]),
        tls_version=conn.version(),
        alpn=conn.selected_alpn_protocol(),
    )


class RawTlsServer:
    """Minimal raw HTTP/1.1 + TLS test server with full wire-level control."""

    def __init__(
        self,
        pki: TestPki,
        handler: RawHandler,
        *,
        min_version: ssl.TLSVersion = ssl.TLSVersion.TLSv1_3,
        max_version: ssl.TLSVersion = ssl.TLSVersion.TLSv1_3,
        require_client_cert: bool = False,
        ecdh_curve: str | None = None,
        untrusted: bool = False,
        alpn_protocols: list[str] | None = None,
    ) -> None:
        self._handler = handler
        self.requests: list[RecordedRequest] = []
        self.connections: int = 0
        self.handshake_errors: int = 0
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._active_sockets: list[socket.socket] = []

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = min_version
        ctx.maximum_version = max_version
        cert_path = pki.untrusted_server_cert_path if untrusted else pki.server_cert_path
        key_path = pki.untrusted_server_key_path if untrusted else pki.server_key_path
        ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        if require_client_cert:
            ctx.verify_mode = ssl.CERT_REQUIRED
            ctx.load_verify_locations(cafile=str(pki.ca_cert_path))
        if ecdh_curve is not None:
            ctx.set_ecdh_curve(ecdh_curve)
        ctx.set_alpn_protocols(alpn_protocols if alpn_protocols is not None else ["http/1.1"])
        self._ctx = ctx

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(64)
        srv.settimeout(0.1)
        self._sock = srv
        self.port: int = int(srv.getsockname()[1])
        self.base_url: str = f"https://localhost:{self.port}"
        self._thread = threading.Thread(target=self._serve_loop, daemon=True)
        self._thread.start()

    def _serve_loop(self) -> None:
        while not self._stop.is_set():
            try:
                raw_conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with self._lock:
                self.connections += 1
                self._active_sockets.append(raw_conn)
            t = threading.Thread(target=self._handle_conn, args=(raw_conn,), daemon=True)
            t.start()

    def _handle_conn(self, raw_conn: socket.socket) -> None:
        tls_conn: ssl.SSLSocket | None = None
        try:
            raw_conn.settimeout(5.0)
            try:
                tls_conn = self._ctx.wrap_socket(raw_conn, server_side=True)
            except (ssl.SSLError, OSError):
                with self._lock:
                    self.handshake_errors += 1
                return
            req = _read_http_request(tls_conn)
            if req is None:
                return
            with self._lock:
                self.requests.append(req)
            raw_resp = self._handler(req, tls_conn)
            if raw_resp is not None:
                tls_conn.sendall(raw_resp)
        except OSError:
            pass
        finally:
            if tls_conn is not None:
                with contextlib.suppress(OSError):
                    tls_conn.close()
            with contextlib.suppress(OSError):
                raw_conn.close()

    def close(self) -> None:
        self._stop.set()
        with contextlib.suppress(OSError):
            self._sock.close()
        with self._lock:
            for s in self._active_sockets:
                with contextlib.suppress(OSError):
                    s.close()
            self._active_sockets.clear()
        self._thread.join(timeout=2.0)


@dataclass(slots=True)
class HandshakeCapture:
    client_supported_versions: list[int] = field(default_factory=list)
    client_supported_groups: list[int] = field(default_factory=list)
    client_key_share_groups: list[int] = field(default_factory=list)
    client_alpn: list[str] = field(default_factory=list)
    server_selected_group: int | None = None


def _parse_tls_handshake_extensions(record_payload: bytes, *, is_client: bool) -> dict[int, bytes]:
    if len(record_payload) < 4:
        return {}
    hs_len = int.from_bytes(record_payload[1:4], "big")
    body = record_payload[4 : 4 + hs_len]
    pos = 2 + 32  # legacy_version + random
    if pos >= len(body):
        return {}
    sid_len = body[pos]
    pos += 1 + sid_len
    if is_client:
        if pos + 2 > len(body):
            return {}
        cs_len = int.from_bytes(body[pos : pos + 2], "big")
        pos += 2 + cs_len
        if pos + 1 > len(body):
            return {}
        cm_len = body[pos]
        pos += 1 + cm_len
    else:
        pos += 2 + 1  # cipher_suite + compression_method
    if pos + 2 > len(body):
        return {}
    ext_len = int.from_bytes(body[pos : pos + 2], "big")
    pos += 2
    ext_end = min(len(body), pos + ext_len)
    exts: dict[int, bytes] = {}
    while pos + 4 <= ext_end:
        etype = int.from_bytes(body[pos : pos + 2], "big")
        elen = int.from_bytes(body[pos + 2 : pos + 4], "big")
        edata = body[pos + 4 : pos + 4 + elen]
        exts[etype] = edata
        pos += 4 + elen
    return exts


def _extract_tls_record(buf: bytes) -> bytes | None:
    if len(buf) < 5 or buf[0] != 0x16:
        return None
    rec_len = int.from_bytes(buf[3:5], "big")
    if len(buf) < 5 + rec_len:
        return None
    return buf[5 : 5 + rec_len]


class HandshakeSpyProxy:
    """Transparent TCP relay that passively parses TLS ClientHello and ServerHello."""

    def __init__(self, target_port: int) -> None:
        self._target_port = target_port
        self.captures: list[HandshakeCapture] = []
        self._stop = threading.Event()
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(16)
        srv.settimeout(0.1)
        self._sock = srv
        self.port: int = int(srv.getsockname()[1])
        self.base_url: str = f"https://localhost:{self.port}"
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                client_sock, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._relay, args=(client_sock,), daemon=True)
            t.start()

    def _relay(self, client_sock: socket.socket) -> None:
        upstream: socket.socket | None = None
        capture = HandshakeCapture()
        c2s = bytearray()
        s2c = bytearray()
        parsed_client = False
        parsed_server = False
        try:
            upstream = socket.create_connection(("127.0.0.1", self._target_port), timeout=5.0)
            sockets = [client_sock, upstream]
            while not self._stop.is_set():
                readable, _, _ = select.select(sockets, [], [], 0.2)
                if not readable:
                    continue
                for s in readable:
                    data = s.recv(16384)
                    if not data:
                        return
                    if s is client_sock:
                        upstream.sendall(data)
                        if not parsed_client:
                            c2s.extend(data)
                            rec = _extract_tls_record(bytes(c2s))
                            if rec is not None:
                                parsed_client = True
                                exts = _parse_tls_handshake_extensions(rec, is_client=True)
                                if 0x002B in exts:
                                    sv = exts[0x002B]
                                    sv_len = sv[0]
                                    capture.client_supported_versions = [
                                        int.from_bytes(sv[i : i + 2], "big")
                                        for i in range(1, 1 + sv_len, 2)
                                    ]
                                if 0x000A in exts:
                                    sg = exts[0x000A]
                                    sg_len = int.from_bytes(sg[:2], "big")
                                    capture.client_supported_groups = [
                                        int.from_bytes(sg[i : i + 2], "big")
                                        for i in range(2, 2 + sg_len, 2)
                                    ]
                                if 0x0033 in exts:
                                    ks = exts[0x0033]
                                    ks_len = int.from_bytes(ks[:2], "big")
                                    p = 2
                                    while p + 4 <= 2 + ks_len:
                                        grp = int.from_bytes(ks[p : p + 2], "big")
                                        klen = int.from_bytes(ks[p + 2 : p + 4], "big")
                                        capture.client_key_share_groups.append(grp)
                                        p += 4 + klen
                                if 0x0010 in exts:
                                    alpn = exts[0x0010]
                                    alen = int.from_bytes(alpn[:2], "big")
                                    p = 2
                                    while p < 2 + alen:
                                        plen = alpn[p]
                                        capture.client_alpn.append(
                                            alpn[p + 1 : p + 1 + plen].decode("ascii")
                                        )
                                        p += 1 + plen
                    else:
                        client_sock.sendall(data)
                        if not parsed_server:
                            s2c.extend(data)
                            rec = _extract_tls_record(bytes(s2c))
                            if rec is not None:
                                parsed_server = True
                                exts = _parse_tls_handshake_extensions(rec, is_client=False)
                                if 0x0033 in exts and len(exts[0x0033]) >= 2:
                                    capture.server_selected_group = int.from_bytes(
                                        exts[0x0033][:2], "big"
                                    )
        except OSError:
            pass
        finally:
            self.captures.append(capture)
            with contextlib.suppress(OSError):
                client_sock.close()
            if upstream is not None:
                with contextlib.suppress(OSError):
                    upstream.close()

    def close(self) -> None:
        self._stop.set()
        with contextlib.suppress(OSError):
            self._sock.close()
        self._thread.join(timeout=2.0)


def repo_root() -> Path:
    return Path(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

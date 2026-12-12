"""Typed protocol models, constants, and base64/SHA-256 helpers for Tahiti protocol v1.9.0."""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Final

from tahiti_client.errors import ErrorCode, TahitiClientError

PROTOCOL_MAJOR: Final[int] = 1
PROTOCOL_MINOR: Final[int] = 9

MAX_MESSAGE_BYTES: Final[int] = 65_536
MAX_READ_BYTES: Final[int] = 32_768
MAX_LIST_ENTRIES: Final[int] = 1_000
MAX_WRITE_BYTES: Final[int] = 16 * 1024 * 1024
MAX_EXEC_STREAM_BYTES: Final[int] = 16_384
DEFAULT_TIMEOUT_SECONDS: Final[float] = 30.0

_STANDARD_BASE64_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$"
)


class KeyExchangePolicy(str, Enum):
    """TLS 1.3 key exchange group policy.

    - ``HYBRID`` (default): uses OpenSSL's default TLS 1.3 key exchange groups without
      pinning classical-only curves. On OpenSSL >= 3.5 (e.g. Python 3.14+), this offers
      hybrid ``X25519MLKEM768`` first with automatic fallback to classical curves.
    - ``CLASSICAL``: restricts key exchange to classical ``X25519``/ECDH groups for
      networks with legacy middleboxes that drop larger hybrid ``ClientHello`` records.
    """

    HYBRID = "hybrid"
    CLASSICAL = "classical"


class SandboxState(str, Enum):
    PENDING = "pending"
    READY = "ready"
    STOPPED = "stopped"
    FAILED = "failed"


class FileKind(str, Enum):
    FILE = "file"
    DIRECTORY = "directory"
    SYMLINK = "symlink"
    OTHER = "other"


class ExecTerminationKind(str, Enum):
    EXITED = "exited"
    SIGNALED = "signaled"
    TIMED_OUT = "timed_out"
    OUTPUT_LIMIT_EXCEEDED = "output_limit_exceeded"
    CANCELLED = "cancelled"


@dataclass(frozen=True, slots=True)
class ProtocolVersion:
    major: int
    minor: int


PROTOCOL_VERSION: Final[ProtocolVersion] = ProtocolVersion(
    major=PROTOCOL_MAJOR,
    minor=PROTOCOL_MINOR,
)

# Exact 1:1 registry of every operationId in protocol/openapi.yaml -> (method, path template).
OPERATIONS: Final[Mapping[str, tuple[str, str]]] = {
    "createSandbox": ("POST", "/v1/sandboxes"),
    "releaseSandbox": ("POST", "/v1/sandboxes/{sandbox_id}/release"),
    "execSandbox": ("POST", "/v1/exec"),
    "readFile": ("POST", "/v1/files/read"),
    "listFiles": ("POST", "/v1/files/list"),
    "writeFile": ("POST", "/v1/files/write"),
    "createDirectory": ("POST", "/v1/files/mkdir"),
    "getLease": ("GET", "/v1/leases/{lease_id}"),
    "renewLease": ("POST", "/v1/leases/{lease_id}/renew"),
}

type PemInput = bytes | str


@dataclass(frozen=True, slots=True)
class ClientIdentity:
    """Mutual-TLS client certificate chain and private key."""

    cert_pem: PemInput | None = None
    key_pem: PemInput | None = None
    cert_file: Path | None = None
    key_file: Path | None = None

    @classmethod
    def from_pem(cls, cert_pem: PemInput, key_pem: PemInput) -> ClientIdentity:
        return cls(cert_pem=cert_pem, key_pem=key_pem)

    @classmethod
    def from_files(cls, cert_path: str | Path, key_path: str | Path) -> ClientIdentity:
        return cls(cert_file=Path(cert_path), key_file=Path(key_path))


# --- Outgoing request models ---


@dataclass(frozen=True, slots=True)
class SandboxSpec:
    version: ProtocolVersion
    sandbox_id: str
    image: str
    scopes: Sequence[str]


@dataclass(frozen=True, slots=True)
class ExecRequest:
    version: ProtocolVersion
    sandbox_id: str
    argv: Sequence[str]
    timeout_ms: int
    scopes: Sequence[str]
    cwd: str | None = None


@dataclass(frozen=True, slots=True)
class FileReadRequest:
    version: ProtocolVersion
    sandbox_id: str
    path: str
    max_bytes: int
    scopes: Sequence[str]
    offset: int = 0


@dataclass(frozen=True, slots=True)
class FileListRequest:
    version: ProtocolVersion
    sandbox_id: str
    scopes: Sequence[str]
    path: str | None = None


@dataclass(frozen=True, slots=True)
class FileWriteRequest:
    version: ProtocolVersion
    sandbox_id: str
    path: str
    size: int
    sha256: str
    scopes: Sequence[str]
    overwrite: bool = False


@dataclass(frozen=True, slots=True)
class DirectoryCreateRequest:
    version: ProtocolVersion
    sandbox_id: str
    path: str
    scopes: Sequence[str]
    parents: bool = False


@dataclass(frozen=True, slots=True)
class LeaseRenewRequest:
    version: ProtocolVersion
    sandbox_id: str


# --- Incoming response models ---


@dataclass(frozen=True, slots=True)
class SandboxClaim:
    version: ProtocolVersion
    sandbox_id: str
    state: SandboxState
    lease_id: str
    expires_at_unix_ms: int


@dataclass(frozen=True, slots=True)
class SandboxStatus:
    version: ProtocolVersion
    sandbox_id: str
    state: SandboxState


@dataclass(frozen=True, slots=True)
class Lease:
    version: ProtocolVersion
    lease_id: str
    sandbox_id: str
    expires_at_unix_ms: int


@dataclass(frozen=True, slots=True)
class ExecResult:
    version: ProtocolVersion
    termination: ExecTerminationKind
    stdout: str
    stderr: str
    stdout_truncated: bool
    stderr_truncated: bool
    duration_ms: int
    exit_code: int | None = None
    signal: int | None = None

    def stdout_bytes(self) -> bytes:
        """Strictly decode ``stdout`` base64 into raw bytes (<= ``MAX_EXEC_STREAM_BYTES``)."""
        return decode_exec_stdout(self)

    def stderr_bytes(self) -> bytes:
        """Strictly decode ``stderr`` base64 into raw bytes (<= ``MAX_EXEC_STREAM_BYTES``)."""
        return decode_exec_stderr(self)


@dataclass(frozen=True, slots=True)
class FileReadResult:
    version: ProtocolVersion
    offset: int
    size: int
    modified_unix_ms: int
    eof: bool
    data: str

    def data_bytes(self) -> bytes:
        """Strictly decode ``data`` base64 into raw bytes (<= ``MAX_READ_BYTES``)."""
        return decode_file_read_data(self)


@dataclass(frozen=True, slots=True)
class FileEntry:
    name: str
    kind: FileKind
    size: int
    modified_unix_ms: int


@dataclass(frozen=True, slots=True)
class FileListing:
    version: ProtocolVersion
    entries: tuple[FileEntry, ...]
    omitted: int


@dataclass(frozen=True, slots=True)
class FileWriteResult:
    version: ProtocolVersion
    size: int
    sha256: str
    modified_unix_ms: int


@dataclass(frozen=True, slots=True)
class DirectoryCreateResult:
    version: ProtocolVersion
    created: bool


@dataclass(frozen=True, slots=True)
class ErrorEnvelope:
    version: ProtocolVersion
    code: ErrorCode
    message: str


# --- Base64 & digest helpers ---


def decode_base64(encoded: str, max_raw_bytes: int | None = None) -> bytes:
    """Strictly decode canonical standard base64 into bytes with an optional ceiling."""
    if not isinstance(encoded, str) or _STANDARD_BASE64_RE.fullmatch(encoded) is None:
        raise TahitiClientError.invalid_request()
    try:
        decoded = base64.b64decode(encoded.encode("ascii"), validate=True)
    except (binascii.Error, ValueError):
        raise TahitiClientError.invalid_request() from None
    if base64.b64encode(decoded).decode("ascii") != encoded:
        raise TahitiClientError.invalid_request()
    if max_raw_bytes is not None and len(decoded) > max_raw_bytes:
        raise TahitiClientError.invalid_request()
    return decoded


def decode_file_read_data(result: FileReadResult) -> bytes:
    """Strictly decode ``FileReadResult.data`` enforcing ``MAX_READ_BYTES``."""
    return decode_base64(result.data, MAX_READ_BYTES)


def decode_exec_stdout(result: ExecResult) -> bytes:
    """Strictly decode ``ExecResult.stdout`` enforcing ``MAX_EXEC_STREAM_BYTES``."""
    return decode_base64(result.stdout, MAX_EXEC_STREAM_BYTES)


def decode_exec_stderr(result: ExecResult) -> bytes:
    """Strictly decode ``ExecResult.stderr`` enforcing ``MAX_EXEC_STREAM_BYTES``."""
    return decode_base64(result.stderr, MAX_EXEC_STREAM_BYTES)


def sha256_hex(data: bytes | bytearray | memoryview) -> str:
    """Return lowercase hexadecimal SHA-256 digest of ``data``."""
    return hashlib.sha256(data).hexdigest()

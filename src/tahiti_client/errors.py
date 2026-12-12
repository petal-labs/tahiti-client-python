"""Redacted stable error kinds and exception type for the Tahiti Python client."""

from __future__ import annotations

from enum import Enum


class ErrorKind(str, Enum):
    """ADR-038 stable client error classification."""

    INVALID_REQUEST = "invalid_request"
    TRANSPORT = "transport"
    TIMEOUT = "timeout"
    INCOMPATIBLE_VERSION = "incompatible_version"
    MALFORMED_RESPONSE = "malformed_response"
    RESPONSE_TOO_LARGE = "response_too_large"
    SERVER = "server"
    CANCELLED = "cancelled"


class ErrorCode(str, Enum):
    """Protocol ErrorEnvelope error codes (protocol/openapi.yaml v1.9.0)."""

    INVALID_REQUEST = "invalid_request"
    MESSAGE_TOO_LARGE = "message_too_large"
    INCOMPATIBLE_VERSION = "incompatible_version"
    INTERNAL = "internal"
    MISSING_CREDENTIAL = "missing_credential"
    INVALID_IDENTITY = "invalid_identity"
    EXPIRED_IDENTITY = "expired_identity"
    UNTRUSTED_IDENTITY = "untrusted_identity"
    FORBIDDEN = "forbidden"
    CONFIGURATION = "configuration"
    STALE_LEASE = "stale_lease"
    LEASE_CONFLICT = "lease_conflict"
    UNCONFIRMED = "unconfirmed"


class TahitiClientError(Exception):
    """Redacted protocol client failure carrying only stable kind (and status/code for server).

    Never exposes URLs, hostnames, certificates, headers, request/response payloads,
    server error message strings, or raw socket/TLS diagnostics.
    """

    __slots__ = ("code", "kind", "status")

    kind: ErrorKind
    status: int | None
    code: ErrorCode | None

    def __init__(
        self,
        kind: ErrorKind,
        *,
        status: int | None = None,
        code: ErrorCode | None = None,
    ) -> None:
        if kind is ErrorKind.SERVER:
            if type(status) is not int or not isinstance(code, ErrorCode):
                raise ValueError("server errors require an integer HTTP status and ErrorCode")
            message = f"tahiti client error: server (status={status}, code={code.value})"
        else:
            if status is not None or code is not None:
                raise ValueError("only server errors may carry status and code")
            message = f"tahiti client error: {kind.value}"
        super().__init__(message)
        self.kind = kind
        self.status = status
        self.code = code
        self.__suppress_context__ = True

    def __repr__(self) -> str:
        if self.kind is ErrorKind.SERVER and self.code is not None:
            return (
                f"TahitiClientError(kind={self.kind!r}, status={self.status!r}, code={self.code!r})"
            )
        return f"TahitiClientError(kind={self.kind!r})"

    @classmethod
    def invalid_request(cls) -> TahitiClientError:
        return cls(ErrorKind.INVALID_REQUEST)

    @classmethod
    def of(cls, kind: ErrorKind) -> TahitiClientError:
        return cls(kind)

    @classmethod
    def server(cls, status: int, code: ErrorCode) -> TahitiClientError:
        return cls(ErrorKind.SERVER, status=status, code=code)

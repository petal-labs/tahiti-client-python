"""Client-side request validation and closed-schema response decoding."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from typing import Final, NoReturn

from tahiti_client.errors import ErrorCode, ErrorKind, TahitiClientError
from tahiti_client.models import (
    MAX_EXEC_STREAM_BYTES,
    MAX_LIST_ENTRIES,
    MAX_MESSAGE_BYTES,
    MAX_READ_BYTES,
    MAX_WRITE_BYTES,
    PROTOCOL_MAJOR,
    DirectoryCreateRequest,
    DirectoryCreateResult,
    ErrorEnvelope,
    ExecRequest,
    ExecResult,
    ExecTerminationKind,
    FileEntry,
    FileKind,
    FileListing,
    FileListRequest,
    FileReadRequest,
    FileReadResult,
    FileWriteRequest,
    FileWriteResult,
    Lease,
    LeaseRenewRequest,
    ProtocolVersion,
    SandboxClaim,
    SandboxSpec,
    SandboxState,
    SandboxStatus,
    decode_base64,
    sha256_hex,
)
from tahiti_client.strict_json import StrictJsonObject, StrictJsonValue

_IDENTIFIER_RE: Final[re.Pattern[str]] = re.compile(r"^[a-z0-9_-]{1,64}$")
_IDEMPOTENCY_KEY_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_SCOPE_RE: Final[re.Pattern[str]] = re.compile(r"^[a-z][a-z0-9]*([._:-][a-z0-9]+)*$")
_SHA256_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{64}$")

_UINT16_MAX: Final[int] = 65_535
_INT32_MIN: Final[int] = -2_147_483_648
_INT32_MAX: Final[int] = 2_147_483_647
_UINT32_MAX: Final[int] = 4_294_967_295
_UINT64_MAX: Final[int] = (1 << 64) - 1

_SANDBOX_STATES: Final[dict[str, SandboxState]] = {s.value: s for s in SandboxState}
_FILE_KINDS: Final[dict[str, FileKind]] = {k.value: k for k in FileKind}
_EXEC_TERMINATIONS: Final[dict[str, ExecTerminationKind]] = {
    t.value: t for t in ExecTerminationKind
}
_ERROR_CODES: Final[dict[str, ErrorCode]] = {c.value: c for c in ErrorCode}


def _is_int(value: object) -> bool:
    return type(value) is int


def _is_uint16(value: object) -> bool:
    return type(value) is int and 0 <= value <= _UINT16_MAX


def _is_uint32(value: object) -> bool:
    return type(value) is int and 0 <= value <= _UINT32_MAX


def _is_int32(value: object) -> bool:
    return type(value) is int and _INT32_MIN <= value <= _INT32_MAX


def _is_uint64(value: object) -> bool:
    return type(value) is int and 0 <= value <= _UINT64_MAX


def is_valid_identifier(value: object) -> bool:
    return type(value) is str and _IDENTIFIER_RE.fullmatch(value) is not None


def is_valid_idempotency_key(value: object) -> bool:
    return type(value) is str and _IDEMPOTENCY_KEY_RE.fullmatch(value) is not None


def _is_valid_scope(value: object) -> bool:
    return type(value) is str and 1 <= len(value) <= 64 and _SCOPE_RE.fullmatch(value) is not None


def _validate_scopes(value: object) -> list[str]:
    if not isinstance(value, Sequence) or isinstance(value, str | bytes | bytearray):
        raise TahitiClientError.invalid_request()
    items = list(value)
    if len(items) > 32:
        raise TahitiClientError.invalid_request()
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        if not _is_valid_scope(item) or item in seen:
            raise TahitiClientError.invalid_request()
        assert type(item) is str
        seen.add(item)
        result.append(item)
    return result


def _is_valid_entry_name(value: object) -> bool:
    if type(value) is not str or not value or value in (".", ".."):
        return False
    if len(value.encode("utf-8")) > 255:
        return False
    return "/" not in value and "\x00" not in value


def _is_valid_workspace_path(value: object) -> bool:
    if type(value) is not str or not value or len(value.encode("utf-8")) > 1024:
        return False
    return all(_is_valid_entry_name(part) for part in value.split("/"))


def _is_valid_image(value: object) -> bool:
    if type(value) is not str or not value or len(value.encode("utf-8")) > 512:
        return False
    return all(0x20 <= ord(ch) != 0x7F for ch in value)


def _is_valid_sha256(value: object) -> bool:
    return type(value) is str and _SHA256_RE.fullmatch(value) is not None


def _validate_argv(value: object) -> list[str]:
    if not isinstance(value, Sequence) or isinstance(value, str | bytes | bytearray):
        raise TahitiClientError.invalid_request()
    items = list(value)
    if not items or len(items) > 128:
        raise TahitiClientError.invalid_request()
    result: list[str] = []
    for arg in items:
        if type(arg) is not str or len(arg.encode("utf-8")) > 4096 or "\x00" in arg:
            raise TahitiClientError.invalid_request()
        result.append(arg)
    return result


def _validate_request_version(version: object) -> dict[str, int]:
    if type(version) is not ProtocolVersion:
        raise TahitiClientError.invalid_request()
    if (
        not _is_uint16(version.major)
        or not _is_uint16(version.minor)
        or version.major != PROTOCOL_MAJOR
    ):
        raise TahitiClientError.invalid_request()
    return {"major": version.major, "minor": version.minor}


def _encode_bounded_json(payload: dict[str, object]) -> bytes:
    try:
        encoded = json.dumps(
            payload,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError):
        raise TahitiClientError.invalid_request() from None
    if len(encoded) > MAX_MESSAGE_BYTES:
        raise TahitiClientError.invalid_request()
    return encoded


# --- Outgoing request validation & canonical serialization ---


def encode_sandbox_spec(spec: SandboxSpec) -> bytes:
    if type(spec) is not SandboxSpec:
        raise TahitiClientError.invalid_request()
    version = _validate_request_version(spec.version)
    if not is_valid_identifier(spec.sandbox_id) or not _is_valid_image(spec.image):
        raise TahitiClientError.invalid_request()
    scopes = _validate_scopes(spec.scopes)
    return _encode_bounded_json(
        {
            "version": version,
            "sandbox_id": spec.sandbox_id,
            "image": spec.image,
            "scopes": scopes,
        }
    )


def encode_exec_request(request: ExecRequest) -> bytes:
    if type(request) is not ExecRequest:
        raise TahitiClientError.invalid_request()
    version = _validate_request_version(request.version)
    if not is_valid_identifier(request.sandbox_id):
        raise TahitiClientError.invalid_request()
    argv = _validate_argv(request.argv)
    if request.cwd is not None and not _is_valid_workspace_path(request.cwd):
        raise TahitiClientError.invalid_request()
    if not _is_uint32(request.timeout_ms) or not (1 <= request.timeout_ms <= 300_000):
        raise TahitiClientError.invalid_request()
    scopes = _validate_scopes(request.scopes)
    body: dict[str, object] = {
        "version": version,
        "sandbox_id": request.sandbox_id,
        "argv": argv,
    }
    if request.cwd is not None:
        body["cwd"] = request.cwd
    body["timeout_ms"] = request.timeout_ms
    body["scopes"] = scopes
    return _encode_bounded_json(body)


def encode_file_read_request(request: FileReadRequest) -> bytes:
    if type(request) is not FileReadRequest:
        raise TahitiClientError.invalid_request()
    version = _validate_request_version(request.version)
    if (
        not is_valid_identifier(request.sandbox_id)
        or not _is_valid_workspace_path(request.path)
        or not _is_uint64(request.offset)
        or not _is_uint32(request.max_bytes)
        or not (1 <= request.max_bytes <= MAX_READ_BYTES)
    ):
        raise TahitiClientError.invalid_request()
    scopes = _validate_scopes(request.scopes)
    return _encode_bounded_json(
        {
            "version": version,
            "sandbox_id": request.sandbox_id,
            "path": request.path,
            "offset": request.offset,
            "max_bytes": request.max_bytes,
            "scopes": scopes,
        }
    )


def encode_file_list_request(request: FileListRequest) -> bytes:
    if type(request) is not FileListRequest:
        raise TahitiClientError.invalid_request()
    version = _validate_request_version(request.version)
    if not is_valid_identifier(request.sandbox_id):
        raise TahitiClientError.invalid_request()
    if request.path is not None and not _is_valid_workspace_path(request.path):
        raise TahitiClientError.invalid_request()
    scopes = _validate_scopes(request.scopes)
    body: dict[str, object] = {
        "version": version,
        "sandbox_id": request.sandbox_id,
    }
    if request.path is not None:
        body["path"] = request.path
    body["scopes"] = scopes
    return _encode_bounded_json(body)


def encode_file_write_header(
    request: FileWriteRequest,
    content: bytes | bytearray | memoryview,
) -> tuple[str, bytes]:
    if not isinstance(content, bytes | bytearray | memoryview):
        raise TahitiClientError.invalid_request()
    raw = bytes(content)
    if len(raw) > MAX_WRITE_BYTES:
        raise TahitiClientError.invalid_request()
    if type(request) is not FileWriteRequest:
        raise TahitiClientError.invalid_request()
    version = _validate_request_version(request.version)
    if (
        not is_valid_identifier(request.sandbox_id)
        or not _is_valid_workspace_path(request.path)
        or not _is_uint64(request.size)
        or request.size > MAX_WRITE_BYTES
        or not _is_valid_sha256(request.sha256)
        or type(request.overwrite) is not bool
    ):
        raise TahitiClientError.invalid_request()
    scopes = _validate_scopes(request.scopes)
    if len(raw) != request.size or sha256_hex(raw) != request.sha256:
        raise TahitiClientError.invalid_request()
    encoded = _encode_bounded_json(
        {
            "version": version,
            "sandbox_id": request.sandbox_id,
            "path": request.path,
            "size": request.size,
            "sha256": request.sha256,
            "overwrite": request.overwrite,
            "scopes": scopes,
        }
    )
    return encoded.decode("utf-8"), raw


def encode_directory_create_request(request: DirectoryCreateRequest) -> bytes:
    if type(request) is not DirectoryCreateRequest:
        raise TahitiClientError.invalid_request()
    version = _validate_request_version(request.version)
    if (
        not is_valid_identifier(request.sandbox_id)
        or not _is_valid_workspace_path(request.path)
        or type(request.parents) is not bool
    ):
        raise TahitiClientError.invalid_request()
    scopes = _validate_scopes(request.scopes)
    return _encode_bounded_json(
        {
            "version": version,
            "sandbox_id": request.sandbox_id,
            "path": request.path,
            "parents": request.parents,
            "scopes": scopes,
        }
    )


def encode_lease_renew_request(request: LeaseRenewRequest) -> bytes:
    if type(request) is not LeaseRenewRequest:
        raise TahitiClientError.invalid_request()
    version = _validate_request_version(request.version)
    if not is_valid_identifier(request.sandbox_id):
        raise TahitiClientError.invalid_request()
    return _encode_bounded_json(
        {
            "version": version,
            "sandbox_id": request.sandbox_id,
        }
    )


# --- Incoming response closed-schema decoding ---


def _malformed() -> NoReturn:
    raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)


def _require_object(
    value: StrictJsonValue,
    allowed_keys: frozenset[str],
) -> StrictJsonObject:
    if not isinstance(value, dict) or not set(value.keys()).issubset(allowed_keys):
        _malformed()
    return value


def _require_version(value: StrictJsonValue | None) -> ProtocolVersion:
    if not isinstance(value, dict) or set(value.keys()) != {"major", "minor"}:
        _malformed()
    major = value["major"]
    minor = value["minor"]
    if not _is_uint16(major) or not _is_uint16(minor) or major != PROTOCOL_MAJOR:
        _malformed()
    assert type(major) is int and type(minor) is int
    return ProtocolVersion(major=major, minor=minor)


def _require_sandbox_state(value: StrictJsonValue | None) -> SandboxState:
    if type(value) is not str or value not in _SANDBOX_STATES:
        _malformed()
    return _SANDBOX_STATES[value]


def decode_sandbox_claim(raw: StrictJsonValue) -> SandboxClaim:
    obj = _require_object(
        raw,
        frozenset({"version", "sandbox_id", "state", "lease_id", "expires_at_unix_ms"}),
    )
    version = _require_version(obj.get("version"))
    sandbox_id = obj.get("sandbox_id")
    state = _require_sandbox_state(obj.get("state"))
    lease_id = obj.get("lease_id")
    expires_at = obj.get("expires_at_unix_ms")
    if (
        not is_valid_identifier(sandbox_id)
        or not is_valid_identifier(lease_id)
        or not _is_uint64(expires_at)
        or (type(expires_at) is int and expires_at < 1)
    ):
        _malformed()
    assert type(sandbox_id) is str and type(lease_id) is str and type(expires_at) is int
    return SandboxClaim(
        version=version,
        sandbox_id=sandbox_id,
        state=state,
        lease_id=lease_id,
        expires_at_unix_ms=expires_at,
    )


def decode_sandbox_status(raw: StrictJsonValue) -> SandboxStatus:
    obj = _require_object(raw, frozenset({"version", "sandbox_id", "state"}))
    version = _require_version(obj.get("version"))
    sandbox_id = obj.get("sandbox_id")
    state = _require_sandbox_state(obj.get("state"))
    if not is_valid_identifier(sandbox_id):
        _malformed()
    assert type(sandbox_id) is str
    return SandboxStatus(version=version, sandbox_id=sandbox_id, state=state)


def decode_lease(raw: StrictJsonValue) -> Lease:
    obj = _require_object(
        raw,
        frozenset({"version", "lease_id", "sandbox_id", "expires_at_unix_ms"}),
    )
    version = _require_version(obj.get("version"))
    lease_id = obj.get("lease_id")
    sandbox_id = obj.get("sandbox_id")
    expires_at = obj.get("expires_at_unix_ms")
    if (
        not is_valid_identifier(lease_id)
        or not is_valid_identifier(sandbox_id)
        or not _is_uint64(expires_at)
        or (type(expires_at) is int and expires_at < 1)
    ):
        _malformed()
    assert type(lease_id) is str and type(sandbox_id) is str and type(expires_at) is int
    return Lease(
        version=version,
        lease_id=lease_id,
        sandbox_id=sandbox_id,
        expires_at_unix_ms=expires_at,
    )


def decode_exec_result(raw: StrictJsonValue) -> ExecResult:
    obj = _require_object(
        raw,
        frozenset(
            {
                "version",
                "termination",
                "exit_code",
                "signal",
                "stdout",
                "stderr",
                "stdout_truncated",
                "stderr_truncated",
                "duration_ms",
            }
        ),
    )
    version = _require_version(obj.get("version"))
    termination_raw = obj.get("termination")
    exit_code = obj.get("exit_code")
    signal_num = obj.get("signal")
    stdout = obj.get("stdout")
    stderr = obj.get("stderr")
    stdout_truncated = obj.get("stdout_truncated")
    stderr_truncated = obj.get("stderr_truncated")
    duration_ms = obj.get("duration_ms")

    if (
        type(termination_raw) is not str
        or termination_raw not in _EXEC_TERMINATIONS
        or type(stdout) is not str
        or type(stderr) is not str
        or type(stdout_truncated) is not bool
        or type(stderr_truncated) is not bool
        or not _is_uint64(duration_ms)
    ):
        _malformed()

    try:
        decode_base64(stdout, MAX_EXEC_STREAM_BYTES)
        decode_base64(stderr, MAX_EXEC_STREAM_BYTES)
    except TahitiClientError:
        _malformed()

    assert type(duration_ms) is int
    termination = _EXEC_TERMINATIONS[termination_raw]
    if termination is ExecTerminationKind.EXITED:
        if not _is_int32(exit_code) or signal_num is not None:
            _malformed()
        assert type(exit_code) is int
        return ExecResult(
            version=version,
            termination=termination,
            exit_code=exit_code,
            signal=None,
            stdout=stdout,
            stderr=stderr,
            stdout_truncated=stdout_truncated,
            stderr_truncated=stderr_truncated,
            duration_ms=duration_ms,
        )
    if termination is ExecTerminationKind.SIGNALED:
        if (
            exit_code is not None
            or not _is_int32(signal_num)
            or (type(signal_num) is int and signal_num <= 0)
        ):
            _malformed()
        assert type(signal_num) is int
        return ExecResult(
            version=version,
            termination=termination,
            exit_code=None,
            signal=signal_num,
            stdout=stdout,
            stderr=stderr,
            stdout_truncated=stdout_truncated,
            stderr_truncated=stderr_truncated,
            duration_ms=duration_ms,
        )
    if exit_code is not None or signal_num is not None:
        _malformed()
    return ExecResult(
        version=version,
        termination=termination,
        exit_code=None,
        signal=None,
        stdout=stdout,
        stderr=stderr,
        stdout_truncated=stdout_truncated,
        stderr_truncated=stderr_truncated,
        duration_ms=duration_ms,
    )


def decode_file_read_result(raw: StrictJsonValue) -> FileReadResult:
    obj = _require_object(
        raw,
        frozenset({"version", "offset", "size", "modified_unix_ms", "eof", "data"}),
    )
    version = _require_version(obj.get("version"))
    offset = obj.get("offset")
    size = obj.get("size")
    modified = obj.get("modified_unix_ms")
    eof = obj.get("eof")
    data = obj.get("data")

    if (
        not _is_uint64(offset)
        or not _is_uint64(size)
        or not _is_uint64(modified)
        or type(eof) is not bool
        or type(data) is not str
    ):
        _malformed()

    try:
        decoded_len = len(decode_base64(data, MAX_READ_BYTES))
    except TahitiClientError:
        _malformed()

    assert type(offset) is int and type(size) is int and type(modified) is int
    end = offset + decoded_len
    if end > _UINT64_MAX:
        _malformed()
    overrun = decoded_len > 0 and end > size
    if overrun or eof != (end >= size):
        _malformed()

    return FileReadResult(
        version=version,
        offset=offset,
        size=size,
        modified_unix_ms=modified,
        eof=eof,
        data=data,
    )


def decode_file_listing(raw: StrictJsonValue) -> FileListing:
    obj = _require_object(raw, frozenset({"version", "entries", "omitted"}))
    version = _require_version(obj.get("version"))
    raw_entries = obj.get("entries")
    omitted = obj.get("omitted")

    if (
        not isinstance(raw_entries, list)
        or len(raw_entries) > MAX_LIST_ENTRIES
        or not _is_uint32(omitted)
    ):
        _malformed()

    entries: list[FileEntry] = []
    prev_name_bytes: bytes | None = None
    for item in raw_entries:
        entry_obj = _require_object(
            item,
            frozenset({"name", "kind", "size", "modified_unix_ms"}),
        )
        name = entry_obj.get("name")
        kind_raw = entry_obj.get("kind")
        size = entry_obj.get("size")
        modified = entry_obj.get("modified_unix_ms")

        if (
            not _is_valid_entry_name(name)
            or type(kind_raw) is not str
            or kind_raw not in _FILE_KINDS
            or not _is_uint64(size)
            or not _is_uint64(modified)
        ):
            _malformed()

        assert type(name) is str and type(size) is int and type(modified) is int
        kind = _FILE_KINDS[kind_raw]
        if kind is not FileKind.FILE and size != 0:
            _malformed()

        name_bytes = name.encode("utf-8")
        if prev_name_bytes is not None and prev_name_bytes >= name_bytes:
            _malformed()
        prev_name_bytes = name_bytes

        entries.append(FileEntry(name=name, kind=kind, size=size, modified_unix_ms=modified))

    assert type(omitted) is int
    return FileListing(version=version, entries=tuple(entries), omitted=omitted)


def decode_file_write_result(raw: StrictJsonValue) -> FileWriteResult:
    obj = _require_object(
        raw,
        frozenset({"version", "size", "sha256", "modified_unix_ms"}),
    )
    version = _require_version(obj.get("version"))
    size = obj.get("size")
    sha256 = obj.get("sha256")
    modified = obj.get("modified_unix_ms")
    if (
        not _is_uint64(size)
        or (type(size) is int and size > MAX_WRITE_BYTES)
        or not _is_valid_sha256(sha256)
        or not _is_uint64(modified)
    ):
        _malformed()
    assert type(size) is int and type(sha256) is str and type(modified) is int
    return FileWriteResult(
        version=version,
        size=size,
        sha256=sha256,
        modified_unix_ms=modified,
    )


def decode_directory_create_result(raw: StrictJsonValue) -> DirectoryCreateResult:
    obj = _require_object(raw, frozenset({"version", "created"}))
    version = _require_version(obj.get("version"))
    created = obj.get("created")
    if type(created) is not bool:
        _malformed()
    return DirectoryCreateResult(version=version, created=created)


def decode_error_envelope(raw: StrictJsonValue) -> ErrorEnvelope:
    obj = _require_object(raw, frozenset({"version", "code", "message"}))
    version = _require_version(obj.get("version"))
    code_raw = obj.get("code")
    message = obj.get("message")
    if (
        type(code_raw) is not str
        or code_raw not in _ERROR_CODES
        or type(message) is not str
        or not message
        or len(message.encode("utf-8")) > 1024
    ):
        _malformed()
    return ErrorEnvelope(
        version=version,
        code=_ERROR_CODES[code_raw],
        message=message,
    )

"""Golden HTTP conformance tests (all 53 fixtures) and OpenAPI 1:1 parity test."""

from __future__ import annotations

import asyncio
import json
import re
import ssl
from collections.abc import Callable, Coroutine, Iterator
from pathlib import Path
from typing import Final, cast

import pytest

from tahiti_client import (
    OPERATIONS,
    AsyncTahitiClient,
    DirectoryCreateRequest,
    DirectoryCreateResult,
    ErrorCode,
    ErrorKind,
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
    TahitiClient,
    TahitiClientError,
)
from tests.support import (
    RawTlsServer,
    RecordedRequest,
    TestPki,
    build_raw_http_response,
    generate_test_pki,
    repo_root,
)

type JsonObj = dict[str, object]

ALLOWED_REQUEST_HEADERS: Final[frozenset[str]] = frozenset(
    {
        "host",
        "connection",
        "content-type",
        "content-length",
        "tahiti-protocol-version",
        "idempotency-key",
        "tahiti-file-write",
        "tahiti-lease-id",
    }
)
IDENTITY_KEYS: Final[tuple[str, ...]] = (
    "tenant",
    "tenant_id",
    "workspace_id",
    "principal",
    "identity",
    "run_id",
)
SECRET_MARKER: Final[str] = "secret-token-value"


def _str(obj: JsonObj, key: str) -> str:
    val = obj[key]
    assert isinstance(val, str)
    return val


def _int(obj: JsonObj, key: str) -> int:
    val = obj[key]
    assert type(val) is int
    return val


def _bool(obj: JsonObj, key: str) -> bool:
    val = obj[key]
    assert type(val) is bool
    return val


def _str_list(obj: JsonObj, key: str) -> list[str]:
    val = obj[key]
    assert isinstance(val, list)
    return [str(x) for x in val]


def _version(obj: JsonObj) -> ProtocolVersion:
    ver = cast(JsonObj, obj["version"])
    return ProtocolVersion(major=_int(ver, "major"), minor=_int(ver, "minor"))


def _fixture_files() -> list[Path]:
    fixtures_dir = repo_root() / "protocol" / "fixtures" / "http"
    files = sorted(fixtures_dir.glob("*.json"))
    assert len(files) >= 50, f"expected >= 50 golden fixtures, found {len(files)}"
    return files


def _build_request_model(operation: str, req_raw: object) -> object:
    if not isinstance(req_raw, dict):
        return req_raw
    req = cast(JsonObj, req_raw)
    if operation == "create_sandbox":
        allowed = {"version", "sandbox_id", "image", "scopes"}
        if not set(req.keys()).issubset(allowed):
            return req  # Pass forged dict straight to client to verify fail-closed rejection
        return SandboxSpec(
            version=_version(req),
            sandbox_id=_str(req, "sandbox_id"),
            image=_str(req, "image"),
            scopes=_str_list(req, "scopes"),
        )
    if operation == "exec":
        allowed = {"version", "sandbox_id", "argv", "cwd", "timeout_ms", "scopes"}
        if not set(req.keys()).issubset(allowed):
            return req
        cwd_raw = req.get("cwd")
        cwd = cwd_raw if isinstance(cwd_raw, str) else None
        return ExecRequest(
            version=_version(req),
            sandbox_id=_str(req, "sandbox_id"),
            argv=_str_list(req, "argv"),
            cwd=cwd,
            timeout_ms=_int(req, "timeout_ms"),
            scopes=_str_list(req, "scopes"),
        )
    if operation == "read_file":
        allowed = {"version", "sandbox_id", "path", "offset", "max_bytes", "scopes"}
        if not set(req.keys()).issubset(allowed):
            return req
        offset_raw = req.get("offset", 0)
        assert type(offset_raw) is int
        return FileReadRequest(
            version=_version(req),
            sandbox_id=_str(req, "sandbox_id"),
            path=_str(req, "path"),
            offset=offset_raw,
            max_bytes=_int(req, "max_bytes"),
            scopes=_str_list(req, "scopes"),
        )
    if operation == "list_files":
        allowed = {"version", "sandbox_id", "path", "scopes"}
        if not set(req.keys()).issubset(allowed):
            return req
        path_raw = req.get("path")
        path = path_raw if isinstance(path_raw, str) else None
        return FileListRequest(
            version=_version(req),
            sandbox_id=_str(req, "sandbox_id"),
            path=path,
            scopes=_str_list(req, "scopes"),
        )
    if operation == "write_file":
        allowed = {"version", "sandbox_id", "path", "size", "sha256", "overwrite", "scopes"}
        if not set(req.keys()).issubset(allowed):
            return req
        overwrite_raw = req.get("overwrite", False)
        assert type(overwrite_raw) is bool
        return FileWriteRequest(
            version=_version(req),
            sandbox_id=_str(req, "sandbox_id"),
            path=_str(req, "path"),
            size=_int(req, "size"),
            sha256=_str(req, "sha256"),
            overwrite=overwrite_raw,
            scopes=_str_list(req, "scopes"),
        )
    if operation == "create_directory":
        allowed = {"version", "sandbox_id", "path", "parents", "scopes"}
        if not set(req.keys()).issubset(allowed):
            return req
        parents_raw = req.get("parents", False)
        assert type(parents_raw) is bool
        return DirectoryCreateRequest(
            version=_version(req),
            sandbox_id=_str(req, "sandbox_id"),
            path=_str(req, "path"),
            parents=parents_raw,
            scopes=_str_list(req, "scopes"),
        )
    if operation == "renew_lease":
        allowed = {"version", "sandbox_id"}
        if not set(req.keys()).issubset(allowed):
            return req
        return LeaseRenewRequest(
            version=_version(req),
            sandbox_id=_str(req, "sandbox_id"),
        )
    return req


def _build_sync_call(
    client: TahitiClient,
    operation: str,
    inp: JsonObj,
) -> Callable[[], object]:
    lease_id = inp["lease_id"] if isinstance(inp.get("lease_id"), str) else ""
    idem_key = inp["idempotency_key"] if isinstance(inp.get("idempotency_key"), str) else ""
    sandbox_id = inp["sandbox_id"] if isinstance(inp.get("sandbox_id"), str) else ""
    assert isinstance(lease_id, str) and isinstance(idem_key, str) and isinstance(sandbox_id, str)
    req = _build_request_model(operation, inp.get("request"))

    if operation == "create_sandbox":
        return lambda: client.create_sandbox(idem_key, cast(SandboxSpec, req))
    if operation == "release_sandbox":
        return lambda: client.release_sandbox(idem_key, sandbox_id)
    if operation == "exec":
        return lambda: client.exec(lease_id, cast(ExecRequest, req))
    if operation == "read_file":
        return lambda: client.read_file(lease_id, cast(FileReadRequest, req))
    if operation == "list_files":
        return lambda: client.list_files(lease_id, cast(FileListRequest, req))
    if operation == "write_file":
        content_str = inp.get("content", "")
        assert isinstance(content_str, str)
        content = content_str.encode("utf-8")
        return lambda: client.write_file(lease_id, cast(FileWriteRequest, req), content)
    if operation == "create_directory":
        return lambda: client.create_directory(lease_id, cast(DirectoryCreateRequest, req))
    if operation == "get_lease":
        return lambda: client.get_lease(lease_id)
    if operation == "renew_lease":
        return lambda: client.renew_lease(lease_id, cast(LeaseRenewRequest, req))
    raise AssertionError(f"unknown fixture operation: {operation}")


def _build_async_call(
    client: AsyncTahitiClient,
    operation: str,
    inp: JsonObj,
) -> Callable[[], Coroutine[object, object, object]]:
    lease_id = inp["lease_id"] if isinstance(inp.get("lease_id"), str) else ""
    idem_key = inp["idempotency_key"] if isinstance(inp.get("idempotency_key"), str) else ""
    sandbox_id = inp["sandbox_id"] if isinstance(inp.get("sandbox_id"), str) else ""
    assert isinstance(lease_id, str) and isinstance(idem_key, str) and isinstance(sandbox_id, str)
    req = _build_request_model(operation, inp.get("request"))

    if operation == "create_sandbox":
        return lambda: client.create_sandbox(idem_key, cast(SandboxSpec, req))
    if operation == "release_sandbox":
        return lambda: client.release_sandbox(idem_key, sandbox_id)
    if operation == "exec":
        return lambda: client.exec(lease_id, cast(ExecRequest, req))
    if operation == "read_file":
        return lambda: client.read_file(lease_id, cast(FileReadRequest, req))
    if operation == "list_files":
        return lambda: client.list_files(lease_id, cast(FileListRequest, req))
    if operation == "write_file":
        content_str = inp.get("content", "")
        assert isinstance(content_str, str)
        content = content_str.encode("utf-8")
        return lambda: client.write_file(lease_id, cast(FileWriteRequest, req), content)
    if operation == "create_directory":
        return lambda: client.create_directory(lease_id, cast(DirectoryCreateRequest, req))
    if operation == "get_lease":
        return lambda: client.get_lease(lease_id)
    if operation == "renew_lease":
        return lambda: client.renew_lease(lease_id, cast(LeaseRenewRequest, req))
    raise AssertionError(f"unknown fixture operation: {operation}")


def _assert_expected_result(operation: str, actual: object, expected: object) -> None:
    if operation == "exec" and expected is None:
        assert actual is None
        return
    assert isinstance(expected, dict)
    exp = cast(JsonObj, expected)
    if operation == "create_sandbox":
        assert actual == SandboxClaim(
            version=_version(exp),
            sandbox_id=_str(exp, "sandbox_id"),
            state=SandboxState(_str(exp, "state")),
            lease_id=_str(exp, "lease_id"),
            expires_at_unix_ms=_int(exp, "expires_at_unix_ms"),
        )
    elif operation == "release_sandbox":
        assert actual == SandboxStatus(
            version=_version(exp),
            sandbox_id=_str(exp, "sandbox_id"),
            state=SandboxState(_str(exp, "state")),
        )
    elif operation == "exec":
        exit_code_raw = exp.get("exit_code")
        signal_raw = exp.get("signal")
        assert actual == ExecResult(
            version=_version(exp),
            termination=ExecTerminationKind(_str(exp, "termination")),
            exit_code=exit_code_raw if type(exit_code_raw) is int else None,
            signal=signal_raw if type(signal_raw) is int else None,
            stdout=_str(exp, "stdout"),
            stderr=_str(exp, "stderr"),
            stdout_truncated=_bool(exp, "stdout_truncated"),
            stderr_truncated=_bool(exp, "stderr_truncated"),
            duration_ms=_int(exp, "duration_ms"),
        )
    elif operation == "read_file":
        assert actual == FileReadResult(
            version=_version(exp),
            offset=_int(exp, "offset"),
            size=_int(exp, "size"),
            modified_unix_ms=_int(exp, "modified_unix_ms"),
            eof=_bool(exp, "eof"),
            data=_str(exp, "data"),
        )
    elif operation == "list_files":
        raw_entries = exp["entries"]
        assert isinstance(raw_entries, list)
        entries = tuple(
            FileEntry(
                name=_str(cast(JsonObj, item), "name"),
                kind=FileKind(_str(cast(JsonObj, item), "kind")),
                size=_int(cast(JsonObj, item), "size"),
                modified_unix_ms=_int(cast(JsonObj, item), "modified_unix_ms"),
            )
            for item in raw_entries
        )
        assert actual == FileListing(
            version=_version(exp),
            entries=entries,
            omitted=_int(exp, "omitted"),
        )
    elif operation == "write_file":
        assert actual == FileWriteResult(
            version=_version(exp),
            size=_int(exp, "size"),
            sha256=_str(exp, "sha256"),
            modified_unix_ms=_int(exp, "modified_unix_ms"),
        )
    elif operation == "create_directory":
        assert actual == DirectoryCreateResult(
            version=_version(exp),
            created=_bool(exp, "created"),
        )
    elif operation in ("get_lease", "renew_lease"):
        assert actual == Lease(
            version=_version(exp),
            lease_id=_str(exp, "lease_id"),
            sandbox_id=_str(exp, "sandbox_id"),
            expires_at_unix_ms=_int(exp, "expires_at_unix_ms"),
        )
    else:
        raise AssertionError(f"unhandled operation {operation}")


def _make_fixture_response(resp_obj: JsonObj) -> bytes:
    status = _int(resp_obj, "status")
    headers_raw = cast(dict[str, str], resp_obj.get("headers", {}))
    if "text" in resp_obj and resp_obj["text"] is not None:
        body = _str(resp_obj, "text").encode("utf-8")
    elif "json" in resp_obj and resp_obj["json"] is not None:
        body = json.dumps(resp_obj["json"], separators=(",", ":")).encode("utf-8")
    else:
        body = b""
    padding = resp_obj.get("padding")
    if type(padding) is int and padding > 0:
        body += b" " * padding
    return build_raw_http_response(status, headers_raw, body)


def _assert_recorded_request(rec: RecordedRequest, exp_req: JsonObj) -> None:
    assert rec.method == _str(exp_req, "method")
    assert rec.path == _str(exp_req, "path")
    assert rec.headers.get("connection") == ["close"]
    assert set(rec.headers.keys()).issubset(ALLOWED_REQUEST_HEADERS)

    exp_headers = cast(dict[str, str], exp_req.get("headers", {}))
    for k, v in exp_headers.items():
        actual_vals = rec.headers.get(k.lower(), [])
        assert len(actual_vals) == 1
        assert actual_vals[0] == v

    header_json = exp_req.get("header_json")
    if isinstance(header_json, dict):
        for k, expected_val in header_json.items():
            actual_vals = rec.headers.get(k.lower(), [])
            assert len(actual_vals) == 1
            assert json.loads(actual_vals[0]) == expected_val

    if "content" in exp_req and exp_req["content"] is not None:
        assert rec.body.decode("utf-8") == _str(exp_req, "content")
    elif exp_req.get("json") is not None:
        parsed = json.loads(rec.body.decode("utf-8"))
        assert parsed == exp_req["json"]
        if isinstance(parsed, dict):
            for key in IDENTITY_KEYS:
                assert key not in parsed
    else:
        assert rec.body == b""


@pytest.fixture(scope="module")
def shared_fixture_env() -> Iterator[tuple[TestPki, RawTlsServer, list[bytes]]]:
    pki = generate_test_pki()
    current_resp: list[bytes] = [build_raw_http_response(500, {}, b"")]

    def handler(_req: RecordedRequest, _conn: ssl.SSLSocket) -> bytes:
        return current_resp[0]

    server = RawTlsServer(pki, handler)
    try:
        yield pki, server, current_resp
    finally:
        server.close()
        pki.cleanup()


@pytest.mark.parametrize("fixture_path", _fixture_files(), ids=lambda p: p.name)
def test_golden_http_fixture_sync_and_async(
    fixture_path: Path,
    shared_fixture_env: tuple[TestPki, RawTlsServer, list[bytes]],
) -> None:
    pki, server, current_resp = shared_fixture_env
    fixture = cast(JsonObj, json.loads(fixture_path.read_text(encoding="utf-8")))
    operation = _str(fixture, "operation")
    inp = cast(JsonObj, fixture["input"])
    exp_req_spec = fixture["request"]
    resp_spec = fixture.get("response")
    expect_obj = cast(JsonObj, fixture["expect"])

    current_resp[0] = (
        _make_fixture_response(cast(JsonObj, resp_spec))
        if isinstance(resp_spec, dict)
        else build_raw_http_response(500, {}, b"")
    )

    sync_client = TahitiClient(server.base_url, ca_pem=pki.ca_cert_pem)
    async_client = AsyncTahitiClient(server.base_url, ca_pem=pki.ca_cert_pem)

    for mode in ("sync", "async"):
        before_conns = server.connections
        before_reqs = len(server.requests)

        if "error" in expect_obj:
            err_spec = cast(JsonObj, expect_obj["error"])
            expected_kind = ErrorKind(_str(err_spec, "kind"))
            with pytest.raises(TahitiClientError) as exc_info:
                if mode == "sync":
                    _build_sync_call(sync_client, operation, inp)()
                else:
                    asyncio.run(_build_async_call(async_client, operation, inp)())
            err = exc_info.value
            assert err.kind is expected_kind, (
                f"{fixture_path.name} ({mode}): expected {expected_kind}, got {err.kind}"
            )
            if expected_kind is ErrorKind.SERVER:
                assert err.status == _int(err_spec, "status")
                assert err.code is ErrorCode(_str(err_spec, "code"))
            else:
                assert err.status is None
                assert err.code is None

            err_text = f"{err} {err!r}"
            assert SECRET_MARKER not in err_text
            assert "attacker" not in err_text
            assert "localhost" not in err_text
            assert "https://" not in err_text
        else:
            if mode == "sync":
                actual = _build_sync_call(sync_client, operation, inp)()
            else:
                actual = asyncio.run(_build_async_call(async_client, operation, inp)())
            _assert_expected_result(operation, actual, expect_obj.get("result"))

        if exp_req_spec is None:
            assert server.connections == before_conns, (
                f"{fixture_path.name} ({mode}) must fail before opening a connection"
            )
        else:
            assert len(server.requests) == before_reqs + 1
            _assert_recorded_request(server.requests[-1], cast(JsonObj, exp_req_spec))


def test_openapi_operation_id_parity() -> None:
    openapi_text = (repo_root() / "protocol" / "openapi.yaml").read_text(encoding="utf-8")
    current_path: str | None = None
    current_method: str | None = None
    spec_ops: dict[str, tuple[str, str]] = {}

    for line in openapi_text.splitlines():
        path_match = re.match(r"^  (/v1/[^:]+):\s*$", line)
        if path_match is not None:
            current_path = path_match.group(1)
            current_method = None
            continue
        method_match = re.match(r"^    (get|post|put|patch|delete):\s*$", line)
        if method_match is not None and current_path is not None:
            current_method = method_match.group(1).upper()
            continue
        op_match = re.match(r"^      operationId:\s*([A-Za-z0-9_]+)\s*$", line)
        if op_match is not None and current_path is not None and current_method is not None:
            spec_ops[op_match.group(1)] = (current_method, current_path)

    assert len(spec_ops) == 9
    assert dict(OPERATIONS) == spec_ops

    # Verify both clients expose the exact 9 public operation methods and nothing extraneous.
    expected_methods = {
        "create_sandbox",
        "release_sandbox",
        "exec",
        "read_file",
        "list_files",
        "write_file",
        "create_directory",
        "get_lease",
        "renew_lease",
    }
    sync_public = {
        name
        for name, val in TahitiClient.__dict__.items()
        if not name.startswith("_") and callable(val) and name != "close"
    }
    async_public = {
        name
        for name, val in AsyncTahitiClient.__dict__.items()
        if not name.startswith("_") and callable(val) and name != "aclose"
    }
    assert sync_public == expected_methods
    assert async_public == expected_methods

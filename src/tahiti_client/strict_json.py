"""Strict RFC 8259 JSON parser for untrusted Tahiti protocol responses.

Invariants enforced:
- Strict UTF-8 decoding (rejects invalid byte sequences and UTF-8 BOM).
- Rejects duplicate keys in every JSON object at any nesting depth.
- Rejects non-standard JSON constants (``NaN``, ``Infinity``, ``-Infinity``).
- Rejects trailing non-RFC-8259-whitespace bytes after the root value.
- Rejects nesting deeper than ``MAX_JSON_DEPTH`` (32).
"""

from __future__ import annotations

import json
from typing import Final, NoReturn

from tahiti_client.errors import ErrorKind, TahitiClientError

type StrictJsonValue = (
    None | bool | int | float | str | list[StrictJsonValue] | dict[str, StrictJsonValue]
)
type StrictJsonObject = dict[str, StrictJsonValue]

MAX_JSON_DEPTH: Final[int] = 32
_RFC8259_WS: Final[frozenset[str]] = frozenset({" ", "\t", "\r", "\n"})


def _reject_constant(_constant: str) -> NoReturn:
    raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)


def _reject_duplicate_keys(
    pairs: list[tuple[str, StrictJsonValue]],
) -> StrictJsonObject:
    obj: StrictJsonObject = {}
    for key, value in pairs:
        if key in obj:
            raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
        obj[key] = value
    return obj


_DECODER: Final[json.JSONDecoder] = json.JSONDecoder(
    object_pairs_hook=_reject_duplicate_keys,
    parse_constant=_reject_constant,
)


def _narrow_json(value: object, depth: int = 0) -> StrictJsonValue:
    if depth > MAX_JSON_DEPTH:
        raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
    if value is None or type(value) in (bool, int, float, str):
        assert isinstance(value, type(None) | bool | int | float | str)
        return value
    if isinstance(value, dict):
        narrowed_obj: StrictJsonObject = {}
        for k, v in value.items():
            if type(k) is not str:
                raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
            narrowed_obj[k] = _narrow_json(v, depth + 1)
        return narrowed_obj
    if isinstance(value, list):
        return [_narrow_json(item, depth + 1) for item in value]
    raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)


def parse_strict_json_bytes(raw: bytes) -> StrictJsonValue:
    """Strictly parse a UTF-8 JSON payload according to RFC 8259."""
    if not isinstance(raw, bytes | bytearray | memoryview):
        raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)
    try:
        text = bytes(raw).decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE) from None

    if not text or text[0] == "\ufeff":
        raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)

    start = 0
    length = len(text)
    while start < length and text[start] in _RFC8259_WS:
        start += 1
    if start >= length:
        raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)

    try:
        value, end = _DECODER.raw_decode(text, start)
    except TahitiClientError:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError):
        raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE) from None

    while end < length and text[end] in _RFC8259_WS:
        end += 1
    if end != length:
        raise TahitiClientError.of(ErrorKind.MALFORMED_RESPONSE)

    return _narrow_json(value)

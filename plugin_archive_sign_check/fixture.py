"""Load one fixture file (the published test-vector layout), or raise InputError."""
import json
import math
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Tuple

from .codec import decode_standard

MAX_BYTES = 8 * 1024 * 1024
MAX_INT_DIGITS = 20
MAX_DEPTH = 100
_SPECIAL = re.compile(r'[\[\]{}"\\]')
_SURROGATE = re.compile("[\ud800-\udfff]")
REQUIRED = ("archive_base64", "signing_keys_response")
OPTIONAL = ("description", "signing")


class InputError(Exception):
    pass


class _Reject(ValueError):
    pass


@dataclass(frozen=True)
class Fixture:
    archive: bytes
    signing: Any  # None when the key is missing or null
    keys_response: Any


def _pairs(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise _Reject("duplicate key " + json.dumps(key) + " in a JSON object")
        out[key] = value
    return out


def _constant(name: str) -> Any:
    raise _Reject(name + " is not allowed")


def _float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise _Reject("number " + text + " is out of range")
    return value


def _int(text: str) -> Any:
    if len(text.lstrip("-")) > MAX_INT_DIGITS:
        raise _Reject("integer with more than %d digits" % MAX_INT_DIGITS)
    if text == "-0":
        return -0.0  # serde_json reads -0 as a float, so it is not an integer here either
    return int(text)


def _depth(text: str) -> int:
    """Deepest [ or { nesting outside strings. Linear, so every Python agrees."""
    depth = deepest = 0
    in_string, skip = False, -1
    for m in _SPECIAL.finditer(text):
        i, c = m.start(), m.group()
        if i == skip:
            continue
        if in_string:
            if c == "\\":
                skip = i + 1
            elif c == '"':
                in_string = False
        elif c == '"':
            in_string = True
        elif c in "[{":
            depth += 1
            deepest = max(deepest, depth)
        elif c in "]}":
            depth -= 1
    return deepest


def _has_surrogate(value: Any) -> bool:
    if isinstance(value, str):
        return _SURROGATE.search(value) is not None
    if isinstance(value, list):
        return any(_has_surrogate(v) for v in value)
    if isinstance(value, dict):
        return any(_has_surrogate(k) or _has_surrogate(v) for k, v in value.items())
    return False


def parse(data: bytes) -> Fixture:
    if len(data) > MAX_BYTES:
        raise InputError("file is larger than %d bytes" % MAX_BYTES)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise InputError("file is not UTF-8")
    if _depth(text) > MAX_DEPTH:
        raise InputError("JSON is nested deeper than %d levels" % MAX_DEPTH)
    try:
        doc = json.loads(
            text,
            object_pairs_hook=_pairs,
            parse_constant=_constant,
            parse_float=_float,
            parse_int=_int,
        )
    except _Reject as e:
        raise InputError(str(e))
    except json.JSONDecodeError:
        raise InputError("file is not valid JSON")
    if _has_surrogate(doc):
        raise InputError("a JSON string holds a lone surrogate")
    if not isinstance(doc, dict):
        raise InputError("top level must be a JSON object")
    for key in sorted(doc):
        if key not in REQUIRED and key not in OPTIONAL:
            raise InputError("unknown key " + json.dumps(key))
    for key in REQUIRED:
        if key not in doc:
            raise InputError("missing key " + json.dumps(key))
    if "description" in doc and not isinstance(doc["description"], str):
        raise InputError("description must be a string")
    text_archive = doc["archive_base64"]
    archive = decode_standard(text_archive) if isinstance(text_archive, str) else None
    if archive is None:
        raise InputError("archive_base64 must be standard base64")
    return Fixture(archive, doc.get("signing"), doc["signing_keys_response"])

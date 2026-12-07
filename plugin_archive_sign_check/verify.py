"""The archive check: signing metadata, digest, signing key, then the RSA signature."""
import hashlib
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from .codec import decode_standard, parse_rsa_public_key
from .fixture import Fixture
from .pkcs1 import verify_sha256

ALGORITHM = "RSA_PKCS1_SHA256"
RELEASE_PURPOSE = "PLUGIN_RELEASE_ARCHIVE_SIGNING"
EVAL_PURPOSE = "EVAL_PLUGIN_RELEASE_ARCHIVE_SIGNING"
METADATA_FIELDS = ("sha256", "signature", "key_id", "algorithm")
KEY_FIELDS = ("key_id", "purpose", "algorithm", "public_key_spki_der_base64")
MAX_SIGNATURE_BASE64_BYTES = 2048
MAX_KEY_ID_BYTES = 512
MAX_SIGNING_KEYS = 64
MAX_PUBLIC_KEY_BASE64_BYTES = 16 * 1024
MAX_U64 = 2 ** 64 - 1
_LOWER_HEX_64 = re.compile(r"[0-9a-f]{64}")
MESSAGES = {
    "malformed_metadata": "archive signature metadata is malformed",
    "unsupported_archive_algorithm": "archive signature algorithm is unsupported",
    "digest_mismatch": "archive digest does not match its signed metadata",
    "invalid_signing_keys_response": "archive signing-key response is invalid",
    "unknown_signing_key": "archive signing key is unknown",
    "unsupported_key_purpose": "archive signing key has an unsupported purpose",
    "unsupported_key_algorithm": "archive signing key has an unsupported algorithm",
    "invalid_public_key": "archive signing public key is invalid",
    "signature_mismatch": "archive signature does not verify",
}


@dataclass(frozen=True)
class Outcome:
    archive_bytes: int
    archive_sha256: str
    outcome: str  # "verified", "not_required" or "failed"
    reason: Optional[str]  # a MESSAGES key when outcome is "failed"
    archive_kind: str  # "release", "eval" or "unknown"


class _Failure(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _strings(value: Any, names: Tuple[str, ...]) -> bool:
    return isinstance(value, dict) and all(type(value.get(n)) is str for n in names)


def _metadata(signing: Any) -> Tuple[bytes, bytes, str]:
    """Digest, signature bytes and key id from the signing object. Other members are ignored."""
    if not _strings(signing, METADATA_FIELDS):
        raise _Failure("malformed_metadata")
    if signing["algorithm"] != ALGORITHM:
        raise _Failure("unsupported_archive_algorithm")
    digest_text, signature_text, key_id = signing["sha256"], signing["signature"], signing["key_id"]
    if not _LOWER_HEX_64.fullmatch(digest_text):
        raise _Failure("malformed_metadata")
    key_id_bytes = len(key_id.encode("utf-8"))
    if len(signature_text.encode("utf-8")) > MAX_SIGNATURE_BASE64_BYTES:
        raise _Failure("malformed_metadata")
    if key_id_bytes == 0 or key_id_bytes > MAX_KEY_ID_BYTES:
        raise _Failure("malformed_metadata")
    signature = decode_standard(signature_text)
    if not signature:
        raise _Failure("malformed_metadata")
    return bytes.fromhex(digest_text), signature, key_id


def _key(entry: Any) -> Dict[str, str]:
    """serde reads a key from an object with the four strings, or from an array of exactly those
    four strings in field order."""
    if isinstance(entry, list) and len(entry) == len(KEY_FIELDS) and all(type(v) is str for v in entry):
        return dict(zip(KEY_FIELDS, entry))
    if _strings(entry, KEY_FIELDS):
        return entry
    raise _Failure("invalid_signing_keys_response")


def _key_list(keys: Any) -> List[Dict[str, str]]:
    if not isinstance(keys, list):
        raise _Failure("invalid_signing_keys_response")
    return [_key(entry) for entry in keys]


def _key_map(response: Any) -> Dict[str, Optional[Dict[str, str]]]:
    """key_id -> key, or None when the key sits in the wrong list for its purpose. Like serde, the
    response may also be the array [keys, eval_keys, cache_ttl_seconds]."""
    if isinstance(response, list) and len(response) == 3:
        release, evaluation, ttl = _key_list(response[0]), _key_list(response[1]), response[2]
    elif isinstance(response, dict) and "keys" in response:
        release = _key_list(response["keys"])
        evaluation = _key_list(response["eval_keys"]) if "eval_keys" in response else []
        ttl = response.get("cache_ttl_seconds")
    else:
        raise _Failure("invalid_signing_keys_response")
    if type(ttl) is not int or ttl < 0 or ttl > MAX_U64:
        raise _Failure("invalid_signing_keys_response")
    if not 0 < len(release) + len(evaluation) <= MAX_SIGNING_KEYS:
        raise _Failure("invalid_signing_keys_response")
    keys: Dict[str, Optional[Dict[str, str]]] = {}
    for listed, purpose in ((release, RELEASE_PURPOSE), (evaluation, EVAL_PURPOSE)):
        for key in listed:
            key_id = key["key_id"]
            too_long = len(key["public_key_spki_der_base64"].encode("utf-8")) > MAX_PUBLIC_KEY_BASE64_BYTES
            if not key_id or too_long or key_id in keys:
                raise _Failure("invalid_signing_keys_response")
            keys[key_id] = key if key["purpose"] == purpose else None
    return keys


def evaluate(fixture: Fixture) -> Outcome:
    digest = hashlib.sha256(fixture.archive).digest()
    kind = "unknown"

    def done(outcome: str, reason: Optional[str] = None) -> Outcome:
        return Outcome(len(fixture.archive), digest.hex(), outcome, reason, kind)

    if fixture.signing is None:
        return done("not_required")
    try:
        expected, signature, key_id = _metadata(fixture.signing)
        if digest != expected:
            raise _Failure("digest_mismatch")
        keys = _key_map(fixture.keys_response)
        if key_id not in keys:
            raise _Failure("unknown_signing_key")
        key = keys[key_id]
        if key is None:
            raise _Failure("unsupported_key_purpose")
        kind = "release" if key["purpose"] == RELEASE_PURPOSE else "eval"
        if key["algorithm"] != ALGORITHM:
            raise _Failure("unsupported_key_algorithm")
        der = decode_standard(key["public_key_spki_der_base64"])
        public_key = None if der is None else parse_rsa_public_key(der)
        if public_key is None:
            raise _Failure("invalid_public_key")
        if not verify_sha256(public_key[0], public_key[1], signature, digest):
            raise _Failure("signature_mismatch")
    except _Failure as failure:
        return done("failed", failure.reason)
    return done("verified")

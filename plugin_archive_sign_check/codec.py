"""Strict standard base64 and a DER reader for RSA public keys."""
import base64
import binascii
import re
from typing import Optional, Tuple

_B64 = re.compile(r"(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?")
SEQUENCE, INTEGER, BIT_STRING, OID = 0x30, 0x02, 0x03, 0x06
# rsaEncryption, rsaesOaep and X.500 id-ea-rsa: the OIDs the verifier maps to a plain RSA key.
RSA_OIDS = (
    bytes.fromhex("2a864886f70d010101"),
    bytes.fromhex("2a864886f70d010107"),
    bytes.fromhex("55080101"),
)
MAX_MODULUS_BITS = 16384
MAX_EXPONENT_BITS = 33


def decode_standard(text: str) -> Optional[bytes]:
    """Standard alphabet, padding required, unused bits zero. Anything else is None."""
    if not _B64.fullmatch(text):
        return None
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return None
    if base64.b64encode(raw).decode("ascii") != text:
        return None
    return raw


def _element(data: bytes, pos: int, tag: int) -> Optional[Tuple[bytes, int]]:
    """One DER element with this tag at pos: (contents, next position), or None."""
    if pos + 2 > len(data) or data[pos] != tag:
        return None
    first = data[pos + 1]
    pos += 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4 or pos + count > len(data):
            return None
        if data[pos] == 0:
            return None
        length = int.from_bytes(data[pos:pos + count], "big")
        if length < 0x80:
            return None
        pos += count
    if length > len(data) - pos:
        return None
    return data[pos:pos + length], pos + length


def _unsigned(data: bytes, pos: int) -> Optional[Tuple[int, int]]:
    got = _element(data, pos, INTEGER)
    if got is None:
        return None
    body, end = got
    if not body or body[0] & 0x80:
        return None
    if len(body) > 1 and body[0] == 0 and not body[1] & 0x80:
        return None
    return int.from_bytes(body, "big"), end


def _rsa_public_key(data: bytes) -> Optional[Tuple[int, int]]:
    """PKCS#1 RSAPublicKey filling all of data, with the library's public-key checks."""
    got = _element(data, 0, SEQUENCE)
    if got is None or got[1] != len(data):
        return None
    body = got[0]
    n_got = _unsigned(body, 0)
    if n_got is None:
        return None
    e_got = _unsigned(body, n_got[1])
    if e_got is None or e_got[1] != len(body):
        return None
    n, e = n_got[0], e_got[0]
    if n.bit_length() > MAX_MODULUS_BITS or n % 2 == 0:
        return None
    if e % 2 == 0 or e.bit_length() < 2 or e.bit_length() > MAX_EXPONENT_BITS:
        return None
    return n, e


def parse_rsa_public_key(der: bytes) -> Optional[Tuple[int, int]]:
    """(modulus, exponent) from a PKCS#1 RSAPublicKey or an RSA SubjectPublicKeyInfo, else None."""
    key = _rsa_public_key(der)
    if key is not None:
        return key
    outer = _element(der, 0, SEQUENCE)  # bytes after the outer SEQUENCE are ignored
    if outer is None:
        return None
    body = outer[0]
    algorithm = _element(body, 0, SEQUENCE)
    if algorithm is None:
        return None
    bits = _element(body, algorithm[1], BIT_STRING)
    if bits is None or bits[1] != len(body):
        return None
    oid = _element(algorithm[0], 0, OID)  # parameters after the OID are ignored
    if oid is None or oid[0] not in RSA_OIDS:
        return None
    if not bits[0] or bits[0][0] != 0:
        return None
    return _rsa_public_key(bits[0][1:])

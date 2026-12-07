"""Offline tests. They pass a dict-backed reader to cli.main and write no file.

Signed cases use invented moduli: products of Mersenne primes 2**p - 1. Euler's totient of such
an n is known, so a test can sign without a private-key file. The verifier only needs an odd n.
"""
import base64
import copy
import functools
import hashlib
import io
import json
import os
import unittest
from typing import Any, Dict, List, Optional, Tuple

from plugin_archive_sign_check.cli import HELP, USAGE, main
from plugin_archive_sign_check.pkcs1 import SHA256_DIGEST_INFO

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(os.path.dirname(HERE), "samples")
VECTOR = "plugin_archive_signing_v1.json"
VECTOR_SHA256 = "954405f4cb8830c7aecaaeb5e9e6b13fa7051d2b8e2ff1a248b2c74b1a5102b3"
RELEASE = "PLUGIN_RELEASE_ARCHIVE_SIGNING"
EVAL = "EVAL_PLUGIN_RELEASE_ARCHIVE_SIGNING"
ALG = "RSA_PKCS1_SHA256"
RSA_OID = bytes.fromhex("2a864886f70d010101")
NULL = b"\x05\x00"
ARCHIVE = b"invented archive bytes\n"


def sample(name: str) -> bytes:
    with open(os.path.join(SAMPLES, name), "rb") as f:
        return f.read()


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def tlv(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 0x80:
        return bytes([tag, n]) + body
    size = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(size)]) + size + body


def uint(value: int) -> bytes:
    body = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    return tlv(0x02, b"\x00" + body if body[0] & 0x80 else body)


def pkcs1(n: int, e: int) -> bytes:
    return tlv(0x30, uint(n) + uint(e))


def spki(n: int, e: int, oid: bytes = RSA_OID, params: bytes = NULL, pad: bytes = b"\x00") -> bytes:
    return tlv(0x30, tlv(0x30, tlv(0x06, oid) + params) + tlv(0x03, pad + pkcs1(n, e)))


MERSENNE_EXPONENTS = (61, 89, 107, 127, 521, 607, 1279, 2203, 2281, 3217, 4253, 4423)


@functools.lru_cache(maxsize=None)
def exponents(bits: int) -> Tuple[int, ...]:
    """Fewest Mersenne prime exponents p (2**p - 1 is prime) that add up to bits."""
    best: Dict[int, Tuple[int, ...]] = {0: ()}
    for total in range(1, bits + 1):
        options = [best[total - p] + (p,) for p in MERSENNE_EXPONENTS if total - p in best]
        if options:
            best[total] = min(options, key=len)
    return best[bits]


def modulus(bits: int) -> int:
    """An invented odd modulus with exactly `bits` bits: a product of Mersenne primes."""
    n = 1
    for p in exponents(bits):
        n *= 2 ** p - 1
    assert n.bit_length() == bits
    return n


def totient(n: int) -> int:
    out = 1
    for p in sorted(set(exponents(n.bit_length()))):
        m = 2 ** p - 1
        k = 0
        while n % m == 0:
            n //= m
            k += 1
        out *= (m - 1) * m ** (k - 1)
    assert n == 1
    return out


@functools.lru_cache(maxsize=None)
def sign(n: int, e: int, data: bytes) -> bytes:
    size = (n.bit_length() + 7) // 8
    tail = SHA256_DIGEST_INFO + hashlib.sha256(data).digest()
    encoded = b"\x00\x01" + b"\xff" * (size - len(tail) - 3) + b"\x00" + tail
    return sign_block(n, e, encoded)


def sign_block(n: int, e: int, block: bytes) -> bytes:
    """Raw RSA on any encoded block, so tests can forge wrong encodings."""
    d = pow(e, -1, totient(n))
    return pow(int.from_bytes(block, "big"), d, n).to_bytes((n.bit_length() + 7) // 8, "big")


def key(key_id: str = "k1", purpose: str = RELEASE, der: Optional[bytes] = None) -> Dict[str, str]:
    if der is None:
        der = spki(modulus(2048), 65537)
    return {"key_id": key_id, "purpose": purpose, "algorithm": ALG, "public_key_spki_der_base64": b64(der)}


def fixture(bits: int = 2048, e: int = 65537, der: Optional[bytes] = None, archive: bytes = ARCHIVE) -> Dict[str, Any]:
    n = modulus(bits)
    return {
        "archive_base64": b64(archive),
        "signing": {"sha256": hashlib.sha256(archive).hexdigest(), "signature": b64(sign(n, e, archive)),
                    "key_id": "k1", "algorithm": ALG},
        "signing_keys_response": {"keys": [key(der=spki(n, e) if der is None else der)], "cache_ttl_seconds": 600},
    }


def run(argv: List[str], files: Dict[str, Any]) -> Tuple[int, str, str]:
    def reader(path: str) -> bytes:
        if path not in files:
            raise FileNotFoundError(path)
        value = files[path]
        if isinstance(value, BaseException):
            raise value
        return value

    out, err = io.StringIO(), io.StringIO()
    code = main(argv, out, err, reader)
    return code, out.getvalue(), err.getvalue()


def check(doc: Any) -> Tuple[int, Dict[str, Any]]:
    code, out, err = run(["--json", "f.json"], {"f.json": json.dumps(doc).encode()})
    if code == 2:
        raise AssertionError("input error: " + err)
    return code, json.loads(out)


def reason(doc: Any) -> str:
    """The failure reason, or the outcome when nothing failed."""
    result = check(doc)[1]
    return result["reason"] or result["outcome"]


def edit(doc: Dict[str, Any], path: str, value: Any) -> Dict[str, Any]:
    """Copy doc and set (or, with ..., delete) one member named by a dotted path."""
    out = copy.deepcopy(doc)
    parts = path.split(".")
    node: Any = out
    for part in parts[:-1]:
        node = node[int(part)] if isinstance(node, list) else node[part]
    if value is ...:
        del node[parts[-1]]
    else:
        node[parts[-1]] = value
    return out


class FixtureTests(unittest.TestCase):
    def input_error(self, data: bytes, message: str) -> None:
        code, out, err = run(["f.json"], {"f.json": data})
        self.assertEqual((code, out), (2, ""), err)
        self.assertEqual(err, "error: " + message + "\n" + USAGE + "\n")

    def test_invalid_utf8_and_json(self) -> None:
        self.input_error(b"\xff{}", "file is not UTF-8")
        for data in (b"", b" ", b'{"a": 1,}', b"[1,]", b"\xef\xbb\xbf{}", b"{} {}",
                     b"{'a': 1}", b'{"a": tru}', b'"a\nb"', b'"\\x"', b"// x\n{}"):
            self.input_error(data, "file is not valid JSON")

    def test_strict_json_values(self) -> None:
        self.input_error(b'{"a": 1, "a": 2}', 'duplicate key "a" in a JSON object')
        self.input_error(b'{"x": {"k": 1, "k": 1}}', 'duplicate key "k" in a JSON object')
        self.input_error(b'{"x": NaN}', "NaN is not allowed")
        self.input_error(b'{"x": Infinity}', "Infinity is not allowed")
        self.input_error(b'{"x": -Infinity}', "-Infinity is not allowed")
        self.input_error(b'{"x": 1e400}', "number 1e400 is out of range")
        self.input_error(b'{"x": 123456789012345678901}', "integer with more than 20 digits")
        self.input_error(b'{"x": -123456789012345678901}', "integer with more than 20 digits")
        self.input_error(b'{"x": "\\ud800"}', "a JSON string holds a lone surrogate")
        self.input_error(b'{"\\udfff": 1}', "a JSON string holds a lone surrogate")
        deep = "JSON is nested deeper than 100 levels"
        self.input_error(b"[" * 200000 + b"]" * 200000, deep)
        self.input_error(b"[" * 101, deep)
        for depth, code in ((98, 0), (99, 2)):
            nested = json.loads("[" * depth + "]" * depth)
            data = json.dumps(edit(fixture(), "signing_keys_response.extra", nested)).encode()
            self.assertEqual(run(["f"], {"f": data})[0], code, depth)
        text = '["[[{{", "\\\\[", "\\"{[", {"a\\\\": ' + "[" * 98 + "]" * 98 + "}]"
        self.input_error(text.encode(), "top level must be a JSON object")
        self.input_error(text.replace("[" * 98, "[" * 99).replace("]" * 98, "]" * 99).encode(), deep)

    def test_top_level_shape(self) -> None:
        def doc(path: str, value: Any) -> bytes:
            return json.dumps(edit(fixture(), path, value)).encode()

        self.input_error(b"[]", "top level must be a JSON object")
        self.input_error(b'"x"', "top level must be a JSON object")
        self.input_error(doc("zeta", 1), 'unknown key "zeta"')
        self.input_error(doc("Signing", None), 'unknown key "Signing"')
        self.input_error(doc("\u00e9", 1), 'unknown key "\\u00e9"')
        self.input_error(doc("archive_base64", ...), 'missing key "archive_base64"')
        self.input_error(doc("signing_keys_response", ...), 'missing key "signing_keys_response"')
        self.input_error(doc("description", 1), "description must be a string")
        bad = "archive_base64 must be standard base64"
        for value in (None, 1, [], "aW52ZQ", "aW52ZR==", "aW52 ZQ==", "aW52ZQ==\n", "aW5-ZQ==", "====", "aW52ZQ==="):
            self.input_error(doc("archive_base64", value), bad)
        self.assertEqual(check(edit(fixture(), "description", "\u00e9 text"))[0], 0)
        empty = fixture(archive=b"")
        self.assertEqual(empty["archive_base64"], "")
        self.assertEqual(check(empty)[1]["archive_bytes"], 0)
        self.assertEqual(reason(empty), "verified")

    def test_file_errors(self) -> None:
        q = '"no\\u00e9.json"'
        cases = [
            ({}, q + ": no such file"),
            ({"no\u00e9.json": IsADirectoryError()}, q + ": is a directory"),
            ({"no\u00e9.json": PermissionError()}, q + ": cannot read (PermissionError)"),
        ]
        for files, message in cases:
            code, out, err = run(["no\u00e9.json"], files)
            self.assertEqual((code, out, err), (2, "", "error: " + message + "\n" + USAGE + "\n"))
        self.input_error(b" " * (8 * 1024 * 1024 + 1), "file is larger than 8388608 bytes")
        out, err = io.StringIO(), io.StringIO()
        code = main(["/dev/zero"], out, err)
        self.assertEqual((code, out.getvalue()), (2, ""))
        self.assertEqual(err.getvalue(), "error: file is larger than 8388608 bytes\n" + USAGE + "\n")


class MetadataTests(unittest.TestCase):
    def test_signing_absent_or_null_not_required(self) -> None:
        for doc in (edit(fixture(), "signing", ...), edit(fixture(), "signing", None)):
            broken = edit(doc, "signing_keys_response", "not checked")
            for d in (doc, broken):
                code, result = check(d)
                self.assertEqual(code, 0)
                self.assertEqual(result["outcome"], "not_required")
                self.assertIsNone(result["reason"])
                self.assertEqual(result["archive_kind"], "unknown")

    def test_signing_shape_malformed(self) -> None:
        doc = fixture()
        s = doc["signing"]
        for value in (True, 1, "x", [], {}, [s["sha256"], s["signature"], s["key_id"], s["algorithm"]]):
            self.assertEqual(reason(edit(doc, "signing", value)), "malformed_metadata", value)
        for field in ("sha256", "signature", "key_id", "algorithm"):
            self.assertEqual(reason(edit(doc, "signing." + field, ...)), "malformed_metadata", field)
            for value in (None, 1, True, [], {}):
                self.assertEqual(reason(edit(doc, "signing." + field, value)), "malformed_metadata", field)
        self.assertEqual(reason(edit(doc, "signing.extra", {"x": 1})), "verified")

    def test_algorithm_checked_before_other_fields(self) -> None:
        doc = fixture()
        for value in ("RSA_PSS_SHA256", "rsa_pkcs1_sha256", "RSA_PKCS1_SHA256 ", ""):
            self.assertEqual(reason(edit(doc, "signing.algorithm", value)), "unsupported_archive_algorithm")
        worse = edit(edit(doc, "signing.algorithm", "RSA_PSS_SHA256"), "signing.sha256", "zz")
        self.assertEqual(reason(worse), "unsupported_archive_algorithm")
        self.assertEqual(reason(edit(worse, "signing.key_id", ...)), "malformed_metadata")

    def test_sha256_must_be_64_lowercase_hex(self) -> None:
        doc = fixture()
        good = doc["signing"]["sha256"]
        for value in (good.upper(), good[:-1], good + "0", " " + good[1:], good[:-1] + "g",
                      good[:-1] + "\u0661", "0x" + good[2:], ""):
            self.assertEqual(reason(edit(doc, "signing.sha256", value)), "malformed_metadata", value)

    def test_signature_and_key_id_limits(self) -> None:
        doc = fixture()
        sig = doc["signing"]["signature"]
        for value in ("", sig.rstrip("="), sig + "=", " " + sig[1:], sig[:10] + "\n" + sig[10:],
                      sig[:-3] + "-==", sig[:-3] + "_==",
                      "QR==", "QUJ=", "A" * 2052):
            self.assertEqual(reason(edit(doc, "signing.signature", value)), "malformed_metadata", value[:20])
        self.assertEqual(reason(edit(doc, "signing.signature", "A" * 2048)), "signature_mismatch")
        self.assertEqual(reason(edit(doc, "signing.signature", "AA==")), "signature_mismatch")
        for value in ("", "x" * 513, "\u00e9" * 257):
            self.assertEqual(reason(edit(doc, "signing.key_id", value)), "malformed_metadata", len(value))
        for value in ("x" * 512, "\u00e9" * 256):
            self.assertEqual(reason(edit(doc, "signing.key_id", value)), "unknown_signing_key", len(value))


class DigestAndKeyTests(unittest.TestCase):
    def test_digest_mismatch_comes_before_keys(self) -> None:
        doc = fixture()
        changed = edit(doc, "archive_base64", b64(ARCHIVE[:-1] + b"!"))
        self.assertEqual(reason(changed), "digest_mismatch")
        self.assertEqual(reason(edit(changed, "signing_keys_response", None)), "digest_mismatch")
        self.assertEqual(reason(edit(doc, "archive_base64", b64(ARCHIVE + b"x"))), "digest_mismatch")
        self.assertEqual(check(changed)[1]["archive_kind"], "unknown")

    def test_keys_response_shape(self) -> None:
        doc = fixture()
        k = doc["signing_keys_response"]["keys"][0]
        bad = "invalid_signing_keys_response"
        for value in (None, [], "x", 1, {}):
            self.assertEqual(reason(edit(doc, "signing_keys_response", value)), bad, value)
        for path, value in (("keys", ...), ("keys", None), ("keys", {}), ("keys", [1]), ("keys", [[k["key_id"]]]),
                            ("eval_keys", None), ("eval_keys", {}), ("cache_ttl_seconds", ...),
                            ("keys.0.purpose", ...), ("keys.0.key_id", 1), ("keys.0.algorithm", None),
                            ("keys.0.public_key_spki_der_base64", []), ("keys.0.key_id", "")):
            self.assertEqual(reason(edit(doc, "signing_keys_response." + path, value)), bad, path)
        for ttl in (-1, 600.0, "600", True, None, 2 ** 64):
            self.assertEqual(reason(edit(doc, "signing_keys_response.cache_ttl_seconds", ttl)), bad, ttl)
        for ttl in (0, 2 ** 64 - 1):
            self.assertEqual(reason(edit(doc, "signing_keys_response.cache_ttl_seconds", ttl)), "verified", ttl)
        neg_zero = json.dumps(doc).replace('"cache_ttl_seconds": 600', '"cache_ttl_seconds": -0').encode()
        self.assertEqual(json.loads(run(["--json", "f"], {"f": neg_zero})[1])["reason"], bad)
        many = [dict(k, key_id="k%d" % i) for i in range(1, 65)]
        self.assertEqual(reason(edit(doc, "signing_keys_response.keys", many)), "verified")
        self.assertEqual(reason(edit(doc, "signing_keys_response.keys", many + [dict(k, key_id="k65")])), bad)
        self.assertEqual(reason(edit(doc, "signing_keys_response.keys", [])), bad)
        split = edit(edit(doc, "signing_keys_response.keys", many[:32]), "signing_keys_response.eval_keys",
                     [dict(x, key_id="e" + x["key_id"], purpose=EVAL) for x in many[:33]])
        self.assertEqual(reason(split), bad)
        self.assertEqual(reason(edit(doc, "signing_keys_response.keys", [k, dict(k)])), bad)
        twice = edit(doc, "signing_keys_response.eval_keys", [dict(k, purpose=EVAL)])
        self.assertEqual(reason(twice), bad)
        self.assertEqual(reason(edit(twice, "signing_keys_response.keys", ...)), bad)
        self.assertEqual(reason(edit(doc, "signing_keys_response.keys.0.public_key_spki_der_base64", "A" * 16388)), bad)
        self.assertEqual(reason(edit(doc, "signing_keys_response.keys.0.public_key_spki_der_base64", "A" * 16384)),
                         "invalid_public_key")
        extra = edit(edit(doc, "signing_keys_response.keys.0.extra", 1), "signing_keys_response.extra", {})
        self.assertEqual(reason(extra), "verified")
        wide = "\u00e9" * 8193
        self.assertEqual(reason(edit(doc, "signing_keys_response.keys.0.public_key_spki_der_base64", wide)), bad)
        self.assertEqual(reason(edit(doc, "signing_keys_response.keys.0.public_key_spki_der_base64", wide[1:])),
                         "invalid_public_key")
        row = [k["key_id"], k["purpose"], k["algorithm"], k["public_key_spki_der_base64"]]
        for value, want in (([[row], [], 600], "verified"), ({"keys": [row], "cache_ttl_seconds": 600}, "verified"),
                            ([[], [[row[0], EVAL] + row[2:]], 0], "verified"), ([[row], [], 600, 1], bad),
                            ([[row], 600], bad), ([[row]], bad), ([[row], None, 600], bad), ([[row], [], -1], bad),
                            ({"keys": [row[:3]], "cache_ttl_seconds": 600}, bad),
                            ({"keys": [row + ["x"]], "cache_ttl_seconds": 600}, bad),
                            ({"keys": [row[:3] + [None]], "cache_ttl_seconds": 600}, bad)):
            self.assertEqual(reason(edit(doc, "signing_keys_response", value)), want, value)
        code, result = check(edit(doc, "signing_keys_response", [[], [[row[0], EVAL] + row[2:]], 0]))
        self.assertEqual(result["archive_kind"], "eval")

    def test_key_lookup_purpose_and_algorithm(self) -> None:
        doc = fixture()
        self.assertEqual(reason(edit(doc, "signing.key_id", "K1")), "unknown_signing_key")
        self.assertEqual(reason(edit(doc, "signing.key_id", "k1 ")), "unknown_signing_key")
        for purpose in (EVAL, "OTHER", ""):
            code, result = check(edit(doc, "signing_keys_response.keys.0.purpose", purpose))
            self.assertEqual((code, result["reason"], result["archive_kind"]), (1, "unsupported_key_purpose", "unknown"))
        k = doc["signing_keys_response"]["keys"][0]
        moved = edit(doc, "signing_keys_response.keys", [key("other")])
        self.assertEqual(reason(edit(moved, "signing_keys_response.eval_keys", [dict(k, purpose=RELEASE)])),
                         "unsupported_key_purpose")
        code, result = check(edit(moved, "signing_keys_response.eval_keys", [dict(k, purpose=EVAL)]))
        self.assertEqual((code, result["outcome"], result["archive_kind"]), (0, "verified", "eval"))
        for value in ("RSA_PSS_SHA256", "", "rsa_pkcs1_sha256"):
            code, result = check(edit(doc, "signing_keys_response.keys.0.algorithm", value))
            self.assertEqual((result["reason"], result["archive_kind"]), ("unsupported_key_algorithm", "release"))
        code, result = check(edit(doc, "signing_keys_response.keys.0.public_key_spki_der_base64", "invalid"))
        self.assertEqual((result["reason"], result["archive_kind"]), ("invalid_public_key", "release"))


class PublicKeyAndSignatureTests(unittest.TestCase):
    def der_reason(self, der: bytes, bits: int = 2048, e: int = 65537) -> str:
        return reason(fixture(bits, e, der=der))

    def test_public_key_encodings_accepted(self) -> None:
        n, e = modulus(2048), 65537
        ok = [
            spki(n, e),
            pkcs1(n, e),
            spki(n, e, params=b""),
            spki(n, e, params=b"\x02\x01\x05\x04\x00"),
            spki(n, e, oid=bytes.fromhex("2a864886f70d010107")),
            spki(n, e, oid=bytes.fromhex("55080101")),
            spki(n, e) + b"\x00\x01",
        ]
        for i, der in enumerate(ok):
            self.assertEqual(self.der_reason(der), "verified", i)
        self.assertEqual(reason(fixture(2048, 257)), "verified")
        self.assertEqual(reason(fixture(2048, 2 ** 33 - 3)), "verified")
        self.assertEqual(self.der_reason(pkcs1(n, 3)), "signature_mismatch")

    def test_public_key_encodings_rejected(self) -> None:
        n, e = modulus(2048), 65537
        body = uint(n) + uint(e)
        n_bytes = n.to_bytes(256, "big")
        bad = [
            b"",
            pkcs1(n, e) + b"\x00",
            spki(n, e, pad=b"\x01"),
            spki(n, e, oid=bytes.fromhex("2a8648ce3d0201")),
            spki(n, e, oid=bytes.fromhex("2a864886f70d010102")),
            spki(n, e, oid=bytes.fromhex("2a864886f70d01010a")),
            b"\x30\x84" + len(body).to_bytes(4, "big") + body,
            b"\x30\x80" + body + b"\x00\x00",
            b"\x30\x85\x00" + len(body).to_bytes(4, "big") + body,
            tlv(0x30, b"\x02\x82\x01\x02\x00\x00" + n_bytes + uint(e)),
            tlv(0x30, b"\x02\x82\x01\x00" + n_bytes + uint(e)),
            tlv(0x30, uint(n) + b"\x02\x81\x03\x01\x00\x01"),
            tlv(0x30, uint(n) + b"\x02\x00"),
            pkcs1(n - 1, e),
            pkcs1(n, 1),
            pkcs1(n, 65536),
            pkcs1(n, 2 ** 33 + 1),
            pkcs1(modulus(16385), e),
            tlv(0x30, uint(n)),
            spki(n, e)[:-1],
            b"\x31" + pkcs1(n, e)[1:],
            tlv(0x30, b"\x03" + uint(n)[1:] + uint(e)),
            tlv(0x30, uint(n) + uint(e) + uint(1)),
            tlv(0x30, tlv(0x30, tlv(0x06, RSA_OID) + NULL) + tlv(0x03, b"\x00" + pkcs1(n, e)) + NULL),
            tlv(0x30, tlv(0x31, tlv(0x06, RSA_OID) + NULL) + tlv(0x03, b"\x00" + pkcs1(n, e))),
            tlv(0x30, tlv(0x30, tlv(0x06, RSA_OID) + NULL) + tlv(0x04, b"\x00" + pkcs1(n, e))),
            tlv(0x30, tlv(0x30, tlv(0x06, RSA_OID) + NULL) + tlv(0x03, b"")),
            b"\x30\x84\x01",
        ]
        for i, der in enumerate(bad):
            self.assertEqual(self.der_reason(der), "invalid_public_key", i)
        doc = fixture()
        for value in ("", "MIIB", b64(spki(n, e))[:-1], " " + b64(spki(n, e))):
            self.assertEqual(reason(edit(doc, "signing_keys_response.keys.0.public_key_spki_der_base64", value)),
                             "invalid_public_key", value[:8])

    def test_signature_rsa_rules(self) -> None:
        for bits, want in ((2047, "signature_mismatch"), (2048, "verified"), (3000, "verified"),
                           (8192, "verified"), (8193, "signature_mismatch")):
            self.assertEqual(reason(fixture(bits)), want, bits)
        self.assertEqual(reason(fixture(2048, der=spki(modulus(16384), 65537))), "signature_mismatch")
        doc = fixture()
        sig = base64.b64decode(doc["signing"]["signature"])
        n = modulus(2048)
        for value in (sig[1:], b"\x00" + sig, bytes([sig[0] ^ 1]) + sig[1:], sig[:-1] + bytes([sig[-1] ^ 1]),
                      n.to_bytes(256, "big"), (n + 1).to_bytes(256, "big"), b"\xff" * 256, b"\x00" * 256,
                      sign(n, 65537, b"other bytes")):
            self.assertEqual(reason(edit(doc, "signing.signature", b64(value))), "signature_mismatch")
        other = fixture(2048, 257)
        self.assertEqual(reason(edit(doc, "signing.signature", other["signing"]["signature"])), "signature_mismatch")

    def test_signature_value_and_encoding_exact(self) -> None:
        archive = b"archive 10\n"
        doc = fixture(archive=archive)
        sig = base64.b64decode(doc["signing"]["signature"])
        self.assertEqual(sig[0], 0)
        self.assertEqual(reason(doc), "verified")
        self.assertEqual(reason(edit(doc, "signing.signature", b64(sig[1:]))), "signature_mismatch")
        wide = fixture(2049)
        n = modulus(2049)
        s = int.from_bytes(base64.b64decode(wide["signing"]["signature"]), "big")
        self.assertEqual(reason(wide), "verified")
        self.assertEqual(reason(edit(wide, "signing.signature", b64((s + n).to_bytes(257, "big")))), "signature_mismatch")
        n = modulus(2048)
        digest = hashlib.sha256(ARCHIVE).digest()
        no_null = bytes.fromhex("302f300b0609608648016503040201") + b"\x04\x20" + digest
        good = b"\x00\x01" + b"\xff" * 202 + b"\x00" + SHA256_DIGEST_INFO + digest
        blocks = {
            "ok": good,
            "first byte 01": b"\x01" + good[1:],
            "block type 02": good[:1] + b"\x02" + good[2:],
            "one pad byte fe": good[:9] + b"\xfe" + good[10:],
            "separator 01": good[:204] + b"\x01" + good[205:],
            "no NULL in DigestInfo": b"\x00\x01" + b"\xff" * 204 + b"\x00" + no_null,
            "last digest byte": good[:-1] + bytes([good[-1] ^ 1]),
        }
        for name, block in blocks.items():
            self.assertEqual(len(block), 256, name)
            want = "verified" if name == "ok" else "signature_mismatch"
            self.assertEqual(reason(edit(fixture(), "signing.signature", b64(sign_block(n, 65537, block)))),
                             want, name)


class CliTests(unittest.TestCase):
    def test_published_vector_is_unchanged(self) -> None:
        self.assertEqual(hashlib.sha256(sample(VECTOR)).hexdigest(), VECTOR_SHA256)

    def test_samples_text_output(self) -> None:
        vector = sample(VECTOR)
        changed = json.loads(vector)
        archive = bytearray(base64.b64decode(changed["archive_base64"]))
        archive[100] ^= 0x01
        changed["archive_base64"] = b64(bytes(archive))
        vector_sha = "3f0d376e6758f2379ed5696596b59e4fa3957f25d2015cffa44401fada829590"
        cases = {
            VECTOR: (vector, 0, "release", "verified"),
            "tampered-signature.json": (sample("tampered-signature.json"), 1, "release",
                                        "failed: signature_mismatch (archive signature does not verify)"),
            "archive-byte-100.json": (json.dumps(changed).encode(), 1, "unknown",
                                      "failed: digest_mismatch (archive digest does not match its signed metadata)"),
            "eval-key-ok.json": (sample("eval-key-ok.json"), 0, "eval", "verified"),
            "not-signed.json": (sample("not-signed.json"), 0, "unknown", "not_required"),
        }
        for name, (data, want, kind, verdict) in cases.items():
            archive_bytes = base64.b64decode(json.loads(data)["archive_base64"])
            digest = hashlib.sha256(archive_bytes).hexdigest()
            if name in (VECTOR, "tampered-signature.json"):
                self.assertEqual((len(archive_bytes), digest), (443, vector_sha))
            code, out, err = run([name], {name: data})
            self.assertEqual((code, err), (want, ""), name)
            expected = "archive_bytes: %d\narchive_sha256: %s\narchive_kind: %s\nresult: %s\n" % (
                len(archive_bytes), digest, kind, verdict)
            self.assertEqual(out, expected, name)

    def test_json_output(self) -> None:
        code, out, err = run(["--json", "v"], {"v": sample("tampered-signature.json")})
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(out, json.dumps({
            "archive_bytes": 443,
            "archive_kind": "release",
            "archive_sha256": "3f0d376e6758f2379ed5696596b59e4fa3957f25d2015cffa44401fada829590",
            "message": "archive signature does not verify",
            "outcome": "failed",
            "reason": "signature_mismatch",
        }, sort_keys=True) + "\n")
        code, out, err = run(["v", "--json"], {"v": sample("not-signed.json")})
        result = json.loads(out)
        self.assertEqual((code, result["outcome"], result["reason"], result["message"]), (0, "not_required", None, None))
        self.assertEqual(run(["--json", "--", "-v"], {"-v": sample(VECTOR)})[0], 0)

    def test_usage_errors_exit_2(self) -> None:
        cases = [
            ([], "give exactly one FILE, got 0"),
            (["a", "b"], "give exactly one FILE, got 2"),
            (["--text", "a"], 'unknown option "--text"'),
            (["-x"], 'unknown option "-x"'),
            (["--\u00e9"], 'unknown option "--\\u00e9"'),
            (["--"], "give exactly one FILE, got 0"),
        ]
        for argv, message in cases:
            code, out, err = run(argv, {"a": sample(VECTOR)})
            self.assertEqual((code, out, err), (2, "", "error: " + message + "\n" + USAGE + "\n"), argv)

    def test_help_exit_0(self) -> None:
        for argv in (["-h"], ["--help"], ["a", "--help"], ["--json", "-h", "b", "c"]):
            self.assertEqual(run(argv, {}), (0, HELP, ""), argv)
        self.assertTrue(HELP.startswith(USAGE + "\n"))
        self.assertEqual(HELP.encode("ascii").decode("ascii"), HELP)


if __name__ == "__main__":
    unittest.main()

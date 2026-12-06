"""RSA PKCS#1 v1.5 signature check over a SHA-256 digest, for 2048- to 8192-bit keys."""
MIN_BITS = 2048
MAX_BITS = 8192
SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")


def verify_sha256(modulus: int, exponent: int, signature: bytes, digest: bytes) -> bool:
    bits = modulus.bit_length()
    if bits < MIN_BITS or bits > MAX_BITS or len(digest) != 32:
        return False
    size = (bits + 7) // 8
    if len(signature) != size:
        return False
    s = int.from_bytes(signature, "big")
    if s >= modulus:
        return False
    encoded = pow(s, exponent, modulus).to_bytes(size, "big")
    tail = SHA256_DIGEST_INFO + digest
    expected = b"\x00\x01" + b"\xff" * (size - len(tail) - 3) + b"\x00" + tail
    return encoded == expected

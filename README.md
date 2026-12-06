# plugin-archive-sign-check

Catch a swapped or tampered plugin archive before you extract it, by checking its signature as well as its digest.

[![Checks](https://github.com/bde-labs/plugin-archive-sign-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/plugin-archive-sign-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

An offline checker for one saved plugin archive fixture. It recomputes the archive's SHA-256 digest
and checks the detached RSA PKCS#1 v1.5 SHA-256 signature against the signing keys in the same
file. It follows the archive check that Codex `rust-v0.174.0` runs before it extracts a remote
plugin archive. A digest alone is not enough: someone who replaces the archive and the digest
together still passes a digest-only check. The signature stops that.

The tool downloads nothing, extracts nothing and writes no file. It needs only Python 3.9+ and its
standard library; the RSA check is a small routine in this project.

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.9+, zero dependencies):

```sh
# Run without installing
uvx --from git+https://github.com/bde-labs/plugin-archive-sign-check plugin-archive-sign-check fixture.json

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/plugin-archive-sign-check
plugin-archive-sign-check --json fixture.json

# Or clone the repository and run the module on bundled samples
git clone https://github.com/bde-labs/plugin-archive-sign-check.git && cd plugin-archive-sign-check
python3 -B -m plugin_archive_sign_check samples/plugin_archive_signing_v1.json
python3 -B -m plugin_archive_sign_check samples/tampered-signature.json
bash check
```

Example output for `python3 -B -m plugin_archive_sign_check samples/tampered-signature.json` (exit status 1; `samples/plugin_archive_signing_v1.json` ends with `result: verified` and exits 0):

```text
archive_bytes: 443
archive_sha256: 3f0d376e6758f2379ed5696596b59e4fa3957f25d2015cffa44401fada829590
archive_kind: release
result: failed: signature_mismatch (archive signature does not verify)
```

## Run

```
python3 -B -m plugin_archive_sign_check [--json] FILE
```

Exit status: `0` verified or not required, `1` failed, `2` usage or input error (an `error:` line
and the usage line on stderr, nothing on stdout).

## Output

```
archive_bytes: 443
archive_sha256: 3f0d376e6758f2379ed5696596b59e4fa3957f25d2015cffa44401fada829590
archive_kind: release
result: verified
```

A failure ends with `result: failed: <reason> (<message>)`. `--json` prints one object with
`archive_bytes`, `archive_sha256`, `archive_kind`, `outcome` (`verified`, `not_required` or
`failed`), `reason` and `message` (`null` unless it failed). Output is ASCII only and never shows
signature or key material.

## Rules, in order

1. `signing` missing or `null`: `not_required`. Nothing else is checked.
2. `signing` must be an object with the four strings `sha256`, `signature`, `key_id` and
   `algorithm`. Other members are ignored. Anything else is `malformed_metadata`.
3. `algorithm` must be exactly `RSA_PKCS1_SHA256`, else `unsupported_archive_algorithm`.
4. `sha256` must be 64 lowercase hex characters. `signature` must be at most 2048 bytes of
   standard base64 (padding required, unused bits zero) that decodes to at least one byte.
   `key_id` must be 1 to 512 UTF-8 bytes. Anything else is `malformed_metadata`.
5. The SHA-256 of the archive bytes must equal `sha256`, else `digest_mismatch`.
6. `signing_keys_response` must be an object with a `keys` list, an optional `eval_keys` list and
   an integer `cache_ttl_seconds` from 0 to 2^64 - 1. Each key is an object with the four strings
   `key_id`, `purpose`, `algorithm` and `public_key_spki_der_base64` (other members are ignored).
   There must be 1 to 64 keys in all, no empty or repeated `key_id`, and no public key text over
   16384 bytes. Like Codex's JSON reader, the response may also be the array
   `[keys, eval_keys, cache_ttl_seconds]` and a key the array of its four strings in that order.
   Anything else is `invalid_signing_keys_response`.
7. `key_id` must name a key, else `unknown_signing_key`. A key in `keys` must have the purpose
   `PLUGIN_RELEASE_ARCHIVE_SIGNING` and a key in `eval_keys` must have
   `EVAL_PLUGIN_RELEASE_ARCHIVE_SIGNING`, else `unsupported_key_purpose`. From here on
   `archive_kind` is `release` or `eval`; before, it is `unknown`.
8. The key's `algorithm` must be `RSA_PKCS1_SHA256`, else `unsupported_key_algorithm`.
9. The public key must be standard base64 of DER: an RSA SubjectPublicKeyInfo (rsaEncryption,
   rsaesOaep or id-ea-rsa; the algorithm parameters are not read; bytes after it are ignored) or a
   bare PKCS#1 RSAPublicKey. The modulus must be odd and at most 16384 bits, and the exponent odd,
   at least 3 and at most 33 bits. Anything else is `invalid_public_key`.
10. The signature must verify as RSA PKCS#1 v1.5 over the archive's SHA-256 digest, with a modulus
    of 2048 to 8192 bits and a signature exactly as long as the modulus. Anything else is
    `signature_mismatch`.

Known difference: for a key with the RSASSA-PSS OID, the library Codex uses may parse the key and
then fail with `signature_mismatch`. This tool reports `invalid_public_key`. Both fail.

## Fixture format

One UTF-8 JSON object, at most 8,388,608 bytes, in the layout of the published test vector:
`archive_base64` (required, standard base64), `signing_keys_response` (required, any JSON value),
`signing` (optional, any JSON value) and `description` (optional string). Any other top-level key
is an input error. So are duplicate keys at any depth, `NaN` and `Infinity`, floats that overflow,
integers with more than 20 digits, lone surrogates and nesting deeper than 100 levels. These input
errors are stricter than Codex, which would still reach a verdict for some of them.

## Samples and check

- `samples/plugin_archive_signing_v1.json`: the published RSA-2048 test vector from
  `codex-rs/plugin-archive-verification/testdata/` in the Codex repository at tag `rust-v0.174.0`,
  unchanged (Apache License 2.0, https://www.apache.org/licenses/LICENSE-2.0). Its private key was
  discarded. Verified.
- `samples/eval-key-ok.json`: invented. A 3072-bit eval key; its private key was discarded. Verified.
- `samples/not-signed.json`: invented. `signing` is `null`. Not required.
- `samples/tampered-signature.json`: the vector with one signature byte changed. `signature_mismatch`.

The unit tests also change one archive byte of the vector in memory and expect `digest_mismatch`.
`bash check` runs the unit tests and the CLI on the samples. It is offline and writes no file.

Out of scope: downloading keys, authentication, the key cache, the 128 KiB key-response size limit
(the fixture does not hold the raw response bytes), archive extraction and other algorithms.

## Contributing

Bug reports and new made-up fixture edge cases are welcome. Open an issue at https://github.com/bde-labs/plugin-archive-sign-check/issues or start a conversation at https://github.com/bde-labs/plugin-archive-sign-check/discussions. Run `bash check` before you send a pull request.

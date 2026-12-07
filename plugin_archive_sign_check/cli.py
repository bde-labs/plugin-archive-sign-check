"""Command line: python3 -B -m plugin_archive_sign_check [--json] FILE"""
import json
import sys
from typing import Callable, List, TextIO, Tuple

from .fixture import MAX_BYTES, InputError, parse
from .verify import MESSAGES, Outcome, evaluate

USAGE = "usage: plugin-archive-sign-check [--json] FILE"
HELP = """\
usage: plugin-archive-sign-check [--json] FILE

Check one saved plugin archive fixture offline: the SHA-256 digest and the
RSA PKCS#1 v1.5 SHA-256 signature in its signing metadata, against the
signing keys in the same file. Downloads nothing and extracts nothing.

  --json      print one JSON object instead of text
  -h, --help  show this help

Exit status: 0 verified or not required, 1 failed, 2 usage or input error.
"""
Reader = Callable[[str], bytes]


def _read(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read(MAX_BYTES + 1)


def _show(text: str) -> str:
    return json.dumps(text, ensure_ascii=True)


def _parse_args(argv: List[str]) -> Tuple[bool, bool, str]:
    as_json, files = False, []
    for i, a in enumerate(argv):
        if a in ("-h", "--help"):
            return False, True, ""
        if a == "--json":
            as_json = True
        elif a == "--":
            files.extend(argv[i + 1:])
            break
        elif a.startswith("-"):
            raise InputError("unknown option " + _show(a))
        else:
            files.append(a)
    if len(files) != 1:
        raise InputError("give exactly one FILE, got %d" % len(files))
    return as_json, False, files[0]


def _load(path: str, reader: Reader) -> bytes:
    try:
        return reader(path)
    except FileNotFoundError:
        raise InputError(_show(path) + ": no such file")
    except IsADirectoryError:
        raise InputError(_show(path) + ": is a directory")
    except OSError as e:
        raise InputError(_show(path) + ": cannot read (" + type(e).__name__ + ")")


def _text(result: Outcome) -> str:
    if result.reason is None:
        verdict = result.outcome
    else:
        verdict = "failed: %s (%s)" % (result.reason, MESSAGES[result.reason])
    lines = [
        "archive_bytes: %d" % result.archive_bytes,
        "archive_sha256: " + result.archive_sha256,
        "archive_kind: " + result.archive_kind,
        "result: " + verdict,
    ]
    return "\n".join(lines) + "\n"


def _json(result: Outcome) -> str:
    out = {
        "archive_bytes": result.archive_bytes,
        "archive_sha256": result.archive_sha256,
        "archive_kind": result.archive_kind,
        "outcome": result.outcome,
        "reason": result.reason,
        "message": None if result.reason is None else MESSAGES[result.reason],
    }
    return json.dumps(out, ensure_ascii=True, sort_keys=True) + "\n"


def main(argv: List[str], stdout: TextIO, stderr: TextIO, reader: Reader = _read) -> int:
    try:
        as_json, want_help, path = _parse_args(argv)
        if want_help:
            stdout.write(HELP)
            return 0
        fixture = parse(_load(path, reader))
    except InputError as e:
        stderr.write("error: " + str(e) + "\n" + USAGE + "\n")
        return 2
    result = evaluate(fixture)
    stdout.write(_json(result) if as_json else _text(result))
    return 1 if result.reason is not None else 0


def main_cli() -> int:
    """Console-script entry point: run main() on the process arguments."""
    return main(sys.argv[1:], sys.stdout, sys.stderr)

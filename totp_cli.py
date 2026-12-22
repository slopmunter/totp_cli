#!/usr/bin/env python3
"""Generate TOTP tokens (RFC 6238) from a seed given on the command line.

The seed is the shared secret provisioned to the authenticator app.
By default it is expected in the standard Base32 form used by this
project (see ``todoapp/totp.py``), e.g.::

    python totp_cli.py GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ

Use ``--format hex`` or ``--format raw`` for a hex-encoded or plain
UTF-8 seed instead.  Only the Python standard library is used, so the
script can be run without installing the app's dependencies.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import hmac
import json
import re
import struct
import sys
import time

DEFAULT_DIGITS = 6
DEFAULT_PERIOD = 30
DEFAULT_ALGORITHM = "SHA1"

# hashlib names keyed by the RFC 4226/6238 algorithm names.
_HASHES = {
    "SHA1": hashlib.sha1,
    "SHA256": hashlib.sha256,
    "SHA512": hashlib.sha512,
}


def decode_seed(seed: str, input_format: str = "base32") -> bytes:
    """Decode a seed string to the raw HMAC key bytes."""
    if input_format == "base32":
        cleaned = re.sub(r"[\s-]+", "", seed).upper()
        if not cleaned or re.search(r"[^A-Z2-7=]", cleaned):
            raise ValueError("seed is not valid Base32 (expected A-Z, 2-7)")
        # Accept unpadded seeds, as authenticator apps display them.
        cleaned = cleaned.rstrip("=")
        try:
            return base64.b32decode(cleaned + "=" * (-len(cleaned) % 8))
        except (binascii.Error, ValueError) as exc:
            raise ValueError(f"seed is not valid Base32: {exc}") from exc
    if input_format == "hex":
        cleaned = re.sub(r"\s+", "", seed)
        try:
            return bytes.fromhex(cleaned)
        except ValueError as exc:
            raise ValueError(f"seed is not valid hex: {exc}") from exc
    if input_format == "raw":
        if not seed:
            raise ValueError("seed must not be empty")
        return seed.encode("utf-8")
    raise ValueError(f"unknown seed format: {input_format!r}")


def hotp(key: bytes, counter: int, digits: int = DEFAULT_DIGITS,
         algorithm: str = DEFAULT_ALGORITHM) -> str:
    """Compute an RFC 4226 HOTP code for ``counter``."""
    if counter < 0:
        raise ValueError("counter must not be negative")
    try:
        digest_fn = _HASHES[algorithm.upper()]
    except KeyError:
        raise ValueError(f"unsupported algorithm: {algorithm!r}") from None
    digest = hmac.new(key, struct.pack(">Q", counter), digest_fn).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{value % (10 ** digits):0{digits}d}"


def generate(seed: str, *, input_format: str = "base32", count: int = 1,
             at_time: float | None = None, period: int = DEFAULT_PERIOD,
             digits: int = DEFAULT_DIGITS,
             algorithm: str = DEFAULT_ALGORITHM) -> list[dict]:
    """Return ``count`` TOTP entries starting at the current period.

    Each entry is a dict with ``code``, ``timestamp`` (start of its
    period), ``counter``, ``period``, ``digits`` and ``algorithm``.
    """
    if period <= 0:
        raise ValueError("period must be positive")
    if not 6 <= digits <= 10:
        raise ValueError("digits must be between 6 and 10")
    if count < 1:
        raise ValueError("count must be at least 1")
    key = decode_seed(seed, input_format)
    timestamp = time.time() if at_time is None else float(at_time)
    if timestamp < 0:
        raise ValueError("time must not be negative")
    first_counter = int(timestamp) // period
    return [
        {
            "code": hotp(key, first_counter + i, digits, algorithm),
            "timestamp": (first_counter + i) * period,
            "counter": first_counter + i,
            "period": period,
            "digits": digits,
            "algorithm": algorithm.upper(),
        }
        for i in range(count)
    ]


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate TOTP tokens (RFC 6238) for a seed.",
    )
    parser.add_argument(
        "seed",
        help="shared secret: Base32 by default, see --format",
    )
    parser.add_argument(
        "--format",
        dest="input_format",
        choices=("base32", "hex", "raw"),
        default="base32",
        help="encoding of SEED (default: base32)",
    )
    parser.add_argument(
        "--algorithm",
        choices=tuple(_HASHES),
        default=DEFAULT_ALGORITHM,
        help=f"HMAC algorithm (default: {DEFAULT_ALGORITHM})",
    )
    parser.add_argument(
        "--digits", type=int, default=DEFAULT_DIGITS,
        help=f"code length, 6-10 (default: {DEFAULT_DIGITS})",
    )
    parser.add_argument(
        "--period", type=int, default=DEFAULT_PERIOD,
        help=f"step size in seconds (default: {DEFAULT_PERIOD})",
    )
    parser.add_argument(
        "--count", type=int, default=1,
        help="generate this many codes, starting with the current one "
             "(default: 1)",
    )
    parser.add_argument(
        "--at", type=float, default=None, metavar="EPOCH",
        help="epoch seconds to generate for instead of the current time",
    )
    parser.add_argument(
        "--json", action="store_true",
        help="emit a JSON list with code, timestamp, counter, period, "
             "digits and algorithm instead of plain codes",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    try:
        entries = generate(
            args.seed,
            input_format=args.input_format,
            count=args.count,
            at_time=args.at,
            period=args.period,
            digits=args.digits,
            algorithm=args.algorithm,
        )
    except ValueError as exc:
        parser.error(str(exc))  # exits with status 2
    if args.json:
        print(json.dumps(entries, indent=2))
    else:
        for entry in entries:
            print(entry["code"])
    return 0


if __name__ == "__main__":
    sys.exit(main())

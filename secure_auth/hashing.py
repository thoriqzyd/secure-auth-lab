"""Password hashing with self-describing, upgradable hashes (scrypt, stdlib only).

Stored format:  scrypt$<n>$<r>$<p>$<salt_b64>$<hash_b64>
Because the parameters live inside the string, they can be raised later and
old hashes can be upgraded transparently at the next successful login.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
from dataclasses import dataclass

SCHEME = "scrypt"
_MAXMEM = 128 * 1024 * 1024  # allow up to 128 MiB for scrypt


@dataclass(frozen=True)
class Params:
    n: int = 2**14   # CPU/memory cost
    r: int = 8       # block size
    p: int = 1       # parallelism
    dklen: int = 32  # derived key length (bytes)
    salt_len: int = 16


DEFAULT_PARAMS = Params()


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii").rstrip("=")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text + "=" * (-len(text) % 4))


def _prepare(password: str, pepper: bytes) -> bytes:
    """Optionally bind the password to a server-side secret (a 'pepper')."""
    data = password.encode("utf-8")
    if pepper:
        data = hmac.new(pepper, data, hashlib.sha256).digest()
    return data


def _derive(data: bytes, salt: bytes, params: Params) -> bytes:
    return hashlib.scrypt(data, salt=salt, n=params.n, r=params.r,
                          p=params.p, dklen=params.dklen, maxmem=_MAXMEM)


def hash_password(password: str, params: Params = DEFAULT_PARAMS, pepper: bytes = b"") -> str:
    salt = os.urandom(params.salt_len)
    digest = _derive(_prepare(password, pepper), salt, params)
    return f"{SCHEME}${params.n}${params.r}${params.p}${_b64e(salt)}${_b64e(digest)}"


def _parse(stored: str):
    try:
        scheme, n, r, p, salt, digest = stored.split("$")
        if scheme != SCHEME:
            return None
        salt_b, digest_b = _b64d(salt), _b64d(digest)
        return Params(int(n), int(r), int(p), len(digest_b), len(salt_b)), salt_b, digest_b
    except (ValueError, TypeError):  # includes malformed base64
        return None


def verify_password(password: str, stored: str, pepper: bytes = b"") -> bool:
    """Constant-time check. Malformed hashes simply fail, they never raise."""
    parsed = _parse(stored)
    if parsed is None:
        return False
    params, salt, expected = parsed
    try:
        actual = _derive(_prepare(password, pepper), salt, params)
    except ValueError:
        return False
    return hmac.compare_digest(actual, expected)


def needs_rehash(stored: str, params: Params = DEFAULT_PARAMS) -> bool:
    parsed = _parse(stored)
    if parsed is None:
        return True
    current = parsed[0]
    return (current.n, current.r, current.p) != (params.n, params.r, params.p)

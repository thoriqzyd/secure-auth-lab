"""TOTP (RFC 6238) on top of HOTP (RFC 4226), standard library only."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import struct
import time
from typing import Optional
from urllib.parse import quote


def generate_secret() -> str:
    """160-bit random secret, base32 encoded (what authenticator apps expect)."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _key(secret_b32: str) -> bytes:
    return base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8), casefold=True)


def _derive_subkeys(secret_key: bytes, nonce: bytes) -> tuple[bytes, bytes]:
    enc_key = hmac.new(secret_key, b"totp-enc:" + nonce, hashlib.sha256).digest()
    mac_key = hmac.new(secret_key, b"totp-mac:" + nonce, hashlib.sha256).digest()
    return enc_key, mac_key


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hmac.new(enc_key, nonce + struct.pack(">I", counter), hashlib.sha256).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def encrypt_secret(secret_b32: str, secret_key: bytes) -> str:
    """Encrypt a base32 TOTP secret using a key kept outside the database."""
    if not secret_key:
        return secret_b32
    plain = secret_b32.encode("ascii")
    nonce = os.urandom(16)
    enc_key, mac_key = _derive_subkeys(secret_key, nonce)
    ks = _keystream(enc_key, nonce, len(plain))
    cipher = bytes(a ^ b for a, b in zip(plain, ks))
    tag = hmac.new(mac_key, nonce + cipher, hashlib.sha256).digest()
    return (
        f"enc$v1$"
        f"{base64.urlsafe_b64encode(nonce).decode('ascii')}$"
        f"{base64.urlsafe_b64encode(cipher).decode('ascii')}$"
        f"{base64.urlsafe_b64encode(tag).decode('ascii')}"
    )


def decrypt_secret(stored_secret: str, secret_key: bytes) -> str:
    """Decrypt a stored TOTP secret if encrypted; raises ValueError if tampered/invalid."""
    if not stored_secret.startswith("enc$v1$"):
        return stored_secret
    if not secret_key:
        raise ValueError("secret_key is required to decrypt TOTP secret")
    try:
        _, _, nonce_b64, cipher_b64, tag_b64 = stored_secret.split("$")
        nonce = base64.urlsafe_b64decode(nonce_b64)
        cipher = base64.urlsafe_b64decode(cipher_b64)
        tag = base64.urlsafe_b64decode(tag_b64)
    except Exception as exc:
        raise ValueError("malformed encrypted TOTP secret") from exc

    enc_key, mac_key = _derive_subkeys(secret_key, nonce)
    expected_tag = hmac.new(mac_key, nonce + cipher, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("TOTP secret authentication failed")

    ks = _keystream(enc_key, nonce, len(cipher))
    plain = bytes(a ^ b for a, b in zip(cipher, ks))
    return plain.decode("ascii")


def hotp(secret_b32: str, counter: int, digits: int = 6, algo: str = "sha1") -> str:
    mac = hmac.new(_key(secret_b32), struct.pack(">Q", counter), algo).digest()
    offset = mac[-1] & 0x0F
    value = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10 ** digits)).zfill(digits)


def totp(secret_b32: str, for_time: Optional[float] = None, step: int = 30,
         digits: int = 6, algo: str = "sha1") -> str:
    now = time.time() if for_time is None else for_time
    return hotp(secret_b32, int(now // step), digits, algo)


def verify_totp(secret_b32: str, code: str, for_time: Optional[float] = None,
                window: int = 1, step: int = 30, digits: int = 6,
                last_step: int = 0) -> Optional[int]:
    """Return the matched time step, or None.

- `window` tolerates clock drift (+/- window steps).
- Steps <= `last_step` are rejected, so a code cannot be replayed.
- Every candidate is compared in constant time, with no early exit.
    """
    if not (isinstance(code, str) and code.isdigit() and len(code) == digits):
        return None
    now = time.time() if for_time is None else for_time
    current = int(now // step)
    matched = None
    for s in range(current - window, current + window + 1):
        if hmac.compare_digest(hotp(secret_b32, s, digits), code) and s > last_step:
            matched = s
    return matched


def provisioning_uri(secret_b32: str, account: str, issuer: str) -> str:
    """otpauth:// URI that authenticator apps can import (e.g. via QR code)."""
    label = quote(f"{issuer}:{account}")
    return f"otpauth://totp/{label}?secret={secret_b32}&issuer={quote(issuer)}"

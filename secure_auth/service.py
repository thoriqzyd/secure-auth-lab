"""Registration and login: policy, hashing, lockout, TOTP, transparent rehash."""
from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Callable, Optional

from .hashing import DEFAULT_PARAMS, Params, hash_password, needs_rehash, verify_password
from .policy import check_password
from .store import UserStore
from .totp import decrypt_secret, encrypt_secret, generate_secret, provisioning_uri, verify_totp

_USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,32}$")


class PolicyError(ValueError):
    def __init__(self, problems: list[str]) -> None:
        super().__init__("; ".join(problems))
        self.problems = problems


@dataclass(frozen=True)
class LoginResult:
    ok: bool
    reason: str  # ok | invalid_credentials | locked | mfa_required | invalid_mfa


class AuthService:
    def __init__(self, store: Optional[UserStore] = None, params: Params = DEFAULT_PARAMS,
                 pepper: bytes = b"", totp_key: bytes = b"",
                 max_attempts: int = 5, base_lockout: int = 30,
                 max_lockout: int = 900, clock: Callable[[], float] = time.time) -> None:
        self.store = store or UserStore()
        self.params = params
        self.pepper = pepper
        self.totp_key = totp_key
        self.max_attempts = max_attempts
        self.base_lockout = base_lockout
        self.max_lockout = max_lockout
        self._clock = clock
        # Used to spend the same time on unknown users as on real ones.
        self._dummy_hash = hash_password("dummy-password-for-timing", params, pepper)

    # ---- registration -------------------------------------------------
    def register(self, username: str, password: str) -> None:
        if not _USERNAME_RE.match(username):
            raise ValueError("username must be 3-32 chars: letters, digits, underscore")
        problems = check_password(password, username)
        if problems:
            raise PolicyError(problems)
        if not self.store.create(username, hash_password(password, self.params, self.pepper)):
            raise ValueError("username already taken")

    # ---- login --------------------------------------------------------
    def login(self, username: str, password: str, totp_code: Optional[str] = None) -> LoginResult:
        now = self._clock()
        user = self.store.get(username)
        if user is None:
            verify_password(password, self._dummy_hash, self.pepper)  # equalize timing
            return LoginResult(False, "invalid_credentials")
        if user["locked_until"] > now:
            return LoginResult(False, "locked")
        if not verify_password(password, user["password_hash"], self.pepper):
            return self._fail(user, now, "invalid_credentials")

        if user["totp_enabled"]:
            if totp_code is None:
                return LoginResult(False, "mfa_required")
            secret = decrypt_secret(user["totp_secret"], self.totp_key)
            step = verify_totp(secret, totp_code, for_time=now,
                               last_step=user["totp_last_step"])
            if step is None:
                return self._fail(user, now, "invalid_mfa")
            self.store.update(username, totp_last_step=step)

        updates = {"failed_attempts": 0, "locked_until": 0}
        if needs_rehash(user["password_hash"], self.params):
            updates["password_hash"] = hash_password(password, self.params, self.pepper)
        self.store.update(username, **updates)
        return LoginResult(True, "ok")

    def _fail(self, user: dict, now: float, reason: str) -> LoginResult:
        self.store.increment_failed_attempts(
            user["username"], now, self.max_attempts, self.base_lockout, self.max_lockout
        )
        return LoginResult(False, reason)

    # ---- MFA ----------------------------------------------------------
    def enroll_mfa(self, username: str, issuer: str = "SecureAuthLab") -> tuple[str, str]:
        """Create a TOTP secret (not active until confirmed). Returns (secret, uri)."""
        if self.store.get(username) is None:
            raise ValueError("unknown user")
        secret = generate_secret()
        stored_secret = encrypt_secret(secret, self.totp_key)
        self.store.update(username, totp_secret=stored_secret, totp_enabled=0, totp_last_step=0)
        return secret, provisioning_uri(secret, username, issuer)

    def confirm_mfa(self, username: str, code: str) -> bool:
        user = self.store.get(username)
        if user is None or not user["totp_secret"]:
            return False
        secret = decrypt_secret(user["totp_secret"], self.totp_key)
        step = verify_totp(secret, code, for_time=self._clock())
        if step is None:
            return False
        self.store.update(username, totp_enabled=1, totp_last_step=step)
        return True

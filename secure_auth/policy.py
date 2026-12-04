"""Password policy: length and denylist checks (in the spirit of NIST SP 800-63B).

No arbitrary composition rules ("must have a symbol"). Length and not being a
well-known password matter more.
"""
from __future__ import annotations

MIN_LENGTH = 12
MAX_LENGTH = 128

COMMON = frozenset({
    "password", "123456", "12345678", "123456789", "qwerty", "qwertyuiop",
    "letmein", "admin", "welcome", "iloveyou", "abc123", "monkey", "dragon",
    "football", "baseball", "master", "login", "princess", "sunshine",
    "passw0rd", "trustno1", "111111", "000000", "changeme", "secret",
})


def check_password(password: str, username: str = "") -> list[str]:
    """Return a list of problems. An empty list means the password is accepted."""
    problems: list[str] = []
    if len(password) < MIN_LENGTH:
        problems.append(f"must be at least {MIN_LENGTH} characters")
    if len(password) > MAX_LENGTH:
        problems.append(f"must be at most {MAX_LENGTH} characters")

    lowered = password.lower()
    stripped = lowered.rstrip("0123456789!@#$%^&*")
    if lowered in COMMON or stripped in COMMON:
        problems.append("is a commonly used password")
    if len(username) >= 3 and username.lower() in lowered:
        problems.append("must not contain the username")
    if password and len(set(password)) < 5:
        problems.append("uses too few distinct characters")
    return problems

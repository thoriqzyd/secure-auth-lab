"""SQLite user store. Every query is parameterized (no SQL injection)."""
from __future__ import annotations

import sqlite3
from typing import Optional

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    username        TEXT PRIMARY KEY,
    password_hash   TEXT NOT NULL,
    totp_secret     TEXT,
    totp_enabled    INTEGER NOT NULL DEFAULT 0,
    totp_last_step  INTEGER NOT NULL DEFAULT 0,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until    REAL NOT NULL DEFAULT 0
)
"""
_UPDATABLE = {"password_hash", "totp_secret", "totp_enabled",
              "totp_last_step", "failed_attempts", "locked_until"}


class UserStore:
    def __init__(self, path: str = ":memory:") -> None:
        self.conn = sqlite3.connect(path)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute(SCHEMA)
        self.conn.commit()

    def create(self, username: str, password_hash: str) -> bool:
        try:
            self.conn.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (username, password_hash))
            self.conn.commit()
            return True
        except sqlite3.IntegrityError:
            return False

    def get(self, username: str) -> Optional[dict]:
        row = self.conn.execute(
            "SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        return dict(row) if row else None

    def update(self, username: str, **fields) -> None:
        bad = set(fields) - _UPDATABLE  # column names come from an allowlist only
        if bad:
            raise ValueError(f"cannot update: {sorted(bad)}")
        if not fields:
            return
        assignments = ", ".join(f"{col} = ?" for col in fields)
        self.conn.execute(f"UPDATE users SET {assignments} WHERE username = ?",
                          (*fields.values(), username))
        self.conn.commit()

    def increment_failed_attempts(self, username: str, now: float,
                                  max_attempts: int, base_lockout: int,
                                  max_lockout: int) -> Optional[int]:
        """Atomically increment failed_attempts and set lockout when threshold is met."""
        with self.conn:
            row = self.conn.execute(
                """
                UPDATE users
                SET failed_attempts = failed_attempts + 1
                WHERE username = ?
                RETURNING failed_attempts
                """,
                (username,),
            ).fetchone()
            if row is None:
                return None
            attempts = int(row["failed_attempts"])
            if attempts >= max_attempts:
                delay = min(base_lockout * (2 ** (attempts - max_attempts)), max_lockout)
                self.conn.execute(
                    "UPDATE users SET locked_until = ? WHERE username = ?",
                    (now + delay, username),
                )
        return attempts

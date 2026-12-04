# Threat Model

## Scope

The credential-checking core: registration, password verification, lockout, and TOTP. Out of scope: network transport (HTTPS), session cookies/tokens, account recovery, and the hosting environment.

## Assets

- User passwords (never stored in plaintext)
- TOTP secrets
- Account availability

## Attackers considered

| Attacker | Capability |
|---|---|
| Remote guesser | Can submit many login attempts |
| Database thief | Obtains a copy of the user table |
| Network observer | Not modeled here, assumed handled by HTTPS |
| Curious insider | Can read the database but not server memory or secrets |

## Threats and mitigations

| # | Threat | Mitigation | Where |
|---|---|---|---|
| 1 | Offline cracking of stolen hashes | scrypt (memory-hard, slow), unique salt per user | `hashing.py` |
| 2 | Precomputed / rainbow table attacks | Random 16-byte salt per hash | `hashing.py` |
| 3 | Stolen database used alone | Optional pepper held outside the database | `hashing.py` |
| 4 | Online brute force & race conditions | Atomic failure counter and lockout with exponential backoff | `store.py`, `service.py` |
| 5 | Weak or common passwords | Length minimum plus denylist | `policy.py` |
| 6 | Username enumeration via login | Same generic result and dummy hash for unknown users | `service.py` |
| 7 | Timing attacks on comparison | `hmac.compare_digest` for hashes and TOTP codes | `hashing.py`, `totp.py` |
| 8 | Stolen password or exposed DB TOTP seed | TOTP second factor with optional HMAC-based encryption at rest | `totp.py`, `service.py` |
| 9 | Reuse of a sniffed one-time code | Step tracking rejects replays | `totp.py` |
| 10 | SQL injection | Parameterized queries, column allowlist | `store.py` |
| 11 | Weak hash parameters over time | Transparent rehash at login | `hashing.py`, `service.py` |

## Known limitations (not mitigated)

2. **Lockout as a denial-of-service tool.** An attacker can deliberately lock a victim's account.
3. **Lockout reveals existence.** A `locked` result only occurs for real usernames.
4. **Registration reveals taken usernames.** Common trade-off, not hidden here.
6. **No recovery path.** Losing the authenticator device means losing access.
7. **Single-process SQLite.** Not designed for multi-server deployment.

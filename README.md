# Secure Auth Lab

![tests](https://github.com/thoriqzyd/secure-auth-lab/actions/workflows/ci.yml/badge.svg)

A small authentication module in pure Python (standard library only) that shows how to **store passwords safely, resist guessing attacks, and add TOTP two-factor login**, with tests and a written threat model.

It is the follow-up to my [password-hashing-lab](https://github.com/thoriqzyd/password-hashing-lab), where I measured why fast hashes fail. This project turns those findings into a working design.

> Educational project. It is a library, not a drop-in production auth system. See [Limitations](#limitations).

## Features

| Area | What it does |
|---|---|
| Password hashing | scrypt with a random salt per user, optional server-side pepper, constant-time comparison |
| Upgradable hashes | Parameters are stored inside the hash string, so stronger settings are applied transparently at the next login |
| Password policy | Minimum length plus a common-password denylist, in the spirit of NIST SP 800-63B (no forced symbol rules) |
| Brute-force defense | Atomic per-account lockout counter with exponential backoff (30 s, 60 s, 120 s, ... capped at 15 min) |
| User enumeration | Unknown user and wrong password return the same result, and a dummy hash equalizes timing |
| Two-factor (TOTP) | RFC 6238 implemented from scratch, drift window, replay protection, optional at-rest encryption, `otpauth://` URI |
| SQL injection | Every query is parameterized; updatable columns come from an allowlist |

## How login works

```mermaid
flowchart TD
    A[login username, password, code?] --> B{user exists?}
    B -- no --> X[dummy hash, then invalid_credentials]
    B -- yes --> C{locked?}
    C -- yes --> L[locked]
    C -- no --> D{password valid?}
    D -- no --> F[count failure, maybe lock, invalid_credentials]
    D -- yes --> E{MFA enabled?}
    E -- no --> R[rehash if params outdated, ok]
    E -- yes --> G{code valid and not replayed?}
    G -- no --> H[count failure, maybe lock, invalid_mfa]
    G -- yes --> R
```

## Project layout

```
secure_auth/
  hashing.py   scrypt hashing, verify, needs_rehash
  policy.py    password rules
  totp.py      HOTP/TOTP (RFC 4226 / 6238)
  store.py     SQLite user store
  service.py   register, login, lockout, MFA
tests/         unit tests (hashing, policy, TOTP, service)
demo.py        guided walkthrough
THREAT_MODEL.md
```

## Run it

Requires Python 3.11+. No dependencies.

```bash
python3 -m unittest discover -s tests -v   # run the test suite
python3 demo.py                            # guided walkthrough
```

The TOTP code is checked against the official RFC 4226 and RFC 6238 test vectors, not only against itself.

## Design decisions

- **scrypt, not MD5/SHA-256.** My earlier benchmark showed MD5 at hundreds of thousands of guesses per second on a laptop versus single digits to tens for a key-derivation function. Slowness is the feature.
- **Self-describing hash format** (`scrypt$n$r$p$salt$hash`) so cost can be raised later without a migration.
- **Generic errors.** The caller cannot tell a wrong password from an unknown user.
- **Replay protection on TOTP.** A used code is rejected even inside its validity window.
- **Standard library only.** Easy to read and audit, nothing to install.

## Limitations

Documented honestly in [THREAT_MODEL.md](THREAT_MODEL.md). The main ones:

- Lockout can be abused to lock someone else's account, and the lock state reveals that a username exists.
- No session management, HTTPS, recovery codes, or email flows. This is only the credential-checking core.

## What I learned

- **Why slow hashing matters:** Fast hashes like SHA-256 are great for checking data integrity, but terrible for passwords because attackers can guess millions per second. Using `scrypt` with a unique per-user `salt` and an optional server-side `pepper` makes offline cracking way more expensive.
- **How TOTP works under the hood:** Implementing RFC 6238 from scratch showed me how a shared Base32 secret and 30-second time steps generate matching 6-digit codes offline—and why tracking `last_step` (replay protection) plus encrypting the secret at rest are essential.
- **Race conditions and lockout trade-offs:** Updating failure counters atomically in SQL (`failed_attempts + 1`) prevents concurrent login attempts from slipping past the limit, though account lockout still carries a Denial-of-Service trade-off if abused on a known username.
- **Security is about trade-offs, not magic:** Returning identical responses and timing for unknown users vs. wrong passwords stops basic user enumeration, while writing a threat model forced me to be honest about what this module still does not solve.

## References

- RFC 4226 (HOTP) and RFC 6238 (TOTP)
- NIST SP 800-63B, Digital Identity Guidelines
- OWASP Password Storage Cheat Sheet

"""Walkthrough of the main features. Run: python3 demo.py"""
from secure_auth import AuthService, PolicyError
from secure_auth.hashing import Params
from secure_auth.totp import totp

auth = AuthService(params=Params(n=2**12), max_attempts=3, base_lockout=30)


def step(title):
    print(f"\n--- {title}")


step("1. Weak password is rejected by policy")
try:
    auth.register("ziyad", "password123")
except PolicyError as e:
    print("rejected:", e)

step("2. Strong passphrase is accepted and stored as a salted scrypt hash")
auth.register("ziyad", "tulip-orbit-lantern-92")
print(auth.store.get("ziyad")["password_hash"][:60] + "...")

step("3. Wrong password and unknown user return the same generic result")
print(auth.login("ziyad", "wrong-password-1"))
print(auth.login("ghost", "wrong-password-1"))

step("4. Correct login succeeds")
print(auth.login("ziyad", "tulip-orbit-lantern-92"))

step("5. Enable MFA (TOTP)")
secret, uri = auth.enroll_mfa("ziyad")
print("provisioning uri:", uri)
print("confirmed:", auth.confirm_mfa("ziyad", totp(secret)))

step("6. Login now needs the one-time code")
print(auth.login("ziyad", "tulip-orbit-lantern-92"))

step("7. Repeated failures trigger a lockout")
for _ in range(3):
    print(auth.login("ziyad", "wrong-password-1"))
print("even the right password:", auth.login("ziyad", "tulip-orbit-lantern-92", totp(secret)))

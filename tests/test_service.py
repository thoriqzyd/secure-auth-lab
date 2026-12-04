import unittest

from secure_auth import AuthService, PolicyError
from secure_auth.hashing import Params
from secure_auth.store import UserStore
from secure_auth.totp import totp

FAST = Params(n=2**10)
GOOD = "tulip-orbit-lantern-92"


class Clock:
    def __init__(self):
        self.t = 1_000_000.0

    def __call__(self):
        return self.t


class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.auth = AuthService(params=FAST, clock=self.clock)
        self.auth.register("ziyad", GOOD)

    def test_login_success(self):
        self.assertTrue(self.auth.login("ziyad", GOOD).ok)

    def test_register_enforces_policy_and_unique_username(self):
        with self.assertRaises(PolicyError):
            self.auth.register("budi", "password123")
        with self.assertRaises(ValueError):
            self.auth.register("ziyad", GOOD)
        with self.assertRaises(ValueError):
            self.auth.register("bad name!", GOOD)

    def test_wrong_password_and_unknown_user_look_identical(self):
        wrong = self.auth.login("ziyad", "wrong-password-123")
        unknown = self.auth.login("nobody", "wrong-password-123")
        self.assertEqual(wrong, unknown)
        self.assertEqual(wrong.reason, "invalid_credentials")

    def test_sql_injection_attempt_fails(self):
        result = self.auth.login("' OR '1'='1", "x")
        self.assertFalse(result.ok)
        self.assertEqual(self.auth.login("ziyad' --", GOOD).reason, "invalid_credentials")

    def test_lockout_after_max_attempts_then_expires(self):
        for _ in range(5):
            self.auth.login("ziyad", "wrong-password-123")
        self.assertEqual(self.auth.login("ziyad", GOOD).reason, "locked")  # even correct pw
        self.clock.t += 31
        self.assertTrue(self.auth.login("ziyad", GOOD).ok)

    def test_lockout_grows_exponentially(self):
        for _ in range(5):
            self.auth.login("ziyad", "wrong-password-123")
        first = self.auth.store.get("ziyad")["locked_until"] - self.clock.t
        self.clock.t += 31
        self.auth.login("ziyad", "wrong-password-123")  # 6th failure
        second = self.auth.store.get("ziyad")["locked_until"] - self.clock.t
        self.assertEqual((first, second), (30, 60))

    def test_success_resets_failure_counter(self):
        for _ in range(3):
            self.auth.login("ziyad", "wrong-password-123")
        self.assertTrue(self.auth.login("ziyad", GOOD).ok)
        self.assertEqual(self.auth.store.get("ziyad")["failed_attempts"], 0)

    def test_mfa_flow_and_replay_protection(self):
        secret, _ = self.auth.enroll_mfa("ziyad")
        self.assertTrue(self.auth.login("ziyad", GOOD).ok)  # not active until confirmed
        code = totp(secret, for_time=self.clock())
        self.assertTrue(self.auth.confirm_mfa("ziyad", code))
        self.assertEqual(self.auth.login("ziyad", GOOD).reason, "mfa_required")
        self.assertEqual(self.auth.login("ziyad", GOOD, "000000").reason, "invalid_mfa")
        self.assertEqual(self.auth.login("ziyad", GOOD, code).reason, "invalid_mfa")  # replay
        self.clock.t += 30
        self.assertTrue(self.auth.login("ziyad", GOOD, totp(secret, for_time=self.clock())).ok)

    def test_transparent_rehash_on_login(self):
        store = UserStore()
        AuthService(store=store, params=FAST, clock=self.clock).register("budi", GOOD)
        old_hash = store.get("budi")["password_hash"]
        stronger = AuthService(store=store, params=Params(n=2**11), clock=self.clock)
        self.assertTrue(stronger.login("budi", GOOD).ok)
        new_hash = store.get("budi")["password_hash"]
        self.assertNotEqual(old_hash, new_hash)
        self.assertTrue(new_hash.startswith("scrypt$2048$"))
        self.assertTrue(stronger.login("budi", GOOD).ok)


if __name__ == "__main__":
    unittest.main()

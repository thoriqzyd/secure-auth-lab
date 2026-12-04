import base64
import unittest

from secure_auth.totp import generate_secret, hotp, provisioning_uri, totp, verify_totp

# RFC 6238 Appendix B test secret (ASCII) for SHA-1, as base32.
RFC_SECRET = base64.b32encode(b"12345678901234567890").decode()


class TotpTests(unittest.TestCase):
    def test_rfc4226_hotp_vectors(self):
        expected = ["755224", "287082", "359152", "969429", "338314",
                    "254676", "287922", "162583", "399871", "520489"]
        for counter, code in enumerate(expected):
            self.assertEqual(hotp(RFC_SECRET, counter), code)

    def test_rfc6238_totp_vectors(self):
        vectors = {59: "94287082", 1111111109: "07081804", 1111111111: "14050471",
                   1234567890: "89005924", 2000000000: "69279037", 20000000000: "65353130"}
        for t, code in vectors.items():
            self.assertEqual(totp(RFC_SECRET, for_time=t, digits=8), code)

    def test_verify_accepts_current_and_adjacent_step(self):
        secret = generate_secret()
        t = 1_000_000.0
        code = totp(secret, for_time=t)
        self.assertIsNotNone(verify_totp(secret, code, for_time=t))
        self.assertIsNotNone(verify_totp(secret, code, for_time=t + 30))   # drift +1
        self.assertIsNone(verify_totp(secret, code, for_time=t + 120))     # too old

    def test_verify_rejects_replay(self):
        secret = generate_secret()
        t = 1_000_000.0
        code = totp(secret, for_time=t)
        step = verify_totp(secret, code, for_time=t)
        self.assertIsNone(verify_totp(secret, code, for_time=t, last_step=step))

    def test_verify_rejects_bad_input(self):
        secret = generate_secret()
        for bad in ["", "abcdef", "12345", "1234567", None]:
            self.assertIsNone(verify_totp(secret, bad, for_time=1_000_000.0))

    def test_secret_and_uri(self):
        secret = generate_secret()
        self.assertEqual(len(secret), 32)
        uri = provisioning_uri(secret, "ziyad", "SecureAuthLab")
        self.assertTrue(uri.startswith("otpauth://totp/SecureAuthLab%3Aziyad?secret="))


if __name__ == "__main__":
    unittest.main()

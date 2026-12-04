import unittest

from secure_auth.hashing import Params, hash_password, needs_rehash, verify_password

FAST = Params(n=2**10)  # low cost so tests run quickly


class HashingTests(unittest.TestCase):
    def test_roundtrip(self):
        stored = hash_password("correct horse battery", FAST)
        self.assertTrue(stored.startswith("scrypt$"))
        self.assertTrue(verify_password("correct horse battery", stored))

    def test_wrong_password_fails(self):
        stored = hash_password("correct horse battery", FAST)
        self.assertFalse(verify_password("wrong horse battery", stored))

    def test_same_password_different_hashes(self):
        self.assertNotEqual(hash_password("same-password-1", FAST),
                            hash_password("same-password-1", FAST))

    def test_malformed_hash_returns_false(self):
        for bad in ["", "garbage", "scrypt$1$2$3", "md5$1$1$1$aa$bb", "scrypt$x$8$1$!!$!!"]:
            self.assertFalse(verify_password("anything", bad))

    def test_pepper_required_to_verify(self):
        stored = hash_password("correct horse battery", FAST, pepper=b"server-secret")
        self.assertTrue(verify_password("correct horse battery", stored, pepper=b"server-secret"))
        self.assertFalse(verify_password("correct horse battery", stored, pepper=b"other"))
        self.assertFalse(verify_password("correct horse battery", stored))

    def test_needs_rehash_detects_old_params(self):
        stored = hash_password("correct horse battery", FAST)
        self.assertFalse(needs_rehash(stored, FAST))
        self.assertTrue(needs_rehash(stored, Params(n=2**11)))
        self.assertTrue(needs_rehash("not-a-hash", FAST))


if __name__ == "__main__":
    unittest.main()

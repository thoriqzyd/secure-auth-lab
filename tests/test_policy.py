import unittest

from secure_auth.policy import check_password


class PolicyTests(unittest.TestCase):
    def test_accepts_long_passphrase(self):
        self.assertEqual(check_password("tulip-orbit-lantern-92", "ziyad"), [])

    def test_rejects_short(self):
        self.assertTrue(any("at least" in p for p in check_password("Short1!")))

    def test_rejects_common_even_with_digits(self):
        self.assertTrue(any("common" in p for p in check_password("password123456")))

    def test_rejects_username_inside_password(self):
        self.assertTrue(any("username" in p for p in check_password("ziyad-is-great-2026", "ziyad")))

    def test_rejects_too_few_distinct_chars(self):
        self.assertTrue(any("distinct" in p for p in check_password("abababababababab")))

    def test_rejects_too_long(self):
        self.assertTrue(any("at most" in p for p in check_password("a1b2c3" * 30)))


if __name__ == "__main__":
    unittest.main()

"""Local login check (backend/auth_store.py): hashed storage, wrong passwords, lockout."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "backend"))
import auth_store as A  # noqa: E402


class AuthStoreTests(unittest.TestCase):
    def setUp(self):
        A._failures, A._locked_until = 0, 0.0
        self.dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.dir.name, "auth.json")
        A.set_credentials("operator", "s3cret-pass", path=self.path)

    def tearDown(self):
        self.dir.cleanup()
        A._failures, A._locked_until = 0, 0.0

    def test_password_is_not_stored_in_plain_text(self):
        with open(self.path, encoding="utf-8") as fh:
            text = fh.read()
        self.assertNotIn("s3cret-pass", text)
        self.assertEqual(json.loads(text)["algorithm"], "pbkdf2_sha256")

    def test_correct_and_wrong_credentials(self):
        self.assertTrue(A.verify_login("operator", "s3cret-pass", path=self.path)[0])
        self.assertFalse(A.verify_login("operator", "wrong", path=self.path)[0])
        self.assertFalse(A.verify_login("admin", "s3cret-pass", path=self.path)[0])

    def test_lockout_after_repeated_failures(self):
        for _ in range(A.MAX_FAILURES):
            A.verify_login("operator", "wrong", path=self.path, now=1000.0)
        ok, msg = A.verify_login("operator", "s3cret-pass", path=self.path, now=1001.0)
        self.assertFalse(ok)
        self.assertIn("Too many failed attempts", msg)
        self.assertTrue(A.verify_login("operator", "s3cret-pass", path=self.path,
                                       now=1000.0 + A.LOCKOUT_SECONDS + 1)[0])

    def test_missing_file_refuses_login(self):
        ok, msg = A.verify_login("operator", "s3cret-pass", path=self.path + ".missing")
        self.assertFalse(ok)
        self.assertIn("set-password", msg)

    def test_short_password_rejected(self):
        with self.assertRaises(ValueError):
            A.set_credentials("operator", "abc", path=self.path)


if __name__ == "__main__":
    unittest.main()

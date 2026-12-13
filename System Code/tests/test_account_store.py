"""Local accounts with roles (backend/account_store.py, panel recommendation 1).

Every test works on files in a temporary folder; the real config/accounts.json and config/auth.json
are never read or written."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "backend"))
import account_store as S  # noqa: E402
import auth_store as A  # noqa: E402


class AccountStoreTests(unittest.TestCase):
    def setUp(self):
        S._failures, S._locked_until = 0, 0.0
        self.dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.dir.name, "accounts.json")
        self.legacy = os.path.join(self.dir.name, "auth.json")
        # the legacy single account, created with the old module exactly as before
        A.set_credentials("operator", "legacy-pass-1", path=self.legacy)
        self.kw = {"path": self.path, "legacy_path": self.legacy}

    def tearDown(self):
        self.dir.cleanup()
        S._failures, S._locked_until = 0, 0.0

    def login(self, user, pw, now=None):
        return S.authenticate(user, pw, now=now, **self.kw)

    def admin(self):
        ok, _, view = self.login("operator", "legacy-pass-1")
        self.assertTrue(ok)
        return view

    # ------------------------------------------------------------------ migration
    def test_legacy_account_is_migrated_as_administrator_with_same_hash(self):
        with open(self.legacy, encoding="utf-8") as fh:
            legacy = json.load(fh)
        ok, msg, view = self.login("operator", "legacy-pass-1")
        self.assertTrue(ok, msg)
        self.assertEqual(view["role"], S.ADMIN)
        self.assertEqual(view["origin"], "migrated from auth.json")
        with open(self.path, encoding="utf-8") as fh:
            stored = json.load(fh)["accounts"][0]
        self.assertEqual((stored["salt"], stored["hash"]), (legacy["salt"], legacy["hash"]))
        with open(self.legacy, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh), legacy)          # auth.json itself is unchanged

    def test_no_accounts_at_all_refuses_login(self):
        os.remove(self.legacy)
        ok, msg, view = self.login("operator", "legacy-pass-1")
        self.assertFalse(ok)
        self.assertIsNone(view)
        self.assertIn("set-password", msg)

    # ------------------------------------------------------------------ login
    def test_valid_and_invalid_login(self):
        self.assertTrue(self.login("operator", "legacy-pass-1")[0])
        self.assertTrue(self.login("OPERATOR", "legacy-pass-1")[0])      # username case-insensitive
        self.assertFalse(self.login("operator", "wrong")[0])
        self.assertFalse(self.login("nobody", "legacy-pass-1")[0])

    def test_last_login_is_recorded(self):
        self.login("operator", "legacy-pass-1")
        accounts, err = S.list_accounts(**self.kw)
        self.assertEqual(err, "")
        self.assertTrue(accounts[0]["last_login"])

    def test_lockout_after_repeated_failures(self):
        for _ in range(S.MAX_FAILURES):
            self.login("operator", "wrong", now=1000.0)
        ok, msg, _ = self.login("operator", "legacy-pass-1", now=1001.0)
        self.assertFalse(ok)
        self.assertIn("Too many", msg)
        self.assertTrue(self.login("operator", "legacy-pass-1", now=1000.0 + S.LOCKOUT_SECONDS + 1)[0])

    def test_verify_login_wrapper(self):
        self.assertEqual(S.verify_login("operator", "legacy-pass-1", **self.kw), (True, ""))

    # ------------------------------------------------------------------ creation and hashing
    def test_create_account_hashes_password_and_persists(self):
        admin = self.admin()
        view = S.create_account(admin, "analyst1", "analyst-pass", "analyst-pass", S.STANDARD, **self.kw)
        self.assertEqual(view["role"], S.STANDARD)
        self.assertNotIn("hash", view)
        self.assertNotIn("salt", view)
        with open(self.path, encoding="utf-8") as fh:
            text = fh.read()
        self.assertNotIn("analyst-pass", text)
        ok, _, v = self.login("analyst1", "analyst-pass")
        self.assertTrue(ok)
        self.assertEqual(v["role"], S.STANDARD)

    def test_duplicate_and_invalid_input_rejected(self):
        admin = self.admin()
        S.create_account(admin, "analyst1", "analyst-pass", "analyst-pass", **self.kw)
        for args, fragment in (
                (("Analyst1", "another-pass", "another-pass"), "already exists"),
                (("ab", "another-pass", "another-pass"), "Username"),
                (("bad name", "another-pass", "another-pass"), "Username"),
                (("analyst2", "short", "short"), "at least"),
                (("analyst2", "another-pass", "different-pass"), "do not match"),
                (("analyst22", "analyst22", "analyst22"), "same as the username")):
            with self.assertRaises(S.AccountError) as ctx:
                S.create_account(admin, *args, **self.kw)
            self.assertIn(fragment, str(ctx.exception))

    # ------------------------------------------------------------------ roles
    def test_standard_user_cannot_manage_accounts(self):
        admin = self.admin()
        S.create_account(admin, "analyst1", "analyst-pass", "analyst-pass", S.STANDARD, **self.kw)
        user = self.login("analyst1", "analyst-pass")[2]
        with self.assertRaises(S.AccountError):
            S.create_account(user, "analyst2", "another-pass", "another-pass", **self.kw)
        with self.assertRaises(S.AccountError):
            S.set_role(user, "analyst1", S.ADMIN, **self.kw)
        with self.assertRaises(S.AccountError):
            S.change_password(user, "operator", "new-admin-pass", "new-admin-pass", **self.kw)

    def test_own_password_change_needs_current_password(self):
        admin = self.admin()
        S.create_account(admin, "analyst1", "analyst-pass", "analyst-pass", **self.kw)
        user = self.login("analyst1", "analyst-pass")[2]
        with self.assertRaises(S.AccountError):
            S.change_password(user, "analyst1", "fresh-pass-9", "fresh-pass-9", "wrong", **self.kw)
        S.change_password(user, "analyst1", "fresh-pass-9", "fresh-pass-9", "analyst-pass", **self.kw)
        self.assertFalse(self.login("analyst1", "analyst-pass")[0])
        self.assertTrue(self.login("analyst1", "fresh-pass-9")[0])

    def test_admin_can_reset_password_role_and_status(self):
        admin = self.admin()
        S.create_account(admin, "analyst1", "analyst-pass", "analyst-pass", **self.kw)
        S.change_password(admin, "analyst1", "reset-pass-1", "reset-pass-1", **self.kw)
        self.assertTrue(self.login("analyst1", "reset-pass-1")[0])
        S.set_role(admin, "analyst1", S.ADMIN, **self.kw)
        self.assertEqual(self.login("analyst1", "reset-pass-1")[2]["role"], S.ADMIN)
        S.set_status(admin, "analyst1", S.DISABLED, **self.kw)
        ok, msg, _ = self.login("analyst1", "reset-pass-1")
        self.assertFalse(ok)
        self.assertIn("disabled", msg)
        S.set_status(admin, "analyst1", S.ACTIVE, **self.kw)
        self.assertTrue(self.login("analyst1", "reset-pass-1")[0])
        S.delete_account(admin, "analyst1", **self.kw)
        self.assertFalse(self.login("analyst1", "reset-pass-1")[0])

    # ------------------------------------------------------------------ safeguards
    def test_last_administrator_is_protected(self):
        admin = self.admin()
        S.create_account(admin, "helper1", "helper-pass", "helper-pass", S.ADMIN, **self.kw)
        helper = self.login("helper1", "helper-pass")[2]
        S.set_status(helper, "helper1", S.ACTIVE, **self.kw)
        with self.assertRaises(S.AccountError):
            S.delete_account(admin, "operator", **self.kw)              # own account
        with self.assertRaises(S.AccountError):
            S.set_status(admin, "operator", S.DISABLED, **self.kw)      # own account
        S.set_role(helper, "helper1", S.STANDARD, **self.kw)            # operator is still an admin
        with self.assertRaises(S.AccountError) as ctx:
            S.set_role(admin, "operator", S.STANDARD, **self.kw)        # last active admin
        self.assertIn("last active Administrator", str(ctx.exception))
        accounts, _ = S.list_accounts(**self.kw)
        self.assertEqual([a["role"] for a in accounts if a["username"] == "operator"], [S.ADMIN])

    # ------------------------------------------------------------------ damaged storage
    def test_damaged_file_is_not_overwritten_and_legacy_login_still_works(self):
        self.admin()                                   # creates accounts.json
        with open(self.path, "w", encoding="utf-8") as fh:
            fh.write("{ not json")
        ok, msg, view = self.login("operator", "legacy-pass-1")
        self.assertTrue(ok, msg)
        self.assertIn("cannot be read", view["storage_warning"])
        with open(self.path, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "{ not json")  # left for the administrator to repair
        accounts, err = S.list_accounts(**self.kw)
        self.assertEqual(accounts, [])
        self.assertIn("cannot be read", err)
        with self.assertRaises(S.StorageError):
            S.create_account(view, "analyst1", "analyst-pass", "analyst-pass", **self.kw)

    def test_recover_admin_creates_or_resets(self):
        S.recover_admin("rescue1", "rescue-pass", **self.kw)
        ok, _, view = self.login("rescue1", "rescue-pass")
        self.assertTrue(ok)
        self.assertEqual((view["role"], view["status"]), (S.ADMIN, S.ACTIVE))


if __name__ == "__main__":
    unittest.main()

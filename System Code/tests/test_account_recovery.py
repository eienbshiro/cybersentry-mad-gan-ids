"""Login screen options (account_store.register_account / recovery codes, frontend/login_options.py).
Temporary files only; the real config/accounts.json and config/auth.json are never used."""
import json
import os
import sys
import tempfile
import time
import unittest

SYSTEM_CODE = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(SYSTEM_CODE, "backend"))
sys.path.insert(0, os.path.join(SYSTEM_CODE, "frontend"))
import account_store as S  # noqa: E402
import auth_store as A  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self):
        S._failures, S._locked_until = 0, 0.0
        self.dir = tempfile.TemporaryDirectory()
        self.legacy = os.path.join(self.dir.name, "auth.json")
        self.path = os.path.join(self.dir.name, "accounts.json")
        A.set_credentials("operator", "legacy-pass-1", path=self.legacy)
        self.kw = {"path": self.path, "legacy_path": self.legacy}
        self.admin = S.authenticate("operator", "legacy-pass-1", **self.kw)[2]

    def tearDown(self):
        self.dir.cleanup()
        S._failures, S._locked_until = 0, 0.0

    def text(self):
        with open(self.path, encoding="utf-8") as fh:
            return fh.read()


class Registration(Base):

    def test_registered_user_is_standard_persisted_hashed_and_can_sign_in(self):
        view = S.register_account("newuser1", "new-user-pass", "new-user-pass", **self.kw)
        self.assertEqual((view["role"], view["status"]), (S.STANDARD, S.ACTIVE))
        self.assertNotIn("new-user-pass", self.text())
        ok, _, v = S.authenticate("newuser1", "new-user-pass", **self.kw)
        self.assertTrue(ok)
        self.assertEqual(v["role"], S.STANDARD)
        names = [a["username"] for a in S.list_accounts(**self.kw)[0]]
        self.assertEqual(names, ["operator", "newuser1"])           # migrated admin kept, new user added

    def test_registration_rejections(self):
        S.register_account("newuser1", "new-user-pass", "new-user-pass", **self.kw)
        for args, frag in ((("NewUser1", "another-pass", "another-pass"), "already taken"),
                           (("x", "another-pass", "another-pass"), "Username"),
                           (("newuser2", "short", "short"), "at least"),
                           (("newuser2", "another-pass", "other-pass-2"), "do not match"),
                           (("operator", "another-pass", "another-pass"), "already taken")):
            with self.assertRaises(S.AccountError) as ctx:
                S.register_account(*args, **self.kw)
            self.assertIn(frag, str(ctx.exception))

    def test_registration_cannot_create_an_administrator(self):
        import inspect
        self.assertNotIn("role", inspect.signature(S.register_account).parameters)
        v = S.register_account("admin2", "new-user-pass", "new-user-pass", **self.kw)
        self.assertEqual(v["role"], S.STANDARD)

    def test_standard_user_cannot_use_admin_operations(self):
        S.register_account("newuser1", "new-user-pass", "new-user-pass", **self.kw)
        user = S.authenticate("newuser1", "new-user-pass", **self.kw)[2]
        for call in (lambda: S.create_account(user, "abc", "abcdefgh1", "abcdefgh1", **self.kw),
                     lambda: S.set_role(user, "newuser1", S.ADMIN, **self.kw),
                     lambda: S.issue_recovery_code(user, "operator", **self.kw),
                     lambda: S.change_password(user, "operator", "hijack-pass", "hijack-pass", **self.kw)):
            with self.assertRaises(S.AccountError):
                call()

    def test_registration_migrates_legacy_account_first(self):
        os.remove(self.path)
        S.register_account("newuser1", "new-user-pass", "new-user-pass", **self.kw)
        accounts = {a["username"]: a["role"] for a in S.list_accounts(**self.kw)[0]}
        self.assertEqual(accounts, {"operator": S.ADMIN, "newuser1": S.STANDARD})
        self.assertTrue(S.authenticate("operator", "legacy-pass-1", **self.kw)[0])


class Recovery(Base):

    def setUp(self):
        super().setUp()
        S.register_account("newuser1", "new-user-pass", "new-user-pass", **self.kw)

    def test_valid_recovery_is_single_use(self):
        code, expires = S.issue_recovery_code(self.admin, "newuser1", **self.kw)
        self.assertNotIn(code, self.text())                         # only a salted hash is stored
        self.assertNotIn(code.replace("-", ""), self.text())
        S.recover_with_code("newuser1", code, "fresh-pass-77", "fresh-pass-77", **self.kw)
        self.assertTrue(S.authenticate("newuser1", "fresh-pass-77", **self.kw)[0])
        self.assertFalse(S.authenticate("newuser1", "new-user-pass", **self.kw)[0])
        with self.assertRaises(S.AccountError):
            S.recover_with_code("newuser1", code, "again-pass-88", "again-pass-88", **self.kw)

    def test_wrong_code_unknown_user_and_no_code_give_the_same_message(self):
        S.issue_recovery_code(self.admin, "newuser1", **self.kw)
        messages = set()
        for user, code in (("newuser1", "AAAA-BBBB-CCCC"), ("ghost", "AAAA-BBBB-CCCC"), ("operator", "AAAA-BBBB-CCCC")):
            with self.assertRaises(S.AccountError) as ctx:
                S.recover_with_code(user, code, "fresh-pass-77", "fresh-pass-77", **self.kw)
            messages.add(str(ctx.exception))
        self.assertEqual(messages, {S.RECOVERY_REFUSED})
        self.assertTrue(S.authenticate("newuser1", "new-user-pass", **self.kw)[0])   # nothing changed

    def test_expired_code_is_refused(self):
        code, _ = S.issue_recovery_code(self.admin, "newuser1", now=1000.0, **self.kw)
        with self.assertRaises(S.AccountError):
            S.recover_with_code("newuser1", code, "fresh-pass-77", "fresh-pass-77",
                                now=1000.0 + S.RECOVERY_TTL_S + 1, **self.kw)

    def test_code_entry_is_forgiving_about_case_and_spaces(self):
        code, _ = S.issue_recovery_code(self.admin, "newuser1", **self.kw)
        S.recover_with_code("newuser1", " " + code.lower() + " ", "fresh-pass-77", "fresh-pass-77", **self.kw)
        self.assertTrue(S.authenticate("newuser1", "fresh-pass-77", **self.kw)[0])

    def test_repeated_wrong_codes_lock_out(self):
        S.issue_recovery_code(self.admin, "newuser1", **self.kw)
        for _ in range(S.MAX_FAILURES):
            with self.assertRaises(S.AccountError):
                S.recover_with_code("newuser1", "WRONG-CODE-0000", "fresh-pass-77", "fresh-pass-77", now=500.0,
                                    **self.kw)
        with self.assertRaises(S.AccountError) as ctx:
            S.recover_with_code("newuser1", "WRONG-CODE-0000", "fresh-pass-77", "fresh-pass-77", now=501.0,
                                **self.kw)
        self.assertIn("Too many", str(ctx.exception))

    def test_new_code_replaces_old_one_and_role_is_kept(self):
        old, _ = S.issue_recovery_code(self.admin, "operator", **self.kw)
        new, _ = S.issue_recovery_code(self.admin, "operator", **self.kw)
        with self.assertRaises(S.AccountError):
            S.recover_with_code("operator", old, "fresh-pass-77", "fresh-pass-77", **self.kw)
        S.recover_with_code("operator", new, "fresh-pass-77", "fresh-pass-77", **self.kw)
        v = S.authenticate("operator", "fresh-pass-77", **self.kw)[2]
        self.assertEqual(v["role"], S.ADMIN)
        stored = [a for a in json.loads(self.text())["accounts"] if a["username"] == "operator"][0]
        self.assertNotIn("recovery", stored)
        self.assertIn("recovery code issued by operator", stored["password_reset"])

    def test_public_view_never_contains_secrets(self):
        S.issue_recovery_code(self.admin, "newuser1", **self.kw)
        for a in S.list_accounts(**self.kw)[0]:
            self.assertFalse({"hash", "salt", "recovery"} & set(a))


class LoginDialogs(Base):
    """login_options dialogs drive the same account store (temp files via patched store functions)."""

    def setUp(self):
        super().setUp()
        try:
            import tkinter as tk
            self.tk = tk
            self.root = tk.Tk()
            self.root.withdraw()
        except Exception as exc:                  # pragma: no cover
            self.skipTest(f"Tk not available: {exc}")
        import login_options as L
        self.L = L
        self._orig = (S.register_account, S.recover_with_code)
        kw = self.kw
        S.register_account = lambda *a, **k: self._orig[0](*a, **{**kw, **k})
        S.recover_with_code = lambda *a, **k: self._orig[1](*a, **{**kw, **k})

    def tearDown(self):
        S.register_account, S.recover_with_code = self._orig
        self.root.destroy()
        super().tearDown()

    def entries(self, win):
        return [w for w in win.winfo_children() if isinstance(w, self.tk.Entry)]

    def press(self, win, text):
        for w in win.winfo_descendants() if hasattr(win, "winfo_descendants") else []:
            pass
        stack = list(win.winfo_children())
        while stack:
            w = stack.pop()
            if isinstance(w, self.tk.Button) and w.cget("text") == text:
                w.invoke()
                return
            stack.extend(w.winfo_children())
        raise AssertionError(f"button {text!r} not found")

    def test_registration_dialog_creates_standard_user(self):
        got = []
        win = self.L.open_registration(self.root, on_registered=got.append)
        u, p, p2 = self.entries(win)
        u.insert(0, "dialoguser")
        p.insert(0, "dialog-pass-1")
        p2.insert(0, "dialog-pass-1")
        self.press(win, "Create account")
        self.assertEqual(got, ["dialoguser"])
        self.assertEqual(S.authenticate("dialoguser", "dialog-pass-1", **self.kw)[2]["role"], S.STANDARD)

    def test_registration_dialog_shows_errors_and_stays_open(self):
        win = self.L.open_registration(self.root)
        u, p, p2 = self.entries(win)
        u.insert(0, "dialoguser")
        p.insert(0, "dialog-pass-1")
        p2.insert(0, "different-1")
        self.press(win, "Create account")
        self.assertTrue(win.winfo_exists())
        labels = [w.cget("text") for w in win.winfo_children() if isinstance(w, self.tk.Label)]
        self.assertTrue(any("do not match" in t for t in labels))
        win.destroy()

    def test_recovery_dialog(self):
        code, _ = S.issue_recovery_code(self.admin, "operator", **self.kw)
        got = []
        win = self.L.open_recovery(self.root, on_recovered=got.append)
        u, c, p, p2 = self.entries(win)
        u.insert(0, "operator")
        c.insert(0, code)
        p.insert(0, "dialog-pass-9")
        p2.insert(0, "dialog-pass-9")
        self.press(win, "Set new password")
        self.assertEqual(got, ["operator"])
        self.assertTrue(S.authenticate("operator", "dialog-pass-9", **self.kw)[0])

    def test_login_links_open_both_dialogs(self):
        frame = self.L.add_login_links(self.root)
        before = len([w for w in self.root.winfo_children() if isinstance(w, self.tk.Toplevel)])
        self.assertEqual(frame.forgot_link.cget("text"), "Forgot Password?")
        self.assertEqual(frame.new_user_link.cget("text"), "Create New Account")
        frame.open_forgot()                     # the same functions the links' clicks call
        frame.open_new()
        self.root.update()
        tops = [w for w in self.root.winfo_children() if isinstance(w, self.tk.Toplevel)]
        self.assertEqual(len(tops) - before, 2)
        self.assertEqual(sorted(t.title() for t in tops),
                         ["CyberSentry - Create new account", "CyberSentry - Forgot password"])


if __name__ == "__main__":
    unittest.main()

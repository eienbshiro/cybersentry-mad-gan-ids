"""
account_store.py - local user accounts for CyberSentry (panel recommendation 1, 2026-12-10).

Accounts live in System Code/config/accounts.json. Each account has a username, a role
("Administrator" or "Standard User"), a status ("active" / "disabled"), creation and last-login
times, and a salted PBKDF2-SHA256 password hash (same scheme as auth_store.py; no plain text).

Migration: the first time this module is used, if accounts.json does not exist but the older
single-account file config/auth.json does, that account is copied (same salt and hash, so the same
password keeps working) as the first Administrator. auth.json itself is never changed or deleted.

Safeguards:
  * usernames are unique (case-insensitive), 3-32 characters of letters, digits, '.', '_' or '-'
  * new or changed passwords need at least MIN_PASSWORD_LENGTH characters and must differ from the username
  * the last active Administrator can never be deleted, disabled or demoted
  * a signed-in user cannot delete their own account
  * a damaged accounts.json is never overwritten automatically; login then falls back to the
    legacy auth.json account (if present) so nobody is locked out, and the Accounts page reports it

Recovery from the command line (creates the account, or resets its password and makes it an active
Administrator):
    .\\run_cybersentry.ps1 set-password
"""
import datetime
import getpass
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import threading
import time

SYSTEM_CODE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG_DIR = os.path.join(SYSTEM_CODE, "config")
ACCOUNTS_PATH = os.path.join(CONFIG_DIR, "accounts.json")
LEGACY_AUTH_PATH = os.path.join(CONFIG_DIR, "auth.json")

ADMIN, STANDARD = "Administrator", "Standard User"
ROLES = (ADMIN, STANDARD)
ACTIVE, DISABLED = "active", "disabled"
ITERATIONS = 200_000
MIN_PASSWORD_LENGTH = 8
MAX_FAILURES = 5
LOCKOUT_SECONDS = 30
USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{3,32}$")

_lock = threading.Lock()
_failures = 0
_locked_until = 0.0


class AccountError(ValueError):
    """A refused account operation; the message is shown to the user."""


class StorageError(Exception):
    """accounts.json exists but cannot be read."""


def _now():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _hash(password, salt_hex, iterations):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), iterations).hex()


def _new_secret(password):
    salt = secrets.token_hex(16)
    return {"algorithm": "pbkdf2_sha256", "iterations": ITERATIONS, "salt": salt,
            "hash": _hash(password, salt, ITERATIONS)}


def _check_password(account, password):
    try:
        return hmac.compare_digest(_hash(password, account["salt"], int(account["iterations"])), account["hash"])
    except (KeyError, ValueError, TypeError):
        return False


def public_view(account):
    """Account fields that may be shown in the UI (never the salt or hash)."""
    return {k: account.get(k, "") for k in ("username", "role", "status", "created", "last_login", "origin")}


# ------------------------------------------------------------------------------------------ storage
def _read(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise StorageError(f"{os.path.basename(path)} cannot be read: {exc}") from exc
    accounts = data.get("accounts") if isinstance(data, dict) else None
    if not isinstance(accounts, list):
        raise StorageError(f"{os.path.basename(path)} has no account list")
    for a in accounts:
        if not isinstance(a, dict) or not all(k in a for k in ("username", "role", "salt", "hash", "iterations")):
            raise StorageError(f"{os.path.basename(path)} contains an incomplete account entry")
    return accounts


def _write(path, accounts):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump({"version": 1, "accounts": accounts}, fh, indent=1)
    os.replace(tmp, path)


def _legacy_account(legacy_path):
    try:
        with open(legacy_path, "r", encoding="utf-8") as fh:
            d = json.load(fh)
        if all(k in d for k in ("username", "salt", "hash", "iterations")):
            return {"username": str(d["username"]), "role": ADMIN, "status": ACTIVE,
                    "algorithm": d.get("algorithm", "pbkdf2_sha256"), "iterations": int(d["iterations"]),
                    "salt": d["salt"], "hash": d["hash"], "created": _now(), "last_login": "",
                    "origin": "migrated from auth.json"}
    except (OSError, ValueError, TypeError):
        pass
    return None


def load_accounts(path=ACCOUNTS_PATH, legacy_path=LEGACY_AUTH_PATH):
    """List of account dicts. Migrates the legacy auth.json account on first use.
    Raises StorageError if accounts.json exists but is damaged (it is then left untouched)."""
    with _lock:
        accounts = _read(path)
        if accounts is None:
            legacy = _legacy_account(legacy_path)
            accounts = [legacy] if legacy else []
            if accounts:
                _write(path, accounts)
        return [dict(a) for a in accounts]


def _find(accounts, username):
    key = str(username).strip().lower()
    for a in accounts:
        if a["username"].lower() == key:
            return a
    return None


def _active_admins(accounts):
    return [a for a in accounts if a.get("role") == ADMIN and a.get("status", ACTIVE) == ACTIVE]


# ------------------------------------------------------------------------------------------ login
def authenticate(username, password, path=ACCOUNTS_PATH, legacy_path=LEGACY_AUTH_PATH, now=None):
    """(ok, message, account_public_view or None). Wrong attempts are counted; after MAX_FAILURES in a
    row login is refused for LOCKOUT_SECONDS (same rule as auth_store.py)."""
    global _failures, _locked_until
    now = time.time() if now is None else now
    if now < _locked_until:
        return False, f"Too many failed attempts. Try again in {int(_locked_until - now) + 1} s.", None
    note = ""
    try:
        accounts = load_accounts(path, legacy_path)
    except StorageError as exc:
        legacy = _legacy_account(legacy_path)
        accounts = [legacy] if legacy else []
        note = f" (account storage problem: {exc})"
    if not accounts:
        return False, ("No accounts are configured.\nRun: .\\run_cybersentry.ps1 set-password" + note), None
    account = _find(accounts, username)
    ok = account is not None and _check_password(account, password)
    if ok and account.get("status", ACTIVE) != ACTIVE:
        return False, "This account is disabled. Ask an administrator to enable it.", None
    if ok:
        _failures = 0
        if not note:
            _touch_last_login(account["username"], path)
        view = public_view(account)
        view["storage_warning"] = note.strip(" ()")
        return True, "", view
    _failures += 1
    if _failures >= MAX_FAILURES:
        _failures = 0
        _locked_until = now + LOCKOUT_SECONDS
        return False, f"Invalid username or password. Login locked for {LOCKOUT_SECONDS} s.", None
    return False, "Invalid username or password.", None


def verify_login(username, password, path=ACCOUNTS_PATH, legacy_path=LEGACY_AUTH_PATH, now=None):
    """Drop-in replacement for auth_store.verify_login: (ok, message)."""
    ok, message, _ = authenticate(username, password, path, legacy_path, now)
    return ok, message


def _touch_last_login(username, path):
    with _lock:
        try:
            accounts = _read(path)
            if accounts is None:
                return
            a = _find(accounts, username)
            if a is not None:
                a["last_login"] = _now()
                _write(path, accounts)
        except (StorageError, OSError):
            pass


# ------------------------------------------------------------------------------------------ management
def _validate_username(username):
    username = str(username or "").strip()
    if not USERNAME_RE.match(username):
        raise AccountError("Username must be 3-32 characters: letters, digits, '.', '_' or '-'.")
    return username


def _validate_password(password, username):
    if len(password or "") < MIN_PASSWORD_LENGTH:
        raise AccountError(f"Password must be at least {MIN_PASSWORD_LENGTH} characters.")
    if password.strip().lower() == str(username).strip().lower():
        raise AccountError("Password must not be the same as the username.")
    return password


def _require_admin(actor, accounts):
    a = _find(accounts, (actor or {}).get("username", ""))
    if a is None or a.get("role") != ADMIN or a.get("status", ACTIVE) != ACTIVE:
        raise AccountError("Only an active Administrator can manage accounts.")
    return a


def _mutate(path, legacy_path, fn):
    with _lock:
        accounts = _read(path)
        if accounts is None:
            legacy = _legacy_account(legacy_path)
            accounts = [legacy] if legacy else []
        result = fn(accounts)
        _write(path, accounts)
        return result


def create_account(actor, username, password, confirm, role=STANDARD, path=ACCOUNTS_PATH,
                   legacy_path=LEGACY_AUTH_PATH):
    username = _validate_username(username)
    if password != confirm:
        raise AccountError("The passwords do not match.")
    _validate_password(password, username)
    if role not in ROLES:
        raise AccountError(f"Unknown role '{role}'.")

    def fn(accounts):
        _require_admin(actor, accounts)
        if _find(accounts, username) is not None:
            raise AccountError(f"An account named '{username}' already exists.")
        acc = {"username": username, "role": role, "status": ACTIVE, "created": _now(), "last_login": "",
               "origin": f"created by {actor['username']}"}
        acc.update(_new_secret(password))
        accounts.append(acc)
        return public_view(acc)
    return _mutate(path, legacy_path, fn)


def change_password(actor, username, new_password, confirm, current_password=None, path=ACCOUNTS_PATH,
                    legacy_path=LEGACY_AUTH_PATH):
    """A user may change their own password (current password required); an Administrator may reset anyone's."""
    if new_password != confirm:
        raise AccountError("The passwords do not match.")

    def fn(accounts):
        target = _find(accounts, username)
        if target is None:
            raise AccountError(f"No account named '{username}'.")
        own = target["username"].lower() == str((actor or {}).get("username", "")).lower()
        if own:
            if not _check_password(target, current_password or ""):
                raise AccountError("The current password is not correct.")
        else:
            _require_admin(actor, accounts)
        _validate_password(new_password, target["username"])
        target.update(_new_secret(new_password))
        return public_view(target)
    return _mutate(path, legacy_path, fn)


def set_role(actor, username, role, path=ACCOUNTS_PATH, legacy_path=LEGACY_AUTH_PATH):
    if role not in ROLES:
        raise AccountError(f"Unknown role '{role}'.")

    def fn(accounts):
        _require_admin(actor, accounts)
        target = _find(accounts, username)
        if target is None:
            raise AccountError(f"No account named '{username}'.")
        if target.get("role") == ADMIN and role != ADMIN and target in _active_admins(accounts) \
                and len(_active_admins(accounts)) <= 1:
            raise AccountError("This is the last active Administrator; its role cannot be changed.")
        target["role"] = role
        return public_view(target)
    return _mutate(path, legacy_path, fn)


def set_status(actor, username, status, path=ACCOUNTS_PATH, legacy_path=LEGACY_AUTH_PATH):
    if status not in (ACTIVE, DISABLED):
        raise AccountError(f"Unknown status '{status}'.")

    def fn(accounts):
        admin = _require_admin(actor, accounts)
        target = _find(accounts, username)
        if target is None:
            raise AccountError(f"No account named '{username}'.")
        if status == DISABLED:
            if target is admin:
                raise AccountError("You cannot disable the account you are signed in with.")
            if target in _active_admins(accounts) and len(_active_admins(accounts)) <= 1:
                raise AccountError("This is the last active Administrator; it cannot be disabled.")
        target["status"] = status
        return public_view(target)
    return _mutate(path, legacy_path, fn)


def delete_account(actor, username, path=ACCOUNTS_PATH, legacy_path=LEGACY_AUTH_PATH):
    def fn(accounts):
        admin = _require_admin(actor, accounts)
        target = _find(accounts, username)
        if target is None:
            raise AccountError(f"No account named '{username}'.")
        if target is admin:
            raise AccountError("You cannot delete the account you are signed in with.")
        if target in _active_admins(accounts) and len(_active_admins(accounts)) <= 1:
            raise AccountError("This is the last active Administrator; it cannot be deleted.")
        accounts.remove(target)
        return username
    return _mutate(path, legacy_path, fn)


# ------------------------------------------------------------------------------------------ login screen
# "Sign In as New User": public self-registration always creates a Standard User. Administrator rights are
# given only by an Administrator on the Accounts page (set_role), never at registration.
def register_account(username, password, confirm, path=ACCOUNTS_PATH, legacy_path=LEGACY_AUTH_PATH):
    username = _validate_username(username)
    if password != confirm:
        raise AccountError("The passwords do not match.")
    _validate_password(password, username)

    def fn(accounts):
        if _find(accounts, username) is not None:
            raise AccountError(f"The username '{username}' is already taken. Choose another one.")
        acc = {"username": username, "role": STANDARD, "status": ACTIVE, "created": _now(), "last_login": "",
               "origin": "self-registered at the login screen"}
        acc.update(_new_secret(password))
        accounts.append(acc)
        return public_view(acc)
    return _mutate(path, legacy_path, fn)


# "Forgot Password?": administrator-assisted recovery with a single-use, time-limited recovery code.
#   1. The user asks an Administrator. On the Accounts page the Administrator issues a recovery code for
#      that account; the code is shown once and only its salted hash and expiry are stored.
#   2. On the login screen the user enters username + code + a new password. The code works once, for
#      RECOVERY_TTL_S, and is then deleted. Wrong attempts count towards the login lockout.
#   An Administrator who forgot their own password uses the local recovery command (set-password).
#   Nothing here reveals a password or a hash, and every refusal gives the same message.
RECOVERY_TTL_S = 30 * 60
RECOVERY_REFUSED = "The username or recovery code is not valid, or the code has expired or was already used."


def issue_recovery_code(actor, username, path=ACCOUNTS_PATH, legacy_path=LEGACY_AUTH_PATH, now=None):
    """Administrator only. Returns (code, expires_text); the code itself is never stored."""
    now = time.time() if now is None else now
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"            # no 0/O/1/I confusion
    code = "-".join("".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(3))

    def fn(accounts):
        _require_admin(actor, accounts)
        target = _find(accounts, username)
        if target is None:
            raise AccountError(f"No account named '{username}'.")
        salt = secrets.token_hex(16)
        target["recovery"] = {"salt": salt, "hash": _hash(code, salt, ITERATIONS), "iterations": ITERATIONS,
                              "expires": now + RECOVERY_TTL_S, "issued_by": actor["username"], "issued": _now()}
        return datetime.datetime.fromtimestamp(now + RECOVERY_TTL_S).strftime("%H:%M")
    expires = _mutate(path, legacy_path, fn)
    return code, expires


def recover_with_code(username, code, new_password, confirm, path=ACCOUNTS_PATH, legacy_path=LEGACY_AUTH_PATH,
                      now=None):
    """Set a new password with a valid recovery code. Raises AccountError with one generic message."""
    global _failures, _locked_until
    now = time.time() if now is None else now
    if now < _locked_until:
        raise AccountError(f"Too many failed attempts. Try again in {int(_locked_until - now) + 1} s.")
    if new_password != confirm:
        raise AccountError("The new passwords do not match.")
    clean = str(code or "").strip().upper().replace(" ", "")

    def fn(accounts):
        global _failures, _locked_until
        target = _find(accounts, username)
        rec = (target or {}).get("recovery") or {}
        ok = False
        if rec:
            try:
                ok = (now <= float(rec["expires"]) and
                      hmac.compare_digest(_hash(clean, rec["salt"], int(rec["iterations"])), rec["hash"]))
            except (KeyError, ValueError, TypeError):
                ok = False
        if not ok or target.get("status", ACTIVE) != ACTIVE:
            if rec and now > float(rec.get("expires", 0)):
                target.pop("recovery", None)                 # expired codes are removed
            _failures += 1
            if _failures >= MAX_FAILURES:
                _failures = 0
                _locked_until = now + LOCKOUT_SECONDS
            raise AccountError(RECOVERY_REFUSED)
        _validate_password(new_password, target["username"])   # checked only after the code is proven
        target.update(_new_secret(new_password))
        target.pop("recovery", None)                         # single use
        target["password_reset"] = f"{_now()} with a recovery code issued by {rec.get('issued_by', '?')}"
        _failures = 0
        return public_view(target)
    return _mutate(path, legacy_path, fn)


def list_accounts(path=ACCOUNTS_PATH, legacy_path=LEGACY_AUTH_PATH):
    """(public views, error message or '')."""
    try:
        return [public_view(a) for a in load_accounts(path, legacy_path)], ""
    except StorageError as exc:
        return [], str(exc)


def recover_admin(username, password, path=ACCOUNTS_PATH, legacy_path=LEGACY_AUTH_PATH):
    """Command-line recovery: create the account, or reset its password, as an active Administrator."""
    username = _validate_username(username)
    _validate_password(password, username)

    def fn(accounts):
        target = _find(accounts, username)
        if target is None:
            target = {"username": username, "created": _now(), "last_login": "", "origin": "set-password"}
            accounts.append(target)
        target.update({"role": ADMIN, "status": ACTIVE})
        target.update(_new_secret(password))
        return public_view(target)
    return _mutate(path, legacy_path, fn)


def _cli():
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "list":
        accounts, err = list_accounts()
        if err:
            print(f"[!] {err}")
        for a in accounts:
            print(f"{a['username']:<20} {a['role']:<15} {a['status']:<9} created {a['created']}  last login {a['last_login'] or '-'}")
        return 0
    if cmd != "set-password":
        print(__doc__)
        return 2
    username = input("Administrator username: ").strip()
    first = getpass.getpass(f"New password (at least {MIN_PASSWORD_LENGTH} characters): ")
    if first != getpass.getpass("Repeat password: "):
        print("Passwords do not match; nothing changed.")
        return 1
    try:
        recover_admin(username, first)
    except (AccountError, StorageError) as exc:
        print(f"Not changed: {exc}")
        return 1
    print(f"Administrator account '{username}' saved to {ACCOUNTS_PATH}")
    return 0


if __name__ == "__main__":
    sys.exit(_cli())

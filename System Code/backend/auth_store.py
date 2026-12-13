"""
auth_store.py
-------------
Local login check shared by dashboard.py, login.py and CyberSentry_single.py.

The username and a salted PBKDF2-SHA256 hash of the password are kept in
System Code/config/auth.json (no plain-text password in the source code,
no network or cloud service). After MAX_FAILURES wrong attempts in a row,
login is refused for LOCKOUT_SECONDS.

Change the credentials (prompts, nothing is echoed):
    .\\run_cybersentry.ps1 set-password
"""
import getpass
import hashlib
import hmac
import json
import os
import secrets
import sys
import time

SYSTEM_CODE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AUTH_PATH = os.path.join(SYSTEM_CODE, "config", "auth.json")
ITERATIONS = 200_000
MAX_FAILURES = 5
LOCKOUT_SECONDS = 30
MIN_PASSWORD_LENGTH = 4

_failures = 0
_locked_until = 0.0


def _hash(password, salt_hex, iterations):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), iterations).hex()


def _load(path=AUTH_PATH):
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    for key in ("username", "salt", "hash", "iterations"):
        if key not in data:
            raise ValueError(f"missing '{key}'")
    return data


def verify_login(username, password, path=AUTH_PATH, now=None):
    """Return (ok, message). message is shown to the user when ok is False."""
    global _failures, _locked_until
    now = time.time() if now is None else now
    if now < _locked_until:
        return False, f"Too many failed attempts. Try again in {int(_locked_until - now) + 1} s."
    try:
        data = _load(path)
    except (OSError, ValueError) as exc:
        return False, (f"Login is not configured ({os.path.basename(path)}: {exc}).\n"
                       "Run: .\\run_cybersentry.ps1 set-password")
    ok = hmac.compare_digest(str(username), str(data["username"])) & hmac.compare_digest(
        _hash(password, data["salt"], int(data["iterations"])), data["hash"])
    if ok:
        _failures = 0
        return True, ""
    _failures += 1
    if _failures >= MAX_FAILURES:
        _failures = 0
        _locked_until = now + LOCKOUT_SECONDS
        return False, f"Invalid username or password. Login locked for {LOCKOUT_SECONDS} s."
    return False, "Invalid username or password."


def set_credentials(username, password, path=AUTH_PATH):
    username = username.strip()
    if not username:
        raise ValueError("username must not be empty")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"password must be at least {MIN_PASSWORD_LENGTH} characters")
    salt = secrets.token_hex(16)
    data = {"username": username, "algorithm": "pbkdf2_sha256", "iterations": ITERATIONS,
            "salt": salt, "hash": _hash(password, salt, ITERATIONS)}
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=1)
    os.replace(tmp, path)


def _cli():
    if len(sys.argv) < 2 or sys.argv[1] != "set-password":
        print(__doc__)
        return 2
    username = input("New username: ").strip()
    first = getpass.getpass("New password: ")
    if first != getpass.getpass("Repeat password: "):
        print("Passwords do not match; nothing changed.")
        return 1
    try:
        set_credentials(username, first)
    except ValueError as exc:
        print(f"Not changed: {exc}")
        return 1
    print(f"Credentials saved to {AUTH_PATH}")
    return 0


if __name__ == "__main__":
    sys.exit(_cli())

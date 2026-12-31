"""Password hashing for the USER_ settings. Shared by main.py and make_hash.py.

A stored password is either plain text (the old way, still accepted) or a scrypt hash such as
    scrypt:32768:8:1$<salt>$<hex>
A value that starts like a hash but is damaged or outside the limits below is "unreadable": that user cannot log
in, and it is never read as plain text.

Settings are chosen for a small server (Render's free plan: little CPU, 512 MB of memory):
  N=32768, r=8, p=1 (Werkzeug's standard scrypt setting) uses about 32 MiB while a hash is being checked and
  takes roughly 80 ms on a desktop. At most MAX_CONCURRENT_CHECKS checks run at once, so the extra memory
  never exceeds about 64 MiB.
"""
import re
import secrets
import threading

from werkzeug.security import generate_password_hash, check_password_hash

SCRYPT_N = 32768
SCRYPT_R = 8
SCRYPT_P = 1
HASH_METHOD = f"scrypt:{SCRYPT_N}:{SCRYPT_R}:{SCRYPT_P}"

# What a stored hash may ask for. A mistaken value cannot make the server use huge amounts of memory or time.
MIN_N, MAX_N = 32768, 65536          # 32 MiB to 64 MiB per check
ALLOWED_R = 8
MAX_P = 2
MAX_CONCURRENT_CHECKS = 2
CHECK_WAIT_SECONDS = 15              # how long a login waits for a free slot before "busy"

PLAIN, HASHED, UNREADABLE = "plain", "hashed", "unreadable"

_PREFIXES = ("scrypt:", "pbkdf2:", "argon2", "$2a$", "$2b$", "$2y$")
_SCRYPT_RE = re.compile(r"^scrypt:(\d+):(\d+):(\d+)\$([A-Za-z0-9]{16})\$([0-9a-f]{128})$")

_slots = threading.BoundedSemaphore(MAX_CONCURRENT_CHECKS)
_dummy = {"hash": None}
_dummy_lock = threading.Lock()


class Busy(Exception):
    """No free slot to check a hash within CHECK_WAIT_SECONDS."""


def classify(stored):
    """PLAIN, HASHED or UNREADABLE for one stored password value."""
    s = str(stored)
    if not s.lower().startswith(_PREFIXES):
        return PLAIN
    m = _SCRYPT_RE.match(s)
    if not m:
        return UNREADABLE
    n, r, p = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if n & (n - 1) or not (MIN_N <= n <= MAX_N) or r != ALLOWED_R or not (1 <= p <= MAX_P):
        return UNREADABLE
    return HASHED


def make_hash(password):
    return generate_password_hash(str(password), method=HASH_METHOD)


def _slow_check(password, stored):
    if not _slots.acquire(timeout=CHECK_WAIT_SECONDS):
        raise Busy()
    try:
        return bool(check_password_hash(stored, password))
    finally:
        _slots.release()


def check_hashed(password, stored):
    """True when the password matches a HASHED value. Anything else (including UNREADABLE) is False."""
    if classify(stored) != HASHED:
        return False
    return _slow_check(str(password), stored)


def burn_equal_time():
    """Do one hash check on a throw-away value so a wrong login takes about as long whether or not the user
    exists or is already on a hash. The result is ignored."""
    with _dummy_lock:
        if _dummy["hash"] is None:
            _dummy["hash"] = make_hash(secrets.token_hex(16))
        h = _dummy["hash"]
    try:
        _slow_check("not-the-password", h)
    except Busy:
        pass


def counts(users):
    """{'hashed': n, 'plain_text': n, 'unreadable': n} for a users dict. Counts only, no names or values."""
    out = {"hashed": 0, "plain_text": 0, "unreadable": 0}
    for u in users.values():
        k = u.get("kind", PLAIN)
        out["plain_text" if k == PLAIN else k] += 1
    return out


# ── Which USER_ settings count as accounts ─────────────────────────────────────────────────────────────
# A setting is an account only if its role is on this list (capitals and surrounding spaces ignored), its
# name is plain letters/digits/underscore, and password and display name are not empty. The code itself only
# treats the exact text "admin" as an administrator, so what an account can do depends on the role text as written.
ROLES = ("admin", "user", "investigator")
BLOCKED_NAMES = ("run_command",)     # looks like a system setting, never an account (USER_RUN_COMMAND)
_USERNAME_RE = re.compile(r"^[a-z0-9_]{1,32}$")


def parse_account(key, val):
    """(account, None) for a genuine account, or (None, reason) for a USER_ setting that is not one.
    The reason is a short fixed phrase, never any part of the value. The role is kept exactly as written."""
    username = key[5:].lower()
    if username in BLOCKED_NAMES:
        return None, "blocked name"
    if not _USERNAME_RE.match(username):
        return None, "name not allowed"
    parts = val.rsplit(":", 2)
    if len(parts) != 3:
        return None, "not in password:role:name form"
    password, role, name = parts
    if not password:
        return None, "empty password"
    if role.strip().lower() not in ROLES:
        return None, "role not on the list"
    if not name.strip():
        return None, "empty display name"
    return {"password": password, "role": role, "name": name, "kind": classify(password)}, None

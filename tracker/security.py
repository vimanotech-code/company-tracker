"""Password hashing, sessions, lockout, role checks and the secret-in-text guard."""
import base64
import hashlib
import hmac
import os
import re
import secrets
import threading
from datetime import datetime, timedelta

from .db import now

IDLE_MINUTES = 30
ABSOLUTE_HOURS = 12
MAX_FAILED = 5
LOCK_MINUTES = 15
MIN_PASSWORD = 10

ROLES = {
    "super_admin": "Super Administrator",
    "pm": "Project Manager",
    "dept_head": "Department Head",
    "team_lead": "Team Leader",
    "employee": "Employee",
}

_N = int(os.environ.get("TRACKER_SCRYPT_N", 2 ** 16))
_R, _P = 8, 2


class Busy(Exception):
    """Too many password checks are already waiting."""


# Each check takes about 128 MB on purpose, so running them without a limit would let anonymous traffic exhaust memory.
_SLOTS = threading.BoundedSemaphore(int(os.environ.get("TRACKER_PASSWORD_SLOTS", 4)))
_SLOT_WAIT_SECONDS = 15


def _scrypt(password, salt, n, r, p):
    if not _SLOTS.acquire(timeout=_SLOT_WAIT_SECONDS):
        raise Busy()
    try:
        return hashlib.scrypt(password.encode(), salt=salt, n=n, r=r, p=p, maxmem=2 ** 28, dklen=32)
    finally:
        _SLOTS.release()


def hash_password(password):
    salt = os.urandom(16)
    dk = _scrypt(password, salt, _N, _R, _P)
    return "scrypt${}${}${}${}${}".format(
        _N, _R, _P, base64.b64encode(salt).decode(), base64.b64encode(dk).decode())


def verify_password(password, stored):
    try:
        _, n, r, p, salt, dk = stored.split("$")
        got = _scrypt(password, base64.b64decode(salt), int(n), int(r), int(p))
        return hmac.compare_digest(got, base64.b64decode(dk))
    except (ValueError, AttributeError):
        return False


# Verified against when the username is unknown, so response time does not reveal which names exist.
_DUMMY_HASH = hash_password(secrets.token_hex(16))


def check_login(conn, username, password, count_failures=True):
    """Returns (user, error). The sign-in page limits attempts per address instead, so a stranger cannot lock someone out;
    count_failures is for re-checking the password of a user who is already signed in."""
    user = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    generic = "Incorrect username or password."
    if user is None or not user["pw_hash"]:
        verify_password(password, _DUMMY_HASH)
        return None, generic
    if user["locked_until"] and user["locked_until"] > now():
        verify_password(password, _DUMMY_HASH)
        return None, "This account is temporarily locked after repeated failed attempts. Try again later."
    if not verify_password(password, user["pw_hash"]):
        if not count_failures:
            return None, generic
        failed = user["failed_logins"] + 1
        locked = None
        if failed >= MAX_FAILED:
            locked = (datetime.now() + timedelta(minutes=LOCK_MINUTES)).strftime("%Y-%m-%d %H:%M:%S")
            failed = 0
        conn.execute("UPDATE users SET failed_logins=?, locked_until=? WHERE id=?", (failed, locked, user["id"]))
        return None, generic
    if not user["is_active"]:
        return None, generic
    conn.execute("UPDATE users SET failed_logins=0, locked_until=NULL, last_login=? WHERE id=?", (now(), user["id"]))
    return user, None


def password_problem(password, username=""):
    if len(password) < MIN_PASSWORD:
        return "Password must be at least {} characters.".format(MIN_PASSWORD)
    if username and username.lower() in password.lower():
        return "Password must not contain your username."
    classes = sum(bool(re.search(p, password)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    if classes < 3:
        return "Use at least three of: lowercase, uppercase, digits, symbols."
    if password.lower() in ("password123", "creditmantra", "creditmantra1", "welcome@123", "admin@12345"):
        return "That password is too common."
    return None


def generate_password():
    return secrets.token_urlsafe(12) + "aA1"


def _token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def create_session(conn, user_id):
    token = secrets.token_urlsafe(32)
    ts = now()
    conn.execute("DELETE FROM sessions WHERE user_id=? AND last_seen < ?", (
        user_id, (datetime.now() - timedelta(minutes=IDLE_MINUTES)).strftime("%Y-%m-%d %H:%M:%S")))
    conn.execute("INSERT INTO sessions(token_hash,user_id,csrf,created_at,last_seen) VALUES(?,?,?,?,?)",
                 (_token_hash(token), user_id, secrets.token_urlsafe(24), ts, ts))
    return token


def load_session(conn, token):
    """Returns (session, user), expiring idle and over-age sessions."""
    if not token:
        return None, None
    h = _token_hash(token)
    s = conn.execute("SELECT * FROM sessions WHERE token_hash=?", (h,)).fetchone()
    if s is None:
        return None, None
    current = datetime.now()
    idle = current - datetime.strptime(s["last_seen"], "%Y-%m-%d %H:%M:%S")
    age = current - datetime.strptime(s["created_at"], "%Y-%m-%d %H:%M:%S")
    user = conn.execute("SELECT * FROM users WHERE id=? AND is_active=1", (s["user_id"],)).fetchone()
    if user is None or idle > timedelta(minutes=IDLE_MINUTES) or age > timedelta(hours=ABSOLUTE_HOURS):
        conn.execute("DELETE FROM sessions WHERE token_hash=?", (h,))
        conn.commit()
        return None, None
    if idle > timedelta(seconds=60):
        conn.execute("UPDATE sessions SET last_seen=? WHERE token_hash=?", (now(), h))
        conn.commit()
    return s, user


def destroy_session(conn, token):
    if token:
        conn.execute("DELETE FROM sessions WHERE token_hash=?", (_token_hash(token),))


def revoke_user_sessions(conn, user_id, keep_token=None):
    keep = _token_hash(keep_token) if keep_token else ""
    conn.execute("DELETE FROM sessions WHERE user_id=? AND token_hash<>?", (user_id, keep))


_SECRET_PATTERNS = [
    (re.compile(r"(?i)\b(pass(word|wd|code)?|pwd|secret|api[ _-]?key|auth[ _-]?token|access[ _-]?token|client[ _-]?secret)\b\s*(is\s+(?!(?:with|in|on|at|not|no|the|a|an|to|being|kept|stored|held|shared|pending|required|needed|available|expired|reset|changed|missing|locked)\b)|[:=]\s*)\S+"), "a password or API secret"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "an AWS access key"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "a private key"),
    (re.compile(r"\b(sk|rk|pk)_(live|test)_[A-Za-z0-9]{16,}\b"), "a payment API key"),
    (re.compile(r"\bSG\.[\w-]{16,}\.[\w-]{16,}\b"), "a SendGrid API key"),
    (re.compile(r"\beyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]{10,}\b"), "an access token"),
    (re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"), "a PAN number"),
    (re.compile(r"\b[2-9][0-9]{3}[ -]?[0-9]{4}[ -]?[0-9]{4}\b"), "an Aadhaar number"),
]


def sensitive_text(value):
    """Names the kind of sensitive data found in free text, or None. Ordinary records must not hold these."""
    for pattern, label in _SECRET_PATTERNS:
        if pattern.search(value):
            return label
    return None


# Permission rules. Every view goes through these; the UI only hides what they already refuse.

def is_manager(user):
    return user["role"] in ("super_admin", "pm")


def is_dept_manager(user):
    return user["role"] in ("dept_head", "team_lead")


def visible_clause(conn, user, alias="t"):
    """SQL fragment restricting tasks to what this user may see."""
    if is_manager(user):
        return "1=1", []
    uid, dept = user["id"], user["department_id"]
    own = ("{a}.assignee_id=? OR EXISTS(SELECT 1 FROM steps s WHERE s.task_id={a}.id AND s.assignee_id=?) "
           "OR EXISTS(SELECT 1 FROM pendencies p WHERE p.task_id={a}.id AND p.resolved_at IS NULL AND p.pending_user_id=?)"
           ).format(a=alias)
    params = [uid, uid, uid]
    if is_dept_manager(user):
        own += (" OR {a}.department_id=? OR EXISTS(SELECT 1 FROM pendencies p WHERE p.task_id={a}.id "
                "AND p.resolved_at IS NULL AND p.pending_dept_id=?)").format(a=alias)
        params += [dept, dept]
    else:
        row = conn.execute("SELECT value FROM settings WHERE key='employee_visibility'").fetchone()
        if row and row["value"] == "department":
            own += " OR {a}.department_id=?".format(a=alias)
            params.append(dept)
    return "(" + own + ")", params


def can_view_task(conn, user, task_id):
    clause, params = visible_clause(conn, user)
    return conn.execute("SELECT 1 FROM tasks t WHERE t.id=? AND " + clause, [task_id] + params).fetchone() is not None


def can_manage_task(user, task):
    return is_manager(user) or (is_dept_manager(user) and task["department_id"] == user["department_id"])


def can_approve_task(user, task):
    """Separation of duties: nobody approves work they own or submitted."""
    if user["id"] in (task["assignee_id"], task["submitted_by"]):
        return False
    return is_manager(user) or (user["role"] == "dept_head" and task["department_id"] == user["department_id"])


def can_set_time(user, task):
    """Committed time is a decision for the department head or a project head, not the person doing the work."""
    return is_manager(user) or (user["role"] == "dept_head" and task["department_id"] == user["department_id"])


def can_work_task(user, task):
    return can_manage_task(user, task) or task["assignee_id"] == user["id"]


def can_work_step(user, task, step):
    return can_work_task(user, task) or step["assignee_id"] == user["id"]


def can_view_attachments(user, task):
    if not task["confidential"]:
        return True
    if is_manager(user) or task["assignee_id"] == user["id"]:
        return True
    return user["role"] == "dept_head" and task["department_id"] == user["department_id"]

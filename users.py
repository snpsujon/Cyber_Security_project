"""User accounts and authentication (course project 1).

Passwords are never stored: only a salted bcrypt hash. Every check that
protects the system (password policy, last-admin guard) lives here, not in
the web layer, so it holds no matter which page calls it.
"""
from __future__ import annotations

import re
import secrets
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone

import bcrypt

from password_strength import StrengthResult, check_password

ROLES = ("guest", "staff", "admin")
USERNAME_RE = re.compile(r"[A-Za-z0-9_.-]{3,32}")

# Checked against when the username doesn't exist, so a wrong username takes
# as long as a wrong password and response time can't reveal who has an account.
_DUMMY_HASH = bcrypt.hashpw(b"not-a-real-password", bcrypt.gensalt())


class UserError(ValueError):
    def __init__(self, message: str, strength: StrengthResult | None = None):
        super().__init__(message)
        self.strength = strength


@dataclass(frozen=True)
class User:
    id: int
    username: str
    role: str
    disabled: bool
    created_at: str
    session_token: str


def _row_to_user(row: sqlite3.Row) -> User:
    return User(row["id"], row["username"], row["role"], bool(row["disabled"]),
                row["created_at"], row["session_token"])


def _hash(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("ascii")


def _matches(password: str, password_hash: str | bytes) -> bool:
    if isinstance(password_hash, str):
        password_hash = password_hash.encode("ascii")
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash)
    except ValueError:  # e.g. password longer than bcrypt's 72-byte limit
        return False


def _enforce_policy(password: str, username: str) -> None:
    result = check_password(password, username)
    if not result.acceptable:
        raise UserError("Password is too weak", strength=result)


def validate_username(username: str) -> None:
    if not USERNAME_RE.fullmatch(username or ""):
        raise UserError("Username must be 3-32 characters: letters, numbers, _ . -")


def create_user(conn: sqlite3.Connection, username: str, password: str, role: str = "guest") -> User:
    validate_username(username)
    if role not in ROLES:
        raise UserError(f"Unknown role: {role}")
    _enforce_policy(password, username)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    try:
        cur = conn.execute(
            "INSERT INTO users (username, password_hash, role, created_at, session_token)"
            " VALUES (?, ?, ?, ?, ?)",
            (username, _hash(password), role, now, secrets.token_hex(16)),
        )
    except sqlite3.IntegrityError:
        raise UserError("Username already taken") from None
    conn.commit()
    return get_user(conn, cur.lastrowid)


def authenticate(conn: sqlite3.Connection, username: str, password: str) -> User | None:
    row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if row is None:
        _matches(password, _DUMMY_HASH)
        return None
    if not _matches(password, row["password_hash"]) or row["disabled"]:
        return None
    return _row_to_user(row)


def get_user(conn: sqlite3.Connection, user_id: int) -> User | None:
    row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    return _row_to_user(row) if row else None


def list_users(conn: sqlite3.Connection) -> list[User]:
    rows = conn.execute("SELECT * FROM users ORDER BY username COLLATE NOCASE").fetchall()
    return [_row_to_user(r) for r in rows]


def change_password(conn: sqlite3.Connection, user_id: int, old_password: str, new_password: str) -> None:
    row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if row is None or not _matches(old_password, row["password_hash"]):
        raise UserError("Current password is incorrect")
    _enforce_policy(new_password, row["username"])
    conn.execute(
        "UPDATE users SET password_hash = ?, session_token = ? WHERE id = ?",
        (_hash(new_password), secrets.token_hex(16), user_id),
    )
    conn.commit()


def rotate_session_token(conn: sqlite3.Connection, user_id: int) -> str:
    """Give the user a new session token, which ends every existing session."""
    token = secrets.token_hex(16)
    conn.execute("UPDATE users SET session_token = ? WHERE id = ?", (token, user_id))
    conn.commit()
    return token


def _guard_admin_change(conn: sqlite3.Connection, acting_id: int, target_id: int) -> User:
    """Shared checks for role/disable/delete. Returns the target user."""
    if acting_id == target_id:
        raise UserError("You cannot change your own account here")
    target = get_user(conn, target_id)
    if target is None:
        raise UserError("User not found")
    return target


def _would_leave_no_admin(conn: sqlite3.Connection, target: User) -> bool:
    if target.role != "admin" or target.disabled:
        return False
    (others,) = conn.execute(
        "SELECT COUNT(*) FROM users WHERE role = 'admin' AND disabled = 0 AND id != ?",
        (target.id,),
    ).fetchone()
    return others == 0


_LAST_ADMIN = "At least one active admin must remain"


def set_role(conn: sqlite3.Connection, acting_id: int, target_id: int, role: str) -> None:
    if role not in ROLES:
        raise UserError(f"Unknown role: {role}")
    target = _guard_admin_change(conn, acting_id, target_id)
    if role != "admin" and _would_leave_no_admin(conn, target):
        raise UserError(_LAST_ADMIN)
    conn.execute("UPDATE users SET role = ? WHERE id = ?", (role, target_id))
    conn.commit()


def set_disabled(conn: sqlite3.Connection, acting_id: int, target_id: int, disabled: bool) -> None:
    target = _guard_admin_change(conn, acting_id, target_id)
    if disabled and _would_leave_no_admin(conn, target):
        raise UserError(_LAST_ADMIN)
    conn.execute("UPDATE users SET disabled = ? WHERE id = ?", (int(disabled), target_id))
    conn.commit()


def delete_user(conn: sqlite3.Connection, acting_id: int, target_id: int) -> None:
    target = _guard_admin_change(conn, acting_id, target_id)
    if _would_leave_no_admin(conn, target):
        raise UserError(_LAST_ADMIN)
    conn.execute("DELETE FROM users WHERE id = ?", (target_id,))
    conn.commit()

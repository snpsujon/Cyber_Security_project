"""Role-based access control (course project 5).

Users have a role; roles grant named permissions; pages check a permission.
Checking permissions rather than role names means a new role only needs a new
row in PERMISSIONS, not changes to every page.
"""
from __future__ import annotations

import sqlite3
from datetime import datetime, timezone

from users import ROLES, User

__all__ = ["ROLES", "PERMISSIONS", "can", "log_denied", "list_denied"]

PERMISSIONS: dict[str, frozenset[str]] = {
    "view_profile": frozenset({"guest", "staff", "admin"}),
    "view_staff_area": frozenset({"staff", "admin"}),
    "manage_users": frozenset({"admin"}),
    "view_access_log": frozenset({"admin"}),
}


def can(role: str, permission: str) -> bool:
    return role in PERMISSIONS.get(permission, frozenset())


def log_denied(conn: sqlite3.Connection, user: User | None, method: str, path: str, permission: str) -> None:
    conn.execute(
        "INSERT INTO access_log (occurred_at, user_id, username, role, method, path, permission)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            datetime.now(timezone.utc).isoformat(timespec="seconds"),
            user.id if user else None,
            user.username if user else None,
            user.role if user else None,
            method,
            path,
            permission,
        ),
    )
    conn.commit()


def list_denied(conn: sqlite3.Connection, limit: int = 200) -> list[sqlite3.Row]:
    return conn.execute("SELECT * FROM access_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()

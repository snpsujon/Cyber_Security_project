"""Create the demo accounts. Safe to run more than once.

    python seed.py
"""
from __future__ import annotations

import sqlite3
from pathlib import Path

import db
from users import UserError, create_user

DEMO_USERS = [
    ("alice", "Blue-Falcon-42!", "admin"),
    ("sam", "Green-Otter-17!", "staff"),
    ("gary", "Red-Panda-88!x", "guest"),
]


def seed(conn: sqlite3.Connection) -> list[tuple[str, str, str]]:
    created = []
    for username, password, role in DEMO_USERS:
        try:
            create_user(conn, username, password, role=role)
        except UserError as e:
            if "already taken" not in str(e):
                raise
            continue
        created.append((username, password, role))
    return created


if __name__ == "__main__":
    instance = Path(__file__).parent / "instance"
    instance.mkdir(exist_ok=True)
    conn = db.connect(instance / "portal.db")
    db.init_schema(conn)
    created = seed(conn)
    conn.close()
    print("Demo accounts" + ("" if created else " (already existed)") + ":\n")
    print(f"  {'username':<10}{'password':<20}role")
    for username, password, role in DEMO_USERS:
        print(f"  {username:<10}{password:<20}{role}")

import pytest

from users import (UserError, authenticate, change_password, create_user,
                   delete_user, get_user, set_disabled, set_role)

STRONG = "Blue-Falcon-42!"


def test_create_user_defaults_to_guest(conn):
    u = create_user(conn, "gary", STRONG)
    assert u.role == "guest" and u.disabled is False


def test_password_stored_as_bcrypt_hash(conn):
    create_user(conn, "gary", STRONG)
    h = conn.execute("SELECT password_hash FROM users").fetchone()[0]
    assert h.startswith("$2b$") and STRONG not in h


def test_weak_password_rejected_with_strength(conn):
    with pytest.raises(UserError) as e:
        create_user(conn, "gary", "password123")
    assert e.value.strength is not None and "common" in e.value.strength.failed


@pytest.mark.parametrize("name", ["ab", "x" * 33, "bad name", "semi;colon", ""])
def test_invalid_usernames_rejected(conn, name):
    with pytest.raises(UserError):
        create_user(conn, name, STRONG)


def test_username_case_insensitive_unique(conn):
    create_user(conn, "Alice", STRONG)
    with pytest.raises(UserError, match="already taken"):
        create_user(conn, "alice", "Green-Otter-17!")
    assert authenticate(conn, "ALICE", STRONG) is not None


def test_authenticate_wrong_password_and_unknown_user(conn):
    create_user(conn, "gary", STRONG)
    assert authenticate(conn, "gary", "nope") is None
    assert authenticate(conn, "nobody", STRONG) is None


def test_authenticate_disabled_user_returns_none(conn):
    a = create_user(conn, "alice", STRONG, role="admin")
    g = create_user(conn, "gary", "Green-Otter-17!")
    set_disabled(conn, a.id, g.id, True)
    assert authenticate(conn, "gary", "Green-Otter-17!") is None


def test_authenticate_overlong_password_returns_none(conn):
    create_user(conn, "gary", STRONG)
    assert authenticate(conn, "gary", "é" * 50) is None


def test_change_password_requires_correct_old(conn):
    u = create_user(conn, "gary", STRONG)
    with pytest.raises(UserError, match="Current password"):
        change_password(conn, u.id, "wrong", "Green-Otter-17!")
    change_password(conn, u.id, STRONG, "Green-Otter-17!")
    assert authenticate(conn, "gary", "Green-Otter-17!") is not None


def test_change_password_enforces_policy(conn):
    u = create_user(conn, "gary", STRONG)
    with pytest.raises(UserError):
        change_password(conn, u.id, STRONG, "password123")


def test_set_role_invalid_role(conn):
    a = create_user(conn, "alice", STRONG, role="admin")
    g = create_user(conn, "gary", "Green-Otter-17!")
    with pytest.raises(UserError):
        set_role(conn, a.id, g.id, "superuser")


def test_cannot_change_own_role(conn):
    a = create_user(conn, "alice", STRONG, role="admin")
    with pytest.raises(UserError, match="own account"):
        set_role(conn, a.id, a.id, "guest")


def test_cannot_remove_last_admin(conn):
    a = create_user(conn, "alice", STRONG, role="admin")
    b = create_user(conn, "bob", "Green-Otter-17!", role="admin")
    set_role(conn, a.id, b.id, "staff")  # fine: alice is still an admin
    g = create_user(conn, "gary", "Red-Panda-88!x")
    # the guard lives in users.py itself, so it holds even if a caller skips the route check
    for action in (lambda: set_role(conn, g.id, a.id, "guest"),
                   lambda: set_disabled(conn, g.id, a.id, True),
                   lambda: delete_user(conn, g.id, a.id)):
        with pytest.raises(UserError, match="admin must remain"):
            action()
    assert get_user(conn, a.id).role == "admin"


def test_delete_user(conn):
    a = create_user(conn, "alice", STRONG, role="admin")
    g = create_user(conn, "gary", "Green-Otter-17!")
    delete_user(conn, a.id, g.id)
    assert get_user(conn, g.id) is None
